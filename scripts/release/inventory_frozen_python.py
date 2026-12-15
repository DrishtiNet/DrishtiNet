"""Inventory PYZ provenance for a pinned engine from a trusted freeze builder.

[INPUT]: Uses pinned engine/PYZ bytes, the builder TOC, explicit source roots, and the original PYZ path for copied evidence.
[OUTPUT]: Writes JSON for archived member bytes and their recorded source origins.
[POS]: Verifies the PYZ subset of L20 release evidence. License and loose-file closure remain pending.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
import ast
from base64 import urlsafe_b64encode
from collections import Counter
import csv
from email.parser import BytesHeaderParser
from hashlib import sha256
from io import StringIO
import json
from pathlib import Path
import re
import struct
import sys
import tokenize

if __package__:
    from .release_manifest import read_bounded_file
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from release_manifest import read_bounded_file


MAX_ENGINE = 128 * 1024 * 1024
MAX_PYZ = 96 * 1024 * 1024
MAX_TOC = 2 * 1024 * 1024
MAX_ENTRIES = 20_000
MAX_SOURCE = 16 * 1024 * 1024
COOKIE_MAGIC = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE = struct.Struct("!8sIIII64s")
CARCHIVE_ENTRY = struct.Struct("!IIIIBc")
PYZ_HEADER = struct.Struct("!4s4sI")
PYZ_DATA_START = PYZ_HEADER.size + 5
MAX_MARSHAL_REFS = MAX_ENTRIES * 5
SHA256 = re.compile(r"[0-9a-f]{64}")
RECORD_HASH = re.compile(r"sha256=[A-Za-z0-9_-]{43}")
DIST_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
DIST_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!]{0,199}")
PYMODULE = {"PYMODULE", "PYMODULE-1", "PYMODULE-2"}


def _file(path, limit):
    return read_bounded_file(path.parent, path.name, limit)


def _embedded_pyz(engine):
    cookie = engine.rfind(COOKIE_MAGIC)
    if not 0 <= cookie <= len(engine) - COOKIE.size:
        raise ValueError("The engine has no valid PyInstaller CArchive cookie.")
    _, package_size, toc_offset, toc_size, _, _ = COOKIE.unpack_from(engine, cookie)
    start = cookie + COOKIE.size - package_size
    if not 0 <= start < cookie or not 0 < toc_size <= MAX_TOC or start + toc_offset + toc_size != cookie:
        raise ValueError("Invalid engine CArchive bounds.")
    cursor = start + toc_offset
    name = None
    archive = None
    names = set()
    while cursor < cookie:
        if cookie - cursor < CARCHIVE_ENTRY.size:
            raise ValueError("Truncated engine CArchive entry.")
        length, offset, stored, unpacked, compressed, kind = CARCHIVE_ENTRY.unpack_from(engine, cursor)
        if (not CARCHIVE_ENTRY.size < length <= min(cookie - cursor, 1024)
            or offset + stored > toc_offset or compressed not in {0, 1}):
            raise ValueError("Invalid engine CArchive entry bounds.")
        start_name = cursor + CARCHIVE_ENTRY.size
        cursor += length
        entry_name = engine[start_name:cursor].rstrip(b"\0").decode("utf-8")
        if not entry_name or any(ord(char) < 32 for char in entry_name) or (kind != b"o" and entry_name in names):
            raise ValueError("Invalid or duplicate CArchive name.")
        if kind != b"o":
            names.add(entry_name)
        if kind == b"z":
            if archive is not None or entry_name != "PYZ.pyz" or compressed or stored != unpacked:
                raise ValueError("Expected one uncompressed PyInstaller PYZ.pyz entry.")
            if not PYZ_HEADER.size < stored <= MAX_PYZ:
                raise ValueError("Invalid engine PYZ size.")
            name = entry_name
            archive = memoryview(engine)[start + offset:start + offset + stored]
    if archive is None:
        raise ValueError("The engine is missing its PYZ archive.")
    return name, archive


class _PyzTable:
    """Read the fixed PyInstaller table grammar without deserializing code objects."""

    def __init__(self, data):
        self.data = data
        self.offset = 0
        self.refs = []

    def _take(self, length):
        if not 0 <= length <= len(self.data) - self.offset:
            raise ValueError("Truncated or oversized PYZ table value.")
        start = self.offset
        self.offset += length
        return self.data[start:self.offset]

    def _int(self):
        return int.from_bytes(self._take(4), "little", signed=True)

    def read(self, shape):
        flag = self._take(1)[0]
        kind = chr(flag & 127)
        if kind == "r" and flag == ord("r"):
            index = self._int()
            if shape not in {int, str} or not 0 <= index < len(self.refs) or type(self.refs[index]) is not shape:
                raise ValueError("Invalid PYZ table reference.")
            return self.refs[index]
        index = None
        if flag & 128:
            if len(self.refs) >= MAX_MARSHAL_REFS:
                raise ValueError("Too many PYZ table references.")
            index = len(self.refs)
            self.refs.append(None)

        if shape is int and kind == "i":
            value = self._int()
        elif shape is str and kind in "zZatuA":
            length = self._take(1)[0] if kind in "zZ" else self._int()
            if not 0 < length <= 1024:
                raise ValueError("Invalid PYZ table module name length.")
            value = bytes(self._take(length)).decode("utf-8")
        elif type(shape) is tuple and kind in "()":
            length = self._take(1)[0] if kind == ")" else self._int()
            if length != len(shape):
                raise ValueError("Invalid PYZ table tuple length.")
            value = tuple(self.read(child) for child in shape)
        elif shape is list and kind == "[":
            length = self._int()
            if not 0 < length <= MAX_ENTRIES:
                raise ValueError("Invalid number of PYZ table entries.")
            value = [self.read((str, (int, int, int))) for _ in range(length)]
        else:
            raise ValueError("Unexpected value in PYZ table.")
        if index is not None:
            self.refs[index] = value
        return value


def _pyz_members(archive):
    if len(archive) < PYZ_HEADER.size:
        raise ValueError("Missing PYZ header.")
    magic, _, toc_offset = PYZ_HEADER.unpack_from(archive)
    if (magic != b"PYZ\0" or not PYZ_DATA_START <= toc_offset < len(archive)
        or len(archive) - toc_offset > MAX_TOC):
        raise ValueError("Invalid PYZ header or table bounds.")
    table = _PyzTable(archive[toc_offset:])
    members = {}
    ranges = []
    for name, (kind, offset, size) in table.read(list):
        if (not all(part.isidentifier() for part in name.split(".")) or name in members
            or kind not in (0, 1, 3) or not PYZ_DATA_START <= offset <= offset + size <= toc_offset
            or (kind == 3) != (size == 0)):
            raise ValueError("Invalid or duplicate PYZ member.")
        members[name] = (kind, offset, size)
        if size:
            ranges.append((offset, offset + size))
    end = PYZ_DATA_START
    for start, stop in sorted(ranges):
        if start != end:
            raise ValueError("Unexpected gap or overlap in PYZ member ranges.")
        end = stop
    if end != toc_offset or table.offset != len(table.data):
        raise ValueError("Unexpected trailing PYZ data.")
    return members


def _builder_toc(raw, archive):
    text = raw.decode("utf-8")
    depth = 0
    for count, token in enumerate(tokenize.generate_tokens(StringIO(text).readline)):
        if count > 200_000:
            raise ValueError("Too many PyInstaller build TOC tokens.")
        if token.type == tokenize.OP and token.string in {"(", ")", "[", "]", ","}:
            depth += (token.string in "([") - (token.string in ")]")
            if not 0 <= depth <= 3:
                raise ValueError("Unexpected PyInstaller build TOC nesting.")
        elif token.type == tokenize.STRING and len(token.string) <= 4096:
            continue
        elif token.type in {tokenize.ENDMARKER, tokenize.NEWLINE, tokenize.NL}:
            continue
        elif token.type != tokenize.NAME or token.string != "None":
            raise ValueError("Unexpected token in PyInstaller build TOC.")
    try:
        data = ast.literal_eval(text)
    except (ValueError, SyntaxError, RecursionError):
        raise ValueError("Invalid PyInstaller build TOC.") from None
    if (not isinstance(data, tuple) or len(data) != 2 or data[0] != str(archive)
        or not isinstance(data[1], list) or not 0 < len(data[1]) <= MAX_ENTRIES):
        raise ValueError("The build TOC does not identify the supplied builder PYZ.")
    entries = {}
    for row in data[1]:
        if (not isinstance(row, tuple) or len(row) != 3 or not isinstance(row[0], str) or row[0] in entries
            or (row[1] is not None and not isinstance(row[1], str)) or not isinstance(row[2], str)
            or row[2] not in PYMODULE):
            raise ValueError("Invalid or duplicate PyInstaller build TOC member.")
        entries[row[0]] = row[1]
    return entries


def _origin(path, roots):
    origin = Path(path)
    if (not origin.is_absolute() or origin.as_posix() != path or ".." in origin.parts
        or any(ord(char) < 32 or char == "\\" for char in path)):
        raise ValueError("Invalid PyInstaller source path.")
    for name, root in roots.items():
        if origin != root and origin.is_relative_to(root):
            return name, origin.relative_to(root).as_posix()
    raise ValueError("PyInstaller source is outside the supplied roots.")


def _wheel_records(site_packages, wanted):
    directories = sorted(site_packages.glob("*.dist-info"))
    if len(directories) > 512:
        raise ValueError("Too many installed Python distribution directories.")
    indexed = {}
    distributions = {}
    for directory in directories:
        record = directory / "RECORD"
        if not record.exists():
            continue
        raw = _file(record, MAX_SOURCE)
        selected = {}
        for count, row in enumerate(csv.reader(StringIO(raw.decode("utf-8"), newline=""), strict=True)):
            if count >= 150_000 or len(row) != 3:
                raise ValueError("Invalid or oversized installed Python RECORD.")
            name, digest, size = row
            if name not in wanted:
                continue
            if name in indexed or name in selected or not RECORD_HASH.fullmatch(digest) or not re.fullmatch(r"[0-9]{1,9}", size):
                raise ValueError("Ambiguous or unverifiable installed Python source RECORD.")
            selected[name] = (directory.name, int(size), digest.removeprefix("sha256="))
        if selected:
            fields = _file(directory / "METADATA", MAX_TOC)
            metadata = BytesHeaderParser().parsebytes(fields)
            names = metadata.get_all("Name", [])
            versions = metadata.get_all("Version", [])
            if (len(names) != 1 or len(versions) != 1
                or not DIST_NAME.fullmatch(names[0]) or not DIST_VERSION.fullmatch(versions[0])):
                raise ValueError("Invalid installed Python distribution identity.")
            declared = re.sub(r"[-_.]+", "-", names[0]).lower()
            directory_name, _, directory_version = directory.name.removesuffix(".dist-info").rpartition("-")
            if re.sub(r"[-_.]+", "-", directory_name).lower() != declared or versions[0] != directory_version:
                raise ValueError("Installed Python METADATA disagrees with its distribution directory.")
            distributions[directory.name] = {
                "name": declared, "version": versions[0], "dist_info": directory.name,
                "metadata_sha256": sha256(fields).hexdigest(), "record_sha256": sha256(raw).hexdigest(),
            }
            indexed.update(selected)
    return indexed, distributions


def inventory(engine, engine_sha256, builder_pyz, pyz_sha256, build_toc, build_toc_sha256, *,
              site_packages, project_root, stdlib_root, original_builder_pyz=None):
    if not all(SHA256.fullmatch(value) for value in (engine_sha256, pyz_sha256, build_toc_sha256)):
        raise ValueError("Engine, builder PYZ and build TOC must have operator-supplied lowercase SHA-256 digests.")
    roots = {"wheel-record": site_packages, "project": project_root, "stdlib": stdlib_root}
    if len(set(roots.values())) != len(roots) or any(not root.is_absolute() or ".." in root.parts for root in roots.values()):
        raise ValueError("Source roots must be distinct absolute paths without traversal.")
    engine_data = _file(engine, MAX_ENGINE)
    if sha256(engine_data).hexdigest() != engine_sha256:
        raise ValueError("The candidate engine SHA-256 does not match.")
    archive_name, embedded = _embedded_pyz(engine_data)
    builder_archive = _file(builder_pyz, MAX_PYZ)
    if sha256(embedded).hexdigest() != pyz_sha256 or sha256(builder_archive).hexdigest() != pyz_sha256:
        raise ValueError("The embedded and builder PYZ must match the exact supplied SHA-256.")
    members = _pyz_members(embedded)
    toc = _file(build_toc, MAX_TOC)
    if sha256(toc).hexdigest() != build_toc_sha256:
        raise ValueError("The supplied build TOC SHA-256 does not match.")
    if original_builder_pyz is not None and (
        not original_builder_pyz.is_absolute() or ".." in original_builder_pyz.parts
        or original_builder_pyz.name != builder_pyz.name
    ):
        raise ValueError("The original builder PYZ must use an absolute path with the supplied archive filename.")
    builder_members = _builder_toc(toc, original_builder_pyz or builder_pyz)
    if builder_members.keys() != members.keys():
        raise ValueError("The builder TOC and the verified archive member names differ.")
    source_origins = {}
    for module, (kind, _, _) in members.items():
        origin = builder_members[module]
        if (kind == 3) != (origin in {None, "-"}):
            raise ValueError("The builder TOC and archive namespace status differ.")
        if kind != 3:
            scope, relative = _origin(origin, roots)
            module_path = Path(relative)
            if (module_path.stem == "__init__") != (kind == 1):
                raise ValueError("The builder source and archive package status differ.")
            if scope == "wheel-record":
                stem = module.replace(".", "/") + ("/__init__" if kind == 1 else "")
                if module_path.suffix not in {".py", ".pyc"} or module_path.with_suffix("").as_posix() != stem:
                    raise ValueError("The installed Python source path does not match its archive module name.")
            source_origins[module] = scope, relative
    wheel_paths = {path for scope, path in source_origins.values() if scope == "wheel-record"}
    records, distributions = _wheel_records(site_packages, wheel_paths) if wheel_paths else ({}, {})

    entries = []
    for module, (kind, offset, size) in sorted(members.items()):
        if kind == 3:
            entries.append({"module": module, "kind": "namespace", "scope": "namespace"})
            continue
        scope, relative = source_origins[module]
        source = _file(roots[scope] / relative, MAX_SOURCE)
        source_digest = sha256(source)
        fact = {"module": module, "kind": "module" if kind == 0 else "package", "scope": scope,
                "compressed_size_bytes": size, "compressed_sha256": sha256(embedded[offset:offset + size]).hexdigest(),
                "source_path": relative, "source_size_bytes": len(source), "source_sha256": source_digest.hexdigest()}
        if scope == "wheel-record":
            owner = records.get(relative)
            digest = urlsafe_b64encode(source_digest.digest()).decode("ascii").rstrip("=")
            if owner is None or owner[1:] != (len(source), digest):
                raise ValueError("A builder Python source lacks one exact-size and SHA-256 RECORD match.")
            fact["dist_info"] = owner[0]
        entries.append(fact)

    return {
        "schema_version": 1, "coverage": "PYZ membership and builder source provenance only", "closure": "incomplete",
        "engine": {"filename": engine.name, "size_bytes": len(engine_data), "sha256": engine_sha256},
        "pyz": {"entry": archive_name, "builder_filename": builder_pyz.name, "size_bytes": len(embedded),
                "sha256": pyz_sha256, "build_toc_filename": build_toc.name, "build_toc_sha256": build_toc_sha256},
        "counts": dict(Counter(entry["scope"] for entry in entries)), "entries": entries,
        "distributions": [distributions[name] for name in sorted(distributions)],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name in ("engine", "builder-pyz", "build-toc", "site-packages", "project-root", "stdlib-root"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    for name in ("engine-sha256", "pyz-sha256", "build-toc-sha256"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument(
        "--original-builder-pyz", type=Path,
        help="Original PYZ path recorded by the builder before copying the evidence",
    )
    try:
        document = inventory(**vars(parser.parse_args()))
    except (ValueError, OSError, csv.Error, SyntaxError, tokenize.TokenError) as error:
        parser.error(str(error))
    json.dump(document, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
