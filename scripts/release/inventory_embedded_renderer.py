"""Correlate emitted desktop assets with a mounted ARM64 Tauri broker.

[INPUT]: Uses a mounted app inventory, emitted renderer files, and Tauri Brotli cache files.
[OUTPUT]: Records the exact mounted broker and matching decoded and compressed asset digests.
[POS]: Supplies renderer byte evidence for L20, independent of license and source-module review.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from collections import defaultdict
from hashlib import sha256
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys

if __package__:
    from .release_manifest import read_bounded_file
else:
    from release_manifest import read_bounded_file


BROKER_PATH = "Contents/MacOS/drishtinet-desktop"
MAX_BROKER_BYTES = 128 * 1024 * 1024
MAX_ASSET_BYTES = 8 * 1024 * 1024
MAX_DIST_FILES = 1_000
MAX_CACHE_FILES = 4_000
SHA256 = re.compile(r"[0-9a-f]{64}")
MACH_HEADER = struct.Struct("<IiiIIIII")
LOAD_COMMAND = struct.Struct("<II")
SEGMENT = struct.Struct("<II16sQQQQiiII")
SECTION = struct.Struct("<16s16sQQIIIIIIII")
ARM64 = 0x0100000C
LC_SEGMENT_64 = 0x19


def _read(path, limit):
    return read_bounded_file(path.parent, path.name, limit)


def _text_const(binary):
    if len(binary) < MACH_HEADER.size:
        raise ValueError("The mounted broker is missing its Mach-O header.")
    magic, cpu, _, _, commands, command_bytes, _, _ = MACH_HEADER.unpack_from(binary)
    position = MACH_HEADER.size
    end = position + command_bytes
    if magic != 0xFEEDFACF or cpu != ARM64 or end > len(binary):
        raise ValueError("Expected a thin little-endian ARM64 Mach-O broker.")
    matches = []
    for _ in range(commands):
        if end - position < LOAD_COMMAND.size:
            raise ValueError("Truncated Mach-O load commands.")
        command, length = LOAD_COMMAND.unpack_from(binary, position)
        if not LOAD_COMMAND.size <= length <= end - position:
            raise ValueError("Invalid Mach-O load command bounds.")
        if command == LC_SEGMENT_64:
            if length < SEGMENT.size:
                raise ValueError("Truncated Mach-O segment.")
            _, _, segment, _, _, file_offset, file_size, _, _, sections, _ = SEGMENT.unpack_from(binary, position)
            if segment.rstrip(b"\0") == b"__TEXT":
                if SEGMENT.size + sections * SECTION.size > length or file_offset + file_size > len(binary):
                    raise ValueError("Invalid Mach-O text segment bounds.")
                section_start = position + SEGMENT.size
                for item in range(sections):
                    name, owner, _, size, offset, *_ = SECTION.unpack_from(binary, section_start + item * SECTION.size)
                    if name.rstrip(b"\0") == b"__const" and owner.rstrip(b"\0") == b"__TEXT":
                        if size <= 0 or not file_offset <= offset < offset + size <= file_offset + file_size:
                            raise ValueError("Invalid Mach-O text constant bounds.")
                        matches.append((offset, offset + size))
        position += length
    if position != end or len(matches) != 1:
        raise ValueError("Expected one Mach-O __TEXT,__const section.")
    return matches[0]


class _Markup(HTMLParser):
    def __init__(self, raw):
        super().__init__(convert_charrefs=True)
        self.tokens = []
        self.feed(raw.decode("utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        if len(dict(attrs)) != len(attrs):
            raise ValueError("Duplicate attributes in desktop HTML.")
        self.tokens.append(("start", tag, sorted((name, value or "") for name, value in attrs)))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        self.tokens.append(("end", tag))

    def handle_data(self, data):
        if data.strip():
            self.tokens.append(("data", data))

    def handle_comment(self, data):
        self.tokens.append(("comment", data))

    def handle_decl(self, data):
        self.tokens.append(("declaration", data.lower()))

    def handle_pi(self, data):
        self.tokens.append(("processing", data))


def _decode(blob, brotli):
    process = subprocess.run([brotli, "-d", "-c"], input=blob, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, check=True, timeout=10)
    if not 0 < len(process.stdout) <= MAX_ASSET_BYTES:
        raise ValueError("Decoded renderer asset exceeds its size limit or is empty.")
    return process.stdout


def _embedded_cache(cargo_build, binary, bounds, brotli):
    start, end = bounds
    caches = defaultdict(dict)
    for count, path in enumerate(sorted(cargo_build.glob("drishtinet-desktop-*/out/tauri-codegen-assets/*")), 1):
        if count > MAX_CACHE_FILES:
            raise ValueError("Tauri asset cache has too many files.")
        blob = _read(path, MAX_ASSET_BYTES)
        if not blob:
            raise ValueError("Empty Tauri cache file.")
        offset = binary.find(blob, start, end)
        if offset < 0 or blob in caches[path.suffix]:
            continue
        caches[path.suffix][blob] = (_decode(blob, brotli), offset)
    return caches


def _correlate_files(dist, binary, caches):
    entries = []
    for source in sorted(dist.rglob("*")):
        if source.is_symlink():
            raise ValueError("Desktop renderer distribution contains a symlink.")
        if source.is_dir():
            continue
        if len(entries) >= MAX_DIST_FILES:
            raise ValueError("Desktop renderer distribution has too many files.")
        relative = source.relative_to(dist).as_posix()
        raw = _read(source, MAX_ASSET_BYTES)
        if not raw or ("/" + relative).encode() not in binary:
            raise ValueError(f"Mounted broker is missing the generated asset path {relative}.")
        matches = []
        for blob, (decoded, offset) in caches[source.suffix].items():
            if decoded == raw:
                match = "identical"
            elif source.suffix == ".html" and _Markup(decoded).tokens == _Markup(raw).tokens:
                match = "matching parsed markup after Tauri HTML serialization"
            else:
                continue
            if binary.find(blob) != offset or binary.find(blob, offset + 1) >= 0:
                raise ValueError(f"Mounted broker has a non-unique payload for {relative}.")
            matches.append({
                "path": relative,
                "source_size_bytes": len(raw),
                "source_sha256": sha256(raw).hexdigest(),
                "embedded_decoded_size_bytes": len(decoded),
                "embedded_decoded_sha256": sha256(decoded).hexdigest(),
                "encoding": "brotli",
                "correlation": match,
                "compressed_size_bytes": len(blob),
                "compressed_sha256": sha256(blob).hexdigest(),
                "offset": offset,
                "matches_in_broker": 1,
            })
        if len(matches) != 1:
            raise ValueError(f"Expected one mounted broker asset for {relative}, found {len(matches)}.")
        entries.append(matches[0])
    if not any(entry["path"] == "index.html" for entry in entries):
        raise ValueError("Desktop renderer distribution is missing index.html.")
    return entries


def inventory_renderer(app, artifact_sha256, bundle_inventory, dist, cargo_build, brotli):
    if not SHA256.fullmatch(artifact_sha256):
        raise ValueError("Expected the lowercase verified installer SHA-256.")
    if any(path.is_symlink() or not path.is_dir() for path in (app, dist, cargo_build)):
        raise ValueError("Select non-symlink app, desktop dist and Cargo build directories.")
    raw_inventory = _read(bundle_inventory, 16 * 1024 * 1024)
    inventory = json.loads(raw_inventory)
    if (not isinstance(inventory, dict) or inventory.get("schema_version") != 1
            or inventory.get("artifact_sha256") != artifact_sha256
            or inventory.get("coverage") != "bundle files and symlinks only"
            or not isinstance(inventory.get("entries"), list)):
        raise ValueError("Bundle inventory does not identify the supplied installer digest.")
    binary = _read(app / BROKER_PATH, MAX_BROKER_BYTES)
    broker_sha256 = sha256(binary).hexdigest()
    brokers = [entry for entry in inventory["entries"] if isinstance(entry, dict) and entry.get("path") == BROKER_PATH]
    if brokers != [{"path": BROKER_PATH, "type": "file", "size_bytes": len(binary), "sha256": broker_sha256}]:
        raise ValueError("Mounted broker does not match its bundle inventory record.")
    bounds = _text_const(binary)
    caches = _embedded_cache(cargo_build, binary, bounds, brotli)
    return {
        "schema_version": 1,
        "artifact_sha256": artifact_sha256,
        "bundle_inventory_sha256": sha256(raw_inventory).hexdigest(),
        "scope": "builder and broker embedded renderer byte correlation",
        "broker_sha256": broker_sha256,
        "section": "__TEXT,__const",
        "entries": _correlate_files(dist, binary, caches),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("app", type=Path, help="DrishtiNet.app on the read-only verified installer mount")
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--bundle-inventory", required=True, type=Path)
    parser.add_argument("--dist", required=True, type=Path, help="Exact Vite desktop-release output directory")
    parser.add_argument("--cargo-build", required=True, type=Path, help="Target's release/build directory")
    parser.add_argument("--brotli", default=shutil.which("brotli"), help="Path to the build-host Brotli CLI")
    args = parser.parse_args()
    if not args.brotli:
        parser.error("Specify the build-host Brotli CLI with --brotli.")
    try:
        result = inventory_renderer(args.app, args.artifact_sha256, args.bundle_inventory, args.dist,
                                    args.cargo_build, args.brotli)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as error:
        print(f"Embedded renderer inventory failed: {error}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
