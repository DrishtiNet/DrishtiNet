"""Generate CycloneDX evidence for a DrishtiNet release candidate.

[INPUT]: Uses pinned dependencies, freeze metadata, candidate SHA-256 and optional mounted app, installer, Cargo and frozen Python evidence.
[OUTPUT]: Writes deterministic CycloneDX JSON, including L20 asset comparisons for mounted app inventories.
[POS]: Supports portable dependency inventories; frozen evidence requires the bounded POSIX reader.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
import base64
from collections import Counter, defaultdict
import csv
import hashlib
from io import StringIO
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import sys
import tomllib
from importlib import metadata
from urllib.parse import quote

if __package__:
    from .inventory_macos_bundle import APP_NAME, INSTALLER_COVERAGE
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from inventory_macos_bundle import APP_NAME, INSTALLER_COVERAGE


ROOT = Path(__file__).resolve().parents[2]
NPM_LOCK = "frontend/package-lock.json"
CARGO_LOCK = "frontend/src-tauri/Cargo.lock"
PYTHON_SOURCE = "Freeze environment distribution metadata"
SHA256 = re.compile(r"[0-9a-fA-F]{64}")
HASH_ALGORITHMS = {
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}
LEGACY_LICENSE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._+(),'-]{0,199}")
LICENSE_EXPRESSION = re.compile(r"[A-Za-z0-9 ._+():-]+")
MAX_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_BUNDLE_ENTRIES = 25_000
FROZEN_RUNTIME_PREFIX = "Contents/Resources/sidecar/runtime/"
FROZEN_INTERNAL_PREFIX = FROZEN_RUNTIME_PREFIX + "_internal/"
FROZEN_ENGINE = FROZEN_RUNTIME_PREFIX + "drishtinet-engine"
# Historical reference records in docs/L20_REDISTRIBUTION_INVENTORY.md, not release approvals.
L20_ASSETS = {
    "l20-checkpoint": ("ml_engine/checkpoints/baseline_weights.pt", 15_831_889,
                       "6a28b54e756ed9201d14febd16e726bf1c93a4d298eca8af05549ead6df39d03"),
    "l20-preview": ("test_data/benign_traffic.csv", 407_305,
                    "af74aa58e8b660a6ab4a7ec6e923ff8f5e892ef8d37909386913f0dfdf3ec7a3"),
}
MAX_PYZ_ENTRIES = 20_000
MAX_PYZ_DISTRIBUTIONS = 512
MAX_PYZ_RECORD_BYTES = 64 * 1024 * 1024
PYZ_COVERAGE = "PYZ membership and builder source provenance only"
PYZ_SCOPES = {"namespace", "project", "stdlib", "wheel-record"}
DIST_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
DIST_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+!]{0,199}")
LEGACY_NOTICE_FILE = re.compile(r"(?:LICEN[CS]E|COPYING|COPYRIGHT|NOTICE)(?:[._-][^/]+)?", re.IGNORECASE)


def property_value(name, value):
    return {"name": f"drishtinet:sbom:{name}", "value": value}


def component(ecosystem, name, version, source, licenses, hashes, *, location=None):
    namespace, _, package_name = name.rpartition("/")
    purl = f"pkg:{ecosystem}/{quote(name, safe='/')}@{quote(version, safe='')}"
    bom_ref = purl
    if location is not None:
        locator = hashlib.sha256(location.encode("utf-8")).hexdigest()
        bom_ref = f"{purl}#npm-lock-{locator}"

    entry = {
        "type": "library",
        "bom-ref": bom_ref,
        "name": package_name,
        "version": version,
        "purl": purl,
        "properties": [
            property_value("source", source),
            property_value("license-status", "declared" if licenses else "unknown"),
        ],
    }
    if namespace:
        entry["group"] = namespace
    if licenses:
        entry["licenses"] = licenses
    if hashes:
        entry["hashes"] = hashes
    return entry


def named_license(name):
    return {"license": {"name": name}}


def base64_digest(algorithm, content):
    if algorithm not in HASH_ALGORITHMS:
        return None
    try:
        padded = content + "=" * (-len(content) % 4)
        digest = base64.b64decode(padded.translate(str.maketrans("-_", "+/")), validate=True)
    except ValueError:
        return None
    if len(digest) == hashlib.new(algorithm).digest_size:
        return digest.hex()
    return None


def npm_components():
    lock = json.loads((ROOT / NPM_LOCK).read_text(encoding="utf-8"))
    for location, package in lock["packages"].items():
        if package.get("link"):
            continue
        name = package.get("name") or location.rsplit("node_modules/", 1)[-1]
        if not name or not package.get("version"):
            raise ValueError("The npm lockfile contains a package without a name or version.")
        declared = package.get("license")
        licenses = [named_license(declared)] if declared else []
        hashes = []
        for token in sorted(set(package.get("integrity", "").split())):
            algorithm, _, content = token.partition("-")
            digest = base64_digest(algorithm, content.partition("?")[0])
            if digest:
                hashes.append({"alg": HASH_ALGORITHMS[algorithm], "content": digest})

        entry = component(
            "npm", name, package["version"], NPM_LOCK, licenses, hashes, location=location
        )
        if location == "":
            entry["type"] = "application"
        yield entry


def cargo_declarations(document):
    if (not isinstance(document, dict) or type(document.get("version")) is not int
        or document["version"] != 1 or not isinstance(document.get("packages"), list)):
        raise ValueError("Unsupported Cargo metadata document.")
    resolve = document.get("resolve")
    if not isinstance(resolve, dict) or not isinstance(resolve.get("nodes"), list):
        raise ValueError("Cargo metadata must include the resolved graph.")
    resolved = {item["id"] for item in resolve["nodes"]}
    declarations = {}
    for package in document["packages"]:
        key = (package["name"], package["version"], package["source"])
        if key in declarations:
            raise ValueError("Cargo metadata has an ambiguous package identity.")
        expression = package.get("license")
        licenses = []
        if isinstance(expression, str) and len(expression) <= 200:
            if LICENSE_EXPRESSION.fullmatch(expression):
                licenses = [{"expression": expression}]
            elif LEGACY_LICENSE_NAME.fullmatch(expression):
                licenses = [named_license(expression)]
        declarations[key] = (licenses, package["id"] in resolved)
    return declarations


def cargo_components(declarations=None):
    with (ROOT / CARGO_LOCK).open("rb") as stream:
        lock = tomllib.load(stream)
    for package in lock["package"]:
        hashes = []
        if checksum := package.get("checksum"):
            hashes.append({"alg": "SHA-256", "content": checksum.lower()})
        key = (package["name"], package["version"], package.get("source"))
        licenses, resolved = (declarations or {}).get(key, ([], False))
        entry = component("cargo", package["name"], package["version"], CARGO_LOCK, licenses, hashes)
        if declarations is not None:
            entry["properties"].append(property_value(
                "cargo-resolve", "present" if resolved else "absent",
            ))
        if "source" not in package:
            entry["type"] = "application"
        yield entry


def python_licenses(fields):
    expression = fields.get("License-Expression", "").strip()
    if expression and LICENSE_EXPRESSION.fullmatch(expression):
        return [{"expression": expression}]

    license_name = fields.get("License", "").strip()
    if LEGACY_LICENSE_NAME.fullmatch(license_name) and license_name.lower() not in {"unknown", "none"}:
        return [named_license(license_name)]

    classifiers = set()
    for classifier in fields.get_all("Classifier", []):
        if classifier.startswith("License :: "):
            name = classifier.rsplit(" :: ", 1)[-1]
            if name == "Other/Proprietary License" or (
                name != "OSI Approved" and LEGACY_LICENSE_NAME.fullmatch(name)
            ):
                classifiers.add(name)
    return [named_license(value) for value in sorted(classifiers)]


def python_archive_hashes(distribution):
    direct_url = distribution.read_text("direct_url.json")
    if not direct_url:
        return []
    archive = json.loads(direct_url).get("archive_info", {})
    digests = dict(archive.get("hashes", {}))
    if legacy_hash := archive.get("hash"):
        algorithm, _, digest = legacy_hash.partition("=")
        digests.setdefault(algorithm, digest)

    hashes = []
    for algorithm, digest in sorted(digests.items()):
        if algorithm in HASH_ALGORITHMS:
            length = hashlib.new(algorithm).digest_size * 2
            if len(digest) == length and re.fullmatch(r"[0-9a-fA-F]+", digest):
                hashes.append({"alg": HASH_ALGORITHMS[algorithm], "content": digest.lower()})
    return hashes


def python_metadata_hash(files):
    for file in files:
        if file.name == "METADATA" and file.parent.suffix == ".dist-info" and file.hash:
            digest = base64_digest(file.hash.mode, file.hash.value)
            if digest:
                return property_value("python-record-metadata-digest", f"{file.hash.mode}:{digest}")
    return None


def _is_python_notice(relative_path):
    directory, _, name = relative_path.partition("/")
    return directory.endswith(".dist-info") and (
        name.startswith("licenses/") or LEGACY_NOTICE_FILE.fullmatch(name) is not None
    )


def _record_python_notices(records, files, name, version, ref):
    directories = {
        file.parent.name for file in files
        if len(file.parts) == 2 and file.name == "METADATA" and file.parent.suffix == ".dist-info"
    }
    if len(directories) != 1:
        return
    directory, = directories
    recorded_name, _, recorded_version = directory.removesuffix(".dist-info").rpartition("-")
    if re.sub(r"[-_.]+", "-", recorded_name).lower() != name or recorded_version != version:
        return
    for file in files:
        relative_path = file.as_posix()
        if not file.is_relative_to(directory) or not _is_python_notice(relative_path):
            continue
        path = FROZEN_INTERNAL_PREFIX + relative_path
        if _validate_bundle_path(path):
            digest = base64_digest("sha256", file.hash.value) if file.hash and file.hash.mode == "sha256" else None
            records[path].append((ref, file.size, digest))


def python_components(site_packages, *, notice_records=None):
    distributions = metadata.distributions(path=[str(site_packages)])
    for distribution in distributions:
        fields = distribution.metadata
        name, version = fields.get("Name"), fields.get("Version")
        if not name or not version:
            raise ValueError("A freeze environment distribution lacks a name or version.")
        canonical_name = re.sub(r"[-_.]+", "-", name).lower()
        hashes = python_archive_hashes(distribution)
        entry = component(
            "pypi", canonical_name, version, PYTHON_SOURCE, python_licenses(fields), hashes
        )
        if hashes:
            entry["properties"].append(property_value("hash-source", "PEP 610 archive_info"))
        files = distribution.files or ()
        if recorded_hash := python_metadata_hash(files):
            entry["properties"].append(recorded_hash)
        if notice_records is not None:
            _record_python_notices(notice_records, files, canonical_name, version, entry["bom-ref"])
        yield entry


def _validate_relative_path(path):
    return (
        isinstance(path, str) and len(path) <= 1024
        and not any(ord(c) < 32 or c == "\\" for c in path)
        and all(part not in ("", ".", "..") for part in path.split("/"))
    )


def _validate_bundle_path(path):
    return _validate_relative_path(path) and path.startswith("Contents/")


def _bundle_role(path):
    if path == "Contents/MacOS/drishtinet-desktop":
        return "desktop-broker-and-embedded-renderer"
    if path == "Contents/MacOS/drishtinet-sidecar":
        return "sidecar-launcher"
    if path == FROZEN_ENGINE:
        return "frozen-engine"
    if path.startswith(FROZEN_INTERNAL_PREFIX) and _is_python_notice(path.removeprefix(FROZEN_INTERNAL_PREFIX)):
        return "python-distribution-notice"
    if path.endswith((".dylib", ".so")):
        return "native-library"
    if path.endswith((".pt", ".joblib", ".safetensors")):
        return "model-artifact"
    if "/test_data/" in path:
        return "bundled-fixture-data"
    return "bundle-file"


def bundle_components(document, artifact_sha256):
    yield from _payload_components(document, artifact_sha256, installer=False)


def _payload_components(document, artifact_sha256, *, installer):
    coverage = INSTALLER_COVERAGE if installer else "bundle files and symlinks only"
    scope = "installer" if installer else "bundle"
    validate_path = _validate_relative_path if installer else _validate_bundle_path
    if (
        not isinstance(document, dict)
        or set(document) != {"schema_version", "artifact_sha256", "coverage", "entries"}
        or type(document["schema_version"]) is not int or document["schema_version"] != 1
        or document["artifact_sha256"] != artifact_sha256
        or document["coverage"] != coverage
        or not isinstance(document["entries"], list)
        or not 1 <= len(document["entries"]) <= MAX_BUNDLE_ENTRIES
    ):
        raise ValueError(f"The {scope} inventory does not match this candidate.")
    seen = set()
    for item in document["entries"]:
        if not isinstance(item, dict):
            raise ValueError(f"Invalid {scope} inventory entry.")
        path = item.get("path")
        if not validate_path(path) or path in seen:
            raise ValueError(f"Invalid or duplicate {scope} inventory path.")
        seen.add(path)
        if installer and path.split("/", 1)[0] == APP_NAME:
            if item != {"path": APP_NAME, "type": "application_tree"}:
                raise ValueError("The installer inventory must reference the app tree once without its contents.")
            continue
        role = "installer-file" if installer else _bundle_role(path)
        properties = [property_value("source", f"mounted macOS {scope} inventory"),
                      property_value("relative-path", path), property_value("payload-role", role),
                      property_value("license-status", "reconciliation-pending")]
        entry = {"type": "file", "bom-ref": f"urn:drishtinet:{scope}:" + hashlib.sha256(path.encode()).hexdigest(),
                 "name": PurePosixPath(path).name, "properties": properties}
        if item.get("type") == "file" and set(item) == {"path", "type", "size_bytes", "sha256"}:
            size, digest = item["size_bytes"], item["sha256"]
            if type(size) is not int or size < 0 or not isinstance(digest, str) or not SHA256.fullmatch(digest):
                raise ValueError(f"Invalid {scope} file evidence.")
            entry["hashes"] = [{"alg": "SHA-256", "content": digest.lower()}]
            properties.append(property_value("size-bytes", str(size)))
        elif item.get("type") == "symlink" and set(item) == {"path", "type", "target"}:
            target = item["target"]
            applications_alias = installer and path == "Applications" and target == "/Applications"
            if not applications_alias:
                if (not isinstance(target, str) or not 1 <= len(target) <= 1024 or target.startswith("/")
                        or any(ord(c) < 32 or c == "\\" for c in target)):
                    raise ValueError(f"Invalid {scope} symlink evidence.")
                resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
                if not (validate_path(resolved) or (installer and resolved == ".")):
                    raise ValueError(f"Invalid {scope} symlink evidence.")
            properties.append(property_value("symlink-target", target))
        else:
            raise ValueError(f"Invalid {scope} inventory entry.")
        yield entry
    required_path = APP_NAME if installer else "Contents/Info.plist"
    if required_path not in seen:
        raise ValueError(f"The {scope} inventory is missing {required_path}.")


def _read_frozen_file(directory, filename):
    # The dependency-only Windows inventory does not read macOS release evidence.
    if not all(hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_NONBLOCK")):
        raise ValueError("Frozen Python evidence requires POSIX file safeguards.")
    if __package__:
        from .release_manifest import read_bounded_file
    else:
        from release_manifest import read_bounded_file
    return read_bounded_file(directory, filename, MAX_EVIDENCE_BYTES)


def _read_evidence(path):
    with path.open("rb") as source:
        raw = source.read(MAX_EVIDENCE_BYTES + 1)
    if len(raw) > MAX_EVIDENCE_BYTES:
        raise ValueError("Release evidence exceeds the input size limit.")
    return json.loads(raw, object_pairs_hook=_unique_json_object)


def _unique_json_object(items):
    fields = dict(items)
    if len(fields) != len(items):
        raise ValueError("Release evidence contains a duplicate JSON key.")
    return fields


def _has_fields(item, expected):
    return isinstance(item, dict) and item.keys() == expected


def _is_sha256(value):
    return isinstance(value, str) and value == value.lower() and SHA256.fullmatch(value) is not None


def _is_relative_source(path):
    return isinstance(path, str) and _validate_bundle_path("Contents/" + path)


def _read_frozen_python(raw, digest):
    if (not isinstance(raw, bytes) or not 0 < len(raw) <= MAX_EVIDENCE_BYTES
        or not _is_sha256(digest) or hashlib.sha256(raw).hexdigest() != digest):
        raise ValueError("Frozen Python evidence must match its pinned SHA-256 and input size limit.")
    document = json.loads(raw, object_pairs_hook=_unique_json_object)
    if (not _has_fields(document, {"schema_version", "coverage", "closure", "engine", "pyz",
                                  "counts", "entries", "distributions"})
        or type(document["schema_version"]) is not int or document["schema_version"] != 1
        or document["coverage"] != PYZ_COVERAGE or document["closure"] != "incomplete"):
        raise ValueError("Unsupported frozen Python evidence schema or coverage.")
    return document


def _frozen_python_archive(document, payload):
    engine = document["engine"]
    if (not _has_fields(engine, {"filename", "size_bytes", "sha256"}) or engine["filename"] != "drishtinet-engine"
        or type(engine["size_bytes"]) is not int or not 0 < engine["size_bytes"] <= 128 * 1024 * 1024
        or not _is_sha256(engine["sha256"])):
        raise ValueError("Invalid frozen Python engine identity.")
    mounted_engine = next((entry for entry in payload if property_value("relative-path", FROZEN_ENGINE)
                           in entry["properties"]), None)
    if (mounted_engine is None
        or mounted_engine.get("hashes") != [{"alg": "SHA-256", "content": engine["sha256"]}]
        or property_value("size-bytes", str(engine["size_bytes"])) not in mounted_engine["properties"]):
        raise ValueError("Frozen Python evidence does not match the candidate's mounted regular engine file.")

    pyz = document["pyz"]
    if (not _has_fields(pyz, {"entry", "builder_filename", "size_bytes", "sha256", "build_toc_filename", "build_toc_sha256"})
        or pyz["entry"] != "PYZ.pyz" or type(pyz["size_bytes"]) is not int
        or not 17 < pyz["size_bytes"] < engine["size_bytes"] or pyz["size_bytes"] > 96 * 1024 * 1024
        or not _is_sha256(pyz["sha256"]) or not _is_sha256(pyz["build_toc_sha256"])):
        raise ValueError("Invalid frozen Python archive identity.")
    for filename in (pyz["builder_filename"], pyz["build_toc_filename"]):
        if not _is_relative_source(filename) or "/" in filename:
            raise ValueError("Invalid frozen Python builder filename.")
    return mounted_engine, pyz


def _pyz_distributions(items, python_components, site_packages):
    known = {(entry["name"], entry["version"]): entry for entry in python_components}
    distributions = {}
    seen = set()
    record_bytes = 0
    if not isinstance(items, list) or len(items) > MAX_PYZ_DISTRIBUTIONS:
        raise ValueError("Invalid frozen Python distribution count.")
    for item in items:
        if not _has_fields(item, {"name", "version", "dist_info", "metadata_sha256", "record_sha256"}):
            raise ValueError("Invalid frozen Python distribution record.")
        name, version, dist_info = item["name"], item["version"], item["dist_info"]
        if (not isinstance(name, str) or len(name) > 200 or not DIST_NAME.fullmatch(name)
            or not isinstance(version, str) or not DIST_VERSION.fullmatch(version)
            or not _is_relative_source(dist_info) or "/" in dist_info or not dist_info.endswith(".dist-info")
            or not _is_sha256(item["metadata_sha256"]) or not _is_sha256(item["record_sha256"])):
            raise ValueError("Invalid frozen Python distribution identity.")
        directory_name, _, directory_version = dist_info.removesuffix(".dist-info").rpartition("-")
        identity = (name, version)
        if (re.sub(r"[-_.]+", "-", directory_name).lower() != name or directory_version != version
            or identity not in known or identity in seen or dist_info in distributions):
            raise ValueError("Frozen Python distribution is missing, duplicated or at another freeze version.")
        for filename, field in (("METADATA", "metadata_sha256"), ("RECORD", "record_sha256")):
            raw = _read_frozen_file(site_packages / dist_info, filename)
            if hashlib.sha256(raw).hexdigest() != item[field]:
                raise ValueError("Frozen Python distribution provenance differs from the freeze metadata.")
            record_bytes += len(raw)
            if record_bytes > MAX_PYZ_RECORD_BYTES:
                raise ValueError("Frozen Python installed metadata and RECORD data exceed the input size limit.")
        distributions[dist_info] = known[identity], raw
        seen.add(identity)
    return distributions


def _pyz_members(entries, counts, distributions, archive_size):
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_PYZ_ENTRIES or not isinstance(counts, dict):
        raise ValueError("Invalid frozen Python membership count.")
    scopes = Counter()
    members = {}
    attribution = defaultdict(list)
    compressed_total = 0
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid frozen Python member.")
        module, kind, scope = (entry.get(key) for key in ("module", "kind", "scope"))
        if (not isinstance(module, str) or len(module) > 1024 or module in members
            or not all(part.isidentifier() for part in module.split("."))
            or not isinstance(scope, str) or scope not in PYZ_SCOPES):
            raise ValueError("Invalid or duplicate frozen Python member identity.")
        fields = {"module", "kind", "scope"}
        if scope == "namespace":
            if not _has_fields(entry, fields) or kind != "namespace":
                raise ValueError("Invalid frozen Python namespace member.")
        else:
            fields.update({"compressed_size_bytes", "compressed_sha256", "source_path", "source_size_bytes", "source_sha256"})
            if scope == "wheel-record":
                fields.add("dist_info")
            if (not _has_fields(entry, fields) or kind not in ("module", "package")
                or type(entry["compressed_size_bytes"]) is not int or not 0 < entry["compressed_size_bytes"] < archive_size
                or type(entry["source_size_bytes"]) is not int or not 0 <= entry["source_size_bytes"] <= MAX_EVIDENCE_BYTES
                or not _is_relative_source(entry["source_path"]) or not _is_sha256(entry["compressed_sha256"])
                or not _is_sha256(entry["source_sha256"])):
                raise ValueError("Invalid frozen Python member provenance.")
            compressed_total += entry["compressed_size_bytes"]
        if scope == "wheel-record":
            dist_info = entry["dist_info"]
            if not isinstance(dist_info, str) or dist_info not in distributions:
                raise ValueError("Frozen Python member references an unknown freeze distribution.")
            stem = module.replace(".", "/") + ("/__init__" if kind == "package" else "")
            source_path = PurePosixPath(entry["source_path"])
            if source_path.suffix not in {".py", ".pyc"} or source_path.with_suffix("").as_posix() != stem:
                raise ValueError("Frozen Python member references an unrelated source path.")
            attribution[dist_info].append(entry)
        scopes[scope] += 1
        members[module] = scope
    if (compressed_total + 17 >= archive_size or any(type(count) is not int for count in counts.values())
        or counts != scopes or distributions.keys() != attribution.keys()):
        raise ValueError("Frozen Python archive counts or distribution coverage disagree with its members.")
    return members, attribution


def _check_pyz_source_records(raw, entries):
    expected = {entry["source_path"]: (entry["source_size_bytes"], entry["source_sha256"]) for entry in entries}
    seen = set()
    for row in csv.reader(StringIO(raw.decode("utf-8"), newline=""), strict=True):
        if len(row) != 3:
            raise ValueError("Invalid frozen Python installed RECORD row.")
        path, digest, size = row
        if path not in expected:
            continue
        exact_size, sha256_digest = expected[path]
        if (path in seen or size != str(exact_size) or not digest.startswith("sha256=")
            or base64_digest("sha256", digest.removeprefix("sha256=")) != sha256_digest):
            raise ValueError("Frozen Python member differs from its unique installed Python RECORD entry.")
        seen.add(path)
    if expected.keys() != seen:
        raise ValueError("Frozen Python member is missing from its attributed installed Python RECORD.")


def _attach_frozen_python(raw, digest, payload, python, site_packages):
    document = _read_frozen_python(raw, digest)
    engine, pyz = _frozen_python_archive(document, payload)
    distributions = _pyz_distributions(document["distributions"], python, site_packages.resolve(strict=True))
    members, attribution = _pyz_members(document["entries"], document["counts"], distributions, pyz["size_bytes"])
    archive_ref = "urn:drishtinet:pyz:" + pyz["sha256"]
    engine["components"] = [{
        "type": "file", "name": pyz["entry"], "bom-ref": archive_ref,
        "hashes": [{"alg": "SHA-256", "content": pyz["sha256"]}],
        "properties": [
            property_value("source", PYZ_COVERAGE),
            property_value("license-status", "reconciliation-pending"),
            property_value("size-bytes", str(pyz["size_bytes"])),
            property_value("pyz-evidence-sha256", digest),
            property_value("pyz-build-toc-sha256", pyz["build_toc_sha256"]),
            property_value("pyz-member-count", str(len(members))),
            *(property_value(f"pyz-member-{scope}", module) for module, scope in sorted(members.items())),
        ],
    }]
    for dist_info, (component, record) in distributions.items():
        _check_pyz_source_records(record, attribution[dist_info])
        component["properties"].append(property_value("pyz-source-attribution-archive", archive_ref))
        component["properties"].extend(
            property_value("pyz-source-attributed-member", name)
            for name in sorted(entry["module"] for entry in attribution[dist_info])
        )


def _project_asset_summary(bundle):
    # bundle_components has already checked the candidate, unique paths and entry shapes.
    records = {item["path"]: item for item in bundle["entries"]}
    for key, (path, size, digest) in L20_ASSETS.items():
        entry = records.get(FROZEN_INTERNAL_PREFIX + path)
        if entry is None:
            status = "missing"
        elif entry["type"] == "symlink":
            status = "symlink"
        elif entry["size_bytes"] == size and entry["sha256"].lower() == digest:
            status = "matched"
        else:
            status = "mismatched"
        yield property_value(key, status)


def _reconcile_python_notices(payload, records):
    matched = unmatched = 0
    for entry in payload:
        properties = {item["name"]: item["value"] for item in entry["properties"]}
        if properties["drishtinet:sbom:payload-role"] != "python-distribution-notice":
            continue
        candidates = records.get(properties["drishtinet:sbom:relative-path"], ())
        if len(candidates) == 1 and entry.get("hashes"):
            ref, size, digest = candidates[0]
            if str(size) == properties["drishtinet:sbom:size-bytes"] and digest == entry["hashes"][0]["content"]:
                entry["properties"].extend([
                    property_value("python-notice-record-status", "matched"),
                    property_value("python-notice-record-distribution", ref),
                ])
                matched += 1
                continue
        entry["properties"].append(property_value("python-notice-record-status", "unmatched"))
        unmatched += 1
    return matched, unmatched


def make_bom(artifact_sha256, site_packages, *, bundle=None, installer=None, cargo=None, frozen_python=None,
             frozen_python_sha256=None):
    payload = list(bundle_components(bundle, artifact_sha256)) if bundle is not None else []
    outer = []
    if installer is not None:
        if not payload:
            raise ValueError("The installer inventory requires the mounted bundle inventory.")
        outer = list(_payload_components(installer, artifact_sha256, installer=True))
    asset_summary = _project_asset_summary(bundle) if bundle is not None else ()
    notice_records = defaultdict(list)
    python = list(python_components(site_packages, notice_records=notice_records if payload else None))
    if not python:
        raise ValueError("The supplied site-packages directory contains no distribution metadata.")
    if frozen_python is not None or frozen_python_sha256 is not None:
        _attach_frozen_python(frozen_python, frozen_python_sha256, payload, python, site_packages)

    cargo_licenses = cargo_declarations(cargo) if cargo is not None else None
    matched_notices, unmatched_notices = _reconcile_python_notices(payload, notice_records)
    notice_summary = []
    if matched_notices or unmatched_notices:
        notice_summary = [
            property_value("python-notice-record-matches", str(matched_notices)),
            property_value("python-notice-record-unmatched", str(unmatched_notices)),
        ]
    components = sorted([*npm_components(), *cargo_components(cargo_licenses), *python, *payload, *outer],
                        key=lambda item: item["bom-ref"])
    if len({entry["bom-ref"] for entry in components}) != len(components):
        raise ValueError("The inventory contains duplicate component references.")

    pending = "Final packaged binaries and native libraries, baseline_weights.pt checkpoint, benign_traffic.csv sample data, and any other installer contents"
    if payload:
        pending = "Component-to-byte ownership, "
        pending += ("Python archive and renderer license closure, " if frozen_python is not None
                    else "archived Python and renderer contents, ")
        if installer is None:
            pending += "DMG-only files, "
        pending += "model/data rights and notices"
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "file",
                "bom-ref": f"urn:sha256:{artifact_sha256}",
                "name": "DrishtiNet release candidate artifact",
                "hashes": [{"alg": "SHA-256", "content": artifact_sha256}],
            },
            "properties": [
                property_value(
                    "coverage", "Mounted app paths and digests inventoried; embedded components and notices pending"
                    if payload else "Candidate component coverage pending installer reconciliation"
                ),
                property_value(
                    "inventory",
                    "npm and Cargo lock entries and installed Python distributions, including "
                    "build, development and other-platform dependencies"
                    + (f"; {len(payload)} mounted app file and symlink records" if payload else "")
                    + (f"; {len(outer)} mounted installer file and symlink records" if installer is not None else "")
                    + ("; verified PYZ member evidence linked to the mounted engine" if frozen_python is not None else ""),
                ),
                property_value("artifact-hash-source", "Caller-supplied candidate SHA-256"),
                property_value("pending-reconciliation", pending),
                *notice_summary,
                *asset_summary,
            ],
        },
        "components": components,
        "compositions": [{"aggregate": "incomplete"}],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--artifact-sha256", required=True, help="SHA-256 of the candidate installer")
    parser.add_argument(
        "--python-site-packages", required=True, type=Path,
        help="site-packages directory of the Python freeze environment",
    )
    parser.add_argument("--bundle-inventory", type=Path, help="Candidate-matched JSON from inventory_macos_bundle.py")
    parser.add_argument("--installer-inventory", type=Path, help="Candidate-matched JSON from inventory_macos_bundle.py --dmg-root")
    parser.add_argument("--cargo-metadata", type=Path, help="Locked Cargo metadata JSON with its resolved graph")
    parser.add_argument("--frozen-python-inventory", type=Path, help="JSON from inventory_frozen_python.py for the mounted engine")
    parser.add_argument("--frozen-python-inventory-sha256", help="Operator-pinned SHA-256 of the frozen Python inventory JSON")
    args = parser.parse_args()
    if not SHA256.fullmatch(args.artifact_sha256):
        parser.error("--artifact-sha256 must be a 64-digit hexadecimal SHA-256")
    if not args.python_site_packages.is_dir():
        parser.error("--python-site-packages must be an existing directory")
    if (args.frozen_python_inventory is None) != (args.frozen_python_inventory_sha256 is None):
        parser.error("Frozen Python inventory requires both its file and SHA-256.")
    if args.bundle_inventory is None and (args.installer_inventory or args.frozen_python_inventory):
        parser.error("Installer and frozen Python inventories require --bundle-inventory for the mounted candidate.")
    try:
        frozen_python = args.frozen_python_inventory
        bom = make_bom(args.artifact_sha256.lower(), args.python_site_packages,
                       bundle=_read_evidence(args.bundle_inventory) if args.bundle_inventory else None,
                       installer=_read_evidence(args.installer_inventory) if args.installer_inventory else None,
                       cargo=_read_evidence(args.cargo_metadata) if args.cargo_metadata else None,
                       frozen_python=_read_frozen_file(frozen_python.parent.resolve(strict=True), frozen_python.name)
                       if frozen_python else None, frozen_python_sha256=args.frozen_python_inventory_sha256)
    except (ValueError, OSError, KeyError, TypeError, RecursionError, csv.Error) as error:
        parser.error(str(error))
    json.dump(bom, sys.stdout, indent=2, sort_keys=True)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
