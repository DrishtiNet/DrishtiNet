"""
[INPUT]: Uses a local macOS app or mounted installer root and its candidate SHA-256.
[OUTPUT]: Emits versioned file digests and symlinks for the app or the outer installer payload.
[POS]: Supplies file-level evidence for SBOM and redistribution review before release.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import re
import stat
import sys

_SHA256 = re.compile(r"[0-9a-f]{64}")
_MAX_ENTRIES = 25_000
APP_NAME = "DrishtiNet.app"
INSTALLER_COVERAGE = "installer files and symlinks outside the application tree"


def _inventory_file(path: Path, info: os.stat_result) -> tuple[int, str]:
    def fingerprint(details: os.stat_result):
        return details.st_dev, details.st_ino, details.st_size, details.st_mtime_ns, details.st_ctime_ns

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if fingerprint(os.fstat(stream.fileno())) != fingerprint(info):
            raise ValueError
        checksum = file_digest(stream, "sha256").hexdigest()
        if fingerprint(path.lstat()) != fingerprint(info):
            raise ValueError
    return info.st_size, checksum


def _inventory_tree(root: Path, *, installer: bool) -> list[dict]:
    def fail_walk(error: OSError) -> None:
        raise error

    entries = []
    for directory, subdirectories, filenames in os.walk(root, onerror=fail_walk, followlinks=False):
        if installer and Path(directory) == root:
            subdirectories.remove(APP_NAME)
            entries.append({"path": APP_NAME, "type": "application_tree"})
        for name in (*subdirectories, *filenames):
            path = Path(directory, name)
            info = path.lstat()
            if stat.S_ISDIR(info.st_mode):
                continue
            if len(entries) >= _MAX_ENTRIES:
                raise ValueError
            relative = path.relative_to(root).as_posix()
            if stat.S_ISLNK(info.st_mode):
                target = os.readlink(path)
                applications_alias = installer and relative == "Applications" and target == "/Applications"
                if not applications_alias and (Path(target).is_absolute() or not path.resolve(strict=True).is_relative_to(root)):
                    raise ValueError
                entries.append({"path": relative, "type": "symlink", "target": target})
            elif stat.S_ISREG(info.st_mode):
                size, digest = _inventory_file(path, info)
                entries.append({"path": relative, "type": "file", "size_bytes": size, "sha256": digest})
            else:
                raise ValueError
    return sorted(entries, key=lambda item: item["path"])


def inventory_bundle(bundle: Path, artifact_sha256: str) -> dict:
    if not _SHA256.fullmatch(artifact_sha256) or bundle.suffix != ".app" or bundle.is_symlink():
        raise ValueError
    root = bundle.resolve(strict=True)
    if not root.is_dir() or not stat.S_ISREG((root / "Contents" / "Info.plist").lstat().st_mode):
        raise ValueError
    return {
        "schema_version": 1,
        "artifact_sha256": artifact_sha256,
        "coverage": "bundle files and symlinks only",
        "entries": _inventory_tree(root, installer=False),
    }


def inventory_installer(mount_root: Path, artifact_sha256: str) -> dict:
    if not _SHA256.fullmatch(artifact_sha256) or mount_root.is_symlink():
        raise ValueError
    root = mount_root.resolve(strict=True)
    app = root / APP_NAME
    if (not stat.S_ISDIR(app.lstat().st_mode) or not stat.S_ISDIR((app / "Contents").lstat().st_mode)
            or not stat.S_ISREG((app / "Contents" / "Info.plist").lstat().st_mode)):
        raise ValueError
    return {
        "schema_version": 1,
        "artifact_sha256": artifact_sha256,
        "coverage": INSTALLER_COVERAGE,
        "entries": _inventory_tree(root, installer=True),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Inventory local macOS bundle contents.")
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--artifact-sha256", required=True)
    parser.add_argument("--dmg-root", action="store_true", help="Inventory files outside DrishtiNet.app on the verified mounted DMG.")
    args = parser.parse_args()
    try:
        inventory = inventory_installer if args.dmg_root else inventory_bundle
        print(json.dumps(inventory(args.bundle, args.artifact_sha256), indent=2, ensure_ascii=True))
    except (OSError, ValueError, RuntimeError):
        print("Installer inventory failed. Select the verified mounted DrishtiNet DMG." if args.dmg_root else
              "Bundle inventory failed. Select a complete local app with internal symlinks.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
