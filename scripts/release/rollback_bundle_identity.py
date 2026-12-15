"""
[INPUT]: Uses independently approved L20 media and Apple's hdiutil and codesign.
[OUTPUT]: verify_rollback_bundle_identity returns the installer fingerprint and arm64 CDHash.
[POS]: Offline release evidence for comparison with the installed prior signed app.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""

import hashlib
import os
import plistlib
import re
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from .release_artifacts import ReleaseApproval, RollbackInstallerEvidence, verify_rollback_installer
from .release_manifest import ManifestError, _open_directory, _open_file, _require_filename


@dataclass(frozen=True, slots=True)
class RollbackBundleIdentity:
    release_id: str
    byte_count: int
    sha256: str
    architecture: str
    cdhash: str
    hash_algorithm: str


def _pin(directory: Path, name: str, image: Path, evidence: RollbackInstallerEvidence) -> None:
    digest = hashlib.sha256()
    size = 0
    with _open_directory(directory) as directory_fd, _open_file(directory_fd, name) as (source, info):
        if info.st_size != evidence.byte_count:
            raise ManifestError("selected DMG size mismatch")
        with image.open("xb") as target:
            while chunk := source.read(1024 * 1024):
                size += len(chunk)
                if size > evidence.byte_count:
                    raise ManifestError("selected DMG grew during copy")
                target.write(chunk)
                digest.update(chunk)
    if size != evidence.byte_count or digest.hexdigest() != evidence.sha256:
        raise ManifestError("selected DMG fingerprint mismatch")
    image.chmod(0o400)


def _run(*args: str | Path, display: bool = False) -> bytes:
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, capture_output=True, timeout=300,
        env={"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"},
    )
    if result.returncode:
        raise ManifestError(f"{Path(args[0]).name} {args[1]} failed")
    return result.stderr if display else result.stdout


def _device(entities: list) -> str:
    disks = [e["dev-entry"] for e in entities if re.fullmatch(r"/dev/disk[0-9]+", e.get("dev-entry", ""))]
    if not disks:
        raise ManifestError("attached disk identity missing")
    # The first whole disk in system-entities backs the image (APFS can add a synthesized disk).
    return disks[0]


def _detach(device: str) -> None:
    try:
        _run("/usr/bin/hdiutil", "detach", device)
    except (ManifestError, subprocess.TimeoutExpired):
        _run("/usr/bin/hdiutil", "detach", "-force", device)


@contextmanager
def _mounted(image: Path, mount: Path):
    device = None
    try:
        raw = _run("/usr/bin/hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen",
                   "-plist", "-mountpoint", mount, image)
        entities = plistlib.loads(raw)["system-entities"]
        device = _device(entities)
        mounts = [e["mount-point"] for e in entities if "mount-point" in e]
        if (mounts != [str(mount)] or mount.resolve(strict=True) != mount
                or not mount.is_mount() or not os.statvfs(mount).f_flag & os.ST_RDONLY):
            raise ManifestError("expected a single read-only volume at the owned mountpoint")
        yield
    finally:
        if device:
            _detach(device)
        else:
            # An interrupted attach can publish a device before returning its plist.
            attached = plistlib.loads(_run("/usr/bin/hdiutil", "info", "-plist"))
            for entry in attached["images"]:
                if entry.get("image-path") == str(image):
                    _detach(_device(entry["system-entities"]))


def _app(mount: Path) -> Path:
    apps = [p for p in mount.iterdir() if p.suffix.lower() == ".app"]
    if len(apps) != 1 or apps[0].name != "DrishtiNet.app":
        raise ManifestError("expected one top-level DrishtiNet.app")
    app = apps[0]
    if app.is_symlink() or not app.is_dir():
        raise ManifestError("unsafe app bundle")

    def fail_walk(error: OSError):
        raise error

    for directory, dirs, files in os.walk(app, onerror=fail_walk):
        for name in dirs + files:
            path = Path(directory, name)
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                if not path.resolve(strict=True).is_relative_to(app):
                    raise ManifestError("bundle symlink escapes app")
            elif not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ManifestError("unsupported bundle file type")
    return app


def _arm64_cdhash(app: Path) -> str:
    raw = _run("/usr/bin/codesign", "-d", "--verbose=4", "--architecture", "arm64", app, display=True)
    if len(raw) > 64 * 1024:
        raise ManifestError("oversized code signature display")

    def field(name: bytes) -> bytes:
        values = [line[len(name):] for line in raw.splitlines() if line.startswith(name)]
        if len(values) != 1:
            raise ManifestError("missing or ambiguous code signature field")
        return values[0]

    fmt = re.fullmatch(rb"app bundle with Mach-O (thin|universal) \(([a-zA-Z0-9_ ]+)\)", field(b"Format="))
    slices = fmt[2].split() if fmt else []
    if (b"arm64" not in slices or len(set(slices)) != len(slices)
            or (fmt[1] == b"thin") != (len(slices) == 1)):
        raise ManifestError("missing or ambiguous arm64 signature")
    digest = field(b"CDHash=")
    if field(b"Hash type=") != b"sha256 size=32" or not re.fullmatch(rb"[a-f0-9]{40}", digest):
        raise ManifestError("unsupported CodeDirectory hash")
    return digest.decode("ascii")


def _inspect(mount: Path, approval: ReleaseApproval) -> str:
    app = _app(mount)
    requirement = (
        f'=identifier "{approval.bundle_identifier}" and anchor apple generic'
        ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
        ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
        f' and certificate leaf[subject.OU] = "{approval.team_id}"'
    )
    info = app / "Contents" / "Info.plist"
    with info.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ManifestError("oversized bundle metadata")
    metadata = plistlib.loads(raw)
    if (metadata.get("CFBundleIdentifier") != approval.bundle_identifier
            or metadata.get("CFBundleShortVersionString") != approval.version):
        raise ManifestError("signed bundle identity mismatch")
    executable = metadata.get("CFBundleExecutable")
    if not isinstance(executable, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", executable):
        raise ManifestError("invalid bundle executable")
    if not (app / "Contents" / "MacOS" / executable).is_file():
        raise ManifestError("missing bundle executable")
    _run("/usr/bin/codesign", "--verify", "--strict", "--deep", "--all-architectures", app)
    _run("/usr/bin/codesign", "--verify", "--strict", "--all-architectures", "-R", requirement, app)
    return _arm64_cdhash(app)


def verify_rollback_bundle_identity(
    directory: Path, *, installer: str, trusted_root: Path, approval: ReleaseApproval,
) -> RollbackBundleIdentity:
    """Select a DMG basename in directory. Only bytes matching the signed L20 receipt qualify."""
    evidence = verify_rollback_installer(directory, trusted_root=trusted_root, approval=approval)
    name = _require_filename(installer)
    if len(evidence.release_id.encode("utf-8")) > 1024:
        raise ManifestError("rollback evidence release ID exceeds 1024 bytes")
    if not name.lower().endswith(".dmg") or evidence.byte_count > 2**63 - 1:
        raise ManifestError("invalid rollback image")
    root = Path(tempfile.mkdtemp(prefix="rollback-image-")).resolve()
    image = root / "image.dmg"
    mount = root / "volume"
    try:
        _pin(directory, name, image, evidence)
        mount.mkdir(mode=0o700)
        with _mounted(image, mount):
            cdhash = _inspect(mount, approval)
        return RollbackBundleIdentity(evidence.release_id, evidence.byte_count, evidence.sha256,
                                      "arm64", cdhash, "sha256")
    finally:
        # Never recursively delete through a mount after a failed detach.
        image.unlink(missing_ok=True)
        if mount.exists():
            mount.rmdir()
        root.rmdir()
