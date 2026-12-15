"""
[INPUT]: Uses a no-follow checkpoint handle and the committed baseline size and SHA-256.
[OUTPUT]: Provides read_verified_baseline and ArtifactIntegrityError.
[POS]: Verifies the bytes that the ensemble loader will deserialize.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import hashlib
import io
import os
import stat
from pathlib import Path


_BASELINE_SIZE = 15_831_889
BASELINE_SHA256 = "6a28b54e756ed9201d14febd16e726bf1c93a4d298eca8af05549ead6df39d03"
BASELINE_PATH = Path(__file__).resolve().parent / "checkpoints" / "baseline_weights.pt"
_INVALID_WINDOWS_ATTRIBUTES = (
    stat.FILE_ATTRIBUTE_REPARSE_POINT | stat.FILE_ATTRIBUTE_DIRECTORY | stat.FILE_ATTRIBUTE_DEVICE
)


class ArtifactIntegrityError(RuntimeError):
    """The bundled baseline could not be read or verified."""


def _open_baseline(path: Path) -> int:
    if os.name == "nt":
        import _winapi
        import msvcrt

        # Open the final component itself so fstat can reject reparse points.
        handle = _winapi.CreateFile(
            str(path), _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING,
            0x00200000, 0,  # FILE_FLAG_OPEN_REPARSE_POINT
        )
        try:
            return msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            _winapi.CloseHandle(handle)
            raise

    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_NONBLOCK"):
        raise ArtifactIntegrityError("Baseline checkpoint verification is unsupported.")
    return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)


def read_verified_baseline(path: Path) -> io.BytesIO:
    try:
        fd = _open_baseline(path)
        try:
            metadata = os.fstat(fd)
            if not stat.S_ISREG(metadata.st_mode) or (
                os.name == "nt" and getattr(metadata, "st_file_attributes", -1) & _INVALID_WINDOWS_ATTRIBUTES
            ):
                raise ArtifactIntegrityError("Baseline checkpoint is not a regular file.")
            if metadata.st_size != _BASELINE_SIZE:
                raise ArtifactIntegrityError("Baseline checkpoint size is invalid.")
            with os.fdopen(fd, "rb", closefd=False) as checkpoint:
                data = checkpoint.read(_BASELINE_SIZE + 1)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        raise ArtifactIntegrityError("Baseline checkpoint could not be read.") from None

    if len(data) != _BASELINE_SIZE:
        raise ArtifactIntegrityError("Baseline checkpoint size is invalid.")
    if hashlib.sha256(data).hexdigest() != BASELINE_SHA256:
        raise ArtifactIntegrityError("Baseline checkpoint digest does not match.")
    return io.BytesIO(data)
