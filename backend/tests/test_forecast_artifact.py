"""
[INPUT]: Uses a Win32 open/CRT boundary fixture without model data.
[OUTPUT]: Checks checkpoint handle ownership and metadata admission before reads.
[POS]: Exercises the Windows baseline loader on any backend test host.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import stat
import sys
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from ml_engine import artifact_integrity as artifact


class WindowsBaselineTest(TestCase):
    def setUp(self):
        self.winapi = SimpleNamespace(
            GENERIC_READ=0x80000000, OPEN_EXISTING=3, CreateFile=Mock(return_value=42), CloseHandle=Mock(),
        )
        self.crt = SimpleNamespace(open_osfhandle=Mock(return_value=7))
        self.metadata = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0, st_size=0)
        self.os = SimpleNamespace(
            name="nt", O_RDONLY=0, O_BINARY=0x8000, fstat=Mock(return_value=self.metadata), close=Mock(),
        )
        self.enterContext(patch.dict(sys.modules, {"_winapi": self.winapi, "msvcrt": self.crt}))
        self.enterContext(patch.object(artifact, "os", self.os))

    def test_regular_file_reaches_size_check_without_posix_flags(self):
        with self.assertRaisesRegex(artifact.ArtifactIntegrityError, "size is invalid"):
            artifact.read_verified_baseline(artifact.BASELINE_PATH)
        self.winapi.CreateFile.assert_called_once_with(
            str(artifact.BASELINE_PATH), self.winapi.GENERIC_READ, 0, 0, self.winapi.OPEN_EXISTING, 0x00200000, 0,
        )
        self.crt.open_osfhandle.assert_called_once_with(42, self.os.O_RDONLY | self.os.O_BINARY)
        self.os.fstat.assert_called_once_with(7)
        self.os.close.assert_called_once_with(7)
        self.winapi.CloseHandle.assert_not_called()

    def test_rejects_non_regular_handles_before_reading(self):
        for mode, attributes in (
            (stat.S_IFREG, stat.FILE_ATTRIBUTE_REPARSE_POINT),
            (stat.S_IFREG, stat.FILE_ATTRIBUTE_DEVICE),
            (stat.S_IFREG, stat.FILE_ATTRIBUTE_DIRECTORY),
            (stat.S_IFDIR, 0),
            (stat.S_IFIFO, 0),
        ):
            with self.subTest(mode=mode, attributes=attributes):
                self.metadata.st_mode = mode
                self.metadata.st_file_attributes = attributes
                self.os.close.reset_mock()
                with self.assertRaisesRegex(artifact.ArtifactIntegrityError, "not a regular file"):
                    artifact.read_verified_baseline(artifact.BASELINE_PATH)
                self.os.close.assert_called_once_with(7)
        self.winapi.CloseHandle.assert_not_called()

    def test_missing_file_attributes_fail_closed(self):
        del self.metadata.st_file_attributes
        with self.assertRaisesRegex(artifact.ArtifactIntegrityError, "not a regular file"):
            artifact.read_verified_baseline(artifact.BASELINE_PATH)
        self.os.close.assert_called_once_with(7)

    def test_failed_descriptor_transfer_closes_native_handle(self):
        self.crt.open_osfhandle.side_effect = OSError("local detail")
        with self.assertRaisesRegex(artifact.ArtifactIntegrityError, "could not be read"):
            artifact.read_verified_baseline(artifact.BASELINE_PATH)
        self.winapi.CloseHandle.assert_called_once_with(42)
        self.os.close.assert_not_called()
        self.os.fstat.assert_not_called()
