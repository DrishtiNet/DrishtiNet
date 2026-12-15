"""
[INPUT]: Uses the Windows process user SID, the LocalAppData known folder, and fixed workspace names.
[OUTPUT]: Admits the private primary SQLite path and publishes a first-run stage under the Windows writer lease.
[POS]: Holds the NTFS directory chain, lock, and validated database pin across primary workspace access.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
from __future__ import annotations

import ctypes as ct
import sys
import sysconfig
from contextlib import ExitStack, contextmanager, suppress
from ctypes import wintypes as win
from pathlib import Path
from typing import Iterator
from uuid import UUID, uuid4

from .paths import _DATABASE, _SQLITE_COMPANIONS, _WORKSPACE, _WRITER_LOCK, WorkspacePathError


_APP_DIRECTORIES = ("dev.drishtinet.desktop.spike", "workspace-data", _WORKSPACE)
_LOCAL_APP_DATA = UUID("f1b32785-6fba-4fcf-9d55-7b8e7f157091")
_SYSTEM_SID = "S-1-5-18"
_EXTENDED_PATH = "\\\\?\\"

_UNSAFE = "unsafe_workspace_path"
_UNAVAILABLE = "workspace_storage_unavailable"
_IN_USE = "workspace_in_use"

_FILE_LIST_DIRECTORY = _FILE_READ_DATA = 0x0001
_FILE_TRAVERSE = 0x0020
_FILE_READ_ATTRIBUTES = 0x0080
_DELETE = 0x00010000
_READ_CONTROL = 0x00020000
_WRITE_DAC = 0x00040000
_SYNCHRONIZE = 0x00100000
_GENERIC_READ = 0x80000000
_GENERIC_WRITE = 0x40000000
_FILE_ALL_ACCESS = 0x001F01FF
_DIRECTORY_ACCESS = _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
_PRIVATE_FILE_ACCESS = _FILE_READ_ATTRIBUTES | _READ_CONTROL | _WRITE_DAC | _SYNCHRONIZE

_SHARE_READ_WRITE = 0x0003
_SHARE_DELETE = 0x0004
_FILE_OPEN = 1
_FILE_CREATE = 2
_FILE_OPEN_IF = 3
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_OPEN_REPARSE_POINT = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x0040
_OBJ_DONT_REPARSE = 0x1000

_FILE_ATTRIBUTE_DIRECTORY = 0x0010
_FILE_ATTRIBUTE_DEVICE = 0x0040
_FILE_ATTRIBUTE_NORMAL = 0x0080
_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
_FILE_TYPE_DISK = 1
_FILE_STANDARD_INFO = 1
_FILE_ATTRIBUTE_TAG_INFO = 9
_FILE_ID_INFO = 18
_FILE_RENAME_INFORMATION = 10
_FILE_DISPOSITION_INFORMATION = 13
_FILE_FS_DEVICE_INFORMATION = 4
_FILE_DEVICE_DISK = 7
_FILE_REMOTE_DEVICE = 0x0010
_FILE_PERSISTENT_ACLS = 0x0008

_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SE_DACL_PROTECTED = 0x1000
_ACCESS_ALLOWED_ACE_TYPE = 0
_INHERIT_TO_CHILDREN = 0x03  # OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE
_INHERITED_ACE = 0x10

_STATUS_MISSING = {0xC000000F, 0xC0000034}  # NO_SUCH_FILE, OBJECT_NAME_NOT_FOUND
_STATUS_OBJECT_NAME_COLLISION = 0xC0000035
_STATUS_UNSAFE = {
    0x8000002D,  # STOPPED_ON_SYMLINK
    0xC0000056,  # DELETE_PENDING
    0xC00000BA,  # FILE_IS_A_DIRECTORY
    0xC0000103,  # NOT_A_DIRECTORY
    0xC0000279,  # IO_REPARSE_TAG_NOT_HANDLED
    0xC000050B,  # REPARSE_POINT_ENCOUNTERED
}
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_LOCK_VIOLATION = 33
_LOCKFILE_FLAGS = 0x0003  # LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY


_PTR = ct.c_void_p
_DWORD = win.DWORD
_BOOL = win.BOOL
_PDWORD = ct.POINTER(_DWORD)
_PPTR = ct.POINTER(_PTR)


class _Guid(ct.Structure):
    _fields_ = [("data1", _DWORD), ("data2", win.WORD), ("data3", win.WORD), ("data4", ct.c_ubyte * 8)]


class _UnicodeString(ct.Structure):
    _fields_ = [("length", win.WORD), ("maximum_length", win.WORD), ("buffer", win.LPWSTR)]


class _ObjectAttributes(ct.Structure):
    _fields_ = [
        ("length", _DWORD), ("root", _PTR), ("name", ct.POINTER(_UnicodeString)),
        ("attributes", _DWORD), ("security_descriptor", _PTR), ("security_qos", _PTR),
    ]


class _IoStatusBlock(ct.Structure):
    # The first field is a union of NTSTATUS and PVOID.
    _fields_ = [("status_or_pointer", _PTR), ("information", ct.c_size_t)]


class _FileStandardInfo(ct.Structure):
    _fields_ = [
        ("allocation_size", ct.c_int64), ("end_of_file", ct.c_int64), ("links", _DWORD),
        ("delete_pending", ct.c_ubyte), ("directory", ct.c_ubyte),
    ]


class _FileAttributeTagInfo(ct.Structure):
    _fields_ = [("attributes", _DWORD), ("tag", _DWORD)]


class _FileIdInfo(ct.Structure):
    _fields_ = [("volume", ct.c_uint64), ("file_id", ct.c_ubyte * 16)]


class _FileRenameInfo(ct.Structure):
    _fields_ = [("replace_if_exists", ct.c_ubyte), ("root", _PTR), ("name_length", _DWORD), ("name", win.WCHAR * 1)]


class _FileFsDeviceInfo(ct.Structure):
    _fields_ = [("device_type", _DWORD), ("characteristics", _DWORD)]


class _Overlapped(ct.Structure):
    _fields_ = [
        ("internal", ct.c_size_t), ("internal_high", ct.c_size_t),
        ("offset", _DWORD), ("offset_high", _DWORD), ("event", _PTR),
    ]


class _Acl(ct.Structure):
    _fields_ = [
        ("revision", ct.c_ubyte), ("reserved", ct.c_ubyte), ("size", win.WORD),
        ("ace_count", win.WORD), ("reserved2", win.WORD),
    ]


class _AccessAllowedAce(ct.Structure):
    _fields_ = [
        ("type", ct.c_ubyte), ("flags", ct.c_ubyte), ("size", win.WORD),
        ("mask", _DWORD), ("sid_start", _DWORD),
    ]


def _bind(library, name, result, *parameters):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = parameters
    return function


def _require(success: bool, code: str = _UNAVAILABLE) -> None:
    if not success:
        raise WorkspacePathError(code)


class _Windows:
    def __init__(self) -> None:
        _require(sys.platform == "win32" and sysconfig.get_platform() == "win-amd64" and ct.sizeof(_PTR) == 8)
        try:
            def system_dll(name):
                return ct.WinDLL(name, use_last_error=True, winmode=0x00000800)  # LOAD_LIBRARY_SEARCH_SYSTEM32

            kernel = system_dll("kernel32.dll")
            security = system_dll("advapi32.dll")
            native = system_dll("ntdll.dll")
            shell = system_dll("shell32.dll")
            ole = system_dll("ole32.dll")
            self.close = _bind(kernel, "CloseHandle", _BOOL, _PTR)
            self.local_free = _bind(kernel, "LocalFree", _PTR, _PTR)
            self.task_free = _bind(ole, "CoTaskMemFree", None, _PTR)
            self.current_process = _bind(kernel, "GetCurrentProcess", _PTR)
            self.known_folder = _bind(shell, "SHGetKnownFolderPath", win.LONG, ct.POINTER(_Guid), _DWORD, _PTR, _PPTR)
            self.open_token = _bind(security, "OpenProcessToken", _BOOL, _PTR, _DWORD, _PPTR)
            self.token_info = _bind(security, "GetTokenInformation", _BOOL, _PTR, ct.c_int, _PTR, _DWORD, _PDWORD)
            self.sid_string = _bind(security, "ConvertSidToStringSidW", _BOOL, _PTR, _PPTR)
            self.make_sd = _bind(security, "ConvertStringSecurityDescriptorToSecurityDescriptorW", _BOOL,
                                 win.LPCWSTR, _DWORD, _PPTR, _PDWORD)
            self.get_sd = _bind(security, "GetSecurityInfo", _DWORD, _PTR, ct.c_int, _DWORD,
                               _PPTR, _PPTR, _PPTR, _PPTR, _PPTR)
            self.get_control = _bind(security, "GetSecurityDescriptorControl", _BOOL,
                                    _PTR, ct.POINTER(win.WORD), _PDWORD)
            self.get_dacl = _bind(security, "GetSecurityDescriptorDacl", _BOOL, _PTR, ct.POINTER(_BOOL),
                                 _PPTR, ct.POINTER(_BOOL))
            self.get_ace = _bind(security, "GetAce", _BOOL, _PTR, _DWORD, _PPTR)
            self.set_sd = _bind(security, "SetSecurityInfo", _DWORD, _PTR, ct.c_int, _DWORD, _PTR, _PTR, _PTR, _PTR)
            self.open_root = _bind(kernel, "CreateFileW", _PTR, win.LPCWSTR, _DWORD, _DWORD, _PTR, _DWORD, _DWORD, _PTR)
            self.open_relative = _bind(native, "NtCreateFile", win.LONG, _PPTR, _DWORD,
                                       ct.POINTER(_ObjectAttributes), ct.POINTER(_IoStatusBlock),
                                       _PTR, _DWORD, _DWORD, _DWORD, _DWORD, _PTR, _DWORD)
            self.file_type = _bind(kernel, "GetFileType", _DWORD, _PTR)
            self.file_info = _bind(kernel, "GetFileInformationByHandleEx", _BOOL, _PTR, ct.c_int, _PTR, _DWORD)
            self.flush = _bind(kernel, "FlushFileBuffers", _BOOL, _PTR)
            self.set_file_info = _bind(native, "NtSetInformationFile", win.LONG, _PTR,
                                       ct.POINTER(_IoStatusBlock), _PTR, _DWORD, ct.c_int)
            self.volume_info = _bind(kernel, "GetVolumeInformationByHandleW", _BOOL, _PTR, win.LPWSTR, _DWORD,
                                     _PDWORD, _PDWORD, _PDWORD, win.LPWSTR, _DWORD)
            self.volume_device = _bind(native, "NtQueryVolumeInformationFile", win.LONG, _PTR,
                                       ct.POINTER(_IoStatusBlock), _PTR, _DWORD, ct.c_int)
            self.final_path = _bind(kernel, "GetFinalPathNameByHandleW", _DWORD, _PTR, win.LPWSTR, _DWORD, _DWORD)
            self.lock = _bind(kernel, "LockFileEx", _BOOL, _PTR, _DWORD, _DWORD, _DWORD, _DWORD, ct.POINTER(_Overlapped))
            self.unlock = _bind(kernel, "UnlockFileEx", _BOOL, _PTR, _DWORD, _DWORD, _DWORD, ct.POINTER(_Overlapped))
        except (OSError, AttributeError):
            raise WorkspacePathError(_UNAVAILABLE) from None


def _local_app_data(api: _Windows) -> tuple[str, list[str]]:
    folder_id = _Guid.from_buffer_copy(_LOCAL_APP_DATA.bytes_le)
    folder = _PTR()
    try:
        _require(api.known_folder(ct.byref(folder_id), 0, None, ct.byref(folder)) == 0 and bool(folder))
        location = ct.wstring_at(folder)
    finally:
        api.task_free(folder)
    drive, *parts = location.split("\\")
    _require(len(drive) == 2 and drive[0] in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
             and drive[1] == ":" and bool(parts), _UNSAFE)
    for part in parts:
        _require(bool(part) and not part.endswith((".", " ")) and not any(
            char in '/:<>"|?*' or ord(char) < 32 for char in part
        ), _UNSAFE)
    return drive + "\\", parts


def _sid_text(api: _Windows, sid: int) -> str:
    text = _PTR()
    _require(api.sid_string(sid, ct.byref(text)))
    try:
        return ct.wstring_at(text)
    finally:
        api.local_free(text)


def _process_user(api: _Windows) -> str:
    token = _PTR()
    _require(api.open_token(api.current_process(), 0x0008, ct.byref(token)))  # TOKEN_QUERY
    try:
        size = _DWORD()
        api.token_info(token, 1, None, 0, ct.byref(size))  # TokenUser
        _require(ct.get_last_error() == _ERROR_INSUFFICIENT_BUFFER and size.value >= ct.sizeof(_PTR))
        buffer = ct.create_string_buffer(size.value)
        _require(api.token_info(token, 1, buffer, size, ct.byref(size)))
        # TOKEN_USER begins with SID_AND_ATTRIBUTES, whose first field is a SID pointer.
        return _sid_text(api, _PTR.from_buffer(buffer).value)
    finally:
        api.close(token)


def _security_descriptor(api: _Windows, stack: ExitStack, user: str, *, directory: bool) -> _PTR:
    flags = "OICI" if directory else ""
    aces = "".join(f"(A;{flags};FA;;;{sid})" for sid in sorted({user, _SYSTEM_SID}))
    descriptor = _PTR()
    _require(api.make_sd(f"O:{user}D:P{aces}", 1, ct.byref(descriptor), None))
    stack.callback(api.local_free, descriptor)
    return descriptor


def _private_acl(api: _Windows, handle: int, user: str, *, directory: bool) -> bool:
    owner, acl, descriptor = _PTR(), _PTR(), _PTR()
    access = _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION
    try:
        _require(api.get_sd(handle, _SE_FILE_OBJECT, access, ct.byref(owner), None,
                            ct.byref(acl), None, ct.byref(descriptor)) == 0)
        _require(bool(owner) and bool(acl) and _sid_text(api, owner.value) == user, _UNSAFE)
        control, revision = win.WORD(), _DWORD()
        _require(api.get_control(descriptor, ct.byref(control), ct.byref(revision)))
        protected = bool(control.value & _SE_DACL_PROTECTED)
        _require(protected or not directory, _UNSAFE)
        expected_sids = {user, _SYSTEM_SID}
        count = _Acl.from_address(acl.value).ace_count
        _require(count == len(expected_sids), _UNSAFE)
        valid_flags = {_INHERIT_TO_CHILDREN} if directory else {0}
        if not protected:
            valid_flags.add(_INHERITED_ACE)
        for index in range(count):
            address = _PTR()
            _require(api.get_ace(acl, index, ct.byref(address)))
            ace = _AccessAllowedAce.from_address(address.value)
            _require(ace.type == _ACCESS_ALLOWED_ACE_TYPE and ace.flags in valid_flags
                     and ace.mask == _FILE_ALL_ACCESS, _UNSAFE)
            sid = _sid_text(api, address.value + _AccessAllowedAce.sid_start.offset)
            _require(sid in expected_sids, _UNSAFE)
            expected_sids.remove(sid)
        return protected
    finally:
        api.local_free(descriptor)


def _protect_file(api: _Windows, handle: int, user: str, file_security: _PTR) -> None:
    if _private_acl(api, handle, user, directory=False):
        return
    present, defaulted, acl = _BOOL(), _BOOL(), _PTR()
    _require(api.get_dacl(file_security, ct.byref(present), ct.byref(acl), ct.byref(defaulted))
             and bool(present.value) and bool(acl))
    access = _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION
    _require(api.set_sd(handle, _SE_FILE_OBJECT, access, None, None, acl, None) == 0)
    _require(_private_acl(api, handle, user, directory=False), _UNSAFE)


def _verify_object(api: _Windows, handle: int, *, directory: bool) -> None:
    tag, info = _FileAttributeTagInfo(), _FileStandardInfo()
    _require(api.file_type(handle) == _FILE_TYPE_DISK, _UNSAFE)
    _require(api.file_info(handle, _FILE_ATTRIBUTE_TAG_INFO, ct.byref(tag), ct.sizeof(tag)))
    _require(api.file_info(handle, _FILE_STANDARD_INFO, ct.byref(info), ct.sizeof(info)))
    _require(not tag.attributes & (_FILE_ATTRIBUTE_REPARSE_POINT | _FILE_ATTRIBUTE_DEVICE)
             and not tag.tag and not info.delete_pending and bool(info.directory) == directory
             and bool(tag.attributes & _FILE_ATTRIBUTE_DIRECTORY) == directory
             and (directory or info.links == 1), _UNSAFE)


def _require_local_ntfs(api: _Windows, handle: int) -> None:
    flags = _DWORD()
    filesystem = ct.create_unicode_buffer(32)
    _require(api.volume_info(handle, None, 0, None, None, ct.byref(flags), filesystem, len(filesystem)))
    device = _FileFsDeviceInfo()
    _require(api.volume_device(handle, ct.byref(_IoStatusBlock()), ct.byref(device), ct.sizeof(device),
                               _FILE_FS_DEVICE_INFORMATION) == 0)
    _require(filesystem.value == "NTFS" and bool(flags.value & _FILE_PERSISTENT_ACLS)
             and device.device_type == _FILE_DEVICE_DISK and not device.characteristics & _FILE_REMOTE_DEVICE, _UNSAFE)


def _dos_path(api: _Windows, handle: int) -> Path:
    buffer = ct.create_unicode_buffer(32768)
    length = api.final_path(handle, buffer, len(buffer), 0)  # FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
    _require(0 < length < len(buffer))
    raw = buffer.value
    _require(raw.startswith(_EXTENDED_PATH) and len(raw) >= 7 and raw[4].isascii()
             and raw[4].isalpha() and raw[5:7] == ":\\", _UNSAFE)
    return Path(raw[len(_EXTENDED_PATH):])


def _open_relative(api: _Windows, parent: int, name: str, access: int, *,
                   share: int = _SHARE_READ_WRITE, disposition: int = _FILE_OPEN,
                   security: _PTR | None = None, create_directory: bool = False) -> tuple[int | None, int]:
    try:
        length = len(name.encode("utf-16-le"))
        _require(length <= 65532, _UNSAFE)
        buffer = ct.create_unicode_buffer(name)
    except (UnicodeError, ValueError):
        raise WorkspacePathError(_UNSAFE) from None
    native_name = _UnicodeString(length, length + 2, ct.cast(buffer, win.LPWSTR))
    obj = _ObjectAttributes(ct.sizeof(_ObjectAttributes), parent, ct.pointer(native_name),
                            _OBJ_CASE_INSENSITIVE | _OBJ_DONT_REPARSE, security, None)
    options = _FILE_SYNCHRONOUS_IO_NONALERT
    # An exclusive directory create never opens an existing leaf. The documented
    # FILE_DIRECTORY_FILE options do not include FILE_OPEN_REPARSE_POINT.
    options |= _FILE_DIRECTORY_FILE if create_directory else _FILE_OPEN_REPARSE_POINT
    result = _PTR()
    status = api.open_relative(ct.byref(result), access, ct.byref(obj), ct.byref(_IoStatusBlock()),
                               None, _FILE_ATTRIBUTE_NORMAL, share, disposition, options, None, 0)
    if status >= 0:
        _require(bool(result))
        return result.value, 0
    return None, status & 0xFFFFFFFF


def _require_open(handle: int | None, status: int) -> int:
    if handle is None:
        raise WorkspacePathError(_UNSAFE if status in _STATUS_UNSAFE else _UNAVAILABLE)
    return handle


def _entry_exists(api: _Windows, parent: int, name: str) -> bool:
    handle, status = _open_relative(api, parent, name, _FILE_READ_ATTRIBUTES | _SYNCHRONIZE,
                                    share=_SHARE_READ_WRITE | _SHARE_DELETE)
    if status in _STATUS_MISSING:
        return False
    api.close(_require_open(handle, status))
    return True


def _require_no_companions(api: _Windows, directory: int) -> None:
    for suffix in _SQLITE_COMPANIONS:
        _require(not _entry_exists(api, directory, _DATABASE + suffix), _UNSAFE)


def _file_identity(api: _Windows, handle: int) -> tuple[int, bytes]:
    info = _FileIdInfo()
    _require(api.file_info(handle, _FILE_ID_INFO, ct.byref(info), ct.sizeof(info)))
    _require(any(info.file_id), _UNSAFE)
    return info.volume, bytes(info.file_id)


def _private_database_identity(api: _Windows, handle: int, user: str) -> tuple[int, bytes]:
    _verify_object(api, handle, directory=False)
    _require(_private_acl(api, handle, user, directory=False), _UNSAFE)
    return _file_identity(api, handle)


def _rename_into_primary(api: _Windows, source: int, destination: int) -> None:
    name = _DATABASE.encode("utf-16-le")
    buffer = ct.create_string_buffer(ct.sizeof(_FileRenameInfo) + len(name))
    info = _FileRenameInfo.from_buffer(buffer)
    info.replace_if_exists = 0
    info.root = destination
    info.name_length = len(name)
    ct.memmove(ct.addressof(info) + _FileRenameInfo.name.offset, name, len(name))
    status = api.set_file_info(source, ct.byref(_IoStatusBlock()), buffer, len(buffer), _FILE_RENAME_INFORMATION)
    status &= 0xFFFFFFFF
    if status == _STATUS_OBJECT_NAME_COLLISION:
        raise FileExistsError
    _require(status == 0, _UNSAFE if status in _STATUS_UNSAFE else _UNAVAILABLE)


def _mark_for_deletion(api: _Windows, handle: int) -> None:
    delete = ct.c_ubyte(1)
    api.set_file_info(handle, ct.byref(_IoStatusBlock()), ct.byref(delete), ct.sizeof(delete),
                      _FILE_DISPOSITION_INFORMATION)


def _discard_staged_database(api: _Windows, directory: int, user: str, identity: tuple[int, bytes]) -> None:
    # Reopen only the staging name, even if the rename outcome was ambiguous.
    with suppress(WorkspacePathError), ExitStack() as files:
        handle, status = _open_relative(api, directory, _DATABASE, _PRIVATE_FILE_ACCESS | _DELETE, share=0)
        if status in _STATUS_MISSING:
            return
        handle = _require_open(handle, status)
        files.callback(api.close, handle)
        _require(_private_database_identity(api, handle, user) == identity, _UNSAFE)
        _mark_for_deletion(api, handle)


def _require_rollback_header(database: Path) -> None:
    with database.open("rb") as source:
        header = source.read(100)
    _require(len(header) == 100 and header[:16] == b"SQLite format 3\x00"
             and header[18:20] == b"\x01\x01", _UNSAFE)


def _directory(api: _Windows, stack: ExitStack, parent: int, name: str, *,
               user: str | None = None, security: _PTR | None = None) -> int:
    access = _DIRECTORY_ACCESS | (_READ_CONTROL if user is not None else 0)
    handle, status = _open_relative(api, parent, name, access)
    if status in _STATUS_MISSING and security is not None:
        handle, status = _open_relative(api, parent, name, access, disposition=_FILE_CREATE,
                                        security=security, create_directory=True)
        if status == _STATUS_OBJECT_NAME_COLLISION:
            handle, status = _open_relative(api, parent, name, access)
    handle = _require_open(handle, status)
    stack.callback(api.close, handle)
    _verify_object(api, handle, directory=True)
    if user is not None:
        _private_acl(api, handle, user, directory=True)
    return handle


def _check_file(api: _Windows, stack: ExitStack, parent: int, name: str,
                user: str, security: _PTR, *, pin: bool) -> int | None:
    access = _PRIVATE_FILE_ACCESS | (_FILE_READ_DATA if pin else 0)
    share = _SHARE_READ_WRITE if pin else _SHARE_READ_WRITE | _SHARE_DELETE
    handle, status = _open_relative(api, parent, name, access, share=share)
    if status in _STATUS_MISSING:
        return None
    handle = _require_open(handle, status)
    stack.callback(api.close, handle)
    _verify_object(api, handle, directory=False)
    _protect_file(api, handle, user, security)
    return handle


class WindowsWorkspaceLease:
    """Access to the admitted primary workspace while its context is active."""

    def __init__(self, api: _Windows, stack: ExitStack, directory: int, database: Path,
                 user: str, security: _PTR) -> None:
        self._api = api
        self._stack = stack
        self._directory = directory
        self._path = database
        self._user = user
        self._security = security
        self._database_handle: int | None = None
        self._active = True
        self._validated = False

    @property
    def database(self) -> Path:
        """Return the absolute path for use inside the lease context."""
        _require(self._active and self._validated)
        return self._path

    def validate_database(self) -> bool:
        """Verify the database and SQLite companions, returning database presence."""
        _require(self._active)
        self._validated = False
        if self._database_handle is None:
            self._database_handle = _check_file(self._api, self._stack, self._directory, _DATABASE,
                                                self._user, self._security, pin=True)
        else:
            _verify_object(self._api, self._database_handle, directory=False)
            _protect_file(self._api, self._database_handle, self._user, self._security)
        with ExitStack() as companions:
            for suffix in _SQLITE_COMPANIONS:
                handle = _check_file(self._api, companions, self._directory, _DATABASE + suffix,
                                     self._user, self._security, pin=False)
                _require(handle is None or self._database_handle is not None, _UNSAFE)
        self._validated = True
        return self._database_handle is not None

    def require_clean_primary(self) -> None:
        """Keep Windows tester reads on a standalone, previously initialized database."""
        _require(self.validate_database())
        with ExitStack() as files:
            for suffix in _SQLITE_COMPANIONS:
                companion = _check_file(
                    self._api, files, self._directory, _DATABASE + suffix,
                    self._user, self._security, pin=False,
                )
                _require(companion is None, _UNSAFE)
        _require_rollback_header(self.database)

    def _require_empty_primary(self) -> None:
        _require(self._active)
        if self._database_handle is not None or _entry_exists(self._api, self._directory, _DATABASE):
            raise FileExistsError
        _require_no_companions(self._api, self._directory)

    def _pin_published_database(self, identity: tuple[int, bytes]) -> None:
        api = self._api
        with ExitStack() as pin:
            handle = _require_open(*_open_relative(api, self._directory, _DATABASE,
                                                   _PRIVATE_FILE_ACCESS | _FILE_READ_DATA))
            pin.callback(api.close, handle)
            _require(_private_database_identity(api, handle, self._user) == identity, _UNSAFE)
            _require(_dos_path(api, handle) == self._path, _UNSAFE)
            _require_no_companions(api, self._directory)
            _require_rollback_header(self._path)
            self._stack.callback(pin.pop_all().close)
            self._database_handle = handle
            self._validated = True

    @contextmanager
    def _stage_database(self) -> Iterator[Path]:
        """Publish the new primary after the caller closes the staged SQLite connection."""
        self._require_empty_primary()
        self._validated = False
        api, directory, user = self._api, self._directory, self._user
        name = f".workspace-{uuid4().hex}"
        with ExitStack() as stage_handles:
            security = _security_descriptor(api, stage_handles, user, directory=True)
            stage = _require_open(*_open_relative(api, directory, name, _DIRECTORY_ACCESS | _READ_CONTROL | _DELETE,
                                                  disposition=_FILE_CREATE, security=security, create_directory=True))
            stage_handles.callback(api.close, stage)
            _verify_object(api, stage, directory=True)
            _private_acl(api, stage, user, directory=True)
            stage_handles.callback(_mark_for_deletion, api, stage)
            stage_identity = _file_identity(api, stage)
            _require(stage_identity[0] == _file_identity(api, directory)[0], _UNSAFE)
            pending = self._path.parent / name / _DATABASE
            identity = None
            published = False
            try:
                with ExitStack() as pin:
                    # SQLite must open the path while the pin denies rename and deletion.
                    handle = _require_open(*_open_relative(api, stage, _DATABASE,
                                                           _PRIVATE_FILE_ACCESS | _FILE_READ_DATA,
                                                           disposition=_FILE_CREATE, security=self._security))
                    pin.callback(api.close, handle)
                    identity = _private_database_identity(api, handle, user)
                    _require(identity[0] == stage_identity[0] and _dos_path(api, handle) == pending, _UNSAFE)
                    _require_no_companions(api, stage)
                    yield pending

                _require(self._active)
                _verify_object(api, stage, directory=True)
                _private_acl(api, stage, user, directory=True)
                with ExitStack() as source:
                    handle = _require_open(*_open_relative(api, stage, _DATABASE,
                                                           _PRIVATE_FILE_ACCESS | _GENERIC_WRITE | _DELETE, share=0))
                    source.callback(api.close, handle)
                    _require(_private_database_identity(api, handle, user) == identity, _UNSAFE)
                    _require(api.flush(handle))
                    _require_no_companions(api, stage)
                    self._require_empty_primary()
                    _rename_into_primary(api, handle, directory)
                    published = True

                self._pin_published_database(identity)
            finally:
                if not published and identity is not None:
                    _discard_staged_database(api, stage, user, identity)


@contextmanager
def acquire_primary_workspace() -> Iterator[WindowsWorkspaceLease]:
    """Admit the current Windows x64 user's fixed workspace and retain its writer lease."""
    api = _Windows()
    drive, parts = _local_app_data(api)
    user = _process_user(api)
    with ExitStack() as stack:
        root = api.open_root(_EXTENDED_PATH + drive, _DIRECTORY_ACCESS, _SHARE_READ_WRITE, None,
                             3, 0x02200000, None)  # OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        _require(root not in (None, _PTR(-1).value))
        stack.callback(api.close, root)
        _verify_object(api, root, directory=True)
        _require_local_ntfs(api, root)
        _require(_dos_path(api, root) == Path(drive), _UNSAFE)
        directory = root
        for part in parts:
            directory = _directory(api, stack, directory, part)
        directory_security = _security_descriptor(api, stack, user, directory=True)
        file_security = _security_descriptor(api, stack, user, directory=False)
        for part in _APP_DIRECTORIES:
            directory = _directory(api, stack, directory, part, user=user, security=directory_security)

        lock, status = _open_relative(api, directory, _WRITER_LOCK, _PRIVATE_FILE_ACCESS | _GENERIC_READ,
                                      disposition=_FILE_OPEN_IF, security=file_security)
        lock = _require_open(lock, status)
        stack.callback(api.close, lock)
        _verify_object(api, lock, directory=False)
        _require(_private_acl(api, lock, user, directory=False), _UNSAFE)
        offset = _Overlapped()
        if not api.lock(lock, _LOCKFILE_FLAGS, 0, 1, 0, ct.byref(offset)):
            code = _IN_USE if ct.get_last_error() == _ERROR_LOCK_VIOLATION else _UNAVAILABLE
            raise WorkspacePathError(code)
        stack.callback(api.unlock, lock, 0, 1, 0, ct.byref(offset))
        admission = WindowsWorkspaceLease(api, stack, directory, _dos_path(api, directory) / _DATABASE,
                                          user, file_security)
        admission.validate_database()
        try:
            yield admission
        finally:
            admission._active = False
