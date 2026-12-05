from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from dataclasses import dataclass, field
import errno
import gc
import hmac
import mmap
import os
import sys
import threading
import time
import traceback
from typing import Callable, Dict, Iterable, Iterator, List, Literal, Optional, Sequence, Tuple, Union

ControlState = Literal["active", "fallback", "disabled", "unsupported", "degraded", "failed"]


class KeyWipedError(RuntimeError):
    """Raised fail-closed when attempting to read from a wiped or wipe-pending key arena."""


@dataclass(frozen=True)
class ControlStatus:
    """Sanitized status record for a single Layer 3 OS or endpoint security control."""

    name: str
    state: ControlState
    detail: str
    os_error_code: Optional[int] = None

    def format_line(self) -> str:
        err_suffix = f" (os_err={self.os_error_code})" if self.os_error_code is not None else ""
        return f"{self.name}: [{self.state.upper()}] {self.detail}{err_suffix}"


@dataclass
class HardeningReport:
    """Aggregated non-secret telemetry for Layer 3 process, memory, and endpoint controls."""

    controls: Dict[str, ControlStatus] = field(default_factory=dict)

    def record(self, status: ControlStatus) -> ControlStatus:
        self.controls[status.name] = status
        return status

    def record_many(self, statuses: Iterable[ControlStatus]) -> None:
        for st in statuses:
            self.controls[st.name] = st

    def get(self, name: str) -> Optional[ControlStatus]:
        return self.controls.get(name)

    def degraded_controls(self) -> List[ControlStatus]:
        return [
            st
            for st in self.controls.values()
            if st.state in ("degraded", "failed", "disabled")
        ]

    def format_lines(self) -> List[str]:
        return [st.format_line() for st in self.controls.values()]

    def format_summary(self) -> str:
        lines = self.format_lines()
        return "\n".join(lines) if lines else "No hardening controls recorded."


# ---------------------------------------------------------------------------
# Private OS FFI Bindings (Lazy, Isolated from Global ctypes.windll)
# ---------------------------------------------------------------------------

_MEM_COMMIT = 0x00001000
_MEM_RESERVE = 0x00002000
_MEM_RELEASE = 0x00008000

_PAGE_NOACCESS = 0x01
_PAGE_READONLY = 0x02
_PAGE_READWRITE = 0x04

_CRYPTPROTECTMEMORY_SAME_PROCESS = 0x00000000
_BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002

_GMEM_MOVEABLE = 0x0002
_GMEM_ZEROINIT = 0x0040
_GHND = _GMEM_MOVEABLE | _GMEM_ZEROINIT

_CF_UNICODETEXT = 13
_GA_ROOT = 2

WDA_NONE = 0x00000000
WDA_MONITOR = 0x00000001
WDA_EXCLUDEFROMCAPTURE = 0x00000011

_SEM_FAILCRITICALERRORS = 0x0001
_SEM_NOGPFAULTERRORBOX = 0x0002
_SEM_NOOPENFILEERRORBOX = 0x8000

_WER_FAULT_REPORTING_NO_UI = 0x0020
_WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH = 0x0080
_WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG = 0x0100

_PROCESS_EXTENSION_POINT_DISABLE_POLICY = 6
_STD_OUTPUT_HANDLE = -11
_ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1
_SE_KERNEL_OBJECT = 6
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_SDDL_REVISION_1 = 1

_WTS_CURRENT_SESSION = 0xFFFFFFFF
_WTSSessionInfoEx = 25
_WTS_SESSIONSTATE_LOCK = 0
_WTS_SESSIONSTATE_UNLOCK = 1

_PR_SET_DUMPABLE = 4
_MADV_DONTDUMP = 16
_MADV_WIPEONFORK = 18
_PROT_NONE = 0x0
_PROT_READ = 0x1
_PROT_WRITE = 0x2


class _WTSINFOEX_LEVEL1_W(ctypes.Structure):
    _fields_ = [
        ("SessionId", wintypes.ULONG),
        ("SessionState", ctypes.c_int),
        ("SessionFlags", wintypes.LONG),
        ("WinStationName", wintypes.WCHAR * 33),
        ("UserName", wintypes.WCHAR * 21),
        ("DomainName", wintypes.WCHAR * 18),
        ("LogonTime", ctypes.c_int64),
        ("ConnectTime", ctypes.c_int64),
        ("DisconnectTime", ctypes.c_int64),
        ("LastInputTime", ctypes.c_int64),
        ("CurrentTime", ctypes.c_int64),
        ("IncomingBytes", wintypes.DWORD),
        ("OutgoingBytes", wintypes.DWORD),
        ("IncomingFrames", wintypes.DWORD),
        ("OutgoingFrames", wintypes.DWORD),
        ("IncomingCompressedBytes", wintypes.DWORD),
        ("OutgoingCompressedBytes", wintypes.DWORD),
    ]


class _WTSINFOEXW(ctypes.Structure):
    _fields_ = [
        ("Level", wintypes.DWORD),
        ("Data", _WTSINFOEX_LEVEL1_W),
    ]


class _Win32Bindings:
    def __init__(self) -> None:
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.user32 = ctypes.WinDLL("user32", use_last_error=True)
        self.wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        self.crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        self.bcrypt = ctypes.WinDLL("bcrypt", use_last_error=True)
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

        # Memory management
        self.kernel32.VirtualAlloc.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            wintypes.DWORD,
            wintypes.DWORD,
        ]
        self.kernel32.VirtualAlloc.restype = ctypes.c_void_p

        self.kernel32.VirtualFree.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            wintypes.DWORD,
        ]
        self.kernel32.VirtualFree.restype = wintypes.BOOL

        self.kernel32.VirtualLock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.kernel32.VirtualLock.restype = wintypes.BOOL

        self.kernel32.VirtualUnlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        self.kernel32.VirtualUnlock.restype = wintypes.BOOL

        self.kernel32.VirtualProtect.argtypes = [
            ctypes.c_void_p,
            ctypes.c_size_t,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.kernel32.VirtualProtect.restype = wintypes.BOOL

        # In-RAM encryption (DPAPI same-process memory protection)
        self.crypt32.CryptProtectMemory.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        self.crypt32.CryptProtectMemory.restype = wintypes.BOOL

        self.crypt32.CryptUnprotectMemory.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD]
        self.crypt32.CryptUnprotectMemory.restype = wintypes.BOOL

        # OS CSPRNG directly into locked memory
        self.bcrypt.BCryptGenRandom.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.ULONG,
            wintypes.ULONG,
        ]
        self.bcrypt.BCryptGenRandom.restype = ctypes.c_long  # NTSTATUS

        # Process error / WER / mitigation / handle management
        self.kernel32.GetCurrentProcess.argtypes = []
        self.kernel32.GetCurrentProcess.restype = wintypes.HANDLE

        self.kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.kernel32.CloseHandle.restype = wintypes.BOOL

        self.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        self.kernel32.LocalFree.restype = ctypes.c_void_p

        self.kernel32.GetErrorMode.argtypes = []
        self.kernel32.GetErrorMode.restype = wintypes.UINT

        self.kernel32.SetErrorMode.argtypes = [wintypes.UINT]
        self.kernel32.SetErrorMode.restype = wintypes.UINT

        self.kernel32.GetStdHandle.argtypes = [wintypes.DWORD]
        self.kernel32.GetStdHandle.restype = wintypes.HANDLE

        self.kernel32.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        self.kernel32.GetConsoleMode.restype = wintypes.BOOL

        self.kernel32.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        self.kernel32.SetConsoleMode.restype = wintypes.BOOL

        self.wer_set_flags = getattr(self.kernel32, "WerSetFlags", None)
        if self.wer_set_flags is not None:
            self.wer_set_flags.argtypes = [wintypes.DWORD]
            self.wer_set_flags.restype = ctypes.c_long  # HRESULT

        self.set_mitigation_policy = getattr(self.kernel32, "SetProcessMitigationPolicy", None)
        if self.set_mitigation_policy is not None:
            self.set_mitigation_policy.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
            self.set_mitigation_policy.restype = wintypes.BOOL

        # Process DACL hardening
        self.advapi32.OpenProcessToken.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        self.advapi32.OpenProcessToken.restype = wintypes.BOOL

        self.advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi32.GetTokenInformation.restype = wintypes.BOOL

        self.advapi32.ConvertSidToStringSidW.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.LPWSTR),
        ]
        self.advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

        self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.ULONG),
        ]
        self.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

        self.advapi32.GetSecurityDescriptorDacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.BOOL),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.BOOL),
        ]
        self.advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL

        self.advapi32.SetSecurityInfo.argtypes = [
            wintypes.HANDLE,
            ctypes.c_int,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        self.advapi32.SetSecurityInfo.restype = wintypes.DWORD

        # Global heap for Win32 clipboard
        self.kernel32.GlobalAlloc.argtypes = [wintypes.UINT, ctypes.c_size_t]
        self.kernel32.GlobalAlloc.restype = ctypes.c_void_p

        self.kernel32.GlobalLock.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalLock.restype = ctypes.c_void_p

        self.kernel32.GlobalUnlock.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalUnlock.restype = wintypes.BOOL

        self.kernel32.GlobalFree.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalFree.restype = ctypes.c_void_p

        self.kernel32.GlobalSize.argtypes = [ctypes.c_void_p]
        self.kernel32.GlobalSize.restype = ctypes.c_size_t

        # Window & Clipboard APIs
        self.user32.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        self.user32.GetAncestor.restype = wintypes.HWND

        self.user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
        self.user32.SetWindowDisplayAffinity.restype = wintypes.BOOL

        self.user32.OpenClipboard.argtypes = [wintypes.HWND]
        self.user32.OpenClipboard.restype = wintypes.BOOL

        self.user32.CloseClipboard.argtypes = []
        self.user32.CloseClipboard.restype = wintypes.BOOL

        self.user32.EmptyClipboard.argtypes = []
        self.user32.EmptyClipboard.restype = wintypes.BOOL

        self.user32.SetClipboardData.argtypes = [wintypes.UINT, ctypes.c_void_p]
        self.user32.SetClipboardData.restype = ctypes.c_void_p

        self.user32.GetClipboardData.argtypes = [wintypes.UINT]
        self.user32.GetClipboardData.restype = ctypes.c_void_p

        self.user32.IsClipboardFormatAvailable.argtypes = [wintypes.UINT]
        self.user32.IsClipboardFormatAvailable.restype = wintypes.BOOL

        self.user32.RegisterClipboardFormatW.argtypes = [wintypes.LPCWSTR]
        self.user32.RegisterClipboardFormatW.restype = wintypes.UINT

        self.user32.GetClipboardSequenceNumber.argtypes = []
        self.user32.GetClipboardSequenceNumber.restype = wintypes.DWORD

        # Session lock query
        self.wtsapi32.WTSQuerySessionInformationW.argtypes = [
            wintypes.HANDLE,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.wtsapi32.WTSQuerySessionInformationW.restype = wintypes.BOOL

        self.wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        self.wtsapi32.WTSFreeMemory.restype = None

        # Optional CRT heap trim
        self.ucrt_heapmin: Optional[Callable[[], int]] = None
        try:
            ucrt = ctypes.CDLL("ucrtbase")
            fn = getattr(ucrt, "_heapmin", None)
            if fn is not None:
                fn.argtypes = []
                fn.restype = ctypes.c_int
                self.ucrt_heapmin = fn
        except Exception:
            self.ucrt_heapmin = None


class _PosixBindings:
    def __init__(self) -> None:
        self.libc = ctypes.CDLL(None, use_errno=True)

        self.prctl = getattr(self.libc, "prctl", None)
        if self.prctl is not None:
            self.prctl.argtypes = [
                ctypes.c_int,
                ctypes.c_ulong,
                ctypes.c_ulong,
                ctypes.c_ulong,
                ctypes.c_ulong,
            ]
            self.prctl.restype = ctypes.c_int

        self.mlock = getattr(self.libc, "mlock", None)
        if self.mlock is not None:
            self.mlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            self.mlock.restype = ctypes.c_int

        self.munlock = getattr(self.libc, "munlock", None)
        if self.munlock is not None:
            self.munlock.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
            self.munlock.restype = ctypes.c_int

        self.madvise = getattr(self.libc, "madvise", None)
        if self.madvise is not None:
            self.madvise.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            self.madvise.restype = ctypes.c_int

        self.mprotect = getattr(self.libc, "mprotect", None)
        if self.mprotect is not None:
            self.mprotect.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
            self.mprotect.restype = ctypes.c_int

        self.getrandom = getattr(self.libc, "getrandom", None)
        if self.getrandom is not None:
            self.getrandom.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint]
            self.getrandom.restype = ctypes.c_ssize_t

        self.malloc_trim = getattr(self.libc, "malloc_trim", None)
        if self.malloc_trim is not None:
            self.malloc_trim.argtypes = [ctypes.c_size_t]
            self.malloc_trim.restype = ctypes.c_int


_win32_lock = threading.Lock()
_win32_instance: Optional[_Win32Bindings] = None
_posix_lock = threading.Lock()
_posix_instance: Optional[_PosixBindings] = None


def _get_win32() -> _Win32Bindings:
    global _win32_instance
    with _win32_lock:
        if _win32_instance is None:
            _win32_instance = _Win32Bindings()
        return _win32_instance


def _get_posix() -> _PosixBindings:
    global _posix_instance
    with _posix_lock:
        if _posix_instance is None:
            _posix_instance = _PosixBindings()
        return _posix_instance


def _os_page_size() -> int:
    page = getattr(mmap, "PAGESIZE", 4096)
    return page if isinstance(page, int) and page >= 4096 else 4096


# ---------------------------------------------------------------------------
# Zero-Allocation Memory Wipe, Direct CSPRNG Fill, Traceback & Heap Helpers
# ---------------------------------------------------------------------------


def secure_wipe_buffer(buf: Union[bytearray, memoryview]) -> None:
    """
    Deterministically zero any contiguous writable buffer (`bytearray` or writable `memoryview`)
    via `ctypes.memset` without allocating temporary zero-bytes or dynamic ctypes array types.
    """
    if isinstance(buf, bytearray):
        n = len(buf)
        if n == 0:
            return
        addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
        ctypes.memset(addr, 0, n)
        return

    if isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("Cannot wipe a read-only memoryview.")
        n = buf.nbytes
        if n == 0:
            return
        if not buf.c_contiguous:
            raise ValueError("Cannot wipe a non-contiguous memoryview.")
        raw_mv = buf.cast("B") if buf.format != "B" else buf
        try:
            addr = ctypes.addressof(ctypes.c_char.from_buffer(raw_mv))
            ctypes.memset(addr, 0, n)
        finally:
            if raw_mv is not buf:
                raw_mv.release()
        return

    raise TypeError("secure_wipe_buffer requires a bytearray or writable memoryview.")


def fill_csprng_buffer(buf: Union[bytearray, memoryview]) -> None:
    """
    Fill a writable buffer directly with OS CSPRNG bytes without creating intermediate
    immutable Python `bytes` objects (`BCryptGenRandom` on Windows; `getrandom`/`/dev/urandom` on POSIX).
    """
    if isinstance(buf, bytearray):
        mv = memoryview(buf)
        release_mv = True
    elif isinstance(buf, memoryview):
        if buf.readonly:
            raise TypeError("Cannot fill a read-only memoryview.")
        if not buf.c_contiguous:
            raise ValueError("Cannot fill a non-contiguous memoryview.")
        mv = buf.cast("B") if buf.format != "B" else buf
        release_mv = mv is not buf
    else:
        raise TypeError("fill_csprng_buffer requires a bytearray or writable memoryview.")

    try:
        n = mv.nbytes
        if n == 0:
            return
        addr = ctypes.addressof(ctypes.c_char.from_buffer(mv))

        if sys.platform == "win32":
            w32 = _get_win32()
            status = int(w32.bcrypt.BCryptGenRandom(None, addr, n, _BCRYPT_USE_SYSTEM_PREFERRED_RNG))
            if status == 0:
                return
            # Fallback if BCryptGenRandom unexpectedly fails
            tmp = os.urandom(n)
            mv[:] = tmp
            return

        psx = _get_posix()
        filled = 0
        if psx.getrandom is not None:
            while filled < n:
                ctypes.set_errno(0)
                rc = int(psx.getrandom(addr + filled, n - filled, 0))
                if rc > 0:
                    filled += rc
                elif rc < 0:
                    err = ctypes.get_errno()
                    if err == errno.EINTR:
                        continue
                    break
            if filled == n:
                return

        with open("/dev/urandom", "rb", buffering=0) as urand:
            while filled < n:
                got = urand.readinto(mv[filled:])
                if not got:
                    raise OSError("Unexpected EOF reading /dev/urandom.")
                filled += got
    finally:
        if release_mv:
            mv.release()


def clear_exception_traceback(exc: BaseException) -> None:
    """
    Clear local variable references from unwound stack frames attached to an exception chain
    so secret locals (passwords, derived keys, plaintext chunks) are not pinned in dead frames.
    """
    seen = set()
    stack: List[Optional[BaseException]] = [exc]
    while stack:
        cur = stack.pop()
        if cur is None or id(cur) in seen:
            continue
        seen.add(id(cur))
        tb = cur.__traceback__
        if tb is not None:
            try:
                traceback.clear_frames(tb)
            except Exception:
                pass
        if cur.__cause__ is not None:
            stack.append(cur.__cause__)
        if cur.__context__ is not None:
            stack.append(cur.__context__)


def trim_process_heap() -> None:
    """Run cyclic GC and best-effort OS C-heap trim (`_heapmin` on Windows; `malloc_trim` on Linux)."""
    try:
        gc.collect()
    except Exception:
        pass
    try:
        if sys.platform == "win32":
            w32 = _get_win32()
            if w32.ucrt_heapmin is not None:
                w32.ucrt_heapmin()
        else:
            psx = _get_posix()
            if psx.malloc_trim is not None:
                psx.malloc_trim(0)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# 1. Dedicated Locked Scratch Buffer (Zero-PyLong Streaming & Serialization)
# ---------------------------------------------------------------------------


class SecureScratchBuffer:
    """
    Dedicated page-aligned OS memory buffer for transient cryptographic work
    (streaming chunk buffers, keystream XOR scratch, binary keyring wire packing/unpacking).

    Avoids CPython `pymalloc` and `PyLongObject` fragmentation, pins pages in RAM best-effort,
    and deterministically zeroes + frees the underlying OS pages on exit.
    """

    def __init__(self, size: int) -> None:
        if size <= 0:
            raise ValueError("SecureScratchBuffer size must be positive.")
        page_size = _os_page_size()
        alloc_size = ((size + page_size - 1) // page_size) * page_size

        self._size = size
        self._alloc_size = alloc_size
        self._base_addr: int = 0
        self._pinned = False
        self._wiped = False
        self._mmap_obj: Optional[mmap.mmap] = None
        self._view: Optional[memoryview] = None

        self._memset = ctypes.memset
        self._win_unlock: Optional[Callable[[int, int], int]] = None
        self._win_free: Optional[Callable[[int, int, int], int]] = None
        self._posix_munlock: Optional[Callable[[int, int], int]] = None

        if sys.platform == "win32":
            w32 = _get_win32()
            ctypes.set_last_error(0)
            addr = w32.kernel32.VirtualAlloc(
                None,
                alloc_size,
                _MEM_COMMIT | _MEM_RESERVE,
                _PAGE_READWRITE,
            )
            if not addr:
                err = ctypes.get_last_error()
                raise MemoryError(f"VirtualAlloc failed for SecureScratchBuffer (winerr={err}).")
            self._base_addr = int(addr)
            self._win_unlock = w32.kernel32.VirtualUnlock
            self._win_free = w32.kernel32.VirtualFree
            ctypes.set_last_error(0)
            if w32.kernel32.VirtualLock(self._base_addr, alloc_size):
                self._pinned = True
        else:
            mm = mmap.mmap(-1, alloc_size)
            self._mmap_obj = mm
            self._base_addr = ctypes.addressof(ctypes.c_char.from_buffer(mm))
            try:
                psx = _get_posix()
                if psx.madvise is not None and sys.platform.startswith("linux"):
                    psx.madvise(self._base_addr, alloc_size, _MADV_DONTDUMP)
                    psx.madvise(self._base_addr, alloc_size, _MADV_WIPEONFORK)
                if psx.mlock is not None:
                    ctypes.set_errno(0)
                    if psx.mlock(self._base_addr, alloc_size) == 0:
                        self._pinned = True
                        self._posix_munlock = psx.munlock
            except Exception:
                pass

        arr = (ctypes.c_ubyte * alloc_size).from_address(self._base_addr)
        raw_mv = memoryview(arr)
        try:
            byte_mv = raw_mv.cast("B")
            try:
                self._view = byte_mv[:size]
            finally:
                byte_mv.release()
        finally:
            raw_mv.release()

    @property
    def size(self) -> int:
        return self._size

    @property
    def is_wiped(self) -> bool:
        return self._wiped

    @property
    def view(self) -> memoryview:
        if self._wiped or self._view is None:
            raise KeyWipedError("SecureScratchBuffer has been wiped.")
        return self._view

    def zero(self, length: Optional[int] = None) -> None:
        if self._wiped or self._base_addr == 0:
            return
        n = self._alloc_size if length is None else min(max(length, 0), self._alloc_size)
        if n > 0:
            self._memset(self._base_addr, 0, n)

    def wipe(self) -> None:
        if self._wiped:
            return
        self._wiped = True
        if self._view is not None:
            try:
                self._view.release()
            except Exception:
                pass
            self._view = None

        addr = self._base_addr
        size = self._alloc_size
        self._base_addr = 0

        if addr and size > 0:
            try:
                self._memset(addr, 0, size)
            except Exception:
                pass
            if self._win_free is not None:
                if self._pinned and self._win_unlock is not None:
                    try:
                        self._win_unlock(addr, size)
                    except Exception:
                        pass
                try:
                    self._win_free(addr, 0, _MEM_RELEASE)
                except Exception:
                    pass
            elif self._mmap_obj is not None:
                if self._pinned and self._posix_munlock is not None:
                    try:
                        self._posix_munlock(addr, size)
                    except Exception:
                        pass
                try:
                    self._mmap_obj.close()
                except Exception:
                    pass
                self._mmap_obj = None
        self._pinned = False

    def __enter__(self) -> "SecureScratchBuffer":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.wipe()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 2. Hardened Page-Aligned Key Arena
#    ([Guard][Data][Guard] + VirtualLock/mlock + CryptProtectMemory + PAGE_NOACCESS)
# ---------------------------------------------------------------------------


class SecureKeyArena:
    """
    Single page-aligned OS memory slab storing contiguous raw key slices with:
    - Zero-copy buffer-protocol ingestion (never allocates intermediate `bytes` copies)
    - Leading & trailing `PAGE_NOACCESS` / `PROT_NONE` guard pages
    - `VirtualLock` / `mlock` + `MADV_DONTDUMP` + `MADV_WIPEONFORK`
    - Windows `CryptProtectMemory` (`CRYPTPROTECTMEMORY_SAME_PROCESS`) while idle
    - `PAGE_NOACCESS` / `PROT_NONE` while idle; `PAGE_READONLY` / `PROT_READ` during borrow
    - Ref-counted read-only `memoryview` leases; fail-closed on wipe; `ctypes.memset` scrub
    """

    def __init__(
        self,
        slices: Sequence[Union[bytes, bytearray, memoryview]],
    ) -> None:
        if not slices:
            raise ValueError("SecureKeyArena requires at least one key slice.")

        views: List[memoryview] = []
        try:
            total_bytes = 0
            for part in slices:
                mv = memoryview(part).cast("B")
                if mv.nbytes == 0:
                    mv.release()
                    raise ValueError("SecureKeyArena slices cannot be empty.")
                views.append(mv)
                total_bytes += mv.nbytes

            page_size = _os_page_size()
            data_size = ((total_bytes + page_size - 1) // page_size) * page_size
            total_alloc = data_size + (2 * page_size)  # [Guard][Data][Guard]

            self._lock = threading.RLock()
            self._active_borrows = 0
            self._wipe_pending = False
            self._wiped = False
            self._page_size = page_size
            self._alloc_size = data_size
            self._reserve_addr: int = 0
            self._base_addr: int = 0  # points to committed data region
            self._pinned = False
            self._ram_encrypted = False
            self._page_protected = False
            self._has_guard_pages = False
            self._mmap_obj: Optional[mmap.mmap] = None
            self._slices: List[Tuple[int, int]] = []
            self._slab_array_type = ctypes.c_ubyte * data_size

            # Local callable captures so __del__ never relies on module globals during shutdown
            self._memset = ctypes.memset
            self._win_unlock: Optional[Callable[[int, int], int]] = None
            self._win_free: Optional[Callable[[int, int, int], int]] = None
            self._win_protect: Optional[Callable[..., int]] = None
            self._win_crypt_protect: Optional[Callable[[int, int, int], int]] = None
            self._win_crypt_unprotect: Optional[Callable[[int, int, int], int]] = None
            self._posix_munlock: Optional[Callable[[int, int], int]] = None
            self._posix_mprotect: Optional[Callable[[int, int, int], int]] = None

            if sys.platform == "win32":
                w32 = _get_win32()
                # Reserve [Guard][Data][Guard] as PAGE_NOACCESS; commit only middle Data pages
                ctypes.set_last_error(0)
                reserve_addr = w32.kernel32.VirtualAlloc(
                    None,
                    total_alloc,
                    _MEM_RESERVE,
                    _PAGE_NOACCESS,
                )
                if not reserve_addr:
                    err = ctypes.get_last_error()
                    raise MemoryError(f"VirtualAlloc(MEM_RESERVE) failed for SecureKeyArena (winerr={err}).")

                self._reserve_addr = int(reserve_addr)
                self._win_free = w32.kernel32.VirtualFree
                self._win_unlock = w32.kernel32.VirtualUnlock
                self._win_protect = w32.kernel32.VirtualProtect

                data_target = self._reserve_addr + page_size
                ctypes.set_last_error(0)
                committed = w32.kernel32.VirtualAlloc(
                    data_target,
                    data_size,
                    _MEM_COMMIT,
                    _PAGE_READWRITE,
                )
                if not committed:
                    err = ctypes.get_last_error()
                    w32.kernel32.VirtualFree(self._reserve_addr, 0, _MEM_RELEASE)
                    self._reserve_addr = 0
                    raise MemoryError(f"VirtualAlloc(MEM_COMMIT) failed for SecureKeyArena (winerr={err}).")

                self._base_addr = int(committed)
                self._has_guard_pages = True

                ctypes.set_last_error(0)
                if w32.kernel32.VirtualLock(self._base_addr, data_size):
                    self._pinned = True
                    self.pin_status = ControlStatus(
                        name="key_page_lock",
                        state="active",
                        detail=f"VirtualLock pinned {data_size}B slab with PAGE_NOACCESS guard pages",
                    )
                else:
                    err = ctypes.get_last_error()
                    self.pin_status = ControlStatus(
                        name="key_page_lock",
                        state="degraded",
                        detail="VirtualLock quota/permission declined; guard-paged slab still zeroed on lock",
                        os_error_code=err,
                    )
            else:
                mm = mmap.mmap(-1, total_alloc)
                self._mmap_obj = mm
                raw_base = ctypes.addressof(ctypes.c_char.from_buffer(mm))
                self._reserve_addr = raw_base
                self._base_addr = raw_base + page_size
                try:
                    psx = _get_posix()
                    if psx.mprotect is not None:
                        self._posix_mprotect = psx.mprotect
                        rc_g1 = psx.mprotect(raw_base, page_size, _PROT_NONE)
                        rc_g2 = psx.mprotect(self._base_addr + data_size, page_size, _PROT_NONE)
                        self._has_guard_pages = (rc_g1 == 0 and rc_g2 == 0)
                    if psx.madvise is not None and sys.platform.startswith("linux"):
                        psx.madvise(self._base_addr, data_size, _MADV_DONTDUMP)
                        psx.madvise(self._base_addr, data_size, _MADV_WIPEONFORK)
                    if psx.mlock is not None:
                        ctypes.set_errno(0)
                        rc = psx.mlock(self._base_addr, data_size)
                        if rc == 0:
                            self._pinned = True
                            self._posix_munlock = psx.munlock
                            self.pin_status = ControlStatus(
                                name="key_page_lock",
                                state="active",
                                detail=f"mlock + DONTDUMP + WIPEONFORK pinned {data_size}B guard-paged slab",
                            )
                        else:
                            err = ctypes.get_errno()
                            self.pin_status = ControlStatus(
                                name="key_page_lock",
                                state="degraded",
                                detail="mlock RLIMIT_MEMLOCK/permission declined; dedicated slab still zeroed on lock",
                                os_error_code=err,
                            )
                    else:
                        self.pin_status = ControlStatus(
                            name="key_page_lock",
                            state="unsupported",
                            detail="mlock symbol unavailable in libc",
                        )
                except Exception:
                    self.pin_status = ControlStatus(
                        name="key_page_lock",
                        state="degraded",
                        detail="POSIX page-lock binding unavailable; dedicated slab still zeroed on lock",
                    )

            # Populate slab slices directly via zero-copy memoryview assignment
            cursor = 0
            try:
                slab_arr = self._slab_array_type.from_address(self._base_addr)
                raw_slab_mv = memoryview(slab_arr)
                try:
                    slab_mv = raw_slab_mv.cast("B")
                    try:
                        for mv in views:
                            n = mv.nbytes
                            slab_mv[cursor : cursor + n] = mv
                            self._slices.append((cursor, n))
                            cursor += n
                    finally:
                        slab_mv.release()
                finally:
                    raw_slab_mv.release()
            except BaseException:
                self._finalize_wipe_locked()
                raise

            # Apply in-RAM encryption at rest (Windows CryptProtectMemory) while idle
            if sys.platform == "win32":
                w32 = _get_win32()
                ctypes.set_last_error(0)
                if w32.crypt32.CryptProtectMemory(self._base_addr, data_size, _CRYPTPROTECTMEMORY_SAME_PROCESS):
                    self._ram_encrypted = True
                    self._win_crypt_protect = w32.crypt32.CryptProtectMemory
                    self._win_crypt_unprotect = w32.crypt32.CryptUnprotectMemory
                    self.ram_encryption_status = ControlStatus(
                        name="key_ram_encryption",
                        state="active",
                        detail="Windows CryptProtectMemory active (key slab encrypted while idle)",
                    )
                else:
                    err = ctypes.get_last_error()
                    self.ram_encryption_status = ControlStatus(
                        name="key_ram_encryption",
                        state="degraded",
                        detail="CryptProtectMemory declined; page protection still active",
                        os_error_code=err,
                    )
            else:
                self.ram_encryption_status = ControlStatus(
                    name="key_ram_encryption",
                    state="unsupported",
                    detail="CryptProtectMemory is Windows-only; page isolation & wipe active",
                )

            # Seal data pages as PAGE_NOACCESS / PROT_NONE while idle
            if self._set_data_protection_locked("noaccess"):
                self._page_protected = True
                self.page_guard_status = ControlStatus(
                    name="key_page_protection",
                    state="active",
                    detail="Guard pages + PAGE_NOACCESS/PROT_NONE while idle (READONLY during borrow)",
                )
            else:
                self.page_guard_status = ControlStatus(
                    name="key_page_protection",
                    state="degraded",
                    detail="Idle PAGE_NOACCESS/PROT_NONE unavailable on this backend",
                )
        finally:
            for mv in views:
                try:
                    mv.release()
                except Exception:
                    pass

    def _set_data_protection_locked(self, mode: Literal["noaccess", "readonly", "readwrite"]) -> bool:
        if self._base_addr == 0 or self._alloc_size <= 0:
            return False
        if self._win_protect is not None:
            prot = (
                _PAGE_NOACCESS
                if mode == "noaccess"
                else (_PAGE_READONLY if mode == "readonly" else _PAGE_READWRITE)
            )
            old_prot = wintypes.DWORD(0)
            ctypes.set_last_error(0)
            return bool(self._win_protect(self._base_addr, self._alloc_size, prot, ctypes.byref(old_prot)))
        if self._posix_mprotect is not None:
            prot = (
                _PROT_NONE
                if mode == "noaccess"
                else (_PROT_READ if mode == "readonly" else (_PROT_READ | _PROT_WRITE))
            )
            return self._posix_mprotect(self._base_addr, self._alloc_size, prot) == 0
        return False

    def hardening_statuses(self) -> List[ControlStatus]:
        return [self.pin_status, self.ram_encryption_status, self.page_guard_status]

    @property
    def slice_ranges(self) -> Tuple[Tuple[int, int], ...]:
        return tuple(self._slices)

    @property
    def is_wiped(self) -> bool:
        with self._lock:
            return self._wiped or self._wipe_pending

    @contextmanager
    def borrow(self, offset: int, length: int) -> Iterator[memoryview]:
        if offset < 0 or length <= 0 or (offset + length) > self._alloc_size:
            raise ValueError("Invalid slice bounds for SecureKeyArena.borrow().")

        with self._lock:
            if self._wiped or self._wipe_pending or self._base_addr == 0:
                raise KeyWipedError("Key material has been wiped.")

            unsealed_here = False
            unprotected_here = False
            if self._active_borrows == 0:
                try:
                    if self._ram_encrypted:
                        if self._page_protected and not self._set_data_protection_locked("readwrite"):
                            raise MemoryError("Failed to unlock key slab for RAM decryption.")
                        assert self._win_crypt_unprotect is not None
                        ctypes.set_last_error(0)
                        if not self._win_crypt_unprotect(
                            self._base_addr, self._alloc_size, _CRYPTPROTECTMEMORY_SAME_PROCESS
                        ):
                            err = ctypes.get_last_error()
                            raise RuntimeError(f"CryptUnprotectMemory failed (winerr={err}).")
                        unprotected_here = True
                    if self._page_protected and not self._set_data_protection_locked("readonly"):
                        raise MemoryError("Failed to set key slab to PAGE_READONLY.")
                    unsealed_here = True
                except BaseException:
                    # Fail-closed rollback: re-encrypt if decrypted, then re-seal PAGE_NOACCESS
                    if unprotected_here and self._ram_encrypted and self._win_crypt_protect is not None:
                        ctypes.set_last_error(0)
                        try:
                            reprotected = bool(
                                self._win_crypt_protect(
                                    self._base_addr, self._alloc_size, _CRYPTPROTECTMEMORY_SAME_PROCESS
                                )
                            )
                        except Exception:
                            reprotected = False
                        if not reprotected:
                            self._ram_encrypted = False
                    if self._page_protected:
                        self._set_data_protection_locked("noaccess")
                    raise

            try:
                slab_arr = self._slab_array_type.from_address(self._base_addr)
                raw_mv = memoryview(slab_arr)
                try:
                    byte_mv = raw_mv.cast("B")
                    try:
                        view = byte_mv[offset : offset + length].toreadonly()
                    finally:
                        byte_mv.release()
                finally:
                    raw_mv.release()
                self._active_borrows += 1
            except BaseException:
                if unsealed_here:
                    self._reseal_idle_locked()
                raise

        try:
            yield view
        finally:
            try:
                view.release()
            except Exception:
                pass
            with self._lock:
                self._active_borrows -= 1
                if self._wipe_pending and self._active_borrows == 0 and not self._wiped:
                    self._finalize_wipe_locked()
                elif self._active_borrows == 0 and not self._wiped:
                    self._reseal_idle_locked()

    def _reseal_idle_locked(self) -> None:
        if self._wiped or self._base_addr == 0:
            return
        if self._ram_encrypted and self._win_crypt_protect is not None:
            if self._page_protected:
                self._set_data_protection_locked("readwrite")
            self._win_crypt_protect(self._base_addr, self._alloc_size, _CRYPTPROTECTMEMORY_SAME_PROCESS)
        if self._page_protected:
            self._set_data_protection_locked("noaccess")

    def request_wipe(self) -> None:
        with self._lock:
            if self._wiped:
                return
            self._wipe_pending = True
            if self._active_borrows == 0:
                self._finalize_wipe_locked()

    def _finalize_wipe_locked(self) -> None:
        if self._wiped:
            return
        addr = self._base_addr
        reserve_addr = self._reserve_addr
        size = self._alloc_size
        page_size = self._page_size

        if addr and size > 0:
            # Make writable before zeroing so PAGE_NOACCESS / PAGE_READONLY never faults
            try:
                self._set_data_protection_locked("readwrite")
            except Exception:
                pass
            try:
                self._memset(addr, 0, size)
            except Exception:
                pass

        self._base_addr = 0
        self._reserve_addr = 0
        self._wiped = True

        if addr and size > 0:
            if self._win_free is not None:
                if self._pinned and self._win_unlock is not None:
                    try:
                        self._win_unlock(addr, size)
                    except Exception:
                        pass
                try:
                    self._win_free(reserve_addr or addr, 0, _MEM_RELEASE)
                except Exception:
                    pass
            elif self._mmap_obj is not None:
                if self._pinned and self._posix_munlock is not None:
                    try:
                        self._posix_munlock(addr, size)
                    except Exception:
                        pass
                if self._posix_mprotect is not None and self._has_guard_pages and reserve_addr:
                    try:
                        self._posix_mprotect(reserve_addr, page_size, _PROT_READ | _PROT_WRITE)
                        self._posix_mprotect(addr + size, page_size, _PROT_READ | _PROT_WRITE)
                    except Exception:
                        pass
                try:
                    self._mmap_obj.close()
                except Exception:
                    pass
                self._mmap_obj = None

        self._pinned = False
        self._ram_encrypted = False
        self._page_protected = False

    def __del__(self) -> None:
        try:
            self.request_wipe()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 3. Entrypoint Process Crash-Dump, Mitigation & Windows DACL Hardening
# ---------------------------------------------------------------------------


def _apply_windows_process_dacl(w32: _Win32Bindings) -> ControlStatus:
    """
    Apply a restricted protected DACL on the current Windows process handle so non-elevated
    same-user processes cannot open this process with PROCESS_VM_READ / WRITE / DUP_HANDLE.
    """
    tok = wintypes.HANDLE()
    sid_str_ptr = wintypes.LPWSTR()
    sd = ctypes.c_void_p()
    try:
        proc = w32.kernel32.GetCurrentProcess()
        ctypes.set_last_error(0)
        if not w32.advapi32.OpenProcessToken(proc, _TOKEN_QUERY, ctypes.byref(tok)):
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="OpenProcessToken failed",
                os_error_code=err,
            )

        needed = wintypes.DWORD(0)
        w32.advapi32.GetTokenInformation(tok, _TOKEN_USER, None, 0, ctypes.byref(needed))
        if needed.value == 0:
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="GetTokenInformation(TokenUser) size query failed",
                os_error_code=err,
            )

        buf = ctypes.create_string_buffer(needed.value)
        ctypes.set_last_error(0)
        if not w32.advapi32.GetTokenInformation(tok, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)):
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="GetTokenInformation(TokenUser) failed",
                os_error_code=err,
            )

        sid_ptr = ctypes.c_void_p.from_buffer(buf)
        ctypes.set_last_error(0)
        if not w32.advapi32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str_ptr)):
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="ConvertSidToStringSidW failed",
                os_error_code=err,
            )

        sid_str = sid_str_ptr.value
        if not sid_str:
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="Empty user SID string",
            )

        # Grant current user only PROCESS_TERMINATE (0x1) | PROCESS_QUERY_LIMITED_INFORMATION (0x1000) |
        # SYNCHRONIZE (0x100000) = 0x00101001 — strips PROCESS_VM_READ, VM_WRITE, VM_OPERATION, DUP_HANDLE, WRITE_DAC.
        sddl = f"D:P(A;;0x00101001;;;{sid_str})(A;;GA;;;SY)"
        ctypes.set_last_error(0)
        if not w32.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, _SDDL_REVISION_1, ctypes.byref(sd), None
        ):
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="ConvertStringSecurityDescriptorToSecurityDescriptorW failed",
                os_error_code=err,
            )

        dacl_present = wintypes.BOOL()
        dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not w32.advapi32.GetSecurityDescriptorDacl(
            sd, ctypes.byref(dacl_present), ctypes.byref(dacl), ctypes.byref(dacl_defaulted)
        ) or not dacl_present.value:
            err = ctypes.get_last_error()
            return ControlStatus(
                name="agent_process_dacl",
                state="failed",
                detail="GetSecurityDescriptorDacl failed",
                os_error_code=err,
            )

        rc = int(
            w32.advapi32.SetSecurityInfo(
                proc,
                _SE_KERNEL_OBJECT,
                _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                dacl,
                None,
            )
        )
        if rc == 0:
            return ControlStatus(
                name="agent_process_dacl",
                state="active",
                detail="Protected Windows DACL strips same-user PROCESS_VM_READ/WRITE/DUP_HANDLE",
            )
        return ControlStatus(
            name="agent_process_dacl",
            state="failed",
            detail="SetSecurityInfo rejected process DACL update",
            os_error_code=rc,
        )
    except Exception:
        return ControlStatus(
            name="agent_process_dacl",
            state="failed",
            detail="Unexpected error applying Windows process DACL",
        )
    finally:
        if sd.value:
            try:
                w32.kernel32.LocalFree(sd)
            except Exception:
                pass
        if sid_str_ptr.value:
            try:
                w32.kernel32.LocalFree(sid_str_ptr)
            except Exception:
                pass
        if tok.value:
            try:
                w32.kernel32.CloseHandle(tok)
            except Exception:
                pass


def _prefix_statuses(statuses: List[ControlStatus], name_prefix: str) -> List[ControlStatus]:
    if not name_prefix:
        return statuses
    return [
        st
        if st.name.startswith(name_prefix)
        else ControlStatus(
            name=f"{name_prefix}{st.name}",
            state=st.state,
            detail=st.detail,
            os_error_code=st.os_error_code,
        )
        for st in statuses
    ]


def harden_process(
    *,
    restrict_dacl: bool = False,
    name_prefix: str = "",
) -> List[ControlStatus]:
    """
    Apply entrypoint-only OS crash-dump, ptrace, mitigation, and optional Windows DACL hardening.
    Never raises; returns structured ControlStatus records.
    """
    plat = sys.platform
    results: List[ControlStatus] = []

    if plat == "win32":
        try:
            w32 = _get_win32()
            prev_mode = w32.kernel32.GetErrorMode()
            target_mode = (
                prev_mode
                | _SEM_FAILCRITICALERRORS
                | _SEM_NOGPFAULTERRORBOX
                | _SEM_NOOPENFILEERRORBOX
            )
            w32.kernel32.SetErrorMode(target_mode)
            results.append(
                ControlStatus(
                    name="windows_error_mode",
                    state="active",
                    detail="Windows GP-fault and critical-error dialogs suppressed",
                )
            )
        except Exception:
            results.append(
                ControlStatus(
                    name="windows_error_mode",
                    state="failed",
                    detail="Failed to apply Windows SetErrorMode",
                )
            )

        try:
            w32 = _get_win32()
            if w32.wer_set_flags is not None:
                flags = (
                    _WER_FAULT_REPORTING_NO_UI
                    | _WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
                    | _WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG
                )
                hr = int(w32.wer_set_flags(flags))
                if hr >= 0:
                    results.append(
                        ControlStatus(
                            name="windows_wer_flags",
                            state="active",
                            detail="WER UI and crash/hang snapshots disabled",
                        )
                    )
                else:
                    results.append(
                        ControlStatus(
                            name="windows_wer_flags",
                            state="degraded",
                            detail="WerSetFlags returned non-success HRESULT",
                            os_error_code=hr & 0xFFFFFFFF,
                        )
                    )
            else:
                results.append(
                    ControlStatus(
                        name="windows_wer_flags",
                        state="unsupported",
                        detail="WerSetFlags unavailable on this Windows build",
                    )
                )
        except Exception:
            results.append(
                ControlStatus(
                    name="windows_wer_flags",
                    state="failed",
                    detail="Failed to invoke WerSetFlags",
                )
            )

        try:
            w32 = _get_win32()
            if w32.set_mitigation_policy is not None:
                policy_flags = wintypes.DWORD(1)  # DisableExtensionPoints = 1
                ctypes.set_last_error(0)
                if w32.set_mitigation_policy(
                    _PROCESS_EXTENSION_POINT_DISABLE_POLICY,
                    ctypes.byref(policy_flags),
                    ctypes.sizeof(policy_flags),
                ):
                    results.append(
                        ControlStatus(
                            name="process_mitigation",
                            state="active",
                            detail="ProcessExtensionPointDisablePolicy blocks AppInit/global-hook DLL injection",
                        )
                    )
                else:
                    err = ctypes.get_last_error()
                    results.append(
                        ControlStatus(
                            name="process_mitigation",
                            state="degraded",
                            detail="SetProcessMitigationPolicy declined extension-point block",
                            os_error_code=err,
                        )
                    )
            else:
                results.append(
                    ControlStatus(
                        name="process_mitigation",
                        state="unsupported",
                        detail="SetProcessMitigationPolicy unavailable on this Windows build",
                    )
                )
        except Exception:
            results.append(
                ControlStatus(
                    name="process_mitigation",
                    state="failed",
                    detail="Failed to apply Windows process mitigation policy",
                )
            )

        if restrict_dacl:
            try:
                results.append(_apply_windows_process_dacl(_get_win32()))
            except Exception:
                results.append(
                    ControlStatus(
                        name="agent_process_dacl",
                        state="failed",
                        detail="Failed to restrict Windows process DACL",
                    )
                )
        return _prefix_statuses(results, name_prefix)

    # POSIX / Linux path
    try:
        import resource  # stdlib on POSIX

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        results.append(
            ControlStatus(
                name="core_dump_limit",
                state="active",
                detail="RLIMIT_CORE set to (0, 0)",
            )
        )
    except Exception:
        results.append(
            ControlStatus(
                name="core_dump_limit",
                state="failed",
                detail="Failed to set RLIMIT_CORE=(0, 0)",
            )
        )

    if plat.startswith("linux"):
        try:
            psx = _get_posix()
            if psx.prctl is not None:
                ctypes.set_errno(0)
                rc = psx.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
                if rc == 0:
                    results.append(
                        ControlStatus(
                            name="prctl_dumpable",
                            state="active",
                            detail="prctl(PR_SET_DUMPABLE, 0) active (blocks core dumps and same-UID ptrace)",
                        )
                    )
                else:
                    err = ctypes.get_errno()
                    results.append(
                        ControlStatus(
                            name="prctl_dumpable",
                            state="failed",
                            detail="prctl(PR_SET_DUMPABLE, 0) returned error",
                            os_error_code=err,
                        )
                    )
            else:
                results.append(
                    ControlStatus(
                        name="prctl_dumpable",
                        state="unsupported",
                        detail="prctl symbol not found in libc",
                    )
                )
        except Exception:
            results.append(
                ControlStatus(
                    name="prctl_dumpable",
                    state="failed",
                    detail="Failed to call prctl(PR_SET_DUMPABLE, 0)",
                )
            )
    else:
        results.append(
            ControlStatus(
                name="prctl_dumpable",
                state="unsupported",
                detail="PR_SET_DUMPABLE is Linux-specific",
            )
        )

    return _prefix_statuses(results, name_prefix)


def enable_windows_ansi() -> bool:
    """Enable Win32 virtual terminal ANSI escape processing on stdout without spawning a shell."""
    if sys.platform != "win32":
        return False
    try:
        w32 = _get_win32()
        handle = w32.kernel32.GetStdHandle(_STD_OUTPUT_HANDLE)
        if not handle or handle == wintypes.HANDLE(-1).value:
            return False
        mode = wintypes.DWORD(0)
        if not w32.kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & _ENABLE_VIRTUAL_TERMINAL_PROCESSING:
            return True
        return bool(w32.kernel32.SetConsoleMode(handle, mode.value | _ENABLE_VIRTUAL_TERMINAL_PROCESSING))
    except Exception:
        return False


# ---------------------------------------------------------------------------
# 4. Clipboard Guard (Arena-Backed HMAC + Zero-str Win32 Readback + Exclusions)
# ---------------------------------------------------------------------------


def _encode_win32_unicode_bytearray(text: str) -> bytearray:
    """Encode text into a wipeable NUL-terminated UTF-16LE bytearray."""
    nul_idx = text.find("\x00")
    src = text if nul_idx == -1 else text[:nul_idx]
    out = bytearray(src.encode("utf-16-le"))
    out.extend(b"\x00\x00")
    return out


class ClipboardGuard:
    """
    Cross-platform clipboard protector:
    - HMAC verification key is stored inside a locked `SecureKeyArena` slab.
    - Windows: single atomic Win32 clipboard write setting CF_UNICODETEXT +
      ExcludeClipboardContentFromMonitorProcessing + CanIncludeInClipboardHistory=0 +
      CanUploadToCloudClipboard=0, plus O(1) sequence-number fast-path and zero-`str`
      raw UTF-16LE HMAC verification on clear.
    - Linux / injected fallback: Tk callback wrapper with keyed HMAC ownership check.
    """

    def __init__(
        self,
        *,
        tk_set_text: Optional[Callable[[str], None]] = None,
        tk_get_text: Optional[Callable[[], str]] = None,
        tk_clear: Optional[Callable[[], None]] = None,
        _platform_override: Optional[str] = None,
    ) -> None:
        self._tk_set_text = tk_set_text
        self._tk_get_text = tk_get_text
        self._tk_clear = tk_clear
        self._platform = _platform_override if _platform_override is not None else sys.platform
        key_buf = bytearray(32)
        try:
            fill_csprng_buffer(key_buf)
            self._hmac_arena = SecureKeyArena([key_buf])
        finally:
            secure_wipe_buffer(key_buf)
        self._hmac_offset, self._hmac_len = self._hmac_arena.slice_ranges[0]
        self._lock = threading.Lock()
        self._expected_hmac: Optional[bytes] = None
        self._expected_seq: Optional[int] = None

    def close(self) -> None:
        with self._lock:
            self._expected_hmac = None
            self._expected_seq = None
        self._hmac_arena.request_wipe()

    def _hash_utf16le_stream(self, chunks: Iterable[memoryview]) -> bytes:
        """
        Compute keyed HMAC-SHA256 over canonical UTF-16LE code units (NUL-terminated,
        CRLF/CR normalized to LF) streamed in chunks without allocating a Python `str`.
        """
        chunk_buf = bytearray(512)
        pos = 0
        pending_cr = False
        done = False
        try:
            with self._hmac_arena.borrow(self._hmac_offset, self._hmac_len) as key_mv:
                key_ba = bytearray(key_mv)
                try:
                    h = hmac.new(key_ba, digestmod="sha256")
                finally:
                    secure_wipe_buffer(key_ba)
                for raw_mv in chunks:
                    if done:
                        break
                    usable = (raw_mv.nbytes // 2) * 2
                    if usable == 0:
                        continue
                    for off in range(0, usable, 2):
                        u = raw_mv[off] | (raw_mv[off + 1] << 8)
                        if u == 0:
                            if pending_cr:
                                chunk_buf[pos] = 0x0A
                                chunk_buf[pos + 1] = 0x00
                                pos += 2
                                pending_cr = False
                            done = True
                            break
                        if pending_cr:
                            if u == 0x000A:  # CRLF -> single LF
                                chunk_buf[pos] = 0x0A
                                chunk_buf[pos + 1] = 0x00
                                pos += 2
                                pending_cr = False
                                if pos >= 512:
                                    h.update(chunk_buf)
                                    pos = 0
                                continue
                            # Lone CR -> LF, then process current unit
                            chunk_buf[pos] = 0x0A
                            chunk_buf[pos + 1] = 0x00
                            pos += 2
                            pending_cr = False
                            if pos >= 512:
                                h.update(chunk_buf)
                                pos = 0
                        if u == 0x000D:  # '\r'
                            pending_cr = True
                            continue
                        chunk_buf[pos] = u & 0xFF
                        chunk_buf[pos + 1] = (u >> 8) & 0xFF
                        pos += 2
                        if pos >= 512:
                            h.update(chunk_buf)
                            pos = 0
                if pending_cr:
                    chunk_buf[pos] = 0x0A
                    chunk_buf[pos + 1] = 0x00
                    pos += 2
                if pos > 0:
                    with memoryview(chunk_buf) as cmv:
                        h.update(cmv[:pos])
                return h.digest()
        finally:
            secure_wipe_buffer(chunk_buf)

    def _canonical_digest_utf16le_bytes(self, raw_mv: memoryview) -> bytes:
        return self._hash_utf16le_stream((raw_mv,))

    def _canonical_digest(self, text: str) -> bytes:
        buf = _encode_win32_unicode_bytearray(text)
        mv = memoryview(buf)
        try:
            return self._canonical_digest_utf16le_bytes(mv)
        finally:
            mv.release()
            secure_wipe_buffer(buf)

    def _resolve_win32_root_hwnd(self, tk_hwnd: Optional[int]) -> int:
        if not tk_hwnd:
            return 0
        w32 = _get_win32()
        root = int(w32.user32.GetAncestor(wintypes.HWND(tk_hwnd), _GA_ROOT) or 0)
        return root if root != 0 else int(tk_hwnd)

    def _open_win32_clipboard_with_retry(self, owner_hwnd: int, attempts: int = 5, delay_s: float = 0.015) -> bool:
        w32 = _get_win32()
        for i in range(attempts):
            ctypes.set_last_error(0)
            if w32.user32.OpenClipboard(wintypes.HWND(owner_hwnd) if owner_hwnd else None):
                return True
            if i + 1 < attempts:
                time.sleep(delay_s)
        return False

    def _alloc_hglobal_bytes(self, payload: Union[bytes, bytearray]) -> int:
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError("Clipboard HGLOBAL payload must be bytes or bytearray.")
        w32 = _get_win32()
        n = len(payload)
        ctypes.set_last_error(0)
        hmem = w32.kernel32.GlobalAlloc(_GHND, n)
        if not hmem:
            err = ctypes.get_last_error()
            raise MemoryError(f"GlobalAlloc({n}) failed (winerr={err}).")
        ptr = w32.kernel32.GlobalLock(hmem)
        if not ptr:
            err = ctypes.get_last_error()
            w32.kernel32.GlobalFree(hmem)
            raise MemoryError(f"GlobalLock failed (winerr={err}).")
        try:
            if isinstance(payload, bytearray):
                if n > 0:
                    src_addr = ctypes.addressof(ctypes.c_char.from_buffer(payload))
                    ctypes.memmove(ptr, src_addr, n)
            else:
                if n > 0:
                    ctypes.memmove(ptr, payload, n)
        finally:
            w32.kernel32.GlobalUnlock(hmem)
        return int(hmem)

    def _set_win32_format_bytes(self, fmt_id: int, payload: Union[bytes, bytearray]) -> bool:
        if fmt_id == 0:
            return False
        w32 = _get_win32()
        hmem = self._alloc_hglobal_bytes(payload)
        ctypes.set_last_error(0)
        res = w32.user32.SetClipboardData(fmt_id, hmem)
        if not res:
            w32.kernel32.GlobalFree(hmem)
            return False
        return True

    def copy_text(self, text: str, root_hwnd: Optional[int] = None) -> ControlStatus:
        if self._platform == "win32":
            w32 = _get_win32()
            owner = self._resolve_win32_root_hwnd(root_hwnd)
            if owner == 0:
                return self._fallback_tk_copy(
                    text,
                    state="degraded",
                    detail="Missing top-level HWND for atomic Win32 clipboard; used Tk fallback",
                )

            utf16_buf = _encode_win32_unicode_bytearray(text)
            dword_zero = (0).to_bytes(4, "little")
            try:
                if not self._open_win32_clipboard_with_retry(owner):
                    err = ctypes.get_last_error()
                    return self._fallback_tk_copy(
                        text,
                        state="degraded",
                        detail="OpenClipboard busy; used Tk fallback without Win32 history exclusion",
                        os_error_code=err,
                    )

                try:
                    if not w32.user32.EmptyClipboard():
                        err = ctypes.get_last_error()
                        return ControlStatus(
                            name="clipboard_protection",
                            state="failed",
                            detail="Win32 EmptyClipboard failed",
                            os_error_code=err,
                        )

                    if not self._set_win32_format_bytes(_CF_UNICODETEXT, utf16_buf):
                        err = ctypes.get_last_error()
                        return ControlStatus(
                            name="clipboard_protection",
                            state="failed",
                            detail="Win32 SetClipboardData(CF_UNICODETEXT) failed",
                            os_error_code=err,
                        )

                    fmt_exclude = int(
                        w32.user32.RegisterClipboardFormatW("ExcludeClipboardContentFromMonitorProcessing")
                    )
                    fmt_history = int(w32.user32.RegisterClipboardFormatW("CanIncludeInClipboardHistory"))
                    fmt_cloud = int(w32.user32.RegisterClipboardFormatW("CanUploadToCloudClipboard"))

                    ok_ex = self._set_win32_format_bytes(fmt_exclude, dword_zero)
                    ok_hi = self._set_win32_format_bytes(fmt_history, dword_zero)
                    ok_cl = self._set_win32_format_bytes(fmt_cloud, dword_zero)
                finally:
                    w32.user32.CloseClipboard()

                seq = int(w32.user32.GetClipboardSequenceNumber())
                mv_u16 = memoryview(utf16_buf)
                try:
                    digest = self._canonical_digest_utf16le_bytes(mv_u16)
                finally:
                    mv_u16.release()
            finally:
                secure_wipe_buffer(utf16_buf)

            with self._lock:
                self._expected_hmac = digest
                self._expected_seq = seq

            if ok_ex and ok_hi and ok_cl:
                return ControlStatus(
                    name="clipboard_protection",
                    state="active",
                    detail="Atomic Win32 clipboard write with history and cloud-sync exclusion",
                )
            return ControlStatus(
                name="clipboard_protection",
                state="degraded",
                detail="Copied text via Win32, but one or more exclusion formats were declined",
            )

        # Non-Windows (Linux / POSIX) path
        return self._fallback_tk_copy(
            text,
            state="unsupported",
            detail="History/cloud exclusion is Windows only; HMAC auto-clear active",
        )

    def _fallback_tk_copy(
        self,
        text: str,
        *,
        state: ControlState,
        detail: str,
        os_error_code: Optional[int] = None,
    ) -> ControlStatus:
        if self._tk_clear is None or self._tk_set_text is None:
            return ControlStatus(
                name="clipboard_protection",
                state="failed",
                detail="Clipboard backend callbacks are not configured",
                os_error_code=os_error_code,
            )
        try:
            self._tk_clear()
            self._tk_set_text(text)
        except Exception:
            return ControlStatus(
                name="clipboard_protection",
                state="failed",
                detail="Tk clipboard write failed",
                os_error_code=os_error_code,
            )
        digest = self._canonical_digest(text)
        with self._lock:
            self._expected_hmac = digest
            self._expected_seq = None
        return ControlStatus(
            name="clipboard_protection",
            state=state,
            detail=detail,
            os_error_code=os_error_code,
        )

    def clear_if_owned(self, root_hwnd: Optional[int] = None) -> bool:
        with self._lock:
            expected_hmac = self._expected_hmac
            expected_seq = self._expected_seq
        if expected_hmac is None:
            return False

        if self._platform == "win32" and expected_seq is not None:
            w32 = _get_win32()
            current_seq = int(w32.user32.GetClipboardSequenceNumber())
            if current_seq != expected_seq:
                # Another application modified the clipboard; skip in O(1) without reading user data.
                with self._lock:
                    if self._expected_seq == expected_seq:
                        self._expected_hmac = None
                        self._expected_seq = None
                return False

            owner = self._resolve_win32_root_hwnd(root_hwnd)
            if not self._open_win32_clipboard_with_retry(owner):
                return False

            cleared = False
            try:
                if w32.user32.IsClipboardFormatAvailable(_CF_UNICODETEXT):
                    hdata = w32.user32.GetClipboardData(_CF_UNICODETEXT)
                    if hdata:
                        byte_size = int(w32.kernel32.GlobalSize(hdata))
                        ptr = w32.kernel32.GlobalLock(hdata)
                        if ptr and byte_size >= 2:
                            # Stream raw UTF-16LE bytes in fixed 4 KiB chunks without Python `str`
                            # or dynamic ctypes array class allocations
                            win_buf = bytearray(min(byte_size, 4096))
                            win_addr = ctypes.addressof(ctypes.c_char.from_buffer(win_buf))

                            def _iter_hglobal_chunks() -> Iterator[memoryview]:
                                offset = 0
                                usable_total = (byte_size // 2) * 2
                                with memoryview(win_buf) as wmv:
                                    while offset < usable_total:
                                        take = min(4096, usable_total - offset)
                                        take = (take // 2) * 2
                                        if take == 0:
                                            break
                                        ctypes.memmove(win_addr, ptr + offset, take)
                                        yield wmv[:take]
                                        offset += take

                            try:
                                cur_digest = self._hash_utf16le_stream(_iter_hglobal_chunks())
                            finally:
                                secure_wipe_buffer(win_buf)
                                w32.kernel32.GlobalUnlock(hdata)
                            if hmac.compare_digest(cur_digest, expected_hmac):
                                w32.user32.EmptyClipboard()
                                cleared = True
            finally:
                w32.user32.CloseClipboard()

            with self._lock:
                if self._expected_hmac == expected_hmac:
                    self._expected_hmac = None
                    self._expected_seq = None
            return cleared

        # Linux / Tk callback path
        if self._tk_get_text is None or self._tk_clear is None:
            with self._lock:
                self._expected_hmac = None
                self._expected_seq = None
            return False

        cleared = False
        try:
            current_text = self._tk_get_text()
            if isinstance(current_text, str) and hmac.compare_digest(
                self._canonical_digest(current_text), expected_hmac
            ):
                self._tk_clear()
                cleared = True
        except Exception:
            cleared = False

        with self._lock:
            if self._expected_hmac == expected_hmac:
                self._expected_hmac = None
                self._expected_seq = None
        return cleared

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 5. Windows Screen-Capture Protection & Session-Lock Polling
# ---------------------------------------------------------------------------


def set_capture_protection(
    tk_hwnd: int,
    enabled: bool,
) -> ControlStatus:
    """
    Apply or remove Windows SetWindowDisplayAffinity on the true top-level HWND
    resolved via GetAncestor(..., GA_ROOT). Gracefully reports unsupported on Linux.
    """
    if sys.platform != "win32":
        return ControlStatus(
            name="screen_capture_block",
            state="unsupported",
            detail="Windows only — unavailable on this OS",
        )

    if not tk_hwnd:
        return ControlStatus(
            name="screen_capture_block",
            state="failed",
            detail="Invalid window handle (HWND=0)",
        )

    try:
        w32 = _get_win32()
        root_hwnd = int(w32.user32.GetAncestor(wintypes.HWND(tk_hwnd), _GA_ROOT) or 0)
        target_hwnd = wintypes.HWND(root_hwnd if root_hwnd != 0 else tk_hwnd)

        if not enabled:
            ctypes.set_last_error(0)
            if w32.user32.SetWindowDisplayAffinity(target_hwnd, WDA_NONE):
                return ControlStatus(
                    name="screen_capture_block",
                    state="disabled",
                    detail="Screen-capture blocking is turned OFF",
                )
            err = ctypes.get_last_error()
            return ControlStatus(
                name="screen_capture_block",
                state="failed",
                detail="Failed to clear window display affinity",
                os_error_code=err,
            )

        ctypes.set_last_error(0)
        if w32.user32.SetWindowDisplayAffinity(target_hwnd, WDA_EXCLUDEFROMCAPTURE):
            return ControlStatus(
                name="screen_capture_block",
                state="active",
                detail="Protected via WDA_EXCLUDEFROMCAPTURE (Win10 2004+ / Win11)",
            )

        first_err = ctypes.get_last_error()
        ctypes.set_last_error(0)
        if w32.user32.SetWindowDisplayAffinity(target_hwnd, WDA_MONITOR):
            return ControlStatus(
                name="screen_capture_block",
                state="fallback",
                detail="Protected via WDA_MONITOR blackout fallback (older Windows 10)",
            )

        second_err = ctypes.get_last_error() or first_err
        return ControlStatus(
            name="screen_capture_block",
            state="failed",
            detail="SetWindowDisplayAffinity rejected by OS",
            os_error_code=second_err,
        )
    except Exception:
        return ControlStatus(
            name="screen_capture_block",
            state="failed",
            detail="Unexpected error calling SetWindowDisplayAffinity",
        )


def is_windows_session_locked() -> Optional[bool]:
    """
    Synchronously query whether the current Windows interactive session is locked.
    Returns True if locked, False if unlocked, or None on non-Windows / query error.
    """
    if sys.platform != "win32":
        return None

    try:
        ver = sys.getwindowsversion()
        # Windows 7 / Server 2008 R2 (6.1) had inverted SessionFlags; require 6.2+ (Win8/10/11)
        if (ver.major, ver.minor) < (6, 2):
            return None

        w32 = _get_win32()
        buf_ptr = ctypes.c_void_p()
        byte_len = wintypes.DWORD(0)
        ok = w32.wtsapi32.WTSQuerySessionInformationW(
            None,
            _WTS_CURRENT_SESSION,
            _WTSSessionInfoEx,
            ctypes.byref(buf_ptr),
            ctypes.byref(byte_len),
        )
        if not ok or not buf_ptr.value:
            return None

        try:
            if byte_len.value < ctypes.sizeof(_WTSINFOEXW):
                return None
            info = _WTSINFOEXW.from_address(buf_ptr.value)
            if info.Level != 1:
                return None
            flags = int(info.Data.SessionFlags)
            if flags == _WTS_SESSIONSTATE_LOCK:
                return True
            if flags == _WTS_SESSIONSTATE_UNLOCK:
                return False
            return None
        finally:
            w32.wtsapi32.WTSFreeMemory(buf_ptr)
    except Exception:
        return None
