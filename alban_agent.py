"""
Alban Layer 2.5 — Split-Process Headless Vault Agent & Ephemeral KDF Subprocess.

Security Architecture (100% Pure Python Stdlib + ctypes):
1. UI / CLI processes NEVER hold master keys, SecureKeyArena slabs, or KDF wrapping keys.
2. When unlocked, a dedicated headless Vault Agent subprocess (`--mode agent`, zero GUI imports)
   holds `MasterKeyring` inside a guard-paged, locked, CryptProtectMemory + PAGE_NOACCESS slab,
   with Windows Process DACL stripping same-user PROCESS_VM_READ/WRITE and Linux PR_SET_DUMPABLE=0.
3. Every KDF derivation (Argon2id 256 MiB / scrypt 256 MiB) runs inside a short-lived Ephemeral KDF
   subprocess (`--mode kdf`) that writes the 32-byte derived key over an anonymous pipe straight into
   a locked `SecureScratchBuffer`, wipes its buffers, and calls `os._exit(0)` immediately (< 1s lifetime).
4. On Lock (`Ctrl+L` / Idle / Win+L / Sleep / Exit), the Vault Agent wipes its `SecureKeyArena`,
   trims its heap, and terminates completely (`os._exit(0)`), destroying ALL unavoidable CPython
   immutable temporaries (`bytes`, `hmac`/`shake_256` digests, etc.) at the OS process boundary.
"""

import argparse
from dataclasses import dataclass, field
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import threading
import time
from typing import BinaryIO, Dict, List, Optional, Sequence, Tuple, Union

from alban_core import (
    AlbanCore,
    AlbanDecryptionError,
    DecryptMetadata,
    ProgressCallback,
    _read_into_exact,
    logger as _core_logger,
)
from alban_security import (
    ControlState,
    ControlStatus,
    HardeningReport,
    SecureScratchBuffer,
    clear_exception_traceback,
    harden_process,
    secure_wipe_buffer,
    trim_process_heap,
)
from alban_vault import (
    APP_DIR,
    AlbanKeyError,
    AlbanPayloadFormatError,
    AlbanVault,
    AlbanVaultError,
    DecryptedPayload,
    FileFormat,
    MasterKeyring,
    PasswordInput,
    TextFormat,
    password_to_wipeable_bytes,
)

# ---------------------------------------------------------------------------
# Framed Binary IPC Wire Constants (Zero JSON for Secrets)
# ---------------------------------------------------------------------------

_FRAME_HDR = struct.Struct(">IBI")  # body_len (uint32), msg_type (uint8), req_id (uint32)
_MAX_FRAME_BYTES = 256 * 1024 * 1024  # 256 MiB safety bound

_MSG_OP = 0x01
_MSG_CANCEL = 0x02
_MSG_LOCK = 0x03

_MSG_OK = 0x81
_MSG_ERR = 0x82
_MSG_PROGRESS = 0x83

_OP_UNLOCK = 1
_OP_GENERATE = 2
_OP_REWRAP = 3
_OP_ROTATE = 4
_OP_RETIRE = 5
_OP_ENCRYPT_TEXT = 6
_OP_ENCRYPT_BINARY = 7
_OP_DECRYPT_PAYLOAD = 8
_OP_ENCRYPT_FILE = 9
_OP_VERIFY_FILE_HEADER = 10
_OP_DECRYPT_FILE = 11

_ERR_VAULT = 1
_ERR_KEY = 2
_ERR_DECRYPT = 3
_ERR_FORMAT = 4
_ERR_CANCELLED = 5
_ERR_OS = 6
_ERR_VALUE = 7
_ERR_GENERIC = 99

_PROGRESS_STRUCT = struct.Struct(">Qq")
_META_STRUCT = struct.Struct(">BQQI")
_U32 = struct.Struct(">I")
_U16 = struct.Struct(">H")

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
_AGENT_SCRIPT = str(Path(__file__).resolve())


@dataclass(frozen=True)
class AgentEpochInfo:
    """Non-secret epoch metadata returned by the Vault Agent to UI/CLI."""

    epoch_id: int
    created_ts: int
    created_at: str


@dataclass(frozen=True)
class AgentKeyringInfo:
    """Non-secret keyring summary held by UI/CLI (contains ZERO key material)."""

    active_epoch: int
    epochs: Tuple[AgentEpochInfo, ...]
    kdf_profile: str
    uses_keyfile: bool
    agent_pid: int
    hardening_statuses: Tuple[ControlStatus, ...] = field(default_factory=tuple)

    def epoch_ids(self) -> List[int]:
        return sorted((ep.epoch_id for ep in self.epochs), reverse=True)

    def epoch_map(self) -> Dict[int, AgentEpochInfo]:
        return {ep.epoch_id: ep for ep in self.epochs}


# ---------------------------------------------------------------------------
# Binary Framing & Field Packing Helpers (Wipeable Buffers)
# ---------------------------------------------------------------------------


def _set_stdio_binary() -> None:
    if sys.platform == "win32":
        try:
            import msvcrt

            msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
            msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
        except Exception:
            pass


def _read_exact_into_scratch(stream: BinaryIO, count: int) -> Optional[SecureScratchBuffer]:
    if count == 0:
        return None
    sb = SecureScratchBuffer(count)
    try:
        if not _read_into_exact(stream, sb.view, count):
            sb.wipe()
            return None
        return sb
    except BaseException:
        sb.wipe()
        raise


def _read_exact_bytearray(stream: BinaryIO, count: int) -> Optional[bytearray]:
    buf = bytearray(count)
    if count == 0:
        return buf
    mv = memoryview(buf)
    try:
        if not _read_into_exact(stream, mv, count):
            secure_wipe_buffer(buf)
            return None
        return buf
    except BaseException:
        secure_wipe_buffer(buf)
        raise
    finally:
        mv.release()


def _write_all(stream: BinaryIO, data: Union[bytes, bytearray, memoryview]) -> None:
    mv = memoryview(data).cast("B")
    try:
        total = mv.nbytes
        pos = 0
        while pos < total:
            sub = mv[pos:]
            try:
                written = stream.write(sub)
            finally:
                sub.release()
            if written is None:
                # BufferedWriter writes everything
                break
            if written <= 0:
                raise BrokenPipeError("IPC pipe write returned 0 bytes.")
            pos += written
        stream.flush()
    finally:
        mv.release()


def _pack_fields_into(buf: bytearray, fields: Sequence[Union[bytes, bytearray, memoryview]]) -> None:
    for item in fields:
        buf.extend(_U32.pack(len(item)))
        buf.extend(item)


def _unpack_fields_views(mv: memoryview, expected_count: int) -> List[memoryview]:
    views: List[memoryview] = []
    pos = 0
    total = mv.nbytes
    try:
        for _ in range(expected_count):
            if pos + 4 > total:
                raise ValueError("Truncated IPC field length.")
            (flen,) = _U32.unpack_from(mv, pos)
            pos += 4
            if pos + flen > total:
                raise ValueError("Truncated IPC field payload.")
            views.append(mv[pos : pos + flen])
            pos += flen
        if pos != total:
            raise ValueError("Unexpected trailing bytes in IPC frame.")
        return views
    except BaseException:
        for v in views:
            try:
                v.release()
            except Exception:
                pass
        raise


def _send_frame(
    stream: BinaryIO,
    msg_type: int,
    req_id: int,
    body: Union[bytes, bytearray, memoryview] = b"",
    lock: Optional[threading.Lock] = None,
) -> None:
    hdr = _FRAME_HDR.pack(len(body), msg_type, req_id)
    if lock is not None:
        with lock:
            _write_all(stream, hdr)
            if len(body) > 0:
                _write_all(stream, body)
    else:
        _write_all(stream, hdr)
        if len(body) > 0:
            _write_all(stream, body)


def _read_frame_into_scratch(
    stream: BinaryIO,
) -> Optional[Tuple[int, int, Optional[SecureScratchBuffer]]]:
    hdr_buf = _read_exact_bytearray(stream, _FRAME_HDR.size)
    if hdr_buf is None:
        return None
    body_len, msg_type, req_id = _FRAME_HDR.unpack_from(hdr_buf, 0)
    secure_wipe_buffer(hdr_buf)
    if body_len > _MAX_FRAME_BYTES:
        raise ValueError(f"IPC frame exceeds safety limit ({body_len} bytes).")
    if body_len == 0:
        return msg_type, req_id, None
    sb = _read_exact_into_scratch(stream, body_len)
    if sb is None:
        return None
    return msg_type, req_id, sb


def _read_frame_into_bytearray(stream: BinaryIO) -> Optional[Tuple[int, int, bytearray]]:
    hdr_buf = _read_exact_bytearray(stream, _FRAME_HDR.size)
    if hdr_buf is None:
        return None
    body_len, msg_type, req_id = _FRAME_HDR.unpack_from(hdr_buf, 0)
    secure_wipe_buffer(hdr_buf)
    if body_len > _MAX_FRAME_BYTES:
        raise ValueError(f"IPC frame exceeds safety limit ({body_len} bytes).")
    body = _read_exact_bytearray(stream, body_len)
    if body is None:
        return None
    return msg_type, req_id, body


def _encode_keyring_info(
    kr: MasterKeyring,
    pid: int,
    statuses: Sequence[ControlStatus],
) -> bytearray:
    out = bytearray()
    kdf_b = kr.kdf_profile.encode("ascii")
    out.extend(struct.pack(">IBHI", kr.active_epoch, 1 if kr.uses_keyfile else 0, len(kr.epochs), pid))
    out.extend(_U16.pack(len(kdf_b)))
    out.extend(kdf_b)
    for eid in sorted(kr.epochs.keys()):
        ep = kr.epochs[eid]
        ca_b = ep.created_at.encode("ascii")
        out.extend(struct.pack(">IQH", ep.epoch_id, ep.created_ts, len(ca_b)))
        out.extend(ca_b)
    out.extend(_U16.pack(len(statuses)))
    for st in statuses:
        nb = st.name.encode("utf-8")
        sb = st.state.encode("ascii")
        db = st.detail.encode("utf-8")
        has_err = 1 if st.os_error_code is not None else 0
        err_val = int(st.os_error_code) if st.os_error_code is not None else 0
        out.extend(struct.pack(">HHHBq", len(nb), len(sb), len(db), has_err, err_val))
        out.extend(nb)
        out.extend(sb)
        out.extend(db)
    return out


def _decode_keyring_info(data: Union[bytes, bytearray, memoryview]) -> AgentKeyringInfo:
    mv = memoryview(data).cast("B")
    try:
        pos = 0
        active_epoch, uses_kf_b, ep_count, pid = struct.unpack_from(">IBHI", mv, pos)
        pos += 11
        (kdf_len,) = _U16.unpack_from(mv, pos)
        pos += 2
        kdf_profile = bytes(mv[pos : pos + kdf_len]).decode("ascii")
        pos += kdf_len

        epochs: List[AgentEpochInfo] = []
        for _ in range(ep_count):
            eid, created_ts, ca_len = struct.unpack_from(">IQH", mv, pos)
            pos += 14
            created_at = bytes(mv[pos : pos + ca_len]).decode("ascii")
            pos += ca_len
            epochs.append(AgentEpochInfo(epoch_id=eid, created_ts=created_ts, created_at=created_at))

        (st_count,) = _U16.unpack_from(mv, pos)
        pos += 2
        statuses: List[ControlStatus] = []
        for _ in range(st_count):
            nlen, slen, dlen, has_err, err_val = struct.unpack_from(">HHHBq", mv, pos)
            pos += 15
            name = bytes(mv[pos : pos + nlen]).decode("utf-8")
            pos += nlen
            state: ControlState = bytes(mv[pos : pos + slen]).decode("ascii")  # type: ignore[assignment]
            pos += slen
            detail = bytes(mv[pos : pos + dlen]).decode("utf-8")
            pos += dlen
            statuses.append(
                ControlStatus(
                    name=name,
                    state=state,
                    detail=detail,
                    os_error_code=err_val if has_err else None,
                )
            )

        return AgentKeyringInfo(
            active_epoch=active_epoch,
            epochs=tuple(epochs),
            kdf_profile=kdf_profile,
            uses_keyfile=bool(uses_kf_b),
            agent_pid=pid,
            hardening_statuses=tuple(statuses),
        )
    finally:
        mv.release()


def _classify_exception(exc: BaseException) -> Tuple[int, str]:
    if isinstance(exc, InterruptedError):
        return _ERR_CANCELLED, str(exc) or "Operation cancelled."
    if isinstance(exc, AlbanKeyError):
        return _ERR_KEY, str(exc)
    if isinstance(exc, AlbanDecryptionError):
        return _ERR_DECRYPT, str(exc)
    if isinstance(exc, AlbanPayloadFormatError):
        return _ERR_FORMAT, str(exc)
    if isinstance(exc, AlbanVaultError):
        return _ERR_VAULT, str(exc)
    if isinstance(exc, OSError):
        return _ERR_OS, str(exc)
    if isinstance(exc, ValueError):
        return _ERR_VALUE, str(exc)
    return _ERR_GENERIC, str(exc)


def _raise_remote_error(err_code: int, message: str) -> None:
    if err_code == _ERR_CANCELLED:
        raise InterruptedError(message)
    if err_code == _ERR_KEY:
        raise AlbanKeyError(message)
    if err_code == _ERR_DECRYPT:
        raise AlbanDecryptionError(message)
    if err_code == _ERR_FORMAT:
        raise AlbanPayloadFormatError(message)
    if err_code == _ERR_VAULT:
        raise AlbanVaultError(message)
    if err_code == _ERR_OS:
        raise OSError(message)
    if err_code == _ERR_VALUE:
        raise ValueError(message)
    raise RuntimeError(message)


def _clean_subproc_env() -> Dict[str, str]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# ---------------------------------------------------------------------------
# Ephemeral KDF Subprocess (Parent Caller + Child Worker)
# ---------------------------------------------------------------------------


def run_ephemeral_kdf(
    password_bytes: Union[bytes, bytearray, memoryview],
    salt: bytes,
    kdf_profile: str,
    keyfile_hash: Optional[Union[bytes, memoryview]],
) -> SecureScratchBuffer:
    """
    Execute Argon2id (256 MiB) / scrypt (256 MiB) inside a dedicated short-lived child Python
    process. The child reads credentials over an anonymous pipe into locked RAM, derives the
    32-byte wrapping key, writes it straight back into a locked `SecureScratchBuffer`, wipes
    its buffers, and immediately calls `os._exit(0)` so the 256 MiB KDF heap vanishes on exit.
    """
    proc = subprocess.Popen(
        [sys.executable, "-u", _AGENT_SCRIPT, "--mode", "kdf"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=str(APP_DIR),
        env=_clean_subproc_env(),
        close_fds=True,
        creationflags=_CREATE_NO_WINDOW,
    )
    assert proc.stdin is not None and proc.stdout is not None

    req_buf = bytearray()
    try:
        profile_b = kdf_profile.encode("ascii")
        kf_part: Union[bytes, memoryview] = keyfile_hash if keyfile_hash is not None else b""
        _pack_fields_into(req_buf, (profile_b, salt, password_bytes, kf_part))
        _send_frame(proc.stdin, _MSG_OP, 1, req_buf)
    finally:
        secure_wipe_buffer(req_buf)
        try:
            proc.stdin.close()
        except Exception:
            pass

    try:
        res = _read_frame_into_scratch(proc.stdout)
        if res is None:
            raise AlbanKeyError("Ephemeral KDF worker terminated unexpectedly.")
        msg_type, _, sb = res
        try:
            if msg_type == _MSG_ERR:
                if sb is not None:
                    err_code = sb.view[0]
                    (mlen,) = _U16.unpack_from(sb.view, 1)
                    emsg = bytes(sb.view[3 : 3 + mlen]).decode("utf-8", errors="replace")
                    _raise_remote_error(err_code, emsg)
                raise AlbanKeyError("Ephemeral KDF worker failed.")
            if msg_type != _MSG_OK or sb is None or sb.size == 0:
                raise AlbanKeyError("Invalid response from ephemeral KDF worker.")
            # Transfer ownership of locked `sb` directly to caller (zero extra copy!)
            out_sb = sb
            sb = None
            return out_sb
        finally:
            if sb is not None:
                sb.wipe()
    finally:
        try:
            proc.stdout.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=5.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def _run_kdf_worker_main() -> None:
    _set_stdio_binary()
    harden_process(restrict_dacl=True)
    stdin_b = sys.stdin.buffer
    stdout_b = sys.stdout.buffer

    frame = None
    try:
        frame = _read_frame_into_scratch(stdin_b)
        if frame is None:
            os._exit(1)
        msg_type, req_id, req_sb = frame
        if msg_type != _MSG_OP or req_sb is None:
            os._exit(1)
        try:
            views = _unpack_fields_views(req_sb.view, 4)
            try:
                profile = bytes(views[0]).decode("ascii")
                salt = bytes(views[1])
                pw_mv = views[2]
                kf_mv = views[3] if views[3].nbytes > 0 else None
                with AlbanVault.derive_wrapping_key_into_scratch(
                    pw_mv,
                    salt,
                    kdf_profile=profile,
                    keyfile_hash=kf_mv,
                ) as dk_sb:
                    _send_frame(stdout_b, _MSG_OK, req_id, dk_sb.view)
            finally:
                for v in views:
                    try:
                        v.release()
                    except Exception:
                        pass
        finally:
            req_sb.wipe()
    except BaseException as exc:
        code, msg = _classify_exception(exc)
        clear_exception_traceback(exc)
        try:
            mb = msg.encode("utf-8", errors="replace")[:4096]
            err_body = struct.pack(">BH", code, len(mb)) + mb
            _send_frame(stdout_b, _MSG_ERR, 1, err_body)
        except Exception:
            pass
    finally:
        try:
            stdout_b.flush()
        except Exception:
            pass
        os._exit(0)


# ---------------------------------------------------------------------------
# Headless Hardened Vault Agent Server (`--mode agent`)
# ---------------------------------------------------------------------------


class _VaultAgentServer:
    def __init__(self, startup_statuses: List[ControlStatus]) -> None:
        self._startup_statuses = list(startup_statuses)
        self._keyring: Optional[MasterKeyring] = None
        self._stdout_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._cancel_events: Dict[int, threading.Event] = {}
        self._op_queue: "queue.Queue[Optional[Tuple[int, SecureScratchBuffer]]]" = queue.Queue()
        self._shutdown = threading.Event()
        self._stdin = sys.stdin.buffer
        self._stdout = sys.stdout.buffer

    def _current_statuses(self) -> List[ControlStatus]:
        statuses = list(self._startup_statuses)
        statuses.append(
            ControlStatus(
                name="vault_agent_isolation",
                state="active",
                detail=f"Split-process headless Vault Agent active (PID {os.getpid()}; terminates on Lock)",
            )
        )
        statuses.append(
            ControlStatus(
                name="ephemeral_kdf_worker",
                state="active",
                detail="Short-lived KDF subprocess isolates 256 MiB Argon2id/scrypt & exits immediately",
            )
        )
        if self._keyring is not None and not self._keyring.is_wiped:
            statuses.extend(self._keyring.hardening_statuses())
        return statuses

    def _replace_keyring(self, new_kr: Optional[MasterKeyring]) -> None:
        old = self._keyring
        self._keyring = new_kr
        if old is not None and old is not new_kr:
            old.wipe()

    def _send_ok(self, req_id: int, body: Union[bytes, bytearray, memoryview] = b"") -> None:
        _send_frame(self._stdout, _MSG_OK, req_id, body, lock=self._stdout_lock)

    def _send_err(self, req_id: int, exc: BaseException) -> None:
        code, msg = _classify_exception(exc)
        mb = msg.encode("utf-8", errors="replace")[:8192]
        body = struct.pack(">BH", code, len(mb)) + mb
        _send_frame(self._stdout, _MSG_ERR, req_id, body, lock=self._stdout_lock)

    def _send_progress(self, req_id: int, current: int, total: Optional[int]) -> None:
        tot_i64 = -1 if total is None else int(total)
        body = _PROGRESS_STRUCT.pack(int(current), tot_i64)
        _send_frame(self._stdout, _MSG_PROGRESS, req_id, body, lock=self._stdout_lock)

    def _make_progress_cb(self, req_id: int, cancel_ev: threading.Event) -> ProgressCallback:
        last_sent = [0.0]

        def _cb(current: int, total: Optional[int]) -> None:
            if cancel_ev.is_set() or self._shutdown.is_set():
                raise InterruptedError("Operation cancelled.")
            now = time.monotonic()
            # Throttle IPC progress frames to ~20 Hz (plus always emit completion)
            if (total is not None and current >= total) or (now - last_sent[0] >= 0.05):
                last_sent[0] = now
                self._send_progress(req_id, current, total)

        return _cb

    def _handle_op(self, req_id: int, req_sb: SecureScratchBuffer, cancel_ev: threading.Event) -> None:
        try:
            if req_sb.size < 1:
                raise ValueError("Empty OP frame.")
            op = req_sb.view[0]
            payload_mv = req_sb.view[1:]
            try:
                if op == _OP_UNLOCK:
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        pw_mv = views[0]
                        key_path = Path(bytes(views[1]).decode("utf-8"))
                        kf_str = bytes(views[2]).decode("utf-8")
                        kf_path = Path(kf_str) if kf_str else None
                        kr = AlbanVault.unlock_keyring(
                            pw_mv, key_path, keyfile_path=kf_path, kdf_fn=run_ephemeral_kdf
                        )
                        self._replace_keyring(kr)
                        info_ba = _encode_keyring_info(kr, os.getpid(), self._current_statuses())
                        self._send_ok(req_id, info_ba)
                    finally:
                        for v in views:
                            v.release()
                    trim_process_heap()
                    return

                if op == _OP_GENERATE:
                    views = _unpack_fields_views(payload_mv, 4)
                    try:
                        pw_mv = views[0]
                        cf_mv = views[1] if views[1].nbytes > 0 else None
                        key_path = Path(bytes(views[2]).decode("utf-8"))
                        kf_str = bytes(views[3]).decode("utf-8")
                        kf_path = Path(kf_str) if kf_str else None
                        kr = AlbanVault.generate_keyring(
                            pw_mv,
                            key_path,
                            confirm=cf_mv,
                            keyfile_path=kf_path,
                            kdf_fn=run_ephemeral_kdf,
                        )
                        self._replace_keyring(kr)
                        info_ba = _encode_keyring_info(kr, os.getpid(), self._current_statuses())
                        self._send_ok(req_id, info_ba)
                    finally:
                        for v in views:
                            v.release()
                    trim_process_heap()
                    return

                if op == _OP_REWRAP:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 7)
                    try:
                        cur_pw_mv = views[0]
                        pw_mv = views[1]
                        cf_mv = views[2] if views[2].nbytes > 0 else None
                        key_path = Path(bytes(views[3]).decode("utf-8"))
                        kf_str = bytes(views[4]).decode("utf-8")
                        kf_path = Path(kf_str) if kf_str else None
                        cur_key_str = bytes(views[5]).decode("utf-8")
                        cur_key_path = Path(cur_key_str) if cur_key_str else None
                        cur_kf_str = bytes(views[6]).decode("utf-8")
                        cur_kf_path = Path(cur_kf_str) if cur_kf_str else None
                        updated = AlbanVault.rewrap_keyring(
                            self._keyring,
                            cur_pw_mv,
                            pw_mv,
                            key_path,
                            confirm=cf_mv,
                            keyfile_path=kf_path,
                            current_keyfile_path=cur_kf_path,
                            current_file_path=cur_key_path,
                            kdf_fn=run_ephemeral_kdf,
                        )
                        self._replace_keyring(updated)
                        info_ba = _encode_keyring_info(updated, os.getpid(), self._current_statuses())
                        self._send_ok(req_id, info_ba)
                    finally:
                        for v in views:
                            v.release()
                    trim_process_heap()
                    return

                if op == _OP_ROTATE:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        pw_mv = views[0]
                        key_path = Path(bytes(views[1]).decode("utf-8"))
                        kf_str = bytes(views[2]).decode("utf-8")
                        kf_path = Path(kf_str) if kf_str else None
                        rotated = AlbanVault.rotate_keyring(
                            self._keyring,
                            pw_mv,
                            key_path,
                            keyfile_path=kf_path,
                            kdf_fn=run_ephemeral_kdf,
                        )
                        self._replace_keyring(rotated)
                        info_ba = _encode_keyring_info(rotated, os.getpid(), self._current_statuses())
                        self._send_ok(req_id, info_ba)
                    finally:
                        for v in views:
                            v.release()
                    trim_process_heap()
                    return

                if op == _OP_RETIRE:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 4)
                    try:
                        (epoch_id,) = _U32.unpack_from(views[0], 0)
                        pw_mv = views[1]
                        key_path = Path(bytes(views[2]).decode("utf-8"))
                        kf_str = bytes(views[3]).decode("utf-8")
                        kf_path = Path(kf_str) if kf_str else None
                        updated = AlbanVault.retire_epoch(
                            self._keyring,
                            epoch_id,
                            pw_mv,
                            key_path,
                            keyfile_path=kf_path,
                            kdf_fn=run_ephemeral_kdf,
                        )
                        self._replace_keyring(updated)
                        info_ba = _encode_keyring_info(updated, os.getpid(), self._current_statuses())
                        self._send_ok(req_id, info_ba)
                    finally:
                        for v in views:
                            v.release()
                    trim_process_heap()
                    return

                if op == _OP_ENCRYPT_TEXT:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        plain_mv = views[0]
                        aad = bytes(views[1])
                        fmt: TextFormat = (
                            "armor" if bytes(views[2]).decode("ascii") == "armor" else "base64"
                        )
                        ct = AlbanVault.encrypt_text(
                            plain_mv,
                            self._keyring,
                            aad=aad,
                            text_format=fmt,
                            progress_cb=self._make_progress_cb(req_id, cancel_ev),
                        )
                        self._send_ok(req_id, ct.encode("utf-8"))
                    finally:
                        for v in views:
                            v.release()
                    return

                if op == _OP_ENCRYPT_BINARY:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        raw_mv = views[0]
                        aad = bytes(views[1])
                        flags = views[2][0] if views[2].nbytes > 0 else AlbanCore.FLAG_BINARY
                        wire = AlbanVault.encrypt_binary(
                            raw_mv,
                            self._keyring,
                            aad=aad,
                            flags=flags,
                            progress_cb=self._make_progress_cb(req_id, cancel_ev),
                        )
                        self._send_ok(req_id, wire)
                    finally:
                        for v in views:
                            v.release()
                    return

                if op == _OP_DECRYPT_PAYLOAD:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        raw_mv = views[0]
                        aad = bytes(views[1])
                        is_text_in = bool(views[2][0]) if views[2].nbytes > 0 else False
                        inp: Union[str, memoryview] = (
                            bytes(raw_mv).decode("utf-8") if is_text_in else raw_mv
                        )
                        payload = AlbanVault.decrypt_payload(
                            inp,
                            self._keyring,
                            aad=aad,
                            progress_cb=self._make_progress_cb(req_id, cancel_ev),
                        )
                        resp_buf = bytearray(6 + len(payload.data))
                        try:
                            resp_buf[0] = 0 if payload.kind == "text" else 1
                            resp_buf[1] = 1 if payload.is_utf8 else 0
                            _U32.pack_into(resp_buf, 2, payload.epoch_id or 0)
                            resp_buf[6:] = payload.data
                            self._send_ok(req_id, resp_buf)
                        finally:
                            secure_wipe_buffer(resp_buf)
                            payload.wipe()
                    finally:
                        for v in views:
                            v.release()
                    return

                if op == _OP_ENCRYPT_FILE:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 5)
                    try:
                        src_path = Path(bytes(views[0]).decode("utf-8"))
                        dst_path = Path(bytes(views[1]).decode("utf-8"))
                        aad = bytes(views[2])
                        out_fmt_s = bytes(views[3]).decode("ascii")
                        out_fmt: FileFormat = (
                            "armor"
                            if out_fmt_s == "armor"
                            else ("base64" if out_fmt_s == "base64" else "binary")
                        )
                        flags = views[4][0] if views[4].nbytes > 0 else AlbanCore.FLAG_BINARY
                        AlbanVault.encrypt_file(
                            src_path,
                            dst_path,
                            self._keyring,
                            aad=aad,
                            flags=flags,
                            output_format=out_fmt,
                            progress_cb=self._make_progress_cb(req_id, cancel_ev),
                        )
                        self._send_ok(req_id, b"")
                    finally:
                        for v in views:
                            v.release()
                    return

                if op == _OP_VERIFY_FILE_HEADER:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 2)
                    try:
                        src_path = Path(bytes(views[0]).decode("utf-8"))
                        aad = bytes(views[1])
                        meta = AlbanVault.verify_file_header(src_path, self._keyring, aad=aad)
                        body = _META_STRUCT.pack(
                            meta.flags,
                            meta.plain_len,
                            meta.padded_len,
                            meta.epoch_id or 0,
                        )
                        self._send_ok(req_id, body)
                    finally:
                        for v in views:
                            v.release()
                    return

                if op == _OP_DECRYPT_FILE:
                    if self._keyring is None or self._keyring.is_wiped:
                        raise AlbanKeyError("Master Keyring is locked.")
                    views = _unpack_fields_views(payload_mv, 3)
                    try:
                        src_path = Path(bytes(views[0]).decode("utf-8"))
                        dst_path = Path(bytes(views[1]).decode("utf-8"))
                        aad = bytes(views[2])
                        meta = AlbanVault.decrypt_file(
                            src_path,
                            dst_path,
                            self._keyring,
                            aad=aad,
                            progress_cb=self._make_progress_cb(req_id, cancel_ev),
                        )
                        body = _META_STRUCT.pack(
                            meta.flags,
                            meta.plain_len,
                            meta.padded_len,
                            meta.epoch_id or 0,
                        )
                        self._send_ok(req_id, body)
                    finally:
                        for v in views:
                            v.release()
                    return

                raise ValueError(f"Unknown agent operation code: {op}")
            finally:
                payload_mv.release()
        except BaseException as exc:
            clear_exception_traceback(exc)
            try:
                self._send_err(req_id, exc)
            except Exception:
                pass
        finally:
            req_sb.wipe()
            with self._state_lock:
                self._cancel_events.pop(req_id, None)

    def _worker_loop(self) -> None:
        while not self._shutdown.is_set():
            item = self._op_queue.get()
            if item is None:
                break
            req_id, req_sb = item
            with self._state_lock:
                ev = self._cancel_events.get(req_id)
                if ev is None:
                    ev = threading.Event()
                    self._cancel_events[req_id] = ev
            self._handle_op(req_id, req_sb, ev)

    def _cancel_all(self) -> None:
        with self._state_lock:
            for ev in self._cancel_events.values():
                ev.set()

    def serve_forever(self) -> None:
        worker = threading.Thread(target=self._worker_loop, daemon=True)
        worker.start()

        lock_req_id: Optional[int] = None
        try:
            while True:
                frame = _read_frame_into_scratch(self._stdin)
                if frame is None:
                    break
                msg_type, req_id, req_sb = frame

                if msg_type == _MSG_LOCK:
                    if req_sb is not None:
                        req_sb.wipe()
                    lock_req_id = req_id
                    break

                if msg_type == _MSG_CANCEL:
                    target_id = 0
                    if req_sb is not None:
                        try:
                            if req_sb.size >= 4:
                                (target_id,) = _U32.unpack_from(req_sb.view, 0)
                        finally:
                            req_sb.wipe()
                    with self._state_lock:
                        if target_id == 0:
                            for ev in self._cancel_events.values():
                                ev.set()
                        else:
                            ev = self._cancel_events.get(target_id)
                            if ev is not None:
                                ev.set()
                    continue

                if msg_type == _MSG_OP and req_sb is not None:
                    with self._state_lock:
                        self._cancel_events[req_id] = threading.Event()
                    self._op_queue.put((req_id, req_sb))
                elif req_sb is not None:
                    req_sb.wipe()
        except BaseException as exc:
            clear_exception_traceback(exc)
        finally:
            self._shutdown.set()
            self._cancel_all()
            # Drain any unstarted queued scratch buffers before enqueuing the termination sentinel
            while True:
                try:
                    queued = self._op_queue.get_nowait()
                    if queued is not None:
                        queued[1].wipe()
                except queue.Empty:
                    break
            self._op_queue.put(None)
            worker.join(timeout=1.2)
            self._replace_keyring(None)
            if lock_req_id is not None:
                try:
                    self._send_ok(lock_req_id, b"")
                except Exception:
                    pass
            try:
                self._stdout.flush()
            except Exception:
                pass
            os._exit(0)


# ---------------------------------------------------------------------------
# Client Proxy Used by GUI (`alban_app.py`) and CLI (`alban_cli.py`)
# ---------------------------------------------------------------------------


class VaultAgentClient:
    """
    Thread-safe client managing the headless Vault Agent subprocess lifecycle.
    - While locked: NO agent subprocess exists (0 keys anywhere in RAM).
    - While unlocked: communicates over private anonymous binary pipes; UI/CLI hold ZERO keys.
    - On lock / close: terminates Vault Agent completely, wiping all CPython crypto heap state.
    """

    def __init__(self) -> None:
        self._lifecycle_lock = threading.RLock()
        self._write_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._proc: Optional[subprocess.Popen] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._pending: Dict[int, "queue.Queue[Tuple[int, bytearray]]"] = {}
        self._next_req_id = 1
        self._info: Optional[AgentKeyringInfo] = None

    @property
    def is_unlocked(self) -> bool:
        with self._lifecycle_lock:
            return (
                self._info is not None
                and self._proc is not None
                and self._proc.poll() is None
            )

    @property
    def info(self) -> Optional[AgentKeyringInfo]:
        with self._lifecycle_lock:
            if not self.is_unlocked:
                return None
            return self._info

    @property
    def agent_pid(self) -> Optional[int]:
        with self._lifecycle_lock:
            if self._proc is not None and self._proc.poll() is None:
                return self._proc.pid
            return None

    def hardening_statuses(self) -> List[ControlStatus]:
        with self._lifecycle_lock:
            if self._info is not None and self._proc is not None and self._proc.poll() is None:
                return list(self._info.hardening_statuses)
        return [
            ControlStatus(
                name="vault_agent_isolation",
                state="active",
                detail="Split-process Vault Agent stopped while locked (zero key process in RAM)",
            ),
            ControlStatus(
                name="ephemeral_kdf_worker",
                state="active",
                detail="Short-lived KDF subprocess ready (isolates 256 MiB Argon2id/scrypt)",
            ),
        ]

    def sync_posture(self, report: HardeningReport) -> None:
        """Synchronize non-secret Vault Agent and key-slab posture in O(1) without IPC blocking."""
        with self._lifecycle_lock:
            info = self._info
            proc = self._proc
            alive = info is not None and proc is not None and proc.poll() is None

        if not alive:
            for key in [k for k in list(report.controls.keys()) if k.startswith(("agent_", "key_"))]:
                report.controls.pop(key, None)
            report.record_many(self.hardening_statuses())
            return

        assert info is not None
        report.record_many(info.hardening_statuses)
        report.record(
            ControlStatus(
                name="agent_process_alive",
                state="active",
                detail=f"Vault Agent PID {info.agent_pid} running",
            )
        )

    def _spawn_agent_locked(self) -> None:
        self._teardown_agent_locked()
        proc = subprocess.Popen(
            [sys.executable, "-u", _AGENT_SCRIPT, "--mode", "agent"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=str(APP_DIR),
            env=_clean_subproc_env(),
            close_fds=True,
            creationflags=_CREATE_NO_WINDOW,
        )
        self._proc = proc
        t = threading.Thread(target=self._reader_loop, args=(proc,), daemon=True)
        self._reader_thread = t
        t.start()

    def _reader_loop(self, proc: subprocess.Popen) -> None:
        stdout = proc.stdout
        assert stdout is not None
        try:
            while True:
                frame = _read_frame_into_bytearray(stdout)
                if frame is None:
                    break
                msg_type, req_id, body = frame
                with self._pending_lock:
                    q = self._pending.get(req_id)
                if q is not None:
                    q.put((msg_type, body))
                else:
                    secure_wipe_buffer(body)
        except Exception:
            pass
        finally:
            # Wake all waiting callers with synthetic EOF error
            with self._pending_lock:
                for q in self._pending.values():
                    q.put((-1, bytearray()))

    def _teardown_agent_locked(self) -> None:
        proc = self._proc
        self._proc = None
        self._info = None
        if proc is None:
            return

        if proc.poll() is None and proc.stdin is not None:
            req_id = self._alloc_req_id()
            q: "queue.Queue[Tuple[int, bytearray]]" = queue.Queue()
            with self._pending_lock:
                self._pending[req_id] = q
            try:
                _send_frame(proc.stdin, _MSG_LOCK, req_id, b"", lock=self._write_lock)
                try:
                    q.get(timeout=1.5)
                except queue.Empty:
                    pass
            except Exception:
                pass
            finally:
                with self._pending_lock:
                    self._pending.pop(req_id, None)

        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass

        try:
            proc.wait(timeout=1.5)
        except Exception:
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except Exception:
                pass

        try:
            if proc.stdout is not None:
                proc.stdout.close()
        except Exception:
            pass

        reader = self._reader_thread
        self._reader_thread = None
        if reader is not None and reader.is_alive():
            reader.join(timeout=0.5)

    def _alloc_req_id(self) -> int:
        with self._pending_lock:
            rid = self._next_req_id
            self._next_req_id = (self._next_req_id + 1) & 0x7FFFFFFF
            if self._next_req_id == 0:
                self._next_req_id = 1
            return rid

    def _send_cancel(self, target_req_id: int = 0) -> None:
        with self._lifecycle_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            return
        try:
            _send_frame(
                proc.stdin,
                _MSG_CANCEL,
                self._alloc_req_id(),
                _U32.pack(target_req_id),
                lock=self._write_lock,
            )
        except Exception:
            pass

    def cancel_all(self) -> None:
        self._send_cancel(0)

    def _call_op(
        self,
        op_code: int,
        fields: Sequence[Union[bytes, bytearray, memoryview]],
        *,
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> bytearray:
        with self._lifecycle_lock:
            proc = self._proc
        if proc is None or proc.poll() is not None or proc.stdin is None:
            raise AlbanKeyError("Master Keyring is locked (Vault Agent is not running).")

        req_id = self._alloc_req_id()
        q: "queue.Queue[Tuple[int, bytearray]]" = queue.Queue()
        with self._pending_lock:
            self._pending[req_id] = q

        frame_body = bytearray()
        try:
            frame_body.append(op_code)
            _pack_fields_into(frame_body, fields)
            try:
                _send_frame(proc.stdin, _MSG_OP, req_id, frame_body, lock=self._write_lock)
            except OSError as exc:
                raise AlbanKeyError("Vault Agent connection closed.") from exc
        finally:
            secure_wipe_buffer(frame_body)

        cancel_sent = False
        try:
            while True:
                if cancel_event is not None and cancel_event.is_set() and not cancel_sent:
                    cancel_sent = True
                    self._send_cancel(req_id)

                try:
                    msg_type, body = q.get(timeout=0.05)
                except queue.Empty:
                    if proc.poll() is not None:
                        raise AlbanKeyError("Vault Agent terminated unexpectedly.")
                    continue

                if msg_type == -1:
                    raise AlbanKeyError("Vault Agent locked or terminated during operation.")

                if msg_type == _MSG_PROGRESS:
                    try:
                        cur, tot_i64 = _PROGRESS_STRUCT.unpack_from(body, 0)
                    finally:
                        secure_wipe_buffer(body)
                    if progress_cb is not None:
                        try:
                            progress_cb(cur, None if tot_i64 < 0 else tot_i64)
                        except InterruptedError:
                            if not cancel_sent:
                                cancel_sent = True
                                self._send_cancel(req_id)
                    continue

                if msg_type == _MSG_ERR:
                    try:
                        err_code = body[0]
                        (mlen,) = _U16.unpack_from(body, 1)
                        emsg = bytes(body[3 : 3 + mlen]).decode("utf-8", errors="replace")
                    finally:
                        secure_wipe_buffer(body)
                    _core_logger.debug("[VaultAgent] op=0x%02x failed (code=%d): %s", op_code, err_code, emsg)
                    _raise_remote_error(err_code, emsg)

                if msg_type == _MSG_OK:
                    return body

                secure_wipe_buffer(body)
                raise RuntimeError(f"Unexpected IPC message type: {msg_type:#x}")
        finally:
            with self._pending_lock:
                self._pending.pop(req_id, None)

    def unlock(
        self,
        password: PasswordInput,
        key_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
    ) -> AgentKeyringInfo:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        try:
            with self._lifecycle_lock:
                self._spawn_agent_locked()
            try:
                resp = self._call_op(
                    _OP_UNLOCK,
                    (
                        pw_buf,
                        os.fspath(Path(key_path)).encode("utf-8"),
                        os.fspath(Path(keyfile_path)).encode("utf-8") if keyfile_path is not None else b"",
                    ),
                )
                try:
                    info = _decode_keyring_info(resp)
                finally:
                    secure_wipe_buffer(resp)
                with self._lifecycle_lock:
                    self._info = info
                return info
            except BaseException:
                # Never leave an unlocked/idle agent process running after failed unlock
                with self._lifecycle_lock:
                    self._teardown_agent_locked()
                raise
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    def generate(
        self,
        password: PasswordInput,
        key_path: Path,
        *,
        confirm: Optional[PasswordInput] = None,
        keyfile_path: Optional[Path] = None,
    ) -> AgentKeyringInfo:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        cf_buf: Optional[bytearray] = None
        owns_cf = False
        try:
            if confirm is not None:
                cf_buf, owns_cf = password_to_wipeable_bytes(confirm)
            with self._lifecycle_lock:
                self._spawn_agent_locked()
            try:
                resp = self._call_op(
                    _OP_GENERATE,
                    (
                        pw_buf,
                        cf_buf if cf_buf is not None else b"",
                        os.fspath(Path(key_path)).encode("utf-8"),
                        os.fspath(Path(keyfile_path)).encode("utf-8") if keyfile_path is not None else b"",
                    ),
                )
                try:
                    info = _decode_keyring_info(resp)
                finally:
                    secure_wipe_buffer(resp)
                with self._lifecycle_lock:
                    self._info = info
                return info
            except BaseException:
                with self._lifecycle_lock:
                    self._teardown_agent_locked()
                raise
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)
            if cf_buf is not None and owns_cf:
                secure_wipe_buffer(cf_buf)

    def rewrap(
        self,
        current_password: PasswordInput,
        new_password: PasswordInput,
        key_path: Path,
        *,
        confirm: Optional[PasswordInput] = None,
        keyfile_path: Optional[Path] = None,
        current_keyfile_path: Optional[Path] = None,
        current_key_path: Optional[Path] = None,
    ) -> AgentKeyringInfo:
        cur_pw_buf, owns_cur_pw = password_to_wipeable_bytes(current_password)
        pw_buf, owns_pw = password_to_wipeable_bytes(new_password)
        cf_buf: Optional[bytearray] = None
        owns_cf = False
        try:
            if confirm is not None:
                cf_buf, owns_cf = password_to_wipeable_bytes(confirm)
            resp = self._call_op(
                _OP_REWRAP,
                (
                    cur_pw_buf,
                    pw_buf,
                    cf_buf if cf_buf is not None else b"",
                    os.fspath(Path(key_path)).encode("utf-8"),
                    os.fspath(Path(keyfile_path)).encode("utf-8") if keyfile_path is not None else b"",
                    os.fspath(Path(current_key_path)).encode("utf-8") if current_key_path is not None else b"",
                    os.fspath(Path(current_keyfile_path)).encode("utf-8") if current_keyfile_path is not None else b"",
                ),
            )
            try:
                info = _decode_keyring_info(resp)
            finally:
                secure_wipe_buffer(resp)
            with self._lifecycle_lock:
                self._info = info
            return info
        finally:
            if owns_cur_pw:
                secure_wipe_buffer(cur_pw_buf)
            if owns_pw:
                secure_wipe_buffer(pw_buf)
            if cf_buf is not None and owns_cf:
                secure_wipe_buffer(cf_buf)

    def rotate(
        self,
        password: PasswordInput,
        key_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
    ) -> AgentKeyringInfo:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        try:
            resp = self._call_op(
                _OP_ROTATE,
                (
                    pw_buf,
                    os.fspath(Path(key_path)).encode("utf-8"),
                    os.fspath(Path(keyfile_path)).encode("utf-8") if keyfile_path is not None else b"",
                ),
            )
            try:
                info = _decode_keyring_info(resp)
            finally:
                secure_wipe_buffer(resp)
            with self._lifecycle_lock:
                self._info = info
            return info
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    def retire_epoch(
        self,
        epoch_id: int,
        password: PasswordInput,
        key_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
    ) -> AgentKeyringInfo:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        try:
            resp = self._call_op(
                _OP_RETIRE,
                (
                    _U32.pack(epoch_id),
                    pw_buf,
                    os.fspath(Path(key_path)).encode("utf-8"),
                    os.fspath(Path(keyfile_path)).encode("utf-8") if keyfile_path is not None else b"",
                ),
            )
            try:
                info = _decode_keyring_info(resp)
            finally:
                secure_wipe_buffer(resp)
            with self._lifecycle_lock:
                self._info = info
            return info
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    def encrypt_text(
        self,
        plain_text: Union[str, bytes, bytearray, memoryview],
        *,
        aad: bytes = b"",
        text_format: TextFormat = "base64",
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> str:
        raw_buf: Union[bytes, bytearray, memoryview]
        owns = False
        if isinstance(plain_text, str):
            raw_buf = bytearray(plain_text.encode("utf-8"))
            owns = True
        else:
            raw_buf = plain_text
        try:
            resp = self._call_op(
                _OP_ENCRYPT_TEXT,
                (raw_buf, aad, text_format.encode("ascii")),
                progress_cb=progress_cb,
                cancel_event=cancel_event,
            )
            try:
                return resp.decode("utf-8")
            finally:
                secure_wipe_buffer(resp)
        finally:
            if owns and isinstance(raw_buf, bytearray):
                secure_wipe_buffer(raw_buf)

    def encrypt_binary(
        self,
        raw_bytes: Union[bytes, bytearray, memoryview],
        *,
        aad: bytes = b"",
        flags: int = AlbanCore.FLAG_BINARY,
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> bytes:
        resp = self._call_op(
            _OP_ENCRYPT_BINARY,
            (raw_bytes, aad, bytes([flags & 0xFF])),
            progress_cb=progress_cb,
            cancel_event=cancel_event,
        )
        try:
            return bytes(resp)
        finally:
            secure_wipe_buffer(resp)

    def decrypt_payload(
        self,
        data: Union[bytes, bytearray, memoryview, str],
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> DecryptedPayload:
        is_text_in = isinstance(data, str)
        raw_in: Union[bytes, bytearray, memoryview] = data.encode("utf-8") if is_text_in else data  # type: ignore[union-attr]
        resp = self._call_op(
            _OP_DECRYPT_PAYLOAD,
            (raw_in, aad, bytes([1 if is_text_in else 0])),
            progress_cb=progress_cb,
            cancel_event=cancel_event,
        )
        if len(resp) < 6:
            secure_wipe_buffer(resp)
            raise AlbanPayloadFormatError("Malformed agent decrypt response.")
        kind = "text" if resp[0] == 0 else "binary"
        is_utf8 = bool(resp[1])
        (raw_epoch,) = _U32.unpack_from(resp, 2)
        del resp[:6]
        return DecryptedPayload(
            kind=kind,
            data=resp,
            is_utf8=is_utf8,
            epoch_id=(raw_epoch if raw_epoch > 0 else None),
        )

    def encrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        *,
        aad: bytes = b"",
        flags: int = AlbanCore.FLAG_BINARY,
        output_format: FileFormat = "binary",
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> None:
        resp = self._call_op(
            _OP_ENCRYPT_FILE,
            (
                os.fspath(Path(src_path)).encode("utf-8"),
                os.fspath(Path(dst_path)).encode("utf-8"),
                aad,
                output_format.encode("ascii"),
                bytes([flags & 0xFF]),
            ),
            progress_cb=progress_cb,
            cancel_event=cancel_event,
        )
        secure_wipe_buffer(resp)

    def verify_file_header(
        self,
        src_path: Path,
        *,
        aad: bytes = b"",
    ) -> DecryptMetadata:
        resp = self._call_op(
            _OP_VERIFY_FILE_HEADER,
            (os.fspath(Path(src_path)).encode("utf-8"), aad),
        )
        try:
            flags, plain_len, padded_len, raw_epoch = _META_STRUCT.unpack_from(resp, 0)
            return DecryptMetadata(
                flags=flags,
                plain_len=plain_len,
                padded_len=padded_len,
                epoch_id=(raw_epoch if raw_epoch > 0 else None),
            )
        finally:
            secure_wipe_buffer(resp)

    def decrypt_file(
        self,
        src_path: Path,
        dst_path: Path,
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> DecryptMetadata:
        resp = self._call_op(
            _OP_DECRYPT_FILE,
            (
                os.fspath(Path(src_path)).encode("utf-8"),
                os.fspath(Path(dst_path)).encode("utf-8"),
                aad,
            ),
            progress_cb=progress_cb,
            cancel_event=cancel_event,
        )
        try:
            flags, plain_len, padded_len, raw_epoch = _META_STRUCT.unpack_from(resp, 0)
            return DecryptMetadata(
                flags=flags,
                plain_len=plain_len,
                padded_len=padded_len,
                epoch_id=(raw_epoch if raw_epoch > 0 else None),
            )
        finally:
            secure_wipe_buffer(resp)

    def lock(self) -> None:
        """
        Wipe keys and terminate the Vault Agent process completely, destroying all CPython
        heap residue at the OS process boundary, then trim local heap.
        """
        with self._lifecycle_lock:
            self._teardown_agent_locked()
        trim_process_heap()

    def close(self) -> None:
        self.lock()

    def __del__(self) -> None:
        try:
            self.lock()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Entrypoint for `--mode agent` and `--mode kdf`
# ---------------------------------------------------------------------------


def _main(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(prog="alban_agent", add_help=False)
    parser.add_argument("--mode", choices=("agent", "kdf"), required=True)
    args = parser.parse_args(argv)

    if args.mode == "kdf":
        _run_kdf_worker_main()
        return

    _set_stdio_binary()
    startup_statuses = harden_process(restrict_dacl=True, name_prefix="agent_")
    server = _VaultAgentServer(startup_statuses)
    server.serve_forever()


if __name__ == "__main__":
    _main()
