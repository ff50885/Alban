import base64
import binascii
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import hmac
import io
import json
import math
import os
from pathlib import Path
import secrets
import string
import struct
import tempfile
import time
from typing import Any, BinaryIO, Callable, Dict, Iterator, List, Literal, Optional, Sequence, TextIO, Tuple, Union

try:
    from argon2.low_level import Type as _Argon2Type, hash_secret_raw as _argon2_hash_raw

    HAS_ARGON2 = True
except ImportError:
    _Argon2Type = None
    _argon2_hash_raw = None
    HAS_ARGON2 = False

from alban_core import (
    AlbanCore,
    AlbanDecryptionError,
    Armor512Decoder,
    Armor512Encoder,
    DecryptMetadata,
    KeyBuffer,
    MemoryViewReader,
    ProgressCallback,
    SecureBufferSink,
    disable_file_logging,
    logger,
)
from alban_security import (
    ControlStatus,
    KeyWipedError,
    SecureKeyArena,
    SecureScratchBuffer,
    clear_exception_traceback,
    fill_csprng_buffer,
    secure_wipe_buffer,
)

MIN_PASSWORD_LENGTH = 12
MIN_PASSWORD_ENTROPY_BITS = 60.0
MASTER_KEY_BYTES = 64  # 512-bit raw binary CSPRNG epoch keys
SALT_BYTES = 32
KEYFILE_BYTES = 64

# Binary v3 Keyring wire format constants (zero JSON, zero str copies)
KEYRING_MAGIC = b"ABK3"
KEYRING_FORMAT_VERSION = 3
_KEYRING_HDR_STRUCT = struct.Struct(">4sHIH4s")  # magic, version, active_epoch, epoch_count, reserved (16B)
_EPOCH_HDR_STRUCT = struct.Struct(">IQHH")       # epoch_id, created_ts, key_len, reserved (16B)
_MAX_EPOCHS = 1024
_MAX_EPOCH_KEY_BYTES = 1024

# Argon2id (RFC 9106): 256 MiB RAM, 3 iterations, 4 lanes
ARGON2_MEMORY_KIB = 262144
ARGON2_TIME_COST = 3
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32

# Strengthened stdlib scrypt fallback: 256 MiB RAM (N=2^18, r=8, p=1)
SCRYPT_HIGH_N = 2**18
SCRYPT_HIGH_MAXMEM = 2**29
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32

KDF_PROFILE_ARGON2ID = f"argon2id:{ARGON2_MEMORY_KIB}:{ARGON2_TIME_COST}:{ARGON2_PARALLELISM}"
KDF_PROFILE_SCRYPT_HIGH = f"scrypt:18:{SCRYPT_R}:{SCRYPT_P}"

APP_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = APP_DIR / "alban_config.json"
DEFAULT_LOG_PATH = APP_DIR / "alban_debug.log"
DEFAULT_KEY_FILENAME = "master.key.enc"
VALID_THEMES = ("light", "dark", "system")
VALID_TEXT_FORMATS = ("base64", "armor")

DEFAULT_LOCK_TIMEOUT = 300
MAX_LOCK_TIMEOUT = 86400
DEFAULT_CLIPBOARD_TIMEOUT = 30
MAX_CLIPBOARD_TIMEOUT = 3600

TextFormat = Literal["base64", "armor"]
FileFormat = Literal["binary", "base64", "armor"]
PasswordInput = Union[str, bytes, bytearray, memoryview]
KdfExecutor = Callable[[Union[bytes, bytearray, memoryview], bytes, str, Optional[Union[bytes, memoryview]]], SecureScratchBuffer]

_ASCII_WS = frozenset((" ", "\t", "\r", "\n"))
_B64URL_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
_DETECT_PREFIX_BYTES = 4096

_SEQUENCES_BYTES = (
    b"abcdefghijklmnopqrstuvwxyz",
    b"0123456789",
    b"qwertyuiop",
    b"asdfghjkl",
    b"zxcvbnm",
)
_COMMON_WEAK_WORDS_BYTES = (
    b"password",
    b"passphrase",
    b"qwerty",
    b"123456",
    b"12345678",
    b"admin",
    b"letmein",
    b"welcome",
    b"secret",
    b"master",
    b"alban",
    b"iloveyou",
    b"football",
    b"monkey",
    b"dragon",
)
_PUNCT_BYTES = frozenset(ch.encode("ascii")[0] for ch in (string.punctuation + " "))
_GEN_LOWER = "".join(ch for ch in string.ascii_lowercase if ch != "l")
_GEN_UPPER = "".join(ch for ch in string.ascii_uppercase if ch not in ("I", "O"))
_GEN_DIGITS = "".join(ch for ch in string.digits if ch not in ("0", "1"))
_GEN_SYMBOLS = "!@#$%^&*-_=+?:~"
_GEN_ALL = _GEN_LOWER + _GEN_UPPER + _GEN_DIGITS + _GEN_SYMBOLS


class AlbanVaultError(Exception):
    """Base exception for Alban vault operations."""


class AlbanKeyError(AlbanVaultError):
    """Raised when master key validation, wrapping, unlocking, or keyring lifecycle fails."""


class AlbanPayloadFormatError(AlbanVaultError):
    """Raised when ciphertext encoding or decrypted text payload format is invalid."""


class DecryptedPayload:
    """
    Mutable, wipeable result returned by AlbanVault.decrypt_payload / VaultAgentClient.
    Holds a single mutable `bytearray` copy (`data`) instead of duplicate `bytes` + `str` copies,
    and deterministically zeroes memory via `wipe()` (`ctypes.memset`).
    """

    __slots__ = ("kind", "data", "epoch_id", "_is_utf8", "__weakref__")

    def __init__(
        self,
        kind: Literal["text", "binary"],
        data: bytearray,
        *,
        is_utf8: Optional[bool] = None,
        epoch_id: Optional[int] = None,
    ) -> None:
        self.kind: Literal["text", "binary"] = kind
        self.data: bytearray = data
        self.epoch_id: Optional[int] = epoch_id
        if is_utf8 is not None:
            self._is_utf8 = is_utf8
        elif kind == "text":
            self._is_utf8 = True
        else:
            try:
                bytes(data[:4096]).decode("utf-8") if len(data) <= 4096 else _check_utf8_streaming(data)
                self._is_utf8 = True
            except UnicodeDecodeError:
                self._is_utf8 = False

    @property
    def is_utf8(self) -> bool:
        return self._is_utf8

    def decode_text(self) -> Optional[str]:
        if not self._is_utf8:
            return None
        try:
            return self.data.decode("utf-8")
        except UnicodeDecodeError:
            self._is_utf8 = False
            return None

    def preview_text(self, max_chars: int = 5000) -> Optional[str]:
        if not self._is_utf8:
            return None
        if len(self.data) <= max_chars * 4:
            full = self.decode_text()
            return full[:max_chars] if full is not None else None
        decoded = decode_utf8_prefix(bytes(self.data[: (max_chars * 4) + 4]), may_be_truncated=True)
        return decoded[:max_chars] if decoded is not None else None

    def wipe(self) -> None:
        if self.data:
            secure_wipe_buffer(self.data)
            self.data.clear()

    def __del__(self) -> None:
        try:
            self.wipe()
        except Exception:
            pass


def _check_utf8_streaming(buf: bytearray) -> None:
    """Validate UTF-8 in small chunks without keeping a full decoded `str` alive."""
    import codecs

    dec = codecs.getincrementaldecoder("utf-8")()
    mv = memoryview(buf)
    try:
        pos = 0
        total = len(buf)
        while pos < total:
            end = min(pos + 65536, total)
            dec.decode(mv[pos:end], final=(end == total))
            pos = end
    finally:
        mv.release()


@dataclass(frozen=True)
class PasswordAssessment:
    """Result of pure-Python effective password entropy evaluation."""

    bits: float
    score: int
    label: str
    meets_policy: bool
    reason: str


@dataclass(frozen=True)
class ClearTracesResult:
    """Summary returned by clear_traces() across CLI and GUI."""

    log_deleted: bool
    last_key_cleared: bool
    warning: Optional[str] = None


@dataclass(frozen=True)
class KeyEpoch:
    """Metadata for a single versioned epoch slice stored inside a MasterKeyring's SecureKeyArena."""

    epoch_id: int
    created_ts: int
    _offset: int = 0
    _length: int = 0

    @property
    def created_at(self) -> str:
        return datetime.fromtimestamp(self.created_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class MasterKeyring:
    """
    Versioned v3 binary keyring stored inside master.key.enc (supports rotation & epoch retirement).

    Raw 512-bit binary epoch key slices reside strictly inside a single hardened `SecureKeyArena`
    slab (guard-paged, VirtualLock/mlock, CryptProtectMemory while idle, PAGE_NOACCESS while idle)
    and are never materialized as `str` or JSON.
    """

    active_epoch: int
    epochs: Dict[int, KeyEpoch]
    kdf_profile: str
    uses_keyfile: bool
    _arena: Optional[SecureKeyArena] = field(default=None, repr=False, compare=False)

    @classmethod
    def from_epoch_slices(
        cls,
        active_epoch: int,
        epoch_entries: Sequence[Tuple[int, int, Union[bytes, bytearray, memoryview]]],
        *,
        kdf_profile: str,
        uses_keyfile: bool,
    ) -> "MasterKeyring":
        if not epoch_entries:
            raise AlbanKeyError("Keyring must contain at least one epoch.")
        ordered = sorted(epoch_entries, key=lambda item: item[0])
        seen_ids = set()
        slices: List[Union[bytes, bytearray, memoryview]] = []
        meta_list: List[Tuple[int, int]] = []
        for eid, created_ts, raw_key in ordered:
            if eid < 1 or eid in seen_ids:
                raise AlbanKeyError("Invalid or duplicate epoch ID in keyring.")
            if len(raw_key) == 0 or len(raw_key) > _MAX_EPOCH_KEY_BYTES:
                raise AlbanKeyError(f"Invalid key material length in epoch #{eid}.")
            seen_ids.add(eid)
            slices.append(raw_key)
            meta_list.append((eid, int(created_ts)))

        if active_epoch not in seen_ids:
            raise AlbanKeyError("Active epoch missing from keyring.")

        arena = SecureKeyArena(slices)
        epochs: Dict[int, KeyEpoch] = {}
        for (eid, created_ts), (offset, length) in zip(meta_list, arena.slice_ranges):
            epochs[eid] = KeyEpoch(
                epoch_id=eid,
                created_ts=created_ts,
                _offset=offset,
                _length=length,
            )
        return cls(
            active_epoch=active_epoch,
            epochs=epochs,
            kdf_profile=kdf_profile,
            uses_keyfile=uses_keyfile,
            _arena=arena,
        )

    def clone_with_updates(
        self,
        *,
        active_epoch: Optional[int] = None,
        extra_epoch: Optional[Tuple[int, int, Union[bytes, bytearray, memoryview]]] = None,
        drop_epoch_id: Optional[int] = None,
        kdf_profile: str,
        uses_keyfile: bool,
    ) -> "MasterKeyring":
        """
        Deep-clone retained epoch slices directly from this arena into a brand-new `SecureKeyArena`
        via concurrent `memoryview` borrows — ZERO intermediate `bytes` or `str` copies.
        """
        with ExitStack() as stack:
            entries: List[Tuple[int, int, Union[bytes, bytearray, memoryview]]] = []
            for eid in sorted(self.epochs.keys()):
                if drop_epoch_id is not None and eid == drop_epoch_id:
                    continue
                ep = self.epochs[eid]
                mv = stack.enter_context(self.borrow_epoch(eid))
                entries.append((eid, ep.created_ts, mv))
            if extra_epoch is not None:
                entries.append(extra_epoch)
            target_active = active_epoch if active_epoch is not None else self.active_epoch
            return MasterKeyring.from_epoch_slices(
                target_active,
                entries,
                kdf_profile=kdf_profile,
                uses_keyfile=uses_keyfile,
            )

    def hardening_statuses(self) -> List[ControlStatus]:
        if self._arena is None:
            return [ControlStatus("key_page_lock", "disabled", "No arena allocated")]
        return self._arena.hardening_statuses()

    @property
    def is_wiped(self) -> bool:
        return self._arena is None or self._arena.is_wiped

    def wipe(self) -> None:
        if self._arena is not None:
            self._arena.request_wipe()

    @contextmanager
    def borrow_epoch(self, epoch_id: int) -> Iterator[memoryview]:
        if self._arena is None:
            raise AlbanKeyError("Master Keyring is locked/wiped.")
        ep = self.epochs.get(epoch_id)
        if ep is None:
            raise AlbanKeyError(f"Epoch #{epoch_id} does not exist in this keyring.")
        try:
            with self._arena.borrow(ep._offset, ep._length) as mv:
                yield mv
        except KeyWipedError as exc:
            raise AlbanKeyError("Master Keyring is locked/wiped.") from exc

    @contextmanager
    def borrow_active_key(self) -> Iterator[memoryview]:
        with self.borrow_epoch(self.active_epoch) as mv:
            yield mv

    @contextmanager
    def borrow_candidate_keys(self) -> Iterator[List[Tuple[int, memoryview]]]:
        ordered = [self.active_epoch] + [eid for eid in self.epoch_ids() if eid != self.active_epoch]
        with ExitStack() as stack:
            leased: List[Tuple[int, memoryview]] = []
            for eid in ordered:
                mv = stack.enter_context(self.borrow_epoch(eid))
                leased.append((eid, mv))
            yield leased

    def epoch_ids(self) -> List[int]:
        return sorted(self.epochs.keys(), reverse=True)

    def to_binary_scratch(self) -> SecureScratchBuffer:
        """
        Pack keyring into binary v3 (`ABK3`) wire format directly inside a locked `SecureScratchBuffer`.
        Produces ZERO JSON, ZERO `str`, and ZERO immutable `bytes` key copies.
        """
        ordered_ids = sorted(self.epochs.keys())
        total_len = _KEYRING_HDR_STRUCT.size + sum(
            _EPOCH_HDR_STRUCT.size + self.epochs[eid]._length for eid in ordered_ids
        )
        scratch = SecureScratchBuffer(total_len)
        try:
            sv = scratch.view
            _KEYRING_HDR_STRUCT.pack_into(
                sv,
                0,
                KEYRING_MAGIC,
                KEYRING_FORMAT_VERSION,
                self.active_epoch,
                len(ordered_ids),
                b"\x00\x00\x00\x00",
            )
            cursor = _KEYRING_HDR_STRUCT.size
            for eid in ordered_ids:
                ep = self.epochs[eid]
                _EPOCH_HDR_STRUCT.pack_into(sv, cursor, eid, ep.created_ts, ep._length, 0)
                cursor += _EPOCH_HDR_STRUCT.size
                with self.borrow_epoch(eid) as key_mv:
                    sv[cursor : cursor + ep._length] = key_mv
                cursor += ep._length
            return scratch
        except BaseException:
            scratch.wipe()
            raise

    @classmethod
    def from_binary_buffer(
        cls,
        raw: Union[memoryview, bytearray, bytes],
        *,
        kdf_profile: str,
        uses_keyfile: bool,
    ) -> "MasterKeyring":
        """
        Parse binary v3 (`ABK3`) wire payload directly from a `memoryview` into a `SecureKeyArena`
        with ZERO `str`, ZERO JSON, and ZERO `bytes` key copies.
        """
        mv = memoryview(raw).cast("B")
        slice_views: List[memoryview] = []
        try:
            total = mv.nbytes
            if total < _KEYRING_HDR_STRUCT.size:
                raise AlbanKeyError("Corrupted binary keyring header (too short).")
            magic, ver, active_epoch, epoch_count, reserved = _KEYRING_HDR_STRUCT.unpack_from(mv, 0)
            if (
                magic != KEYRING_MAGIC
                or ver != KEYRING_FORMAT_VERSION
                or reserved != b"\x00\x00\x00\x00"
                or epoch_count < 1
                or epoch_count > _MAX_EPOCHS
                or active_epoch < 1
            ):
                raise AlbanKeyError("Unsupported or corrupted binary v3 keyring header.")

            cursor = _KEYRING_HDR_STRUCT.size
            entries: List[Tuple[int, int, memoryview]] = []
            for _ in range(epoch_count):
                if cursor + _EPOCH_HDR_STRUCT.size > total:
                    raise AlbanKeyError("Truncated epoch header in binary keyring.")
                eid, created_ts, key_len, ep_reserved = _EPOCH_HDR_STRUCT.unpack_from(mv, cursor)
                cursor += _EPOCH_HDR_STRUCT.size
                if (
                    eid < 1
                    or ep_reserved != 0
                    or key_len < 1
                    or key_len > _MAX_EPOCH_KEY_BYTES
                    or cursor + key_len > total
                ):
                    raise AlbanKeyError("Malformed epoch entry in binary keyring.")
                key_slice = mv[cursor : cursor + key_len]
                slice_views.append(key_slice)
                entries.append((eid, created_ts, key_slice))
                cursor += key_len

            if cursor != total:
                raise AlbanKeyError("Unexpected trailing bytes in binary keyring.")

            return cls.from_epoch_slices(
                active_epoch,
                entries,
                kdf_profile=kdf_profile,
                uses_keyfile=uses_keyfile,
            )
        finally:
            for sv in slice_views:
                try:
                    sv.release()
                except Exception:
                    pass
            mv.release()


KeyMaterial = Union[str, bytes, bytearray, memoryview, MasterKeyring]


def _utc_now_ts() -> int:
    return int(time.time())


def password_to_wipeable_bytes(password: PasswordInput) -> Tuple[bytearray, bool]:
    """
    Normalize password input to a mutable `bytearray`.
    Returns `(buf, owns_buf)`; caller wipes `buf` in `finally` if `owns_buf` is True.
    """
    if isinstance(password, bytearray):
        return password, False
    if isinstance(password, memoryview):
        return bytearray(password), True
    if isinstance(password, bytes):
        return bytearray(password), True
    if isinstance(password, str):
        return bytearray(password.encode("utf-8")), True
    raise TypeError("Password must be str, bytes, bytearray, or memoryview.")


def get_preferred_kdf_profile() -> str:
    """Return Argon2id when argon2-cffi is available, otherwise strengthened stdlib scrypt."""
    return KDF_PROFILE_ARGON2ID if HAS_ARGON2 else KDF_PROFILE_SCRYPT_HIGH


def build_master_key_aad(kdf_profile: str, uses_keyfile: bool) -> bytes:
    """Construct canonical authenticated AAD binding v3 keyring format, KDF profile, and 2FA mode."""
    factor = "pw+kf" if uses_keyfile else "pw"
    return f"ALBAN-MASTER-KEY-v3|{kdf_profile}|{factor}".encode("ascii")


def _has_seq_trigram(lower_buf: bytearray, idx: int) -> bool:
    b0 = lower_buf[idx]
    b1 = lower_buf[idx + 1]
    b2 = lower_buf[idx + 2]
    for seq in _SEQUENCES_BYTES:
        limit = len(seq) - 2
        for j in range(limit):
            s0 = seq[j]
            s1 = seq[j + 1]
            s2 = seq[j + 2]
            if (b0 == s0 and b1 == s1 and b2 == s2) or (b0 == s2 and b1 == s1 and b2 == s0):
                return True
    return False


def estimate_password_entropy(password: PasswordInput) -> PasswordAssessment:
    """
    Estimate effective password entropy in bits over a wipeable byte buffer, penalizing
    repeats, keyboard/alphabet/digit runs, and weak dictionary words without allocating
    intermediate `.lower()` / bigram / trigram objects on CPython's heap.
    """
    pw_buf, owns = password_to_wipeable_bytes(password)
    lower_buf = bytearray(len(pw_buf))
    try:
        if not pw_buf:
            return PasswordAssessment(0.0, 0, "Empty", False, "Password cannot be empty.")

        has_lower = False
        has_upper = False
        has_digit = False
        has_punct = False
        has_non_ascii = False
        unique_bytes = set()
        unique_bigrams = set()
        char_count = 0

        prev_b = -1
        for idx, b in enumerate(pw_buf):
            # Count UTF-8 code points (skip continuation bytes 10xxxxxx)
            if (b & 0xC0) != 0x80:
                char_count += 1
            if 97 <= b <= 122:
                has_lower = True
                lower_buf[idx] = b
            elif 65 <= b <= 90:
                has_upper = True
                lower_buf[idx] = b + 32
            elif 48 <= b <= 57:
                has_digit = True
                lower_buf[idx] = b
            elif b in _PUNCT_BYTES:
                has_punct = True
                lower_buf[idx] = b
            elif b > 127:
                has_non_ascii = True
                lower_buf[idx] = b
            else:
                lower_buf[idx] = b

            unique_bytes.add(b)
            if prev_b != -1:
                unique_bigrams.add((prev_b << 8) | b)
            prev_b = b

        pool = (
            (26 if has_lower else 0)
            + (26 if has_upper else 0)
            + (10 if has_digit else 0)
            + (33 if has_punct else 0)
            + (64 if has_non_ascii else 0)
        )
        pool = max(pool, 1)

        byte_len = len(pw_buf)
        effective_len = float(char_count)

        # Detect repeating period in-place without allocating multiplied strings
        for period in range(1, (byte_len // 2) + 1):
            matches = True
            for j in range(period, byte_len):
                if pw_buf[j] != pw_buf[j % period]:
                    matches = False
                    break
            if matches:
                effective_len = min(effective_len, float(period) + 0.5)
                break

        diversity_cap = min(float(len(unique_bytes)) * 1.35, float(max(len(unique_bigrams), 1)) + 1.0)
        effective_len = min(effective_len, diversity_cap)

        # Penalize sequential runs (length >= 3) on mutable lower_buf without temporary bytes slices
        seq_chars = 0
        for i in range(max(byte_len - 2, 0)):
            if _has_seq_trigram(lower_buf, i):
                seq_chars += 1
        effective_len = max(1.0, effective_len - (seq_chars * 0.75))

        for word in _COMMON_WEAK_WORDS_BYTES:
            if lower_buf.find(word) != -1:
                effective_len = max(1.0, effective_len - (len(word) - 1.5))

        bits = round(effective_len * math.log2(pool), 1) if pool > 1 else 0.0

        if bits < 35.0:
            score, label = 0, "Very Weak"
        elif bits < 50.0:
            score, label = 1, "Weak"
        elif bits < MIN_PASSWORD_ENTROPY_BITS:
            score, label = 2, "Fair"
        elif bits < 85.0:
            score, label = 3, "Strong"
        else:
            score, label = 4, "Very Strong"

        if char_count < MIN_PASSWORD_LENGTH:
            return PasswordAssessment(
                bits,
                min(score, 1),
                label,
                False,
                f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.",
            )
        if bits < MIN_PASSWORD_ENTROPY_BITS:
            return PasswordAssessment(
                bits,
                min(score, 2),
                label,
                False,
                f"Password entropy is too low ({bits:.0f} bits; minimum {MIN_PASSWORD_ENTROPY_BITS:.0f} bits required).",
            )
        return PasswordAssessment(bits, score, label, True, "Meets password policy.")
    finally:
        secure_wipe_buffer(lower_buf)
        if owns:
            secure_wipe_buffer(pw_buf)


def generate_strong_password(length: int = 20) -> str:
    """Generate a high-entropy CSPRNG password with all 4 character classes (~120+ bits at len=20)."""
    if length < MIN_PASSWORD_LENGTH:
        raise ValueError(f"Generated password length must be at least {MIN_PASSWORD_LENGTH}.")

    chars = [
        secrets.choice(_GEN_LOWER),
        secrets.choice(_GEN_UPPER),
        secrets.choice(_GEN_DIGITS),
        secrets.choice(_GEN_SYMBOLS),
    ]
    chars.extend(secrets.choice(_GEN_ALL) for _ in range(length - 4))
    for idx in range(len(chars) - 1, 0, -1):
        swap_idx = secrets.randbelow(idx + 1)
        chars[idx], chars[swap_idx] = chars[swap_idx], chars[idx]
    return "".join(chars)


@contextmanager
def atomic_output_file(file_path: Path, secure: bool = False) -> Iterator[BinaryIO]:
    """Open a temp file in target.parent and atomically os.replace() on clean exit."""
    target = Path(file_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Optional[Path] = None
    tmp_file: Optional[BinaryIO] = None
    try:
        tmp_file = tempfile.NamedTemporaryFile(
            mode="wb",
            delete=False,
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_file.name)
        yield tmp_file
        tmp_file.flush()
        os.fsync(tmp_file.fileno())
        tmp_file.close()
        tmp_file = None

        if secure and os.name == "posix":
            tmp_path.chmod(0o600)

        os.replace(tmp_path, target)
        tmp_path = None
    except BaseException:
        if tmp_file is not None:
            try:
                tmp_file.close()
            except OSError:
                pass
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def atomic_write_bytes(file_path: Path, data: Union[bytes, bytearray, memoryview], secure: bool = False) -> None:
    """Atomically write bytes-like data to disk to avoid partial or corrupted files."""
    with atomic_output_file(file_path, secure=secure) as handle:
        handle.write(data)


def atomic_write_text(file_path: Path, text: str, secure: bool = False) -> None:
    """Atomically write UTF-8 text to disk."""
    buf = bytearray(text.encode("utf-8"))
    try:
        atomic_write_bytes(file_path, buf, secure=secure)
    finally:
        secure_wipe_buffer(buf)


def resolve_unique_path(path: Path) -> Path:
    """Return a non-colliding file path by appending ' (N)' before the suffix if needed."""
    candidate = Path(path)
    if not candidate.exists():
        return candidate

    parent = candidate.parent
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while True:
        next_candidate = parent / f"{stem} ({counter}){suffix}"
        if not next_candidate.exists():
            return next_candidate
        counter += 1


def _valid_bounded_int(val: Any, max_val: int, default: int) -> int:
    if isinstance(val, int) and not isinstance(val, bool) and 0 <= val <= max_val:
        return int(val)
    return default


def load_config(config_path: Path = DEFAULT_CONFIG_PATH) -> Dict[str, Any]:
    """Load and normalize the shared 8-key Alban configuration (secure-by-default)."""
    default_cfg: Dict[str, Any] = {
        "theme": "dark",
        "lock_timeout": DEFAULT_LOCK_TIMEOUT,
        "last_key_path": None,
        "text_format": "base64",
        "remember_last_key": False,
        "clipboard_timeout": DEFAULT_CLIPBOARD_TIMEOUT,
        "block_screen_capture": True,
        "lock_on_session_lock": True,
    }
    path = Path(config_path)
    if not path.exists():
        return default_cfg

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return default_cfg
    except Exception:
        logger.debug("Failed to read configuration file; falling back to defaults.")
        return default_cfg

    theme = raw.get("theme", "dark")
    if theme in VALID_THEMES:
        default_cfg["theme"] = theme

    default_cfg["lock_timeout"] = _valid_bounded_int(
        raw.get("lock_timeout"), MAX_LOCK_TIMEOUT, DEFAULT_LOCK_TIMEOUT
    )

    text_format = raw.get("text_format", "base64")
    if text_format in VALID_TEXT_FORMATS:
        default_cfg["text_format"] = text_format

    remember = raw.get("remember_last_key")
    if isinstance(remember, bool):
        default_cfg["remember_last_key"] = remember

    if default_cfg["remember_last_key"]:
        last_key_path = raw.get("last_key_path")
        if isinstance(last_key_path, str) and last_key_path.strip():
            default_cfg["last_key_path"] = last_key_path

    default_cfg["clipboard_timeout"] = _valid_bounded_int(
        raw.get("clipboard_timeout"), MAX_CLIPBOARD_TIMEOUT, DEFAULT_CLIPBOARD_TIMEOUT
    )

    block_capture = raw.get("block_screen_capture")
    if isinstance(block_capture, bool):
        default_cfg["block_screen_capture"] = block_capture

    lock_session = raw.get("lock_on_session_lock")
    if isinstance(lock_session, bool):
        default_cfg["lock_on_session_lock"] = lock_session

    return default_cfg


def save_config(config: Dict[str, Any], config_path: Path = DEFAULT_CONFIG_PATH) -> None:
    """Persist the normalized shared Alban configuration atomically (0o600 on POSIX)."""
    remember = config.get("remember_last_key") is True
    raw_last = config.get("last_key_path")
    clean_last = raw_last.strip() if (remember and isinstance(raw_last, str) and raw_last.strip()) else None

    clean_cfg: Dict[str, Any] = {
        "theme": config.get("theme", "dark") if config.get("theme") in VALID_THEMES else "dark",
        "lock_timeout": _valid_bounded_int(
            config.get("lock_timeout"), MAX_LOCK_TIMEOUT, DEFAULT_LOCK_TIMEOUT
        ),
        "last_key_path": clean_last,
        "text_format": (
            config.get("text_format", "base64")
            if config.get("text_format") in VALID_TEXT_FORMATS
            else "base64"
        ),
        "remember_last_key": remember,
        "clipboard_timeout": _valid_bounded_int(
            config.get("clipboard_timeout"), MAX_CLIPBOARD_TIMEOUT, DEFAULT_CLIPBOARD_TIMEOUT
        ),
        "block_screen_capture": (
            config["block_screen_capture"]
            if isinstance(config.get("block_screen_capture"), bool)
            else True
        ),
        "lock_on_session_lock": (
            config["lock_on_session_lock"]
            if isinstance(config.get("lock_on_session_lock"), bool)
            else True
        ),
    }
    atomic_write_text(Path(config_path), json.dumps(clean_cfg, indent=4) + "\n", secure=True)
    config.update(clean_cfg)


def get_default_key_path(config: Dict[str, Any]) -> Path:
    """Return the last used key path when remember_last_key is enabled and file exists, else APP_DIR/master.key.enc."""
    if config.get("remember_last_key") is True:
        last_key = config.get("last_key_path")
        if isinstance(last_key, str) and last_key.strip():
            candidate = Path(last_key)
            if candidate.is_file():
                return candidate
    return APP_DIR / DEFAULT_KEY_FILENAME


def default_decrypted_filename(src_name: str) -> str:
    """Derive a default output filename for decrypting `src_name`."""
    if src_name.endswith(".enc") and len(src_name) > 4:
        return src_name[:-4]
    return f"{src_name}.dec"


def clear_traces(
    config: Dict[str, Any],
    *,
    config_path: Path = DEFAULT_CONFIG_PATH,
    log_path: Path = DEFAULT_LOG_PATH,
) -> ClearTracesResult:
    """
    Close active disk log handlers, delete alban_debug.log, and scrub last_key_path
    from alban_config.json without failing on read-only directories.
    """
    disable_file_logging()
    log_deleted = False
    warnings: List[str] = []

    lpath = Path(log_path)
    if lpath.exists():
        try:
            lpath.unlink(missing_ok=True)
            log_deleted = not lpath.exists()
        except OSError as exc:
            warnings.append(f"Could not delete debug log ({exc})")

    had_last = bool(config.get("last_key_path"))
    config["last_key_path"] = None
    last_cleared = had_last
    try:
        save_config(config, config_path)
    except OSError as exc:
        last_cleared = False
        warnings.append(f"Could not update config file ({exc})")

    return ClearTracesResult(
        log_deleted=log_deleted,
        last_key_cleared=last_cleared,
        warning="; ".join(warnings) if warnings else None,
    )


def _strip_ascii_ws(text: str) -> str:
    return "".join(ch for ch in text if ch not in _ASCII_WS)


def _decode_base64url_strict(cleaned: str) -> bytes:
    if not cleaned:
        raise AlbanPayloadFormatError("Base64url ciphertext cannot be empty.")
    if any(ch not in _B64URL_CHARS for ch in cleaned):
        raise AlbanPayloadFormatError("Invalid character in Base64url ciphertext.")
    if len(cleaned) % 4 != 0:
        raise AlbanPayloadFormatError("Invalid Base64url padding length.")
    eq_idx = cleaned.find("=")
    if eq_idx != -1 and (eq_idx < len(cleaned) - 2 or any(ch != "=" for ch in cleaned[eq_idx:])):
        raise AlbanPayloadFormatError("Misplaced padding in Base64url ciphertext.")
    try:
        raw = base64.urlsafe_b64decode(cleaned.encode("ascii"))
    except (binascii.Error, ValueError) as exc:
        raise AlbanPayloadFormatError("Corrupted Base64url ciphertext.") from exc
    if base64.urlsafe_b64encode(raw).decode("ascii") != cleaned:
        raise AlbanPayloadFormatError("Non-canonical Base64url padding bits.")
    return raw


def decode_utf8_prefix(sample: bytes, may_be_truncated: bool) -> Optional[str]:
    if not may_be_truncated:
        try:
            return sample.decode("utf-8")
        except UnicodeDecodeError:
            return None

    for trim in range(4):
        end = len(sample) - trim
        if end <= 0:
            return None
        try:
            return sample[:end].decode("utf-8")
        except UnicodeDecodeError:
            continue
    return None


class _ArmorEncodeSink:
    """O(1) RAM BinaryIO-like sink encoding wire bytes/memoryviews to UTF-8 Base-512 Alban Armor v2."""

    def __init__(self, binary_dst: BinaryIO) -> None:
        self._dst = binary_dst
        self._encoder = Armor512Encoder()

    def write(self, data: Union[bytes, bytearray, memoryview]) -> int:
        if data:
            encoded = self._encoder.feed(data)
            if encoded:
                self._dst.write(encoded.encode("utf-8"))
        return len(data)

    def finalize(self) -> None:
        tail = self._encoder.finalize()
        if tail:
            self._dst.write(tail.encode("utf-8"))


class _Base64UrlEncodeSink:
    """O(1) RAM BinaryIO-like sink encoding wire bytes/memoryviews to ASCII Base64url."""

    def __init__(self, binary_dst: BinaryIO) -> None:
        self._dst = binary_dst
        self._rem = bytearray()

    def write(self, data: Union[bytes, bytearray, memoryview]) -> int:
        if not data:
            return 0
        self._rem.extend(data)
        usable = (len(self._rem) // 3) * 3
        if usable:
            with memoryview(self._rem) as rmv:
                self._dst.write(base64.urlsafe_b64encode(rmv[:usable]))
            del self._rem[:usable]
        return len(data)

    def finalize(self) -> None:
        if self._rem:
            self._dst.write(base64.urlsafe_b64encode(self._rem))
            secure_wipe_buffer(self._rem)
            self._rem.clear()


class _ArmorDecodeSource:
    """O(1) RAM BinaryIO-like source decoding UTF-8 Base-512 Alban Armor v2 into wire bytes (supports readinto)."""

    def __init__(self, text_src: TextIO, read_chars: int = AlbanCore.DEFAULT_CHUNK_SIZE) -> None:
        self._src = text_src
        self._read_chars = read_chars
        self._buf = bytearray()
        self._eof = False
        self._decoder = Armor512Decoder()

    def _fill(self, target: int) -> None:
        while not self._eof and (target < 0 or len(self._buf) < target):
            chunk = self._src.read(self._read_chars)
            try:
                if not chunk:
                    self._eof = True
                    self._buf.extend(self._decoder.finalize())
                    break
                self._buf.extend(self._decoder.feed(chunk))
            except ValueError as exc:
                raise AlbanPayloadFormatError(str(exc)) from exc

    def read(self, n: int = -1) -> bytes:
        self._fill(n)
        if n < 0 or n >= len(self._buf):
            out = bytes(self._buf)
            self._buf.clear()
            return out
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def readinto(self, b: Union[bytearray, memoryview]) -> int:
        dst = b if isinstance(b, memoryview) else memoryview(b)
        release_dst = dst is not b
        try:
            want = dst.nbytes
            self._fill(want)
            take = min(want, len(self._buf))
            if take == 0:
                return 0
            with memoryview(self._buf) as bmv:
                dst[:take] = bmv[:take]
            del self._buf[:take]
            return take
        finally:
            if release_dst:
                dst.release()


class _Base64UrlDecodeSource:
    """O(1) RAM BinaryIO-like source strictly decoding ASCII Base64url into wire bytes (supports readinto)."""

    def __init__(self, text_src: TextIO, read_chars: int = AlbanCore.DEFAULT_CHUNK_SIZE) -> None:
        self._src = text_src
        self._read_chars = read_chars
        self._char_rem = ""
        self._byte_buf = bytearray()
        self._eof = False
        self._seen_pad = False

    def _fill(self, target: int) -> None:
        while not self._eof and (target < 0 or len(self._byte_buf) < target):
            raw_chunk = self._src.read(self._read_chars)
            if not raw_chunk:
                self._eof = True
                if self._char_rem:
                    decoded = _decode_base64url_strict(self._char_rem)
                    self._byte_buf.extend(decoded)
                    self._char_rem = ""
                break

            cleaned = _strip_ascii_ws(raw_chunk)
            if not cleaned:
                continue
            if self._seen_pad:
                raise AlbanPayloadFormatError("Unexpected data after Base64url padding.")
            if any(ch not in _B64URL_CHARS for ch in cleaned):
                raise AlbanPayloadFormatError("Invalid character in Base64url ciphertext.")

            combined = self._char_rem + cleaned
            if len(combined) > 4:
                ready_len = ((len(combined) - 1) // 4) * 4
                ready = combined[:ready_len]
                self._char_rem = combined[ready_len:]
                if "=" in ready:
                    raise AlbanPayloadFormatError("Misplaced padding in Base64url ciphertext.")
                self._byte_buf.extend(base64.urlsafe_b64decode(ready.encode("ascii")))
            else:
                self._char_rem = combined

            if "=" in self._char_rem and len(self._char_rem) == 4:
                decoded = _decode_base64url_strict(self._char_rem)
                self._byte_buf.extend(decoded)
                self._char_rem = ""
                self._seen_pad = True

    def read(self, n: int = -1) -> bytes:
        self._fill(n)
        if n < 0 or n >= len(self._byte_buf):
            out = bytes(self._byte_buf)
            self._byte_buf.clear()
            return out
        out = bytes(self._byte_buf[:n])
        del self._byte_buf[:n]
        return out

    def readinto(self, b: Union[bytearray, memoryview]) -> int:
        dst = b if isinstance(b, memoryview) else memoryview(b)
        release_dst = dst is not b
        try:
            want = dst.nbytes
            self._fill(want)
            take = min(want, len(self._byte_buf))
            if take == 0:
                return 0
            with memoryview(self._byte_buf) as bmv:
                dst[:take] = bmv[:take]
            del self._byte_buf[:take]
            return take
        finally:
            if release_dst:
                dst.release()


@contextmanager
def _borrow_encrypt_key(key_material: KeyMaterial) -> Iterator[KeyBuffer]:
    if isinstance(key_material, MasterKeyring):
        with key_material.borrow_active_key() as mv:
            yield mv
    else:
        yield key_material


@contextmanager
def _borrow_candidate_keys(key_material: KeyMaterial) -> Iterator[List[Tuple[Optional[int], KeyBuffer]]]:
    if isinstance(key_material, MasterKeyring):
        with key_material.borrow_candidate_keys() as pairs:
            yield [(eid, mv) for eid, mv in pairs]
    else:
        yield [(None, key_material)]


def paths_collide(src: Path, dst: Path) -> bool:
    src_p = Path(src)
    dst_p = Path(dst)
    try:
        if dst_p.exists() and os.path.samefile(src_p, dst_p):
            return True
    except OSError:
        pass
    try:
        return src_p.resolve() == dst_p.resolve()
    except OSError:
        return os.path.abspath(src_p) == os.path.abspath(dst_p)


def _assert_distinct_paths(src: Path, dst: Path) -> None:
    if paths_collide(src, dst):
        raise AlbanVaultError("Destination path cannot be the same as the source file.")


class AlbanVault:
    """Shared high-level service for binary v3 Keyring lifecycle, Argon2id/scrypt KDF, 2FA keyfiles, and streaming."""

    @staticmethod
    def validate_password(password: PasswordInput, confirm: Optional[PasswordInput] = None) -> PasswordAssessment:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        cf_buf: Optional[bytearray] = None
        owns_cf = False
        try:
            assessment = estimate_password_entropy(pw_buf)
            if not assessment.meets_policy:
                raise AlbanKeyError(assessment.reason)
            if confirm is not None:
                cf_buf, owns_cf = password_to_wipeable_bytes(confirm)
                if not hmac.compare_digest(pw_buf, cf_buf):
                    raise AlbanKeyError("Passwords do not match.")
            return assessment
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)
            if cf_buf is not None and owns_cf:
                secure_wipe_buffer(cf_buf)

    @staticmethod
    def generate_keyfile(file_path: Path) -> None:
        """Generate a 512-bit (64-byte) CSPRNG 2FA keyfile directly from a locked buffer."""
        with SecureScratchBuffer(KEYFILE_BYTES) as sb:
            fill_csprng_buffer(sb.view)
            atomic_write_bytes(Path(file_path), sb.view, secure=True)

    @staticmethod
    def hash_keyfile_into_scratch(keyfile_path: Path) -> SecureScratchBuffer:
        """Stream-hash any physical 2FA keyfile directly via locked scratch buffers into a 32-byte locked slab."""
        path = Path(keyfile_path)
        if not path.is_file():
            raise AlbanKeyError(f"Keyfile not found: {path}")
        h = hashlib.sha256()
        total = 0
        with SecureScratchBuffer(65536) as chunk_sb:
            cmv = chunk_sb.view
            try:
                with open(path, "rb") as handle:
                    while True:
                        got = handle.readinto(cmv)
                        if not got:
                            break
                        total += got
                        sub = cmv[:got]
                        try:
                            h.update(sub)
                        finally:
                            sub.release()
                        chunk_sb.zero(got)
            except OSError as exc:
                raise AlbanKeyError(f"Failed to read keyfile: {exc}") from exc
        if total == 0:
            raise AlbanKeyError("Keyfile cannot be empty.")
        out = SecureScratchBuffer(32)
        try:
            out.view[:] = h.digest()
            return out
        except BaseException:
            out.wipe()
            raise

    @staticmethod
    def derive_wrapping_key_into_scratch(
        password: PasswordInput,
        salt: bytes,
        *,
        kdf_profile: Optional[str] = None,
        keyfile_hash: Optional[Union[bytes, bytearray, memoryview]] = None,
    ) -> SecureScratchBuffer:
        """
        Derive a 32-byte wrapping key via Argon2id or strengthened scrypt directly into a locked
        `SecureScratchBuffer`. Wipes transient mutable password/HMAC buffers immediately.
        """
        profile = kdf_profile or get_preferred_kdf_profile()
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        secret_buf: Optional[SecureScratchBuffer] = None
        try:
            if keyfile_hash is not None:
                kf_ba = bytearray(keyfile_hash) if isinstance(keyfile_hash, memoryview) else None
                try:
                    h = hmac.new(
                        kf_ba if kf_ba is not None else keyfile_hash,  # type: ignore[arg-type]
                        b"ALBAN-2FA-KEYFILE|",
                        "sha256",
                    )
                finally:
                    if kf_ba is not None:
                        secure_wipe_buffer(kf_ba)
                h.update(pw_buf)
                secret_buf = SecureScratchBuffer(32)
                secret_buf.view[:] = h.digest()
                secret_input: Union[bytes, bytearray, memoryview] = secret_buf.view
            else:
                secret_input = pw_buf

            if profile == KDF_PROFILE_ARGON2ID:
                if not HAS_ARGON2 or _argon2_hash_raw is None or _Argon2Type is None:
                    raise AlbanKeyError("Argon2id profile requested, but 'argon2-cffi' is not installed.")
                raw_dk = _argon2_hash_raw(
                    secret=bytes(secret_input),
                    salt=salt,
                    time_cost=ARGON2_TIME_COST,
                    memory_cost=ARGON2_MEMORY_KIB,
                    parallelism=ARGON2_PARALLELISM,
                    hash_len=ARGON2_HASH_LEN,
                    type=_Argon2Type.ID,
                )
            elif profile == KDF_PROFILE_SCRYPT_HIGH:
                raw_dk = hashlib.scrypt(
                    secret_input,
                    salt=salt,
                    n=SCRYPT_HIGH_N,
                    r=SCRYPT_R,
                    p=SCRYPT_P,
                    dklen=SCRYPT_DKLEN,
                    maxmem=SCRYPT_HIGH_MAXMEM,
                )
            else:
                raise AlbanKeyError(f"Unsupported KDF profile: {profile!r}")

            out = SecureScratchBuffer(len(raw_dk))
            try:
                out.view[:] = raw_dk
                del raw_dk
                return out
            except BaseException:
                out.wipe()
                raise
        except BaseException as exc:
            clear_exception_traceback(exc)
            raise
        finally:
            if secret_buf is not None:
                secret_buf.wipe()
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    @staticmethod
    def _run_kdf(
        password: PasswordInput,
        salt: bytes,
        profile: str,
        keyfile_hash: Optional[Union[bytes, bytearray, memoryview]],
        kdf_fn: Optional[KdfExecutor],
    ) -> SecureScratchBuffer:
        if kdf_fn is None:
            return AlbanVault.derive_wrapping_key_into_scratch(
                password, salt, kdf_profile=profile, keyfile_hash=keyfile_hash
            )
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        try:
            return kdf_fn(pw_buf, salt, profile, keyfile_hash)
        finally:
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    @staticmethod
    def _new_epoch_secret_scratch() -> SecureScratchBuffer:
        """Generate a 512-bit CSPRNG epoch key directly inside a locked `SecureScratchBuffer`."""
        sb = SecureScratchBuffer(MASTER_KEY_BYTES)
        try:
            fill_csprng_buffer(sb.view)
            return sb
        except BaseException:
            sb.wipe()
            raise

    @classmethod
    def _wrap_and_save_keyring(
        cls,
        keyring: MasterKeyring,
        password: PasswordInput,
        file_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
        kdf_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        profile = kdf_profile or keyring.kdf_profile or get_preferred_kdf_profile()
        kf_scratch: Optional[SecureScratchBuffer] = None
        try:
            kf_scratch = cls.hash_keyfile_into_scratch(keyfile_path) if keyfile_path is not None else None
            uses_kf = kf_scratch is not None
            salt = secrets.token_bytes(SALT_BYTES)
            aad = build_master_key_aad(profile, uses_kf)

            with cls._run_kdf(
                password,
                salt,
                profile,
                kf_scratch.view if kf_scratch is not None else None,
                kdf_fn,
            ) as wk_sb, keyring.to_binary_scratch() as bin_sb:
                enc_out = io.BytesIO()
                enc_out.write(salt)
                with MemoryViewReader(bin_sb.view) as reader:
                    AlbanCore.encrypt_stream(
                        reader,  # type: ignore[arg-type]
                        enc_out,
                        wk_sb.view,
                        aad=aad,
                        flags=AlbanCore.FLAG_BINARY,
                        total_bytes=bin_sb.size,
                    )
                atomic_write_bytes(Path(file_path), enc_out.getvalue(), secure=True)
            return keyring
        except BaseException as exc:
            keyring.wipe()
            clear_exception_traceback(exc)
            raise
        finally:
            if kf_scratch is not None:
                kf_scratch.wipe()

    @classmethod
    def generate_keyring(
        cls,
        password: PasswordInput,
        file_path: Path,
        *,
        confirm: Optional[PasswordInput] = None,
        keyfile_path: Optional[Path] = None,
        kdf_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        cls.validate_password(password, confirm=confirm)
        profile = kdf_profile or get_preferred_kdf_profile()
        with cls._new_epoch_secret_scratch() as secret_sb:
            seed_kr = MasterKeyring.from_epoch_slices(
                1,
                [(1, _utc_now_ts(), secret_sb.view)],
                kdf_profile=profile,
                uses_keyfile=keyfile_path is not None,
            )
        return cls._wrap_and_save_keyring(
            seed_kr,
            password,
            Path(file_path),
            keyfile_path=keyfile_path,
            kdf_profile=profile,
            kdf_fn=kdf_fn,
        )

    @classmethod
    def unlock_keyring(
        cls,
        password: PasswordInput,
        file_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
        expected_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        pw_buf, owns_pw = password_to_wipeable_bytes(password)
        kf_scratch: Optional[SecureScratchBuffer] = None
        try:
            if not pw_buf:
                raise AlbanKeyError("Password cannot be empty.")

            path = Path(file_path)
            if not path.is_file():
                raise AlbanKeyError(f"Key file not found: {path}")

            kf_scratch = cls.hash_keyfile_into_scratch(keyfile_path) if keyfile_path is not None else None
            uses_kf = kf_scratch is not None

            try:
                content = path.read_bytes()
            except OSError as exc:
                raise AlbanKeyError(f"Failed to read key file: {exc}") from exc

            if len(content) < SALT_BYTES + AlbanCore.WIRE_HEADER_BYTES:
                raise AlbanKeyError("Key file is corrupted or too short.")

            salt = content[:SALT_BYTES]
            encrypted_mk = memoryview(content)[SALT_BYTES:]
            try:
                trials: List[Tuple[str, bytes]] = []
                if expected_profile is not None:
                    if expected_profile == KDF_PROFILE_ARGON2ID and not HAS_ARGON2:
                        raise AlbanKeyError("Key file uses Argon2id, which requires 'argon2-cffi' to be installed.")
                    trials.append((expected_profile, build_master_key_aad(expected_profile, uses_kf)))
                else:
                    if HAS_ARGON2:
                        trials.append((KDF_PROFILE_ARGON2ID, build_master_key_aad(KDF_PROFILE_ARGON2ID, uses_kf)))
                    trials.append((KDF_PROFILE_SCRYPT_HIGH, build_master_key_aad(KDF_PROFILE_SCRYPT_HIGH, uses_kf)))

                for profile, aad in trials:
                    with cls._run_kdf(
                        pw_buf,
                        salt,
                        profile,
                        kf_scratch.view if kf_scratch is not None else None,
                        kdf_fn,
                    ) as wk_sb:
                        if AlbanCore.match_key_index_for_header(encrypted_mk, [wk_sb.view], aad=aad) is None:
                            continue

                        with SecureBufferSink(max(len(encrypted_mk), 4096)) as plain_sink:
                            try:
                                meta = AlbanCore.decrypt_to_sink(
                                    encrypted_mk,
                                    wk_sb.view,
                                    plain_sink,
                                    aad=aad,
                                )
                            except AlbanDecryptionError as exc:
                                clear_exception_traceback(exc)
                                continue

                            if meta.flags != AlbanCore.FLAG_BINARY:
                                raise AlbanKeyError("Invalid binary v3 master key payload flags.")
                            wmv = plain_sink.written_view()
                            try:
                                return MasterKeyring.from_binary_buffer(
                                    wmv,
                                    kdf_profile=profile,
                                    uses_keyfile=uses_kf,
                                )
                            finally:
                                wmv.release()
            finally:
                encrypted_mk.release()

            hint = "" if HAS_ARGON2 else " (install 'argon2-cffi' if this key uses Argon2id)"
            if uses_kf:
                raise AlbanKeyError(f"Invalid password, wrong keyfile, or corrupted v3 key data{hint}.")
            raise AlbanKeyError(f"Invalid password, missing 2FA keyfile, or corrupted v3 key data{hint}.")
        except BaseException as exc:
            clear_exception_traceback(exc)
            raise
        finally:
            if kf_scratch is not None:
                kf_scratch.wipe()
            if owns_pw:
                secure_wipe_buffer(pw_buf)

    @classmethod
    def rewrap_keyring(
        cls,
        keyring: MasterKeyring,
        current_password: PasswordInput,
        new_password: PasswordInput,
        file_path: Path,
        *,
        confirm: Optional[PasswordInput] = None,
        keyfile_path: Optional[Path] = None,
        current_keyfile_path: Optional[Path] = None,
        current_file_path: Optional[Path] = None,
        kdf_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        if not keyring or not keyring.epochs or keyring.is_wiped:
            raise AlbanKeyError("Master Keyring must be unlocked before re-encrypting.")
        cls.validate_password(new_password, confirm=confirm)
        src_key_path = Path(current_file_path) if current_file_path is not None else Path(file_path)
        cls._verify_current_credentials(
            keyring,
            current_password,
            src_key_path,
            current_keyfile_path,
            kdf_fn=kdf_fn,
        )
        profile = kdf_profile or keyring.kdf_profile or get_preferred_kdf_profile()
        updated = keyring.clone_with_updates(
            kdf_profile=profile,
            uses_keyfile=keyfile_path is not None,
        )
        return cls._wrap_and_save_keyring(
            updated,
            new_password,
            Path(file_path),
            keyfile_path=keyfile_path,
            kdf_profile=profile,
            kdf_fn=kdf_fn,
        )

    @classmethod
    def _verify_current_credentials(
        cls,
        keyring: MasterKeyring,
        password: PasswordInput,
        file_path: Path,
        keyfile_path: Optional[Path],
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> None:
        """Verify credentials match the existing key file before mutating or re-wrapping a keyring."""
        path = Path(file_path)
        if not path.is_file():
            raise AlbanKeyError(f"Key file not found: {path}")
        verified = cls.unlock_keyring(
            password,
            path,
            keyfile_path=keyfile_path,
            expected_profile=keyring.kdf_profile,
            kdf_fn=kdf_fn,
        )
        try:
            with verified.borrow_active_key() as mv_ver, keyring.borrow_active_key() as mv_cur:
                matches = hmac.compare_digest(mv_ver, mv_cur)
            if not matches:
                raise AlbanKeyError("Provided credentials do not match the currently unlocked Master Keyring.")
        finally:
            verified.wipe()

    @classmethod
    def rotate_keyring(
        cls,
        keyring: MasterKeyring,
        password: PasswordInput,
        file_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
        kdf_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        """Add a new active 512-bit epoch key (preserving older epochs for decryption) and save atomically."""
        if not keyring or not keyring.epochs or keyring.is_wiped:
            raise AlbanKeyError("Unlock the Master Keyring before rotating keys.")
        cls._verify_current_credentials(keyring, password, Path(file_path), keyfile_path, kdf_fn=kdf_fn)

        next_id = max(keyring.epochs.keys()) + 1
        profile = kdf_profile or keyring.kdf_profile or get_preferred_kdf_profile()
        with cls._new_epoch_secret_scratch() as new_secret_sb:
            rotated_seed = keyring.clone_with_updates(
                active_epoch=next_id,
                extra_epoch=(next_id, _utc_now_ts(), new_secret_sb.view),
                kdf_profile=profile,
                uses_keyfile=keyfile_path is not None,
            )
        return cls._wrap_and_save_keyring(
            rotated_seed,
            password,
            Path(file_path),
            keyfile_path=keyfile_path,
            kdf_profile=profile,
            kdf_fn=kdf_fn,
        )

    @classmethod
    def retire_epoch(
        cls,
        keyring: MasterKeyring,
        epoch_id: int,
        password: PasswordInput,
        file_path: Path,
        *,
        keyfile_path: Optional[Path] = None,
        kdf_profile: Optional[str] = None,
        kdf_fn: Optional[KdfExecutor] = None,
    ) -> MasterKeyring:
        """Permanently remove a non-active epoch from the keyring (forward secrecy for retired data)."""
        if not keyring or not keyring.epochs or keyring.is_wiped:
            raise AlbanKeyError("Unlock the Master Keyring before retiring an epoch.")
        if epoch_id not in keyring.epochs:
            raise AlbanKeyError(f"Epoch #{epoch_id} does not exist in this keyring.")
        if epoch_id == keyring.active_epoch:
            raise AlbanKeyError("Cannot retire the active epoch. Rotate the key first.")
        cls._verify_current_credentials(keyring, password, Path(file_path), keyfile_path, kdf_fn=kdf_fn)

        profile = kdf_profile or keyring.kdf_profile or get_preferred_kdf_profile()
        retired_seed = keyring.clone_with_updates(
            active_epoch=keyring.active_epoch,
            drop_epoch_id=epoch_id,
            kdf_profile=profile,
            uses_keyfile=keyfile_path is not None,
        )
        return cls._wrap_and_save_keyring(
            retired_seed,
            password,
            Path(file_path),
            keyfile_path=keyfile_path,
            kdf_profile=profile,
            kdf_fn=kdf_fn,
        )

    @staticmethod
    def detect_text_encoding(text: str) -> TextFormat:
        cleaned = _strip_ascii_ws(text)
        if not cleaned:
            raise AlbanPayloadFormatError("Ciphertext cannot be empty.")

        first = cleaned[0]
        if first == AlbanCore.ARMOR_V2_PREFIX:
            body = cleaned[1:].replace("\ufe0f", "")
            if body.endswith(AlbanCore.ARMOR_PAD_CHAR):
                body = body[:-1]
                if not body:
                    raise AlbanPayloadFormatError("Invalid '=' padding position in Alban Armor.")
            if all(ch in AlbanCore.ARMOR_CHAR_TO_VAL for ch in body):
                return "armor"
            raise AlbanPayloadFormatError("Mixed or invalid characters in Alban Unicode Armor ciphertext.")

        if first in AlbanCore.ARMOR_CHAR_TO_VAL:
            body = cleaned.replace("\ufe0f", "")
            if all(ch in AlbanCore.ARMOR_CHAR_TO_VAL for ch in body):
                raise AlbanPayloadFormatError(
                    "Legacy 256-symbol Alban Armor format is no longer supported; "
                    "Base-512 Armor v2 requires the '𐕯' prefix."
                )
            raise AlbanPayloadFormatError("Mixed or invalid characters in Alban Unicode Armor ciphertext.")

        if first in _B64URL_CHARS:
            if all(ch in _B64URL_CHARS for ch in cleaned):
                return "base64"
            raise AlbanPayloadFormatError("Mixed or invalid characters in Base64url ciphertext.")

        raise AlbanPayloadFormatError("Unrecognized ciphertext text encoding.")

    @staticmethod
    def detect_bytes_encoding(sample: bytes, may_be_truncated: bool = False) -> FileFormat:
        if not sample:
            return "binary"
        decoded = decode_utf8_prefix(sample, may_be_truncated=may_be_truncated)
        if decoded is None:
            return "binary"
        cleaned = _strip_ascii_ws(decoded)
        if not cleaned:
            return "binary"
        first = cleaned[0]
        if first == AlbanCore.ARMOR_V2_PREFIX:
            body = cleaned[1:].replace("\ufe0f", "")
            if not may_be_truncated and body.endswith(AlbanCore.ARMOR_PAD_CHAR):
                body = body[:-1]
                if not body:
                    return "binary"
            if all(ch in AlbanCore.ARMOR_CHAR_TO_VAL for ch in body):
                return "armor"
            return "binary"
        if first in AlbanCore.ARMOR_CHAR_TO_VAL:
            body = cleaned.replace("\ufe0f", "")
            if all(ch in AlbanCore.ARMOR_CHAR_TO_VAL for ch in body):
                return "armor"
            return "binary"
        if all(ch in _B64URL_CHARS for ch in cleaned):
            return "base64"
        return "binary"

    @classmethod
    def detect_file_encoding(cls, file_path: Path) -> FileFormat:
        with open(file_path, "rb") as handle:
            sample = handle.read(_DETECT_PREFIX_BYTES)
            has_more = bool(handle.read(1))
        return cls.detect_bytes_encoding(sample, may_be_truncated=has_more)

    @staticmethod
    def encode_wire_to_text(wire_bytes: Union[bytes, bytearray, memoryview], text_format: TextFormat = "base64") -> str:
        if text_format == "armor":
            return AlbanCore.armor_encode(wire_bytes)
        if text_format == "base64":
            return base64.urlsafe_b64encode(wire_bytes).decode("ascii")
        raise ValueError(f"Unsupported text format: {text_format!r}")

    @classmethod
    def decode_text_to_wire(cls, cipher_text: str) -> bytes:
        fmt = cls.detect_text_encoding(cipher_text)
        cleaned = _strip_ascii_ws(cipher_text)
        if fmt == "armor":
            try:
                return AlbanCore.armor_decode(cleaned)
            except ValueError as exc:
                raise AlbanPayloadFormatError(str(exc)) from exc
        return _decode_base64url_strict(cleaned)

    @classmethod
    def encrypt_text(
        cls,
        plain_text: Union[str, bytes, bytearray, memoryview],
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
        text_format: TextFormat = "base64",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> str:
        raw_buf: Union[bytes, bytearray, memoryview]
        owns = False
        if isinstance(plain_text, str):
            raw_buf = bytearray(plain_text.encode("utf-8"))
            owns = True
        else:
            raw_buf = plain_text
        try:
            with _borrow_encrypt_key(master_key) as active_key:
                wire_bytes = AlbanCore.encrypt_bytes(
                    raw_buf,
                    active_key,
                    aad=aad,
                    flags=AlbanCore.FLAG_TEXT,
                    progress_cb=progress_cb,
                )
            return cls.encode_wire_to_text(wire_bytes, text_format=text_format)
        finally:
            if owns and isinstance(raw_buf, bytearray):
                secure_wipe_buffer(raw_buf)

    @staticmethod
    def encrypt_binary(
        raw_bytes: Union[bytes, bytearray, memoryview],
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
        flags: int = AlbanCore.FLAG_BINARY,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> bytes:
        with _borrow_encrypt_key(master_key) as active_key:
            return AlbanCore.encrypt_bytes(
                raw_bytes,
                active_key,
                aad=aad,
                flags=flags,
                progress_cb=progress_cb,
            )

    @staticmethod
    def _select_decrypt_key_from_candidates(
        header_bytes: Union[bytes, bytearray, memoryview],
        candidates: Sequence[Tuple[Optional[int], KeyBuffer]],
        aad: bytes,
    ) -> Tuple[Optional[int], KeyBuffer]:
        if len(candidates) == 1:
            return candidates[0]
        idx = AlbanCore.match_key_index_for_header(
            header_bytes,
            [kv for _, kv in candidates],
            aad=aad,
        )
        if idx is not None:
            return candidates[idx]
        return candidates[0]

    @classmethod
    def decrypt_payload(
        cls,
        data: Union[bytes, bytearray, memoryview, str],
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> DecryptedPayload:
        if isinstance(data, str):
            wire_bytes: Union[bytes, bytearray, memoryview] = cls.decode_text_to_wire(data)
        else:
            may_trunc = len(data) > _DETECT_PREFIX_BYTES
            prefix = bytes(data[:_DETECT_PREFIX_BYTES])
            fmt = cls.detect_bytes_encoding(prefix, may_be_truncated=may_trunc)
            if fmt == "binary":
                wire_bytes = data
            else:
                try:
                    wire_bytes = cls.decode_text_to_wire(bytes(data).decode("utf-8"))
                except UnicodeDecodeError:
                    wire_bytes = data
                except AlbanPayloadFormatError:
                    if not may_trunc or fmt == "armor":
                        raise
                    wire_bytes = data

        with _borrow_candidate_keys(master_key) as candidates:
            matched_epoch, chosen_key = cls._select_decrypt_key_from_candidates(
                wire_bytes[: AlbanCore.WIRE_HEADER_BYTES], candidates, aad
            )
            plain_ba, meta = AlbanCore.decrypt_bytearray(
                wire_bytes,
                chosen_key,
                aad=aad,
                progress_cb=progress_cb,
            )
        if meta.flags == AlbanCore.FLAG_TEXT:
            try:
                _check_utf8_streaming(plain_ba)
            except UnicodeDecodeError as exc:
                secure_wipe_buffer(plain_ba)
                raise AlbanPayloadFormatError("Decrypted text payload is not valid UTF-8.") from exc
            return DecryptedPayload(kind="text", data=plain_ba, is_utf8=True, epoch_id=matched_epoch)

        return DecryptedPayload(kind="binary", data=plain_ba, epoch_id=matched_epoch)

    @classmethod
    def encrypt_file(
        cls,
        src_path: Path,
        dst_path: Path,
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
        flags: int = AlbanCore.FLAG_BINARY,
        output_format: FileFormat = "binary",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> None:
        if output_format not in ("binary", "base64", "armor"):
            raise ValueError(f"Unsupported output format: {output_format!r}")

        src = Path(src_path)
        dst = Path(dst_path)
        _assert_distinct_paths(src, dst)
        total_size = src.stat().st_size

        with _borrow_encrypt_key(master_key) as active_key:
            with atomic_output_file(dst) as fout:
                with open(src, "rb") as fin:
                    if output_format == "binary":
                        AlbanCore.encrypt_stream(
                            fin,
                            fout,
                            active_key,
                            aad=aad,
                            flags=flags,
                            total_bytes=total_size,
                            progress_cb=progress_cb,
                        )
                    elif output_format == "base64":
                        sink = _Base64UrlEncodeSink(fout)
                        AlbanCore.encrypt_stream(
                            fin,
                            sink,  # type: ignore[arg-type]
                            active_key,
                            aad=aad,
                            flags=flags,
                            total_bytes=total_size,
                            progress_cb=progress_cb,
                        )
                        sink.finalize()
                    else:
                        sink = _ArmorEncodeSink(fout)
                        AlbanCore.encrypt_stream(
                            fin,
                            sink,  # type: ignore[arg-type]
                            active_key,
                            aad=aad,
                            flags=flags,
                            total_bytes=total_size,
                            progress_cb=progress_cb,
                        )
                        sink.finalize()

    @classmethod
    def _peek_file_wire_header(cls, src: Path, fmt: FileFormat) -> bytes:
        try:
            if fmt == "binary":
                with open(src, "rb") as fin:
                    return fin.read(AlbanCore.WIRE_HEADER_BYTES)
            if fmt == "armor":
                with open(src, "r", encoding="utf-8") as fin_txt:
                    return _ArmorDecodeSource(fin_txt, read_chars=512).read(AlbanCore.WIRE_HEADER_BYTES)
            with open(src, "r", encoding="utf-8") as fin_txt:
                return _Base64UrlDecodeSource(fin_txt, read_chars=512).read(AlbanCore.WIRE_HEADER_BYTES)
        except UnicodeDecodeError as exc:
            raise AlbanPayloadFormatError("Invalid UTF-8 text ciphertext file.") from exc
        except ValueError as exc:
            raise AlbanPayloadFormatError(str(exc)) from exc

    @classmethod
    def verify_file_header(
        cls,
        src_path: Path,
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
    ) -> DecryptMetadata:
        """
        Pre-flight O(1) header check authenticating CMT-4 and header MAC before
        prompting for a destination file path in single-file decryption.
        """
        src = Path(src_path)
        if not src.is_file():
            raise AlbanVaultError(f"Source file not found: {src}")
        fmt = cls.detect_file_encoding(src)
        header_112 = cls._peek_file_wire_header(src, fmt)
        with _borrow_candidate_keys(master_key) as candidates:
            matched_epoch, chosen_key = cls._select_decrypt_key_from_candidates(header_112, candidates, aad)
            meta = AlbanCore.verify_header(header_112, chosen_key, aad=aad)
            return replace(meta, epoch_id=matched_epoch)

    @classmethod
    def decrypt_file(
        cls,
        src_path: Path,
        dst_path: Path,
        master_key: KeyMaterial,
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> DecryptMetadata:
        src = Path(src_path)
        dst = Path(dst_path)
        _assert_distinct_paths(src, dst)
        total_size = src.stat().st_size
        fmt = cls.detect_file_encoding(src)

        with _borrow_candidate_keys(master_key) as candidates:
            if len(candidates) > 1:
                header_112 = cls._peek_file_wire_header(src, fmt)
                matched_epoch, chosen_key = cls._select_decrypt_key_from_candidates(header_112, candidates, aad)
            else:
                matched_epoch, chosen_key = candidates[0]

            with atomic_output_file(dst) as fout:
                if fmt == "binary":
                    with open(src, "rb") as fin:
                        meta = AlbanCore.decrypt_stream(
                            fin,
                            fout,
                            chosen_key,
                            aad=aad,
                            total_bytes=total_size,
                            progress_cb=progress_cb,
                        )
                    return replace(meta, epoch_id=matched_epoch)

                with open(src, "r", encoding="utf-8") as fin_txt:
                    raw_cb: Optional[ProgressCallback] = None
                    if progress_cb is not None:

                        def _raw_progress(_cur: int, _tot: Optional[int]) -> None:
                            try:
                                pos = min(fin_txt.buffer.tell(), total_size)
                            except Exception:
                                pos = 0
                            progress_cb(pos, total_size)

                        raw_cb = _raw_progress

                    source = _ArmorDecodeSource(fin_txt) if fmt == "armor" else _Base64UrlDecodeSource(fin_txt)
                    meta = AlbanCore.decrypt_stream(
                        source,  # type: ignore[arg-type]
                        fout,
                        chosen_key,
                        aad=aad,
                        total_bytes=total_size,
                        progress_cb=raw_cb,
                    )
                    if progress_cb is not None:
                        progress_cb(total_size, total_size)
                    return replace(meta, epoch_id=matched_epoch)
