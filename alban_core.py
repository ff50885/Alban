import hashlib
import hmac
import io
import logging
import os
from pathlib import Path
import struct
from dataclasses import dataclass
from typing import BinaryIO, Callable, Dict, List, Optional, Sequence, Tuple, Union

from alban_security import (
    SecureScratchBuffer,
    clear_exception_traceback,
    fill_csprng_buffer,
    secure_wipe_buffer,
)

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())
logger.propagate = False

ProgressCallback = Callable[[int, Optional[int]], None]
RawKeyBuffer = Union[bytes, bytearray, memoryview]
KeyBuffer = Union[str, bytes, bytearray, memoryview]

_ARMOR_IGNORED_CHARS = frozenset((" ", "\t", "\r", "\n", "\ufe0f"))


def configure_file_logging(log_path: Union[str, Path] = "alban_debug.log", level: int = logging.DEBUG) -> logging.Handler:
    """Explicitly attach a file handler to the Alban core logger."""
    for existing in logger.handlers:
        if isinstance(existing, logging.FileHandler):
            return existing
    target = os.fspath(log_path)
    handler = logging.FileHandler(target, encoding="utf-8")
    if os.name == "posix":
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(level)
    return handler


def disable_file_logging() -> None:
    """Detach, flush, and close all file handlers attached to the Alban core logger."""
    for existing in list(logger.handlers):
        if isinstance(existing, logging.FileHandler):
            logger.removeHandler(existing)
            try:
                existing.flush()
            except Exception:
                pass
            try:
                existing.close()
            except Exception:
                pass


def is_file_logging_enabled() -> bool:
    """Return True if a disk FileHandler is currently attached to the Alban core logger."""
    return any(isinstance(h, logging.FileHandler) for h in logger.handlers)


class AlbanDecryptionError(ValueError):
    """Raised when ciphertext integrity verification or decoding fails."""


@dataclass(frozen=True)
class DecryptMetadata:
    """Authenticated metadata returned by AlbanCore.decrypt_stream / decrypt_bytearray."""

    flags: int
    plain_len: int
    padded_len: int
    epoch_id: Optional[int] = None


class MemoryViewReader:
    """
    Zero-copy BinaryIO-like reader over any bytes-like buffer (`memoryview`, `bytearray`, `bytes`).
    Implements `readinto()` so streaming encryption reads directly into a locked scratch slab
    without creating an intermediate `io.BytesIO` copy.
    """

    def __init__(self, data: Union[bytes, bytearray, memoryview]) -> None:
        self._mv = memoryview(data).cast("B")
        self._pos = 0
        self._len = self._mv.nbytes
        self._closed = False

    def read(self, n: int = -1) -> bytes:
        if self._closed:
            raise ValueError("I/O operation on closed MemoryViewReader.")
        if self._pos >= self._len:
            return b""
        if n is None or n < 0:
            end = self._len
        else:
            end = min(self._pos + n, self._len)
        out = bytes(self._mv[self._pos : end])
        self._pos = end
        return out

    def readinto(self, b: Union[bytearray, memoryview]) -> int:
        if self._closed:
            raise ValueError("I/O operation on closed MemoryViewReader.")
        if self._pos >= self._len:
            return 0
        dst = b if isinstance(b, memoryview) else memoryview(b)
        release_dst = dst is not b
        try:
            dst_b = dst.cast("B") if dst.format != "B" else dst
            release_b = dst_b is not dst
            try:
                take = min(dst_b.nbytes, self._len - self._pos)
                if take <= 0:
                    return 0
                dst_b[:take] = self._mv[self._pos : self._pos + take]
                self._pos += take
                return take
            finally:
                if release_b:
                    dst_b.release()
        finally:
            if release_dst:
                dst.release()

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._mv.release()

    def __enter__(self) -> "MemoryViewReader":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


class SecureBufferSink:
    """
    BinaryIO-like writable sink backed by a dedicated locked `SecureScratchBuffer`.
    Grows by allocating a larger locked slab, copying via `memoryview`, and immediately wiping
    the previous slab. Deterministically wipes and releases OS pages on `close()` / `__exit__`.
    """

    def __init__(self, initial_capacity: int = 4096) -> None:
        cap = max(initial_capacity, 4096)
        self._buf: Optional[SecureScratchBuffer] = SecureScratchBuffer(cap)
        self._pos = 0

    @property
    def size(self) -> int:
        return self._pos

    def _ensure_capacity(self, needed: int) -> None:
        assert self._buf is not None
        if needed <= self._buf.size:
            return
        new_cap = max(self._buf.size * 2, needed)
        new_buf = SecureScratchBuffer(new_cap)
        if self._pos > 0:
            new_buf.view[: self._pos] = self._buf.view[: self._pos]
        old = self._buf
        self._buf = new_buf
        old.wipe()

    def write(self, data: Union[bytes, bytearray, memoryview]) -> int:
        if self._buf is None or self._buf.is_wiped:
            raise ValueError("I/O operation on closed SecureBufferSink.")
        src = data if isinstance(data, memoryview) else memoryview(data)
        release_src = src is not data
        try:
            src_b = src.cast("B") if src.format != "B" else src
            release_b = src_b is not src
            try:
                n = src_b.nbytes
                if n == 0:
                    return 0
                self._ensure_capacity(self._pos + n)
                self._buf.view[self._pos : self._pos + n] = src_b
                self._pos += n
                return n
            finally:
                if release_b:
                    src_b.release()
        finally:
            if release_src:
                src.release()

    def written_view(self) -> memoryview:
        if self._buf is None or self._buf.is_wiped:
            raise ValueError("SecureBufferSink has been wiped.")
        return self._buf.view[: self._pos]

    def to_bytearray(self) -> bytearray:
        """Copy written payload into a mutable (wipeable) bytearray."""
        mv = self.written_view()
        try:
            return bytearray(mv)
        finally:
            mv.release()

    def wipe(self) -> None:
        if self._buf is not None:
            self._buf.wipe()
            self._buf = None
        self._pos = 0

    def close(self) -> None:
        self.wipe()

    def __enter__(self) -> "SecureBufferSink":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.wipe()


def _normalize_master_key(master_key: KeyBuffer) -> RawKeyBuffer:
    if isinstance(master_key, str):
        key_buf: RawKeyBuffer = master_key.encode("utf-8")
    elif isinstance(master_key, (bytes, bytearray, memoryview)):
        key_buf = master_key
    else:
        raise TypeError("Master key must be str, bytes, bytearray, or memoryview.")
    if len(key_buf) == 0:
        raise ValueError("Master key cannot be empty.")
    return key_buf


def _xor_into(dst: memoryview, mask: Union[bytes, bytearray, memoryview]) -> None:
    """
    In-place XOR `dst ^= mask` using 64-bit word operations (`memoryview.cast('Q')`)
    plus tail bytes. Allocates ZERO `PyLongObject` big-ints and ZERO intermediate `bytes`.
    """
    n = dst.nbytes
    if n == 0:
        return
    m_mv = mask if isinstance(mask, memoryview) else memoryview(mask)
    release_m = m_mv is not mask
    try:
        q_end = n & ~7
        if q_end:
            dq = dst[:q_end].cast("Q")
            mq = m_mv[:q_end].cast("Q")
            try:
                for i in range(len(dq)):
                    dq[i] ^= mq[i]
            finally:
                dq.release()
                mq.release()
        for i in range(q_end, n):
            dst[i] ^= m_mv[i]
    finally:
        if release_m:
            m_mv.release()


def _is_all_zero_ct(mv: memoryview) -> bool:
    """Constant-time zero check over a byte memoryview without allocating a reference buffer."""
    acc = 0
    for b in mv:
        acc |= b
    return acc == 0


def _read_into_up_to(stream: BinaryIO, dst: memoryview, count: int) -> int:
    """
    Read up to `count` bytes directly into `dst[:count]`, looping on short reads.
    Uses zero-copy `stream.readinto()` whenever available.
    """
    if count <= 0:
        return 0
    pos = 0
    readinto_fn = getattr(stream, "readinto", None)
    if callable(readinto_fn):
        while pos < count:
            sub = dst[pos:count]
            try:
                got = readinto_fn(sub)
            finally:
                sub.release()
            if not got:
                break
            pos += got
        return pos

    while pos < count:
        chunk = stream.read(count - pos)
        if not chunk:
            break
        n = len(chunk)
        dst[pos : pos + n] = chunk
        pos += n
    return pos


def _read_into_exact(stream: BinaryIO, dst: memoryview, count: int) -> bool:
    return _read_into_up_to(stream, dst, count) == count


class Armor512Encoder:
    """Canonical streaming Base-512 (9-bit/symbol) encoder with v2 prefix ('𐕯')."""

    __slots__ = ("_rem", "_emitted_prefix", "_finalized")

    def __init__(self) -> None:
        self._rem = bytearray()
        self._emitted_prefix = False
        self._finalized = False

    def feed(self, data: RawKeyBuffer) -> str:
        if self._finalized:
            raise ValueError("Armor512Encoder is already finalized.")
        if not data:
            return ""
        self._rem.extend(data)
        usable = (len(self._rem) // 9) * 9
        if not usable:
            return ""
        out_parts: List[str] = []
        if not self._emitted_prefix:
            out_parts.append(AlbanCore.ARMOR_V2_PREFIX)
            self._emitted_prefix = True
        table = AlbanCore.ARMOR_CHARS
        rem = self._rem
        for pos in range(0, usable, 9):
            acc = int.from_bytes(rem[pos : pos + 9], "big")
            out_parts.append(
                "".join(table[(acc >> shift) & 0x1FF] for shift in (63, 54, 45, 36, 27, 18, 9, 0))
            )
        del rem[:usable]
        return "".join(out_parts)

    def finalize(self) -> str:
        if self._finalized:
            raise ValueError("Armor512Encoder is already finalized.")
        self._finalized = True
        out_parts: List[str] = []
        if not self._emitted_prefix:
            out_parts.append(AlbanCore.ARMOR_V2_PREFIX)
            self._emitted_prefix = True
        r = len(self._rem)
        table = AlbanCore.ARMOR_CHARS
        try:
            if 1 <= r <= 7:
                acc = int.from_bytes(self._rem, "big") << r
                top_shift = 9 * (r - 1)
                out_parts.append(
                    "".join(table[(acc >> (top_shift - 9 * k)) & 0x1FF] for k in range(r))
                )
            elif r == 8:
                acc = int.from_bytes(self._rem, "big") << 8
                out_parts.append(
                    "".join(table[(acc >> shift) & 0x1FF] for shift in (63, 54, 45, 36, 27, 18, 9, 0))
                )
                out_parts.append(AlbanCore.ARMOR_PAD_CHAR)
            return "".join(out_parts)
        finally:
            secure_wipe_buffer(self._rem)
            self._rem.clear()


class Armor512Decoder:
    """Canonical streaming Base-512 (9-bit/symbol) decoder enforcing v2 prefix, '=' placement, and zero pad bits."""

    __slots__ = ("_syms", "_saw_prefix", "_saw_pad", "_finalized")

    def __init__(self) -> None:
        self._syms: List[int] = []
        self._saw_prefix = False
        self._saw_pad = False
        self._finalized = False

    def feed(self, text: str) -> bytearray:
        if self._finalized:
            raise ValueError("Armor512Decoder is already finalized.")
        lookup = AlbanCore.ARMOR_CHAR_TO_VAL
        prefix = AlbanCore.ARMOR_V2_PREFIX
        pad_char = AlbanCore.ARMOR_PAD_CHAR
        syms = self._syms

        for ch in text:
            if ch in _ARMOR_IGNORED_CHARS:
                continue
            if not self._saw_prefix:
                if ch == prefix:
                    self._saw_prefix = True
                    continue
                if ch in lookup:
                    raise ValueError(
                        "Legacy 256-symbol Alban Armor format is no longer supported; "
                        "Base-512 Armor v2 requires the '𐕯' prefix."
                    )
                raise ValueError(f"Invalid Alban Armor prefix: {ch!r}")

            if self._saw_pad:
                raise ValueError("Unexpected characters after '=' padding in Alban Armor.")

            if ch == pad_char:
                if len(syms) == 0 or (len(syms) % 8) != 0:
                    raise ValueError("Invalid '=' padding position in Alban Armor.")
                self._saw_pad = True
                continue

            val = lookup.get(ch)
            if val is None:
                raise ValueError(f"Invalid character in Alban Unicode Armor: {ch!r}")
            syms.append(val)

        out = bytearray()
        if len(syms) > 8:
            flush_syms = ((len(syms) - 1) // 8) * 8
            for pos in range(0, flush_syms, 8):
                acc = 0
                for s in syms[pos : pos + 8]:
                    acc = (acc << 9) | s
                out.extend(acc.to_bytes(9, "big"))
            del syms[:flush_syms]
        return out

    def finalize(self) -> bytearray:
        if self._finalized:
            raise ValueError("Armor512Decoder is already finalized.")
        self._finalized = True
        if not self._saw_prefix:
            raise ValueError("Empty Alban Armor input.")

        syms = self._syms
        m = len(syms)
        out = bytearray()
        try:
            if self._saw_pad:
                if m != 8:
                    raise ValueError("Invalid '=' padding position in Alban Armor.")
                acc = 0
                for s in syms:
                    acc = (acc << 9) | s
                if (acc & 0xFF) != 0:
                    raise ValueError("Non-zero padding bits in Alban Armor.")
                out.extend((acc >> 8).to_bytes(8, "big"))
                return out

            if m == 0:
                return out
            if m == 8:
                acc = 0
                for s in syms:
                    acc = (acc << 9) | s
                out.extend(acc.to_bytes(9, "big"))
                return out
            if 1 <= m <= 7:
                acc = 0
                for s in syms:
                    acc = (acc << 9) | s
                pad_mask = (1 << m) - 1
                if (acc & pad_mask) != 0:
                    raise ValueError("Non-zero padding bits in Alban Armor.")
                out.extend((acc >> m).to_bytes(m, "big"))
                return out
            raise ValueError("Internal buffer invariant violated in Armor512Decoder.")
        finally:
            syms.clear()


class AlbanCore:
    """Alban v2.0 pure-Python-stdlib streaming AEAD core (1-Pass Chunk-Chained SIV, Locked-Scratch In-Place XOR)."""

    PROTOCOL_VERSION = "2.0"
    VERSION_MAJOR = 2
    VERSION_MINOR = 0
    PROTOCOL_TAG = b"ALBAN-v2.0|"
    MASTER_SALT = b"ALBAN-v2.0-MASTER"

    CIPHER_SUITE_SHAKE256_HMAC = 0x01

    FLAG_TEXT = 0x00
    FLAG_BINARY = 0x01
    ALLOWED_FLAGS = FLAG_BINARY

    NONCE_BYTES = 32
    CMT_BYTES = 32
    HEADER_PLAIN_BYTES = 16
    MAC_BYTES = 32
    WIRE_HEADER_BYTES = NONCE_BYTES + CMT_BYTES + HEADER_PLAIN_BYTES + MAC_BYTES  # 112 bytes
    CHUNK_META_BYTES = 12

    DEFAULT_CHUNK_LOG2 = 16
    DEFAULT_CHUNK_SIZE = 1 << DEFAULT_CHUNK_LOG2  # 65536 bytes
    MIN_CHUNK_LOG2 = 10  # 1 KiB
    MAX_CHUNK_LOG2 = 24  # 16 MiB
    MIN_PAD_BYTES = 64

    RAW_CHARS = (
        "𐔰𐔱𐔲𐔳𐔴𐔵𐔶𐔷𐔸𐔹𐔺𐔻𐔼𐔽𐔾𐔿𐕀𐕁𐕂𐕃𐕄𐕅𐕆𐕇𐕈𐕉𐕊𐕋𐕌𐕍𐕎𐕏𐕐𐕑𐕒𐕓𐕔𐕕𐕖𐕗𐕘𐕙𐕚𐕛𐕜𐕝𐕞𐕟𐕠𐕡𐕢𐕣"
        "∀∁∂∃∄∅∆∇∈∉∊∋∌∍∎∏∐∑−∓∔∕∖∗∘∙√∛∜∝∞∟∠∡∢∣∤∥∦∧∨∩∪∫∬∭∮∯∰∱∲∳∴∵∶∷∸∹∺∻∼∽∾∿≀"
        "≁≂≃≄≅≆≇≈≉≊≋≌≍≎≏≐≑≒≓≔≕≖≗≘≙≚≛≜≝≞≟≠≡≢≣≤≥≦≧≨≩≪≫≬≭≮≯≰≱≲≳≴≵≶≷≸≹≺≻≼≽≾"
        "≿⊀⊁⊂⊃⊄⊅⊆⊇⊈⊉⊊⊋⊌⊍⊎⊏⊐⊑⊒⊓⊔⊕⊖⊗⊘⊙⊚⊛⊜⊝⊞⊟⊠⊡⊢⊣⊤⊥⊦⊧⊨⊩⊪⊫⊬⊭⊮⊯⊰⊱⊲⊳⊴⊵⊶⊷⊸⊹⊺⊻"
        "⊼⊽⊾⊿⋀▀▂▃▄▅▆▇█▉▊▋▌▍▎▏▐░▒▓▔▕▖▗▘▙▚▛▜▝▞▟"
        "─━│┃┄┅┆┇┈┉┊┋┌┍┎┏┐┑┒┓└┕┖┗┘┙┚┛├┝┞┟┠┡┢┣┤┥┦"
        "┧┨┩┪┫┬┭┮┯┰┱┲┳┴┵┶┷┸┹┺┻┼┽┾┿╀╁╂╃╄╅╆╇╈╉╊╋╌╍╎╏═║╒╓╔╕╖╗╘╙╚╛╜╝╞╟╠╡╢╣╤"
        "╥╦╧╨╩╪╫╬╭╮╯╰╱╲╳╴╵╶╷╸╹╺╻╼╽╾╿"
        "⠁⠂⠃⠄⠅⠆⠇⠈⠉⠊⠋⠌⠍⠎⠏⠐⠑⠒⠓⠔⠕⠖⠗⠘⠙⠚⠛⠜⠝⠞"
        "⠟⠠⠡⠢⠣⠤⠥⠦⠧⠨⠩⠪⠫⠬⠭⠮⠯⠰⠱⠲⠳⠴⠵⠶⠷⠸⠹⠺⠻⠼⠽⠾⠿"
        "⡀⡁⡂⡃⡄⡅⡆⡇⡈⡉⡊⡋⡌⡍⡎⡏⡐⡑⡒⡓⡔⡕⡖⡗⡘⡙⡚⡛⡜⡝⡞⡟⡠⡡⡢⡣⡤⡥⡦⡧⡨⡩⡪⡫⡬"
    )
    ARMOR_CHARS: Tuple[str, ...] = tuple(RAW_CHARS)
    ARMOR_CHAR_TO_VAL: Dict[str, int] = {ch: idx for idx, ch in enumerate(ARMOR_CHARS)}
    ARMOR_V2_PREFIX: str = "\U0001056F"
    ARMOR_PAD_CHAR: str = "="

    assert len(ARMOR_CHARS) == 512 and len(ARMOR_CHAR_TO_VAL) == 512
    assert ARMOR_V2_PREFIX not in ARMOR_CHAR_TO_VAL and ARMOR_PAD_CHAR not in ARMOR_CHAR_TO_VAL
    assert all(ord(ch) >= 128 and ch != "\ufe0f" for ch in ARMOR_CHARS)

    @staticmethod
    def hkdf_extract(salt: bytes, ikm: RawKeyBuffer) -> bytes:
        return hmac.digest(salt, ikm, "sha256")

    @staticmethod
    def hkdf_expand(prk: RawKeyBuffer, info: bytes, length: int) -> bytes:
        if length < 0 or length > 255 * 32:
            raise ValueError("Invalid HKDF output length.")
        prk_ba = bytearray(prk) if isinstance(prk, memoryview) else None
        key_arg: Union[bytes, bytearray] = prk_ba if prk_ba is not None else prk  # type: ignore[assignment]
        t = b""
        okm = bytearray()
        i = 1
        try:
            while len(okm) < length:
                h = hmac.new(key_arg, digestmod="sha256")
                if t:
                    h.update(t)
                h.update(info)
                h.update(bytes([i]))
                t = h.digest()
                okm.extend(t)
                i += 1
            return bytes(okm[:length])
        finally:
            secure_wipe_buffer(okm)
            if prk_ba is not None:
                secure_wipe_buffer(prk_ba)

    @classmethod
    def padme_length(cls, plain_len: int, min_len: int = MIN_PAD_BYTES) -> int:
        """Compute canonical PADME padded length with a minimum byte floor."""
        if plain_len < 0:
            raise ValueError("plain_len must be non-negative.")
        if plain_len <= min_len:
            return min_len
        e = plain_len.bit_length() - 1
        s = e.bit_length()
        z = e - s
        if z <= 0:
            return plain_len
        mask = (1 << z) - 1
        return (plain_len + mask) & ~mask

    @classmethod
    def _derive_siv_key(cls, master_key_bytes: RawKeyBuffer) -> bytes:
        master_prk = cls.hkdf_extract(cls.MASTER_SALT, master_key_bytes)
        return cls.hkdf_expand(master_prk, b"alban-v2-siv", 32)

    @classmethod
    def _derive_session_keys(
        cls,
        master_key_bytes: RawKeyBuffer,
        session_nonce: RawKeyBuffer,
    ) -> Tuple[bytes, bytes, bytes, bytes, bytes]:
        sn_ba = bytearray(session_nonce) if isinstance(session_nonce, memoryview) else None
        try:
            h = hmac.new(sn_ba if sn_ba is not None else session_nonce, cls.PROTOCOL_TAG, "sha256")  # type: ignore[arg-type]
        finally:
            if sn_ba is not None:
                secure_wipe_buffer(sn_ba)
        h.update(master_key_bytes)
        session_prk = h.digest()
        cmt_key = cls.hkdf_expand(session_prk, b"alban-v2-cmt", 32)
        hdr_enc_key = cls.hkdf_expand(session_prk, b"alban-v2-hdr-enc", 32)
        hdr_mac_key = cls.hkdf_expand(session_prk, b"alban-v2-hdr-mac", 32)
        chk_enc_base = cls.hkdf_expand(session_prk, b"alban-v2-chk-enc", 32)
        chk_mac_base = cls.hkdf_expand(session_prk, b"alban-v2-chk-mac", 32)
        return cmt_key, hdr_enc_key, hdr_mac_key, chk_enc_base, chk_mac_base

    @classmethod
    def encrypt_stream(
        cls,
        src: BinaryIO,
        dst: BinaryIO,
        master_key: KeyBuffer,
        *,
        aad: bytes = b"",
        flags: int = FLAG_BINARY,
        total_bytes: Optional[int] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> int:
        """
        Encrypt any BinaryIO stream in 1 pass with O(1) RAM using Chunk-Chained SIV.
        Reads plaintext directly into a dedicated locked `SecureScratchBuffer`, performs
        in-place 64-bit XOR (zero `PyLongObject`), streams MAC/hash updates without
        concatenating key/body buffers, and deterministically wipes scratch memory on exit.
        """
        if flags & ~cls.ALLOWED_FLAGS:
            raise ValueError(f"Unsupported flags value: {flags:#x}")

        master_key_bytes = _normalize_master_key(master_key)
        chunk_size = cls.DEFAULT_CHUNK_SIZE
        aad_hash = hashlib.sha256(aad).digest()
        siv_key = cls._derive_siv_key(master_key_bytes)

        # Layout inside a single locked scratch slab (all primary regions 16-byte aligned):
        #   slot_a:    [0 : chunk_size]
        #   slot_b:    [chunk_size : 2*chunk_size]
        #   ks_slot:   [2*chunk_size : 3*chunk_size] (aligned keystream staging buffer)
        #   meta_slot: [3*chunk_size : 3*chunk_size + 16] (16 bytes for header or chunk meta)
        #   rand_slot: [3*chunk_size + 16 : 3*chunk_size + 48] (32 bytes for rand_nonce)
        off_b = chunk_size
        off_ks = 2 * chunk_size
        off_meta = 3 * chunk_size
        off_rand = 3 * chunk_size + 16
        scratch_total = off_rand + cls.NONCE_BYTES

        with SecureScratchBuffer(scratch_total) as scratch:
            sv = scratch.view
            slot_a = sv[0:chunk_size]
            slot_b = sv[off_b : off_b + chunk_size]
            ks_slot = sv[off_ks : off_ks + chunk_size]
            meta_slot = sv[off_meta : off_meta + 16]
            rand_slot = sv[off_rand : off_rand + cls.NONCE_BYTES]
            try:
                # Lookahead read of chunk 0 directly into locked slab
                curr_mv = slot_a
                next_mv = slot_b
                curr_len = _read_into_up_to(src, curr_mv, chunk_size)

                fill_csprng_buffer(rand_slot)
                hdr_ctx = struct.pack(
                    ">BBBBB",
                    cls.VERSION_MAJOR,
                    cls.VERSION_MINOR,
                    cls.CIPHER_SUITE_SHAKE256_HMAC,
                    flags,
                    cls.DEFAULT_CHUNK_LOG2,
                )

                h_c0 = hashlib.sha256()
                if curr_len > 0:
                    c0_slice = curr_mv[:curr_len]
                    try:
                        h_c0.update(c0_slice)
                    finally:
                        c0_slice.release()
                h_sn = hmac.new(siv_key, b"alban-v2-siv-init", "sha256")
                h_sn.update(rand_slot)
                h_sn.update(aad_hash)
                h_sn.update(hdr_ctx)
                h_sn.update(h_c0.digest())
                session_nonce = h_sn.digest()
                secure_wipe_buffer(rand_slot)

                cmt_key, hdr_enc_key, hdr_mac_key, chk_enc_base, chk_mac_base = cls._derive_session_keys(
                    master_key_bytes, session_nonce
                )

                h_cmt = hmac.new(cmt_key, b"alban-v2-cmt-v1", "sha256")
                h_cmt.update(session_nonce)
                h_cmt.update(aad_hash)
                key_commitment = h_cmt.digest()

                # Encrypt 16-byte header in-place inside meta_slot using aligned ks_slot
                secure_wipe_buffer(meta_slot)
                meta_slot[:5] = hdr_ctx
                h_hdr_ks = hashlib.shake_256()
                h_hdr_ks.update(hdr_enc_key)
                h_hdr_ks.update(b"alban-v2-hdr-ks")
                h_hdr_ks.update(session_nonce)
                ks_hdr = ks_slot[: cls.HEADER_PLAIN_BYTES]
                try:
                    ks_hdr[:] = h_hdr_ks.digest(cls.HEADER_PLAIN_BYTES)
                    _xor_into(meta_slot, ks_hdr)
                    secure_wipe_buffer(ks_hdr)
                finally:
                    ks_hdr.release()

                h_hmac = hmac.new(hdr_mac_key, b"alban-v2-hdr-mac", "sha256")
                h_hmac.update(session_nonce)
                h_hmac.update(key_commitment)
                h_hmac.update(aad_hash)
                h_hmac.update(meta_slot)
                header_mac = h_hmac.digest()

                dst.write(session_nonce)
                dst.write(key_commitment)
                dst.write(meta_slot)
                dst.write(header_mac)
                secure_wipe_buffer(meta_slot)
                wire_written = cls.WIRE_HEADER_BYTES

                chain_digest = session_nonce
                chunk_idx = 0
                total_plain_len = curr_len
                processed_plain = 0

                def emit_chunk(buf_mv: memoryview, data_len: int, pad_len: int, is_final: int) -> None:
                    nonlocal chain_digest, chunk_idx, wire_written, processed_plain
                    body_len = data_len + pad_len
                    # Zero trailing padding bytes directly in locked buffer
                    if pad_len > 0:
                        pad_mv = buf_mv[data_len:body_len]
                        try:
                            secure_wipe_buffer(pad_mv)
                        finally:
                            pad_mv.release()

                    meta12 = meta_slot[: cls.CHUNK_META_BYTES]
                    body_mv = buf_mv[:body_len]
                    try:
                        struct.pack_into(">B3sII", meta12, 0, is_final, b"\x00\x00\x00", data_len, pad_len)

                        idx_be = struct.pack(">Q", chunk_idx)
                        h_body = hashlib.sha256()
                        h_body.update(meta12)
                        h_body.update(body_mv)

                        h_cn = hmac.new(siv_key, b"alban-v2-siv-chk", "sha256")
                        h_cn.update(chain_digest)
                        h_cn.update(idx_be)
                        h_cn.update(h_body.digest())
                        chunk_nonce_i = h_cn.digest()

                        h_ce = hmac.new(chk_enc_base, idx_be, "sha256")
                        h_ce.update(chunk_nonce_i)
                        chk_enc_i = h_ce.digest()

                        h_cm = hmac.new(chk_mac_base, idx_be, "sha256")
                        h_cm.update(chunk_nonce_i)
                        chk_mac_i = h_cm.digest()

                        h_ks = hashlib.shake_256()
                        h_ks.update(chk_enc_i)
                        h_ks.update(b"alban-v2-chk-ks")
                        h_ks.update(session_nonce)
                        h_ks.update(idx_be)
                        ks_raw = h_ks.digest(cls.CHUNK_META_BYTES + body_len)
                        ks_mv = memoryview(ks_raw)
                        ks_meta_aligned = ks_slot[: cls.CHUNK_META_BYTES]
                        ks_body_aligned = ks_slot[:body_len]
                        try:
                            # Stage into page-aligned ks_slot so 64-bit word XOR is strictly aligned on all CPUs
                            ks_meta_aligned[:] = ks_mv[: cls.CHUNK_META_BYTES]
                            _xor_into(meta12, ks_meta_aligned)
                            ks_body_aligned[:] = ks_mv[cls.CHUNK_META_BYTES :]
                            _xor_into(body_mv, ks_body_aligned)
                        finally:
                            ks_wipe = ks_slot[: max(cls.CHUNK_META_BYTES, body_len)]
                            try:
                                secure_wipe_buffer(ks_wipe)
                            finally:
                                ks_wipe.release()
                            ks_meta_aligned.release()
                            ks_body_aligned.release()
                            ks_mv.release()
                        del ks_raw

                        h_tag = hmac.new(chk_mac_i, b"alban-v2-chk-mac", "sha256")
                        h_tag.update(session_nonce)
                        h_tag.update(key_commitment)
                        h_tag.update(aad_hash)
                        h_tag.update(idx_be)
                        h_tag.update(chunk_nonce_i)
                        h_tag.update(meta12)
                        h_tag.update(body_mv)
                        chunk_mac_i = h_tag.digest()

                        dst.write(chunk_nonce_i)
                        dst.write(meta12)
                        dst.write(body_mv)
                        dst.write(chunk_mac_i)
                        wire_written += cls.NONCE_BYTES + cls.CHUNK_META_BYTES + body_len + cls.MAC_BYTES

                        # Wipe ciphertext/meta slot before reuse
                        secure_wipe_buffer(body_mv)
                        secure_wipe_buffer(meta12)

                        chain_digest = chunk_mac_i
                        chunk_idx += 1
                        processed_plain += data_len
                        if progress_cb is not None:
                            progress_cb(processed_plain, total_bytes)
                    finally:
                        meta12.release()
                        body_mv.release()

                while True:
                    next_len = _read_into_up_to(src, next_mv, chunk_size) if curr_len == chunk_size else 0
                    if next_len > 0:
                        emit_chunk(curr_mv, curr_len, 0, 0)
                        curr_mv, next_mv = next_mv, curr_mv
                        curr_len = next_len
                        total_plain_len += curr_len
                        continue

                    # EOF reached; compute canonical PADME padding
                    padded_len = cls.padme_length(total_plain_len, cls.MIN_PAD_BYTES)
                    remaining_pad = padded_len - total_plain_len

                    if curr_len == chunk_size and remaining_pad > 0:
                        emit_chunk(curr_mv, curr_len, 0, 0)
                        curr_len = 0

                    if curr_len > 0 or remaining_pad > 0:
                        space = chunk_size - curr_len
                        first_pad = min(remaining_pad, space)
                        remaining_pad -= first_pad
                        emit_chunk(curr_mv, curr_len, first_pad, 1 if remaining_pad == 0 else 0)

                        while remaining_pad > 0:
                            take = min(remaining_pad, chunk_size)
                            remaining_pad -= take
                            emit_chunk(curr_mv, 0, take, 1 if remaining_pad == 0 else 0)
                    break

                if progress_cb is not None:
                    final_total = total_bytes if total_bytes is not None else total_plain_len
                    progress_cb(final_total, final_total)

                return wire_written
            except BaseException as exc:
                clear_exception_traceback(exc)
                raise
            finally:
                slot_a.release()
                slot_b.release()
                ks_slot.release()
                meta_slot.release()
                rand_slot.release()

    @classmethod
    def _verify_header_macs(
        cls,
        session_nonce: bytes,
        key_commitment: bytes,
        enc_header_mv: memoryview,
        header_mac_mv: memoryview,
        cmt_key: bytes,
        hdr_mac_key: bytes,
        aad_hash: bytes,
        *,
        log_failures: bool,
    ) -> Tuple[bool, bool]:
        h_cmt = hmac.new(cmt_key, b"alban-v2-cmt-v1", "sha256")
        h_cmt.update(session_nonce)
        h_cmt.update(aad_hash)
        if not hmac.compare_digest(key_commitment, h_cmt.digest()):
            if log_failures:
                logger.debug("Decryption failed: CMT-4 key commitment mismatch.")
            return False, False

        h_hmac = hmac.new(hdr_mac_key, b"alban-v2-hdr-mac", "sha256")
        h_hmac.update(session_nonce)
        h_hmac.update(key_commitment)
        h_hmac.update(aad_hash)
        h_hmac.update(enc_header_mv)
        if not hmac.compare_digest(header_mac_mv, h_hmac.digest()):
            if log_failures:
                logger.debug("Decryption failed: header MAC verification failed.")
            return True, False

        return True, True

    @classmethod
    def _authenticate_wire_header(
        cls,
        header_raw: RawKeyBuffer,
        master_key_bytes: RawKeyBuffer,
        aad_hash: bytes,
    ) -> Tuple[bytes, bytes, bytes, bytes, int, int]:
        hdr_mv = memoryview(header_raw).cast("B")
        try:
            session_nonce = bytes(hdr_mv[:32])
            key_commitment = bytes(hdr_mv[32:64])
            enc_header_mv = hdr_mv[64:80]
            header_mac_mv = hdr_mv[80:112]
            try:
                cmt_key, hdr_enc_key, hdr_mac_key, chk_enc_base, chk_mac_base = cls._derive_session_keys(
                    master_key_bytes, session_nonce
                )

                cmt_ok, mac_ok = cls._verify_header_macs(
                    session_nonce,
                    key_commitment,
                    enc_header_mv,
                    header_mac_mv,
                    cmt_key,
                    hdr_mac_key,
                    aad_hash,
                    log_failures=True,
                )
                if not cmt_ok:
                    raise AlbanDecryptionError(
                        "Decryption failed: authentication failed (wrong key, AAD, or corrupted data)."
                    )
                if not mac_ok:
                    raise AlbanDecryptionError("Decryption failed: authentication failed (corrupted header).")

                with SecureScratchBuffer(32) as hdr_sb:
                    hdr_buf_mv = hdr_sb.view[: cls.HEADER_PLAIN_BYTES]
                    hdr_ks_mv = hdr_sb.view[16 : 16 + cls.HEADER_PLAIN_BYTES]
                    try:
                        hdr_buf_mv[:] = enc_header_mv
                        h_ks = hashlib.shake_256()
                        h_ks.update(hdr_enc_key)
                        h_ks.update(b"alban-v2-hdr-ks")
                        h_ks.update(session_nonce)
                        hdr_ks_mv[:] = h_ks.digest(cls.HEADER_PLAIN_BYTES)
                        _xor_into(hdr_buf_mv, hdr_ks_mv)
                        ver_maj, ver_min, cipher_suite_id, flags, chunk_log2 = struct.unpack_from(
                            ">BBBBB", hdr_buf_mv, 0
                        )
                        reserved_mv = hdr_buf_mv[5:16]
                        try:
                            reserved_ok = _is_all_zero_ct(reserved_mv)
                        finally:
                            reserved_mv.release()
                    finally:
                        hdr_buf_mv.release()
                        hdr_ks_mv.release()

                if (
                    ver_maj != cls.VERSION_MAJOR
                    or ver_min != cls.VERSION_MINOR
                    or cipher_suite_id != cls.CIPHER_SUITE_SHAKE256_HMAC
                    or (flags & ~cls.ALLOWED_FLAGS) != 0
                    or not (cls.MIN_CHUNK_LOG2 <= chunk_log2 <= cls.MAX_CHUNK_LOG2)
                    or not reserved_ok
                ):
                    logger.debug("Decryption failed: invalid authenticated header fields.")
                    raise AlbanDecryptionError("Decryption failed: unsupported or malformed header.")

                return (
                    session_nonce,
                    key_commitment,
                    chk_enc_base,
                    chk_mac_base,
                    flags,
                    1 << chunk_log2,
                )
            finally:
                enc_header_mv.release()
                header_mac_mv.release()
        finally:
            hdr_mv.release()

    @classmethod
    def verify_header(
        cls,
        header_bytes: RawKeyBuffer,
        master_key: KeyBuffer,
        *,
        aad: bytes = b"",
    ) -> DecryptMetadata:
        """Authenticate a 112-byte wire header in O(1) without reading chunk payload bytes."""
        master_key_bytes = _normalize_master_key(master_key)
        if len(header_bytes) < cls.WIRE_HEADER_BYTES:
            logger.debug("Header verification failed: truncated wire header.")
            raise AlbanDecryptionError("Decryption failed: invalid or truncated ciphertext.")
        aad_hash = hashlib.sha256(aad).digest()
        hdr_mv = memoryview(header_bytes).cast("B")
        try:
            head_112 = hdr_mv[: cls.WIRE_HEADER_BYTES]
            try:
                _, _, _, _, flags, _ = cls._authenticate_wire_header(
                    head_112,
                    master_key_bytes,
                    aad_hash,
                )
            finally:
                head_112.release()
        finally:
            hdr_mv.release()
        return DecryptMetadata(
            flags=flags,
            plain_len=0,
            padded_len=0,
        )

    @classmethod
    def decrypt_stream(
        cls,
        src: BinaryIO,
        dst: BinaryIO,
        master_key: KeyBuffer,
        *,
        aad: bytes = b"",
        total_bytes: Optional[int] = None,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> DecryptMetadata:
        """
        Verify CMT-4, header MAC, per-chunk MACs, Chunk-Chained SIV nonces, and canonical PADME
        while decrypting in-place inside a dedicated locked `SecureScratchBuffer` (zero `PyLongObject`).
        """
        master_key_bytes = _normalize_master_key(master_key)
        aad_hash = hashlib.sha256(aad).digest()
        siv_key = cls._derive_siv_key(master_key_bytes)

        header_buf = bytearray(cls.WIRE_HEADER_BYTES)
        header_mv = memoryview(header_buf)
        try:
            if not _read_into_exact(src, header_mv, cls.WIRE_HEADER_BYTES):
                logger.debug("Decryption failed: truncated wire header.")
                raise AlbanDecryptionError("Decryption failed: invalid or truncated ciphertext.")
            (
                session_nonce,
                key_commitment,
                chk_enc_base,
                chk_mac_base,
                flags,
                chunk_size,
            ) = cls._authenticate_wire_header(header_mv, master_key_bytes, aad_hash)
        finally:
            header_mv.release()
            secure_wipe_buffer(header_buf)

        # Layout inside a single locked scratch slab (all primary regions 16-byte aligned):
        #   body_slot:   [0 : chunk_size]
        #   ks_slot:     [chunk_size : 2*chunk_size] (aligned keystream staging buffer)
        #   meta_slot:   [2*chunk_size : 2*chunk_size + 16] (decrypted chunk metadata)
        #   prefix_slot: [2*chunk_size + 16 : 2*chunk_size + 60] (32B chunk_nonce_i + 12B enc_chunk_meta)
        #   mac_slot:    [2*chunk_size + 64 : 2*chunk_size + 96] (32B chunk_mac_i)
        off_ks = chunk_size
        off_meta = 2 * chunk_size
        off_prefix = 2 * chunk_size + 16
        off_mac = 2 * chunk_size + 64
        scratch_total = off_mac + cls.MAC_BYTES

        chain_digest = session_nonce
        chunk_idx = 0
        total_plain_len = 0
        total_padded_len = 0
        wire_processed = cls.WIRE_HEADER_BYTES
        seen_padding = False

        with SecureScratchBuffer(scratch_total) as scratch:
            sv = scratch.view
            body_slot = sv[0:chunk_size]
            ks_slot = sv[off_ks : off_ks + chunk_size]
            meta_slot = sv[off_meta : off_meta + cls.CHUNK_META_BYTES]
            prefix_slot = sv[off_prefix : off_prefix + cls.NONCE_BYTES + cls.CHUNK_META_BYTES]
            chunk_nonce_mv = prefix_slot[: cls.NONCE_BYTES]
            enc_meta_mv = prefix_slot[cls.NONCE_BYTES :]
            mac_slot = sv[off_mac : off_mac + cls.MAC_BYTES]
            try:
                while True:
                    if not _read_into_exact(src, prefix_slot, cls.NONCE_BYTES + cls.CHUNK_META_BYTES):
                        logger.debug("Decryption failed: unexpected EOF reading chunk %d.", chunk_idx)
                        raise AlbanDecryptionError("Decryption failed: truncated ciphertext stream.")

                    idx_be = struct.pack(">Q", chunk_idx)

                    h_ce = hmac.new(chk_enc_base, idx_be, "sha256")
                    h_ce.update(chunk_nonce_mv)
                    chk_enc_i = h_ce.digest()

                    h_cm = hmac.new(chk_mac_base, idx_be, "sha256")
                    h_cm.update(chunk_nonce_mv)
                    chk_mac_i = h_cm.digest()

                    # Build single SHAKE-256 sponge state; reuse for both metadata and full body keystream
                    h_ks = hashlib.shake_256()
                    h_ks.update(chk_enc_i)
                    h_ks.update(b"alban-v2-chk-ks")
                    h_ks.update(session_nonce)
                    h_ks.update(idx_be)

                    meta_slot[:] = enc_meta_mv
                    ks_meta_aligned = ks_slot[: cls.CHUNK_META_BYTES]
                    try:
                        ks_meta_aligned[:] = h_ks.digest(cls.CHUNK_META_BYTES)
                        _xor_into(meta_slot, ks_meta_aligned)
                        secure_wipe_buffer(ks_meta_aligned)
                    finally:
                        ks_meta_aligned.release()
                    is_final, meta_reserved, data_len, pad_len = struct.unpack_from(">B3sII", meta_slot, 0)

                    body_len = data_len + pad_len
                    if (
                        meta_reserved != b"\x00\x00\x00"
                        or is_final not in (0, 1)
                        or body_len < 1
                        or body_len > chunk_size
                        or (is_final == 0 and body_len != chunk_size)
                    ):
                        secure_wipe_buffer(meta_slot)
                        logger.debug("Decryption failed: invalid chunk metadata at chunk %d.", chunk_idx)
                        raise AlbanDecryptionError("Decryption failed: authentication failed (corrupted chunk).")

                    body_mv = body_slot[:body_len]
                    try:
                        if not _read_into_exact(src, body_mv, body_len) or not _read_into_exact(
                            src, mac_slot, cls.MAC_BYTES
                        ):
                            logger.debug("Decryption failed: truncated chunk body/MAC at chunk %d.", chunk_idx)
                            raise AlbanDecryptionError("Decryption failed: truncated ciphertext stream.")

                        # Authenticate chunk MAC BEFORE decrypting body
                        h_tag = hmac.new(chk_mac_i, b"alban-v2-chk-mac", "sha256")
                        h_tag.update(session_nonce)
                        h_tag.update(key_commitment)
                        h_tag.update(aad_hash)
                        h_tag.update(idx_be)
                        h_tag.update(chunk_nonce_mv)
                        h_tag.update(enc_meta_mv)
                        h_tag.update(body_mv)
                        if not hmac.compare_digest(mac_slot, h_tag.digest()):
                            logger.debug("Decryption failed: chunk MAC mismatch at chunk %d.", chunk_idx)
                            raise AlbanDecryptionError("Decryption failed: authentication failed (corrupted chunk).")

                        if seen_padding and data_len > 0:
                            logger.debug("Decryption failed: non-trailing data after padding at chunk %d.", chunk_idx)
                            raise AlbanDecryptionError("Decryption failed: invalid padding layout.")
                        if pad_len > 0:
                            seen_padding = True

                        # Squeeze full keystream into page-aligned ks_slot and XOR body in-place
                        ks_raw = h_ks.digest(cls.CHUNK_META_BYTES + body_len)
                        ks_mv = memoryview(ks_raw)
                        ks_body_aligned = ks_slot[:body_len]
                        try:
                            ks_body_aligned[:] = ks_mv[cls.CHUNK_META_BYTES :]
                            _xor_into(body_mv, ks_body_aligned)
                            secure_wipe_buffer(ks_body_aligned)
                        finally:
                            ks_body_aligned.release()
                            ks_mv.release()
                        del ks_raw

                        # Verify Chunk-Chained SIV equation BEFORE checking padding or emitting plaintext
                        h_body = hashlib.sha256()
                        h_body.update(meta_slot)
                        h_body.update(body_mv)

                        h_cn = hmac.new(siv_key, b"alban-v2-siv-chk", "sha256")
                        h_cn.update(chain_digest)
                        h_cn.update(idx_be)
                        h_cn.update(h_body.digest())
                        if not hmac.compare_digest(chunk_nonce_mv, h_cn.digest()):
                            logger.debug("Decryption failed: chunk SIV chain mismatch at chunk %d.", chunk_idx)
                            raise AlbanDecryptionError(
                                "Decryption failed: authentication failed (broken chunk SIV chain)."
                            )

                        if pad_len > 0:
                            pad_mv = body_mv[data_len:body_len]
                            try:
                                pad_ok = _is_all_zero_ct(pad_mv)
                            finally:
                                pad_mv.release()
                            if not pad_ok:
                                logger.debug("Decryption failed: non-zero padding bytes at chunk %d.", chunk_idx)
                                raise AlbanDecryptionError("Decryption failed: invalid padding bytes.")

                        if data_len > 0:
                            plain_mv = body_mv[:data_len]
                            try:
                                dst.write(plain_mv)
                            finally:
                                plain_mv.release()

                        chain_digest = bytes(mac_slot)
                    finally:
                        secure_wipe_buffer(body_mv)
                        secure_wipe_buffer(meta_slot)
                        secure_wipe_buffer(mac_slot)
                        body_mv.release()

                    total_plain_len += data_len
                    total_padded_len += body_len
                    wire_processed += cls.NONCE_BYTES + cls.CHUNK_META_BYTES + body_len + cls.MAC_BYTES
                    chunk_idx += 1

                    if progress_cb is not None:
                        progress_cb(wire_processed, total_bytes)

                    if is_final == 1:
                        if src.read(1) != b"":
                            logger.debug("Decryption failed: unexpected trailing data after final chunk.")
                            raise AlbanDecryptionError(
                                "Decryption failed: unexpected trailing bytes after final chunk."
                            )
                        expected_padded = cls.padme_length(total_plain_len, cls.MIN_PAD_BYTES)
                        if total_padded_len != expected_padded:
                            logger.debug(
                                "Decryption failed: canonical PADME length mismatch (%d != %d).",
                                total_padded_len,
                                expected_padded,
                            )
                            raise AlbanDecryptionError("Decryption failed: canonical padding length mismatch.")
                        break

                if progress_cb is not None:
                    final_total = total_bytes if total_bytes is not None else wire_processed
                    progress_cb(final_total, final_total)

                return DecryptMetadata(
                    flags=flags,
                    plain_len=total_plain_len,
                    padded_len=total_padded_len,
                )
            except BaseException as exc:
                clear_exception_traceback(exc)
                raise
            finally:
                body_slot.release()
                ks_slot.release()
                meta_slot.release()
                chunk_nonce_mv.release()
                enc_meta_mv.release()
                prefix_slot.release()
                mac_slot.release()

    @classmethod
    def encrypt_bytes(
        cls,
        data: Union[bytes, bytearray, memoryview],
        master_key: KeyBuffer,
        *,
        aad: bytes = b"",
        flags: int = FLAG_BINARY,
        progress_cb: Optional[ProgressCallback] = None,
    ) -> bytes:
        with MemoryViewReader(data) as src:
            dst = io.BytesIO()
            cls.encrypt_stream(
                src,  # type: ignore[arg-type]
                dst,
                master_key,
                aad=aad,
                flags=flags,
                total_bytes=len(data),
                progress_cb=progress_cb,
            )
            return dst.getvalue()

    @classmethod
    def decrypt_to_sink(
        cls,
        wire_bytes: Union[bytes, bytearray, memoryview],
        master_key: KeyBuffer,
        sink: SecureBufferSink,
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> DecryptMetadata:
        """Decrypt wire bytes directly into a locked `SecureBufferSink` (zero `io.BytesIO` plaintext copy)."""
        with MemoryViewReader(wire_bytes) as src:
            return cls.decrypt_stream(
                src,  # type: ignore[arg-type]
                sink,  # type: ignore[arg-type]
                master_key,
                aad=aad,
                total_bytes=len(wire_bytes),
                progress_cb=progress_cb,
            )

    @classmethod
    def decrypt_bytearray(
        cls,
        wire_bytes: Union[bytes, bytearray, memoryview],
        master_key: KeyBuffer,
        *,
        aad: bytes = b"",
        progress_cb: Optional[ProgressCallback] = None,
    ) -> Tuple[bytearray, DecryptMetadata]:
        """Decrypt wire bytes into a wipeable `bytearray` via a locked `SecureBufferSink`."""
        with SecureBufferSink(max(len(wire_bytes), 4096)) as sink:
            meta = cls.decrypt_to_sink(
                wire_bytes,
                master_key,
                sink,
                aad=aad,
                progress_cb=progress_cb,
            )
            return sink.to_bytearray(), meta

    @classmethod
    def match_key_index_for_header(
        cls,
        header_bytes: RawKeyBuffer,
        candidate_keys: Sequence[KeyBuffer],
        *,
        aad: bytes = b"",
    ) -> Optional[int]:
        """Identify the index of the candidate key matching a 112-byte wire header via CMT-4 + header MAC."""
        if len(header_bytes) < cls.WIRE_HEADER_BYTES:
            return None

        hdr_mv = memoryview(header_bytes).cast("B")
        try:
            session_nonce = bytes(hdr_mv[:32])
            key_commitment = bytes(hdr_mv[32:64])
            enc_header_mv = hdr_mv[64:80]
            header_mac_mv = hdr_mv[80:112]
            aad_hash = hashlib.sha256(aad).digest()
            try:
                for idx, candidate in enumerate(candidate_keys):
                    try:
                        key_bytes = _normalize_master_key(candidate)
                    except ValueError:
                        continue
                    cmt_key, _, hdr_mac_key, _, _ = cls._derive_session_keys(key_bytes, session_nonce)
                    cmt_ok, mac_ok = cls._verify_header_macs(
                        session_nonce,
                        key_commitment,
                        enc_header_mv,
                        header_mac_mv,
                        cmt_key,
                        hdr_mac_key,
                        aad_hash,
                        log_failures=False,
                    )
                    if cmt_ok and mac_ok:
                        return idx
                return None
            finally:
                enc_header_mv.release()
                header_mac_mv.release()
        finally:
            hdr_mv.release()

    @classmethod
    def armor_encode(cls, wire_bytes: RawKeyBuffer) -> str:
        enc = Armor512Encoder()
        return enc.feed(wire_bytes) + enc.finalize()

    @classmethod
    def armor_decode(cls, armored_text: str) -> bytes:
        dec = Armor512Decoder()
        out = dec.feed(armored_text)
        out.extend(dec.finalize())
        return bytes(out)
