# Alban (`v2.0` Wire Protocol · `ABK3` Binary Keyring · Split-Process Vault Agent)

**Alban** is a streaming authenticated encryption algorithm and multi-layer endpoint vault suite written in Python (`>= 3.10`). It combines a **100% pure-Python-stdlib 1-Pass Chunk-Chained SIV AEAD cipher** (`AlbanCore`) with OS-level memory hardening (`SecureKeyArena`), a zero-JSON binary v3 keyring (`ABK3`), and a split-process **Headless Vault Agent** architecture engineered to push CPython secret-residue mitigation to the OS process boundary.

> [!IMPORTANT]
> **Cryptographic Transparency Notice:** `AlbanCore` intentionally implements a custom pure-stdlib symmetric AEAD construction (`SHAKE-256` keystreams + `HMAC-SHA256` authentication + `HKDF-SHA256` subkey derivation + CMT-4 key commitment + canonical PADMÉ padding) so the core cryptographic engine requires **zero third-party C extensions**. While built exclusively from NIST/RFC-standardized hash and XOF primitives (`SHA-256`, `SHAKE-256`, `HMAC`, `HKDF`, `Argon2id` / `scrypt`), the composite `ALBAN-v2.0` protocol has not yet undergone independent third-party cryptanalysis. Evaluate accordingly for high-assurance production deployments.

---

## Key Capabilities

- **1-Pass Chunk-Chained SIV Streaming AEAD (`v2.0`)** — O(1) RAM encryption and decryption of arbitrarily large streams in 64 KiB chunks (configurable `1 KiB`–`16 MiB`), authenticating a 256-bit CMT-4 key commitment, encrypted header metadata, Associated Authenticated Data (AAD), per-chunk Encrypt-then-MAC tags, and deterministic Chunk-Chained SIV nonces before emitting plaintext.
- **Canonical PADMÉ Length Hiding & Base-512 Unicode Armor v2** — Deterministic zero-padding (`64 B` floor) masks exact payload lengths with at most ~12% overhead, paired with Raw Binary, strict RFC 4648 Base64url, or canonical Base-512 `Alban Unicode Armor v2` (`𐕯` prefix + 512 non-emoji Unicode symbols at 9 bits/symbol).
- **Split-Process Headless Vault Agent & Ephemeral KDF** — Neither the Desktop GUI (`alban_app.py`) nor the interactive CLI (`alban_cli.py`) ever holds master or wrapping keys in memory. Keys live exclusively inside a headless `alban_agent.py --mode agent` subprocess protected by a restricted Windows Process DACL (`PROCESS_VM_READ`/`WRITE`/`DUP_HANDLE` stripped) or Linux `prctl(PR_SET_DUMPABLE, 0)`. Every `256 MiB` Argon2id/scrypt derivation runs in a short-lived `--mode kdf` worker that exits immediately (`os._exit(0)`), and locking terminates the Vault Agent process completely.
- **Guard-Paged & Idle-Encrypted Key Slabs (`SecureKeyArena`)** — 512-bit CSPRNG epoch keys reside in page-aligned OS memory flanked by `PAGE_NOACCESS` / `PROT_NONE` guard pages, pinned via `VirtualLock` / `mlock` (`+ MADV_DONTDUMP` / `MADV_WIPEONFORK`), encrypted in RAM while idle via Windows `CryptProtectMemory`, and sealed `PAGE_NOACCESS` when not actively borrowed.
- **Versioned Binary v3 (`ABK3`) Keyring & Optional 2FA Keyfiles** — Supports non-destructive password/2FA re-wrapping, seamless key rotation (`Epoch #N+1`), forward-secret epoch retirement, and streaming 256-bit `SHA-256 + HMAC-SHA256` 2FA keyfile mixing with zero JSON or `str` key copies.

---

## System Architecture

Alban is organized into five strictly ordered layers across six root-level modules ([`alban_security.py`](./alban_security.py), [`alban_core.py`](./alban_core.py), [`alban_vault.py`](./alban_vault.py), [`alban_agent.py`](./alban_agent.py), [`alban_cli.py`](./alban_cli.py), [`alban_app.py`](./alban_app.py)):

```mermaid
flowchart TD
    CLI["alban_cli.py (Zero Master Keys — VaultAgentClient)"] --> AGENT["alban_agent.py (--mode agent, Restricted DACL, Zero GUI)"]
    GUI["alban_app.py (Zero Master Keys — VaultAgentClient)"] --> AGENT
    CLI -.->|"config, policy, 2FA keyfile, encoding"| VAULT["alban_vault.py (Binary v3 ABK3 Keyring)"]
    GUI -.->|"config, policy, 2FA keyfile, paths"| VAULT
    CLI -.-> CORE["alban_core.py (In-Place Locked-Scratch AEAD SIV)"]
    GUI -.-> CORE
    CLI -.-> SEC["alban_security.py (Guard Pages + CryptProtectMemory + PAGE_NOACCESS)"]
    GUI -.-> SEC
    AGENT --> KDF["alban_agent.py (--mode kdf, Ephemeral 256 MiB Subprocess -> Exit)"]
    AGENT --> VAULT
    AGENT -.-> CORE
    AGENT -.-> SEC
    VAULT --> CORE
    VAULT --> SEC
    CORE --> SEC
    VAULT --> CFG["alban_config.json (APP_DIR, runtime)"]
    VAULT --> KEY["master.key.enc (32B salt || v3 Binary ABK3 Keyring)"]
    VAULT -.-> KF["Optional 2FA Keyfile (512-bit CSPRNG -> 256-bit SHA-256 + HMAC-SHA256)"]
```

### Module Layers & Invariants

- **Layer 0 — OS & Memory Hardening Leaf ([`alban_security.py`](./alban_security.py))**
  - **Interface:** `secure_wipe_buffer`, `fill_csprng_buffer`, `clear_exception_traceback`, `trim_process_heap`, `SecureScratchBuffer`, `SecureKeyArena`, `harden_process`, `enable_windows_ansi`, `ClipboardGuard`, `set_capture_protection`, `is_windows_session_locked`, `HardeningReport`, `ControlStatus`, `KeyWipedError`.
  - **Invariants:** Stdlib-only (`ctypes`), zero upward Alban or GUI imports, zero dynamic `ctypes` array-type cache growth on variable-length wipes or clipboard reads, private `WinDLL(..., use_last_error=True)` / `CDLL(None, use_errno=True)` bindings.
- **Layer 1 — Core Cryptographic Engine ([`alban_core.py`](./alban_core.py))**
  - **Interface:** `AlbanCore`, `Armor512Encoder`, `Armor512Decoder`, `DecryptMetadata`, `AlbanDecryptionError`, `MemoryViewReader`, `SecureBufferSink`, `configure_file_logging`, `disable_file_logging`, `is_file_logging_enabled`.
  - **Invariants:** Pure Python stdlib; `encrypt_stream` and `decrypt_stream` stage keystreams and chunks inside a single page-aligned `SecureScratchBuffer`, execute strictly aligned 64-bit in-place XOR (`_xor_into`, zero `PyLongObject` big-int churn), verify Encrypt-then-MAC tags prior to decryption, verify Chunk-Chained SIV nonces and constant-time zero padding (`_is_all_zero_ct`) prior to emitting plaintext, and scrub unwound stack frames on error.
- **Layer 2 — Binary v3 Vault & Keyring ([`alban_vault.py`](./alban_vault.py))**
  - **Interface:** `AlbanVault`, `MasterKeyring`, `KeyEpoch`, `DecryptedPayload`, `PasswordAssessment`, `estimate_password_entropy`, `generate_strong_password`, `atomic_output_file`, `load_config`, `save_config`, `clear_traces`.
  - **Invariants:** Binary `ABK3` keyring format stores raw 512-bit CSPRNG epoch keys directly inside `SecureKeyArena` without ever creating JSON or `str` copies; preserves the keyring's KDF profile across re-wrapping, rotation, and epoch retirement unless explicitly overridden.
- **Layer 2.5 — Split-Process Vault Agent & Ephemeral KDF ([`alban_agent.py`](./alban_agent.py))**
  - **Interface:** `VaultAgentClient`, `AgentKeyringInfo`, `AgentEpochInfo`, `run_ephemeral_kdf`, `--mode agent`, `--mode kdf`.
  - **Invariants:** Framed binary IPC over private inherited anonymous pipes (zero TCP sockets, zero named pipes, zero temp files, zero CLI-arg secrets); zero running agent processes while locked; clean mid-stream `_MSG_CANCEL` cancellation unlinking `.tmp` outputs.
- **Layer 3 — Interactive CLI & Desktop GUI ([`alban_cli.py`](./alban_cli.py), [`alban_app.py`](./alban_app.py))**
  - **Interface:** `AlbanCLI` (`--debug`), `read_password_into_buffer`; `AlbanApp` (`--debug`, `--allow-capture`), `GUILogHandler`.
  - **Invariants:** Zero master keys in UI/CLI memory; wipeable `bytearray` terminal password entry (`msvcrt.getwch` / `termios`, avoiding `getpass` $O(N^2)$ prefix strings); immediate GUI password widget scrubbing, fail-closed `Ctrl+C`/`Ctrl+X` routing through `ClipboardGuard`, re-entrancy guards on streaming panels, and bounded 500-line log ring buffers.

---

## Protocol `v2.0` & `ABK3` Wire Specification

### 1. Wire Stream Layout (`AlbanCore` v2.0)

Every ciphertext stream consists of a **112-byte authenticated header** followed by one or more authenticated chunks (zero unencrypted magic bytes on disk):

```text
+-----------------------------------------------------------------------------------+
|                          112-Byte Wire Header                                     |
|  session_nonce (32B) || key_commitment (32B) || enc_header (16B) || hdr_mac (32B) |
+-----------------------------------------------------------------------------------+
|                          Chunk i  (i = 0, 1, ..., N)                              |
|  chunk_nonce_i (32B) || enc_meta_i (12B) || chunk_cipher_i (L_i B) || mac_i (32B) |
+-----------------------------------------------------------------------------------+
```

- **Plaintext Header (`16B` before `SHAKE-256` XOR):** `ver_major=2 (1B) || ver_minor=0 (1B) || suite=0x01 (1B) || flags (1B) || chunk_log2=16 (1B) || reserved_zeros (11B)`.
- **Plaintext Chunk Metadata (`12B` before `SHAKE-256` XOR):** `is_final (1B: 0 or 1) || reserved_zeros (3B) || data_len (uint32 BE) || pad_len (uint32 BE)`.
- **Key Schedule & CMT-4 Commitment:**
  - `siv_key = HKDF-Expand(HMAC-SHA256("ALBAN-v2.0-MASTER", K), "alban-v2-siv", 32)`
  - `session_nonce = HMAC-SHA256(siv_key, "alban-v2-siv-init" || rand_32B || SHA256(AAD) || hdr_ctx_5B || SHA256(chunk_0_plain))`
  - `session_prk = HMAC-SHA256(session_nonce, "ALBAN-v2.0|" || K)` — expands via `HKDF-Expand` into independent 256-bit subkeys `cmt_key`, `hdr_enc_key`, `hdr_mac_key`, `chk_enc_base`, and `chk_mac_base`.
  - `key_commitment = HMAC-SHA256(cmt_key, "alban-v2-cmt-v1" || session_nonce || SHA256(AAD))`
- **Chunk-Chained SIV & Per-Chunk Authentication (`chain_0 = session_nonce`, `chain_{i+1} = mac_i`):**
  - `chunk_nonce_i = HMAC-SHA256(siv_key, "alban-v2-siv-chk" || chain_i || uint64_be(i) || SHA256(meta_i || plain_body_i))`
  - `chk_enc_i = HMAC-SHA256(chk_enc_base, uint64_be(i) || chunk_nonce_i)`
  - `chk_mac_i = HMAC-SHA256(chk_mac_base, uint64_be(i) || chunk_nonce_i)`
  - Keystream: `SHAKE-256(chk_enc_i || "alban-v2-chk-ks" || session_nonce || uint64_be(i))` (`12 + L_i` bytes).
  - Tag: `mac_i = HMAC-SHA256(chk_mac_i, "alban-v2-chk-mac" || session_nonce || key_commitment || SHA256(AAD) || uint64_be(i) || chunk_nonce_i || enc_meta_i || chunk_cipher_i)`.
  - On decryption, `mac_i` is verified **before** XOR decryption, and `chunk_nonce_i` is recomputed from `(siv_key, chain_i, i, meta_i, plain_body_i)` and verified in constant time **before** any plaintext bytes are written to the output sink.

### 2. Binary v3 Keyring Layout (`master.key.enc`)

```text
Salt (32B CSPRNG) || AlbanCore.encrypt_stream(ABK3_Binary_Payload, wrapping_key, AAD="ALBAN-MASTER-KEY-v3|<kdf_profile>|<pw|pw+kf>")
```

Inside the encrypted payload, `ABK3` packs:
- **Keyring Header (`16B`):** `"ABK3" (4B) || version=3 (uint16 BE) || active_epoch (uint32 BE) || epoch_count (uint16 BE) || reserved_zeros (4B)`
- **Repeated Epoch Entries (`16B + key_len` each):** `epoch_id (uint32 BE) || created_ts (uint64 BE) || key_len=64 (uint16 BE) || reserved=0 (uint16 BE) || raw_epoch_key (64B)`

---

## Requirements & Installation

### Prerequisites
- **Python `>= 3.10`** (`3.10` – `3.14` supported)
- **Operating Systems:** Windows 10/11 (full endpoint hardening), Linux, macOS
- **Linux GUI Prerequisite (Debian/Ubuntu):** Install system `tkinter` support before launching the desktop app:
  ```bash
  sudo apt-get update && sudo apt-get install -y python3-tk
  ```

### Option A — Full Installation (Desktop GUI + CLI + Argon2id)
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt
```
*(Or via `pyproject.toml`: `pip install ".[gui]"`)*

### Option B — Headless / CLI-Only Installation (Zero GUI Packages)
`alban_cli.py`, `alban_agent.py`, `alban_vault.py`, `alban_core.py`, and `alban_security.py` require **zero GUI libraries**:
```bash
pip install argon2-cffi>=23.1.0
```
*(Even if `argon2-cffi` is omitted on an air-gapped machine, `AlbanVault` automatically falls back to strengthened stdlib `hashlib.scrypt` at `256 MiB` RAM: `N=2^18, r=8, p=1`.)*

---

## Quick Start & Usage

### 1. Desktop GUI (`alban_app.py`)
```bash
python alban_app.py
```
Optional session-only flags:
- `python alban_app.py --debug` — Enables session-only debug logging to `alban_debug.log` (resets to `OFF` on restart).
- `python alban_app.py --allow-capture` — Temporarily disables Windows `WDA_EXCLUDEFROMCAPTURE` for screen-sharing or accessibility tools.

### 2. Interactive Terminal Suite (`alban_cli.py`)
```bash
python alban_cli.py
```
Supports creating/unlocking `ABK3` keyrings, standalone 512-bit 2FA keyfiles, epoch rotation/retirement, wipeable `bytearray` password input, text encryption (`base64` / `armor`), O(1) RAM file streaming (`binary` / `base64` / `armor`), and live endpoint security posture inspection.

### 3. Programmatic Core Cipher Usage (`AlbanCore`)
```python
from alban_core import AlbanCore
from alban_security import SecureKeyArena, fill_csprng_buffer, secure_wipe_buffer

raw_key = bytearray(64)
fill_csprng_buffer(raw_key)
arena = SecureKeyArena([raw_key])
secure_wipe_buffer(raw_key)

off, length = arena.slice_ranges[0]
with arena.borrow(off, length) as key_mv:
    ciphertext = AlbanCore.encrypt_bytes(b"Confidential payload", key_mv, aad=b"context-v1")
    plaintext_ba, meta = AlbanCore.decrypt_bytearray(ciphertext, key_mv, aad=b"context-v1")
    try:
        assert bytes(plaintext_ba) == b"Confidential payload"
    finally:
        secure_wipe_buffer(plaintext_ba)

arena.request_wipe()
```

---

## Platform Capability Matrix & Honest Threat Boundaries

| Control | Windows | Linux / POSIX | Explicit Boundary / Out-of-Scope Threat |
| :--- | :--- | :--- | :--- |
| **Split-Process Vault Agent** | Headless `--mode agent` + `CREATE_NO_WINDOW`; exits on Lock | Headless `--mode agent`; exits on Lock | OS reclaims virtual address space immediately; physical RAM zeroing is OS-scheduled (`ZeroPageThread` / `init_on_free=1`) |
| **Ephemeral KDF Subprocess** | Short-lived `--mode kdf` (256 MiB Argon2id/scrypt -> exit) | Same | Transient CPython `bytes` digests inside the KDF worker live only for the ~0.5s derivation window |
| **Process Memory & DACL Hardening** | `SetErrorMode` + `WerSetFlags` + `ProcessExtensionPointDisablePolicy` + Protected Process DACL (blocks same-user `OpenProcess(PROCESS_VM_READ)`) | `RLIMIT_CORE=(0, 0)` + Linux `prctl(PR_SET_DUMPABLE, 0)` | Elevated admin (`SeDebugPrivilege` / `root`), kernel drivers, and `hiberfil.sys` (use BitLocker/LUKS) remain out of scope |
| **Key Memory Slab** | `[Guard][Data][Guard]` + `VirtualLock` + `CryptProtectMemory` (idle) + `PAGE_NOACCESS` (idle) / `PAGE_READONLY` (borrow) + `memset` | `[Guard][Data][Guard]` + `mlock` + Linux `MADV_DONTDUMP`/`MADV_WIPEONFORK` + `PROT_NONE`/`PROT_READ` + `memset` | Stdlib `hmac.digest`/`shake_256.digest` return transient `bytes` inside the isolated Vault Agent (destroyed completely on Lock) |
| **Zero `%TEMP%` Spools** | Direct atomic streaming inside Vault Agent | Direct atomic streaming inside Vault Agent | Same-directory `.tmp` exists during active streaming; OS file-dialog MRU is outside Tk control |
| **Clipboard Hardening** | Arena-backed HMAC + zero-`str` UTF-16LE readback + atomic 3 exclusion formats | Arena-backed HMAC auto-clear + `exportselection=False` | Advisory for third-party clipboard tools; external X11/Wayland clipboard managers cannot be blocked |
| **Session-Lock / Sleep / Capture** | 1s `WTSQuerySessionInformationW` + sleep jump + `WDA_EXCLUDEFROMCAPTURE` (`--allow-capture` override) | Sleep jump + idle lock (capture block Windows-only) | Native OS modal file dialogs remain outside app HWND affinity |

---

## Verification & Leak Audit Suite

1. **Syntax & Bytecode Compilation Check:**
   ```bash
   python -m py_compile alban_security.py alban_core.py alban_vault.py alban_agent.py alban_cli.py alban_app.py tests/test_alban.py
   ```
2. **Full Unit, Chunk-Chained SIV Tamper, Live DACL, Split-Process Agent & `weakref`/`tracemalloc` Audit Suite:**
   ```bash
   python -m unittest discover -s tests -v
   ```

---

## Copyright & License

Copyright © 2026 **Yakup Şeker**. **All Rights Reserved.**

All rights in the Alban cryptographic algorithm, wire protocol specification, binary keyring format (`ABK3`), and source code are exclusively retained by the author. Copying, modification, redistribution, or commercial use without prior written permission is prohibited. See [`LICENSE`](./LICENSE) for full terms.
