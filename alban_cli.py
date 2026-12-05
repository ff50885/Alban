import argparse
import os
from pathlib import Path
import sys
import time
from typing import Optional, Sequence, Tuple

from alban_agent import AgentKeyringInfo, VaultAgentClient
from alban_core import (
    AlbanCore,
    AlbanDecryptionError,
    configure_file_logging,
    disable_file_logging,
    is_file_logging_enabled,
    logger,
)
from alban_security import (
    HardeningReport,
    enable_windows_ansi,
    harden_process,
    secure_wipe_buffer,
)
from alban_vault import (
    APP_DIR,
    AlbanKeyError,
    AlbanPayloadFormatError,
    AlbanVault,
    AlbanVaultError,
    DEFAULT_CONFIG_PATH,
    DEFAULT_KEY_FILENAME,
    DEFAULT_LOG_PATH,
    DecryptedPayload,
    FileFormat,
    MIN_PASSWORD_ENTROPY_BITS,
    MIN_PASSWORD_LENGTH,
    TextFormat,
    atomic_write_bytes,
    clear_traces,
    default_decrypted_filename,
    estimate_password_entropy,
    generate_strong_password,
    get_default_key_path,
    get_preferred_kdf_profile,
    load_config,
    save_config,
)

_MAX_CONSOLE_DECRYPT_BYTES = 1_048_576  # 1 MiB safety limit for printing decrypted files to console


def _clean_path_input(raw: str) -> str:
    cleaned = raw.strip()
    if len(cleaned) >= 2 and cleaned[0] == cleaned[-1] and cleaned[0] in ("'", '"'):
        cleaned = cleaned[1:-1]
    return cleaned


def read_password_into_buffer(prompt: str = "Password: ") -> bytearray:
    """
    Read a password directly into a wipeable UTF-8 `bytearray` without echoing and without
    stdlib `getpass.getpass()`'s O(N^2) immutable prefix `str` accumulation on Windows.
    Caller MUST wipe the returned `bytearray` via `secure_wipe_buffer()` in a `finally` block.
    """
    sys.stdout.write(prompt)
    sys.stdout.flush()

    buf = bytearray()
    char_byte_lengths = []

    if os.name == "nt" and sys.stdin.isatty():
        import msvcrt

        try:
            while True:
                ch = msvcrt.getwch()
                if ch in ("\r", "\n"):
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return buf
                if ch == "\x03":  # Ctrl+C
                    secure_wipe_buffer(buf)
                    buf.clear()
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise KeyboardInterrupt
                if ch in ("\x00", "\xe0"):
                    # Extended key prefix (arrows, F-keys); consume scan code
                    msvcrt.getwch()
                    continue
                if ch in ("\x08", "\x7f"):  # Backspace
                    if char_byte_lengths:
                        n = char_byte_lengths.pop()
                        start = len(buf) - n
                        for i in range(start, len(buf)):
                            buf[i] = 0
                        del buf[start:]
                    continue
                encoded = ch.encode("utf-8")
                buf.extend(encoded)
                char_byte_lengths.append(len(encoded))
        except BaseException:
            secure_wipe_buffer(buf)
            buf.clear()
            raise

    if os.name == "posix" and sys.stdin.isatty():
        import termios

        fd = sys.stdin.fileno()
        old_attrs = termios.tcgetattr(fd)
        new_attrs = list(old_attrs)
        new_attrs[3] = new_attrs[3] & ~(termios.ECHO | termios.ICANON)
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, new_attrs)
            while True:
                raw_b = os.read(fd, 1)
                if not raw_b or raw_b in (b"\r", b"\n"):
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    return buf
                if raw_b == b"\x03":
                    secure_wipe_buffer(buf)
                    buf.clear()
                    sys.stdout.write("\n")
                    sys.stdout.flush()
                    raise KeyboardInterrupt
                if raw_b in (b"\x08", b"\x7f"):
                    if buf:
                        # Remove trailing UTF-8 character bytes safely
                        while buf and (buf[-1] & 0xC0) == 0x80:
                            buf[-1] = 0
                            buf.pop()
                        if buf:
                            buf[-1] = 0
                            buf.pop()
                    continue
                buf.extend(raw_b)
        except BaseException:
            secure_wipe_buffer(buf)
            buf.clear()
            raise
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_attrs)
            except Exception:
                pass

    # Non-TTY fallback (piped input / automated tests)
    line = bytearray(sys.stdin.buffer.readline())
    while line and line[-1] in (10, 13):
        line[-1] = 0
        line.pop()
    sys.stdout.write("\n")
    sys.stdout.flush()
    return line


def _parse_cli_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="alban_cli",
        description="Alban v2.0 Terminal Encryption Suite (Split-Process Vault Agent + Binary v3 Keyring)",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable session-only debug logging to alban_debug.log in the application directory.",
    )
    return parser.parse_args(argv)


class AlbanCLI:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    CYAN = "\033[96m"
    RESET = "\033[0m"
    BOLD = "\033[1m"

    def __init__(
        self,
        *,
        config_file: Path = DEFAULT_CONFIG_PATH,
        hardening_report: Optional[HardeningReport] = None,
    ) -> None:
        self.config_file = Path(config_file)
        self.config = load_config(self.config_file)
        self.selected_key_path: Path = get_default_key_path(self.config)
        self.hardening_report = hardening_report if hardening_report is not None else HardeningReport()
        self.settings = {
            "output_format": "console",
            "clear_screen_enabled": False,
            "input_format": "console",
            "file_format": "binary",
            "last_input_path": None,
        }
        self.agent = VaultAgentClient()
        self._sync_agent_posture()

    @property
    def keyring_info(self) -> Optional[AgentKeyringInfo]:
        return self.agent.info

    def _sync_agent_posture(self) -> None:
        self.agent.sync_posture(self.hardening_report)

    @property
    def text_format(self) -> TextFormat:
        fmt = self.config.get("text_format", "base64")
        return "armor" if fmt == "armor" else "base64"

    def _save_config_safe(self) -> None:
        try:
            save_config(self.config, self.config_file)
        except OSError:
            logger.debug("Failed to persist configuration file.")

    def clear_screen(self) -> None:
        if self.settings["clear_screen_enabled"]:
            self.force_clear()

    def force_clear(self) -> None:
        if not sys.stdout.isatty():
            return
        try:
            sys.stdout.write("\033[3J\033[2J\033[H")
            sys.stdout.flush()
        except Exception:
            pass

    def print_banner(self) -> None:
        banner = f"""{self.RED}{self.BOLD}
      █████╗ ██╗     ██████╗  █████╗ ███╗   ██╗
     ██╔══██╗██║     ██╔══██╗██╔══██╗████╗  ██║
     ███████║██║     ██████╔╝███████║██╔██╗ ██║
     ██╔══██║██║     ██╔══██╗██╔══██║██║╚██╗██║
     ██║  ██║███████╗██████╔╝██║  ██║██║ ╚████║
     ╚═╝  ╚═╝╚══════╝╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝
     {self.CYAN}v{AlbanCore.PROTOCOL_VERSION}-SplitAgent-SIV ({get_preferred_kdf_profile().split(':')[0]}){self.RESET}
        """
        print(banner)

    def _confirm_overwrite(self, file_path: Path) -> bool:
        if not file_path.exists():
            return True
        ans = input(
            f"{self.YELLOW}[!] File already exists: {file_path}\n"
            f"    Overwrite? [y/N]:{self.RESET} "
        ).strip().lower()
        return ans in ("y", "yes")

    def _update_key_path(self, key_path: Path) -> None:
        resolved = key_path.resolve()
        self.selected_key_path = resolved
        if self.config.get("remember_last_key") is True:
            self.config["last_key_path"] = str(resolved)
        else:
            self.config["last_key_path"] = None
        self._save_config_safe()

    def _prompt_aad(self) -> bytes:
        raw = input(f"{self.CYAN}Context / AAD (press ENTER for none):{self.RESET} ")
        return raw.encode("utf-8") if raw else b""

    def _prompt_optional_keyfile(
        self,
        label: str = "2FA Keyfile path (press ENTER for password-only):",
        *,
        required: bool = False,
    ) -> Tuple[bool, Optional[Path]]:
        raw = _clean_path_input(input(f"{self.CYAN}{label}{self.RESET} "))
        if not raw:
            if required:
                print(f"{self.YELLOW}[*] Operation cancelled (2FA Keyfile required).{self.RESET}")
                return False, None
            return True, None
        path = Path(raw)
        if not path.is_file():
            print(f"{self.RED}[-] Keyfile not found: {path}{self.RESET}")
            return False, None
        return True, path.resolve()

    def unlock_master_key(self, allow_path_prompt: bool = False) -> None:
        key_path = self.selected_key_path

        if allow_path_prompt:
            print(f"\n{self.CYAN}Current key file:{self.RESET} {self.YELLOW}{key_path}{self.RESET}")
            custom = _clean_path_input(
                input(f"{self.CYAN}Enter key file path (leave empty to use current):{self.RESET} ")
            )
            if custom:
                key_path = Path(custom)

        if not key_path.is_file():
            print(f"{self.RED}[-] Key file not found: {key_path}{self.RESET}")
            return

        ok, keyfile_path = self._prompt_optional_keyfile(
            "2FA Keyfile path (leave empty if password-only):",
            required=False,
        )
        if not ok:
            return

        pw_buf = read_password_into_buffer(
            f"{self.CYAN}Enter password to unlock '{key_path.name}' (leave empty to skip):{self.RESET} "
        )
        try:
            if not pw_buf:
                print(f"{self.YELLOW}[*] Unlock skipped.{self.RESET}")
                return

            try:
                info = self.agent.unlock(pw_buf, key_path, keyfile_path=keyfile_path)
            except AlbanKeyError as exc:
                logger.debug("Failed to unlock master keyring (%s).", type(exc).__name__)
                print(f"{self.RED}[-] {exc}{self.RESET}")
                self._sync_agent_posture()
                return
            except Exception as exc:
                logger.debug("Unexpected exception while loading master keyring (%s).", type(exc).__name__)
                print(f"{self.RED}[-] Failed to unlock Master Keyring.{self.RESET}")
                self._sync_agent_posture()
                return
        finally:
            secure_wipe_buffer(pw_buf)
            pw_buf.clear()

        self._sync_agent_posture()
        self._update_key_path(key_path)
        kf_state = "2FA Keyfile" if info.uses_keyfile else "Password-only"
        print(
            f"{self.GREEN}[+]{self.RESET} Master Keyring unlocked in isolated Vault Agent (PID {info.agent_pid}) "
            f"(Epoch #{info.active_epoch}, {len(info.epochs)} epoch(s), {info.kdf_profile}, {kf_state})."
        )

    def lock_master_key(self) -> None:
        self.agent.lock()
        self._sync_agent_posture()
        print(f"{self.GREEN}[+]{self.RESET} Vault Agent terminated, key slab wiped, and heap trimmed.")

    def _prompt_new_password(self) -> Optional[Tuple[bytearray, bytearray]]:
        gen_choice = input(
            f"{self.CYAN}Auto-generate a strong 20-character password? [y/N]:{self.RESET} "
        ).strip().lower()
        if gen_choice in ("y", "yes"):
            generated = generate_strong_password(20)
            assessment = estimate_password_entropy(generated)
            print(f"\n{self.GREEN}[+]{self.RESET} Generated Password ({assessment.bits:.0f} bits — {assessment.label}):")
            print(f"    {self.BOLD}{self.YELLOW}{generated}{self.RESET}")
            print(f"{self.YELLOW}[!] Store this password safely before continuing.{self.RESET}\n")
            confirm_use = input(f"{self.CYAN}Use this generated password? [Y/n]:{self.RESET} ").strip().lower()
            if confirm_use in ("", "y", "yes"):
                b1 = bytearray(generated.encode("utf-8"))
                b2 = bytearray(b1)
                return b1, b2

        pw_buf = read_password_into_buffer(
            f"{self.CYAN}Enter new password (min {MIN_PASSWORD_LENGTH} chars, >={MIN_PASSWORD_ENTROPY_BITS:.0f} bits entropy):{self.RESET} "
        )
        assessment = estimate_password_entropy(pw_buf)
        print(f"    {self.CYAN}Estimated strength:{self.RESET} {assessment.bits:.0f} bits ({assessment.label})")
        cf_buf = read_password_into_buffer(f"{self.CYAN}Confirm new password:{self.RESET} ")
        try:
            AlbanVault.validate_password(pw_buf, confirm=cf_buf)
        except AlbanKeyError as exc:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            print(f"{self.RED}[-] {exc}{self.RESET}")
            return None
        return pw_buf, cf_buf

    def _select_key_save_path(self, default_path: Path) -> Optional[Path]:
        print(f"\n{self.CYAN}--- KEY SAVE LOCATION ---{self.RESET}")
        print(f"  {self.BOLD}[ 1 ]{self.RESET} Default Path: {self.YELLOW}{default_path}{self.RESET}")
        print(f"  {self.BOLD}[ 2 ]{self.RESET} Custom Path")
        print(f"  {self.BOLD}[ 99 ]{self.RESET} Cancel")

        loc_chc = input(f"{self.BOLD}SELECT{self.RESET} > ").strip()
        if loc_chc == "1":
            target = default_path
        elif loc_chc == "2":
            custom = _clean_path_input(input(f"{self.CYAN}Enter full custom path:{self.RESET} "))
            if not custom:
                print(f"{self.RED}[-] Path cannot be empty.{self.RESET}")
                return None
            target = Path(custom)
        elif loc_chc == "99":
            return None
        else:
            print(f"{self.RED}[-] Invalid choice.{self.RESET}")
            return None

        if not self._confirm_overwrite(target):
            print(f"{self.YELLOW}[*] Operation cancelled.{self.RESET}")
            return None
        return target

    def generate_2fa_keyfile(self) -> None:
        default_kf = APP_DIR / "alban_2fa.key"
        target = self._select_key_save_path(default_kf)
        if target is None:
            return
        try:
            AlbanVault.generate_keyfile(target)
        except OSError as exc:
            print(f"{self.RED}[-] Failed to generate 2FA keyfile: {exc}{self.RESET}")
            return
        print(f"{self.GREEN}[+]{self.RESET} 512-bit 2FA Keyfile created at: {target}")
        print(f"{self.YELLOW}[!] Keep this keyfile separate from master.key.enc (e.g. USB drive).{self.RESET}")

    def generate_master_key(self) -> None:
        print(f"\n{self.YELLOW}[*]{self.RESET} Generating Binary v3 Master Keyring ({get_preferred_kdf_profile()})...")
        default_path = APP_DIR / DEFAULT_KEY_FILENAME
        file_path = self._select_key_save_path(default_path)
        if file_path is None:
            return

        ok, keyfile_path = self._prompt_optional_keyfile(
            "Optional 2FA Keyfile path (leave empty for password-only):",
            required=False,
        )
        if not ok:
            return

        pw_pair = self._prompt_new_password()
        if pw_pair is None:
            return
        pw_buf, cf_buf = pw_pair
        try:
            try:
                info = self.agent.generate(pw_buf, file_path, confirm=cf_buf, keyfile_path=keyfile_path)
            except (AlbanKeyError, OSError) as exc:
                print(f"{self.RED}[-] Failed to create Master Keyring: {exc}{self.RESET}")
                self._sync_agent_posture()
                return
        finally:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)

        self._sync_agent_posture()
        self._update_key_path(file_path)
        kf_label = "with 2FA Keyfile" if info.uses_keyfile else "password-only"
        print(f"{self.GREEN}[+]{self.RESET} Binary v3 Master Keyring wrapped ({info.kdf_profile}, {kf_label}) -> {file_path}")
        print(f"{self.GREEN}[+]{self.RESET} Epoch #{info.active_epoch} active in isolated Vault Agent (PID {info.agent_pid}).")

    def change_master_key_password(self) -> None:
        info = self.keyring_info
        if info is None:
            print(f"{self.RED}[-] Unlock the Master Keyring first before changing its password/keyfile.{self.RESET}")
            return

        cur_keyfile_path: Optional[Path] = None
        if info.uses_keyfile:
            ok, cur_keyfile_path = self._prompt_optional_keyfile("Enter current 2FA Keyfile path:", required=True)
            if not ok or cur_keyfile_path is None:
                return

        cur_pw_buf = read_password_into_buffer(
            f"{self.CYAN}Enter current password to authorize re-encryption:{self.RESET} "
        )
        if not cur_pw_buf:
            print(f"{self.YELLOW}[*] Operation cancelled.{self.RESET}")
            return

        pw_buf: Optional[bytearray] = None
        cf_buf: Optional[bytearray] = None
        try:
            file_path = self._select_key_save_path(self.selected_key_path)
            if file_path is None:
                return

            ok_new, keyfile_path = self._prompt_optional_keyfile(
                "New 2FA Keyfile path (leave empty for password-only):",
                required=False,
            )
            if not ok_new:
                return

            pw_pair = self._prompt_new_password()
            if pw_pair is None:
                return
            pw_buf, cf_buf = pw_pair
            try:
                updated = self.agent.rewrap(
                    cur_pw_buf,
                    pw_buf,
                    file_path,
                    confirm=cf_buf,
                    keyfile_path=keyfile_path,
                    current_keyfile_path=cur_keyfile_path,
                    current_key_path=self.selected_key_path,
                )
            except (AlbanKeyError, OSError) as exc:
                print(f"{self.RED}[-] Failed to re-encrypt Master Keyring: {exc}{self.RESET}")
                return
        finally:
            secure_wipe_buffer(cur_pw_buf)
            if pw_buf is not None:
                secure_wipe_buffer(pw_buf)
            if cf_buf is not None:
                secure_wipe_buffer(cf_buf)

        self._sync_agent_posture()
        self._update_key_path(file_path)
        print(f"{self.GREEN}[+]{self.RESET} Master Keyring re-encrypted ({updated.kdf_profile}) -> {file_path}")

    def rotate_active_key(self) -> None:
        info = self.keyring_info
        if info is None:
            print(f"{self.RED}[-] Unlock the Master Keyring first before rotating keys.{self.RESET}")
            return

        print(f"\n{self.YELLOW}[*]{self.RESET} Rotating key adds a new active 512-bit epoch while keeping older epochs for decryption.")
        keyfile_path: Optional[Path] = None
        if info.uses_keyfile:
            ok, keyfile_path = self._prompt_optional_keyfile("Enter current 2FA Keyfile path:", required=True)
            if not ok or keyfile_path is None:
                return

        pw_buf = read_password_into_buffer(f"{self.CYAN}Enter current password to authorize rotation:{self.RESET} ")
        try:
            if not pw_buf:
                print(f"{self.YELLOW}[*] Rotation cancelled.{self.RESET}")
                return
            try:
                rotated = self.agent.rotate(pw_buf, self.selected_key_path, keyfile_path=keyfile_path)
            except (AlbanKeyError, OSError) as exc:
                print(f"{self.RED}[-] Key rotation failed: {exc}{self.RESET}")
                return
        finally:
            secure_wipe_buffer(pw_buf)

        self._sync_agent_posture()
        print(
            f"{self.GREEN}[+]{self.RESET} Rotated successfully. "
            f"Active epoch is now #{rotated.active_epoch} ({len(rotated.epochs)} total epochs)."
        )

    def inspect_and_retire_epochs(self) -> None:
        info = self.keyring_info
        if info is None:
            print(f"{self.RED}[-] Unlock the Master Keyring first.{self.RESET}")
            return

        ep_map = info.epoch_map()
        print(f"\n{self.CYAN}--- KEYRING EPOCHS ({self.selected_key_path.name}) ---{self.RESET}")
        print(
            f"  KDF: {self.YELLOW}{info.kdf_profile}{self.RESET} | "
            f"2FA Keyfile: {self.YELLOW}{'YES' if info.uses_keyfile else 'NO'}{self.RESET} | "
            f"Vault Agent PID: {self.YELLOW}{info.agent_pid}{self.RESET}\n"
        )
        for eid in info.epoch_ids():
            ep = ep_map[eid]
            tag = (
                f"{self.GREEN}[ACTIVE]{self.RESET}"
                if eid == info.active_epoch
                else f"{self.YELLOW}[READ-ONLY]{self.RESET}"
            )
            print(f"  Epoch #{eid:<3} {tag}  created: {ep.created_at}")

        if len(info.epochs) < 2:
            print(f"\n{self.YELLOW}[*] Only 1 active epoch exists. Rotate key first before retiring old epochs.{self.RESET}")
            return

        raw_id = input(
            f"\n{self.CYAN}Enter non-active epoch ID to permanently retire (or ENTER to go back):{self.RESET} "
        ).strip()
        if not raw_id:
            return
        if not raw_id.isdigit():
            print(f"{self.RED}[-] Invalid epoch ID.{self.RESET}")
            return
        epoch_id = int(raw_id)
        if epoch_id == info.active_epoch:
            print(f"{self.RED}[-] Cannot retire active Epoch #{epoch_id}. Rotate key first.{self.RESET}")
            return
        if epoch_id not in ep_map:
            print(f"{self.RED}[-] Epoch #{epoch_id} not found.{self.RESET}")
            return

        print(
            f"\n{self.RED}[!] WARNING: Retiring Epoch #{epoch_id} permanently destroys its key.\n"
            f"    Any data encrypted under Epoch #{epoch_id} will become UNRECOVERABLE.{self.RESET}"
        )
        confirm = input(f"{self.CYAN}Type RETIRE to confirm:{self.RESET} ").strip()
        if confirm != "RETIRE":
            print(f"{self.YELLOW}[*] Retirement cancelled.{self.RESET}")
            return

        keyfile_path: Optional[Path] = None
        if info.uses_keyfile:
            ok, keyfile_path = self._prompt_optional_keyfile("Enter current 2FA Keyfile path:", required=True)
            if not ok or keyfile_path is None:
                return

        pw_buf = read_password_into_buffer(
            f"{self.CYAN}Enter current password to authorize epoch retirement:{self.RESET} "
        )
        try:
            if not pw_buf:
                print(f"{self.YELLOW}[*] Retirement cancelled.{self.RESET}")
                return
            try:
                self.agent.retire_epoch(epoch_id, pw_buf, self.selected_key_path, keyfile_path=keyfile_path)
            except (AlbanKeyError, OSError) as exc:
                print(f"{self.RED}[-] Failed to retire epoch: {exc}{self.RESET}")
                return
        finally:
            secure_wipe_buffer(pw_buf)

        self._sync_agent_posture()
        print(
            f"{self.GREEN}[+]{self.RESET} Epoch #{epoch_id} permanently retired and removed from "
            f"{self.selected_key_path.name}."
        )

    def _default_output_filename(self, output_type: str) -> str:
        last_input: Optional[Path] = self.settings.get("last_input_path")
        if output_type == "ENCRYPTED":
            if last_input is not None:
                return last_input.name + ".enc"
            return "encrypted_output.enc"

        if last_input is not None:
            return default_decrypted_filename(last_input.name)
        return "decrypted_output.txt"

    def _prompt_save_path(self, default_filename: str) -> Optional[Path]:
        script_dir_path = Path.cwd() / default_filename

        print(f"\n{self.CYAN}--- SAVE LOCATION ---{self.RESET}")
        print(f"  {self.BOLD}[ 1 ]{self.RESET} Current Directory: {self.YELLOW}{script_dir_path}{self.RESET}")

        has_input_path = False
        input_dir_path: Optional[Path] = None
        last_input: Optional[Path] = self.settings.get("last_input_path")
        if last_input is not None:
            input_dir_path = last_input.parent / default_filename
            print(f"  {self.BOLD}[ 2 ]{self.RESET} Input File Directory: {self.YELLOW}{input_dir_path}{self.RESET}")
            has_input_path = True

        print(f"  {self.BOLD}[ 3 ]{self.RESET} Custom Path")
        print(f"  {self.BOLD}[ 99 ]{self.RESET} Cancel")

        while True:
            chc = input(f"{self.BOLD}SELECT{self.RESET} > ").strip()
            if chc == "1":
                file_path = script_dir_path
            elif chc == "2" and has_input_path and input_dir_path is not None:
                file_path = input_dir_path
            elif chc == "3":
                custom = _clean_path_input(input(f"{self.CYAN}Enter full custom path:{self.RESET} "))
                if not custom:
                    print(f"{self.RED}[-] Path cannot be empty.{self.RESET}")
                    continue
                file_path = Path(custom)
            elif chc == "99":
                print(f"{self.YELLOW}[*] Save cancelled.{self.RESET}")
                return None
            else:
                print(f"{self.RED}[-] Invalid choice. Please select a valid option.{self.RESET}")
                continue

            if self._confirm_overwrite(file_path):
                return file_path
            print(f"{self.YELLOW}[*] Choose another save location or enter 99 to cancel.{self.RESET}")

    def _prompt_existing_file(self, prompt_label: str) -> Optional[Path]:
        raw_path = _clean_path_input(input(f"{self.CYAN}{prompt_label}{self.RESET} "))
        path_obj = Path(raw_path)
        if not path_obj.is_file():
            print(f"{self.RED}[-] File not found: {path_obj}{self.RESET}")
            return None
        resolved = path_obj.resolve()
        self.settings["last_input_path"] = resolved
        return resolved

    def _handle_encrypt_flow(self) -> None:
        info = self.keyring_info
        assert info is not None
        in_fmt = self.settings["input_format"]
        out_fmt = self.settings["output_format"]
        file_fmt: FileFormat = self.settings["file_format"]  # type: ignore[assignment]
        aad = self._prompt_aad()

        if in_fmt == "file":
            src_path = self._prompt_existing_file("Enter path to input file:")
            if src_path is None:
                return

            dst_path = self._prompt_save_path(self._default_output_filename("ENCRYPTED"))
            if dst_path is None:
                return
            print(
                f"\n{self.YELLOW}[*]{self.RESET} Streaming encryption in isolated Vault Agent "
                f"(v{AlbanCore.PROTOCOL_VERSION}, Epoch #{info.active_epoch}, format={file_fmt})..."
            )
            t0 = time.perf_counter()
            try:
                self.agent.encrypt_file(src_path, dst_path, aad=aad, output_format=file_fmt)
                elapsed = time.perf_counter() - t0
                print(f"{self.GREEN}[+]{self.RESET} Encrypted file saved ({file_fmt}, {elapsed:.2f}s) -> {dst_path}")
            except (AlbanVaultError, OSError) as exc:
                print(f"{self.RED}[-] {exc}{self.RESET}")
            return

        self.settings["last_input_path"] = None
        print(f"\n{self.YELLOW}[*]{self.RESET} Enter plaintext to encrypt:")
        plain_text = input(f"{self.CYAN}>>{self.RESET} ")
        plain_buf = bytearray(plain_text.encode("utf-8"))
        try:
            if out_fmt == "console":
                print(
                    f"\n{self.YELLOW}[*]{self.RESET} Encrypting text "
                    f"(v{AlbanCore.PROTOCOL_VERSION}, Epoch #{info.active_epoch}, {self.text_format})..."
                )
                rendered = self.agent.encrypt_text(plain_buf, aad=aad, text_format=self.text_format)
                print(f"{self.GREEN}[+]{self.RESET} Encryption complete (PADME-padded and authenticated).")
                print(
                    f"\n{self.BOLD}--- ENCRYPTED OUTPUT ({self.text_format.upper()}) ---{self.RESET}\n"
                    f"{self.CYAN}{rendered}{self.RESET}\n"
                )
                return

            dst_path = self._prompt_save_path(self._default_output_filename("ENCRYPTED"))
            if dst_path is None:
                return
            print(f"\n{self.YELLOW}[*]{self.RESET} Encrypting text to file (format={file_fmt})...")
            wire = self.agent.encrypt_binary(plain_buf, aad=aad, flags=AlbanCore.FLAG_TEXT)
            out_bytes = (
                wire
                if file_fmt == "binary"
                else AlbanVault.encode_wire_to_text(wire, text_format=file_fmt).encode("utf-8")
            )
            try:
                atomic_write_bytes(dst_path, out_bytes)
                print(f"{self.GREEN}[+]{self.RESET} Encrypted output saved ({file_fmt}) -> {dst_path}")
            except OSError as exc:
                print(f"{self.RED}[-] Error writing to file: {exc}{self.RESET}")
        finally:
            secure_wipe_buffer(plain_buf)

    def _save_decrypted_payload(self, payload: DecryptedPayload) -> None:
        file_path = self._prompt_save_path(self._default_output_filename("DECRYPTED"))
        if file_path is None:
            return
        try:
            atomic_write_bytes(file_path, payload.data)
            print(f"{self.GREEN}[+]{self.RESET} Decrypted output saved to: {file_path}")
        except OSError as exc:
            print(f"{self.RED}[-] Error writing to file: {exc}{self.RESET}")

    def _handle_decrypt_flow(self) -> None:
        assert self.agent.is_unlocked
        in_fmt = self.settings["input_format"]
        out_fmt = self.settings["output_format"]
        aad = self._prompt_aad()

        if in_fmt == "file":
            src_path = self._prompt_existing_file("Enter path to encrypted file:")
            if src_path is None:
                return

            if out_fmt == "file" or src_path.stat().st_size > _MAX_CONSOLE_DECRYPT_BYTES:
                if out_fmt == "console":
                    print(
                        f"{self.YELLOW}[*]{self.RESET} File exceeds console display limit "
                        f"({_MAX_CONSOLE_DECRYPT_BYTES // 1024} KiB). Streaming directly to output file."
                    )
                dst_path = self._prompt_save_path(self._default_output_filename("DECRYPTED"))
                if dst_path is None:
                    return
                print(f"\n{self.YELLOW}[*]{self.RESET} Verifying CMT-4 & streaming decryption in Vault Agent...")
                t0 = time.perf_counter()
                try:
                    meta = self.agent.decrypt_file(src_path, dst_path, aad=aad)
                except (AlbanDecryptionError, AlbanPayloadFormatError, AlbanVaultError, OSError) as exc:
                    print(f"{self.RED}[-] {exc}{self.RESET}")
                    return
                elapsed = time.perf_counter() - t0
                ep_part = f"Epoch #{meta.epoch_id}, " if meta.epoch_id is not None else ""
                print(
                    f"{self.GREEN}[+]{self.RESET} Authenticated & decrypted "
                    f"({ep_part}{meta.plain_len:,} bytes, {elapsed:.2f}s) -> {dst_path}"
                )
                return

            t0 = time.perf_counter()
            try:
                raw_input = src_path.read_bytes()
                print(f"\n{self.YELLOW}[*]{self.RESET} Verifying CMT-4 and decrypting...")
                payload = self.agent.decrypt_payload(raw_input, aad=aad)
            except (AlbanDecryptionError, AlbanPayloadFormatError, AlbanVaultError, OSError) as exc:
                print(f"{self.RED}[-] {exc}{self.RESET}")
                return
            elapsed = time.perf_counter() - t0

            try:
                ep_part = f"Epoch #{payload.epoch_id}, " if payload.epoch_id is not None else ""
                text_out = payload.decode_text()
                if text_out is None:
                    print(
                        f"\n{self.YELLOW}[*]{self.RESET} Binary payload decrypted "
                        f"({ep_part}{len(payload.data):,} bytes, {elapsed:.2f}s). Choose a file path to save it."
                    )
                    self._save_decrypted_payload(payload)
                else:
                    print(
                        f"{self.GREEN}[+]{self.RESET} Signature verified "
                        f"({ep_part}{len(payload.data):,} bytes, {elapsed:.2f}s)."
                    )
                    print(f"\n{self.BOLD}--- DECRYPTED OUTPUT ---{self.RESET}\n{self.GREEN}{text_out}{self.RESET}\n")
            finally:
                payload.wipe()
            return

        self.settings["last_input_path"] = None
        print(f"\n{self.YELLOW}[*]{self.RESET} Paste ciphertext (Base64url or Alban Armor):")
        cipher_text = input(f"{self.CYAN}>>{self.RESET} ")

        print(f"\n{self.YELLOW}[*]{self.RESET} Verifying CMT-4 and decrypting...")
        t0 = time.perf_counter()
        try:
            payload = self.agent.decrypt_payload(cipher_text, aad=aad)
        except (AlbanDecryptionError, AlbanPayloadFormatError, AlbanVaultError) as exc:
            print(f"{self.RED}[-] {exc}{self.RESET}")
            return
        elapsed = time.perf_counter() - t0

        try:
            ep_part = f"Epoch #{payload.epoch_id}, " if payload.epoch_id is not None else ""
            print(
                f"{self.GREEN}[+]{self.RESET} Signature verified "
                f"({ep_part}{len(payload.data):,} bytes, {elapsed:.2f}s)."
            )
            if out_fmt == "file":
                self._save_decrypted_payload(payload)
            else:
                text_out = payload.decode_text()
                if text_out is None:
                    print(
                        f"\n{self.YELLOW}[*]{self.RESET} Binary payload decrypted ({len(payload.data):,} bytes). "
                        "Choose a file path to save it."
                    )
                    self._save_decrypted_payload(payload)
                else:
                    print(f"\n{self.BOLD}--- DECRYPTED OUTPUT ---{self.RESET}\n{self.GREEN}{text_out}{self.RESET}\n")
        finally:
            payload.wipe()

    def key_management_menu(self) -> None:
        while True:
            self.clear_screen()
            info = self.keyring_info
            if info is not None:
                status = (
                    f"{self.GREEN}UNLOCKED{self.RESET} "
                    f"(Epoch #{info.active_epoch}/{len(info.epochs)} | "
                    f"{info.kdf_profile} | 2FA: {'ON' if info.uses_keyfile else 'OFF'} | PID {info.agent_pid})"
                )
            else:
                status = f"{self.RED}LOCKED{self.RESET} (Vault Agent stopped)"

            print(f"\n{self.CYAN}--- MASTER KEYRING MANAGEMENT ---{self.RESET}")
            print(f"  Status: {status}")
            print(f"  Key file: {self.YELLOW}{self.selected_key_path}{self.RESET}\n")
            print(f"  {self.BOLD}[ 1 ]{self.RESET} Unlock / Select Master Key")
            print(f"  {self.BOLD}[ 2 ]{self.RESET} Generate New Master Key")
            print(f"  {self.BOLD}[ 3 ]{self.RESET} Change Password / 2FA Keyfile")
            print(f"  {self.BOLD}[ 4 ]{self.RESET} Rotate Active Key (New Epoch)")
            print(f"  {self.BOLD}[ 5 ]{self.RESET} Inspect Keyring / Retire Old Epoch")
            print(f"  {self.BOLD}[ 6 ]{self.RESET} Generate Standalone 2FA Keyfile")
            print(f"  {self.BOLD}[ 7 ]{self.RESET} Lock Master Key (Terminate Vault Agent)")
            print(f"  {self.BOLD}[ 99 ]{self.RESET} Back to Main Menu\n")

            chc = input(f"{self.BOLD}KEY{self.RESET} > ").strip()

            if chc == "1":
                self.unlock_master_key(allow_path_prompt=True)
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "2":
                self.generate_master_key()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "3":
                self.change_master_key_password()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "4":
                self.rotate_active_key()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "5":
                self.inspect_and_retire_epochs()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "6":
                self.generate_2fa_keyfile()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "7":
                self.lock_master_key()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "99":
                break
            else:
                print(f"{self.RED}[-] Invalid input.{self.RESET}")

    def settings_menu(self) -> None:
        file_cycle = {"binary": "base64", "base64": "armor", "armor": "binary"}
        while True:
            self.clear_screen()
            remember_state = "ON" if self.config.get("remember_last_key") is True else "OFF"
            disk_log_state = "ON (session-only)" if is_file_logging_enabled() else "OFF"
            print(f"\n{self.CYAN}--- SETTINGS MENU ---{self.RESET}\n")
            print(f"  {self.BOLD}[ 1 ]{self.RESET} Output Destination: {self.YELLOW}{self.settings['output_format']}{self.RESET}")
            print(
                f"  {self.BOLD}[ 2 ]{self.RESET} Clear Screen: "
                f"{self.YELLOW}{'ON' if self.settings['clear_screen_enabled'] else 'OFF'}{self.RESET}"
            )
            print(f"  {self.BOLD}[ 3 ]{self.RESET} Input Source: {self.YELLOW}{self.settings['input_format']}{self.RESET}")
            print(f"  {self.BOLD}[ 4 ]{self.RESET} Text Output Format: {self.YELLOW}{self.text_format}{self.RESET}")
            print(
                f"  {self.BOLD}[ 5 ]{self.RESET} File Output Format (session-only): "
                f"{self.YELLOW}{self.settings['file_format']}{self.RESET}"
            )
            print(f"  {self.BOLD}[ 6 ]{self.RESET} Remember Last Key Path: {self.YELLOW}{remember_state}{self.RESET}")
            print(f"  {self.BOLD}[ 7 ]{self.RESET} Session Disk Debug Log: {self.YELLOW}{disk_log_state}{self.RESET}")
            print(f"  {self.BOLD}[ 8 ]{self.RESET} Clear Local Traces (alban_debug.log & last_key_path)")
            print(f"  {self.BOLD}[ 9 ]{self.RESET} View Endpoint Security Posture")
            print(f"  {self.BOLD}[ 99 ]{self.RESET} Back to Main Menu\n")

            chc = input(f"{self.BOLD}SETTINGS{self.RESET} > ").strip()

            if chc == "1":
                self.settings["output_format"] = (
                    "file" if self.settings["output_format"] == "console" else "console"
                )
            elif chc == "2":
                self.settings["clear_screen_enabled"] = not self.settings["clear_screen_enabled"]
            elif chc == "3":
                self.settings["input_format"] = (
                    "file" if self.settings["input_format"] == "console" else "console"
                )
            elif chc == "4":
                self.config["text_format"] = "armor" if self.text_format == "base64" else "base64"
                self._save_config_safe()
            elif chc == "5":
                cur_ff = str(self.settings.get("file_format", "binary"))
                self.settings["file_format"] = file_cycle.get(cur_ff, "binary")
            elif chc == "6":
                new_val = not bool(self.config.get("remember_last_key"))
                self.config["remember_last_key"] = new_val
                if new_val and self.agent.is_unlocked:
                    self.config["last_key_path"] = str(self.selected_key_path)
                else:
                    self.config["last_key_path"] = None
                self._save_config_safe()
            elif chc == "7":
                if is_file_logging_enabled():
                    disable_file_logging()
                    print(f"{self.GREEN}[+]{self.RESET} Session disk debug logging disabled.")
                else:
                    try:
                        configure_file_logging(DEFAULT_LOG_PATH)
                        print(
                            f"{self.YELLOW}[!]{self.RESET} Session disk debug logging enabled -> {DEFAULT_LOG_PATH.name} "
                            "(resets to OFF on restart)."
                        )
                    except OSError as exc:
                        print(f"{self.RED}[-] Could not open debug log: {exc}{self.RESET}")
            elif chc == "8":
                res = clear_traces(self.config, config_path=self.config_file, log_path=DEFAULT_LOG_PATH)
                if not self.agent.is_unlocked:
                    self.selected_key_path = APP_DIR / DEFAULT_KEY_FILENAME
                msg = (
                    f"{self.GREEN}[+]{self.RESET} Local traces cleared "
                    f"(log deleted: {'yes' if res.log_deleted else 'none present'}, "
                    f"last_key_path cleared: {'yes' if res.last_key_cleared else 'none present'})."
                )
                print(msg)
                if res.warning:
                    print(f"{self.YELLOW}[!] {res.warning}{self.RESET}")
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "9":
                self._sync_agent_posture()
                print(f"\n{self.CYAN}--- ENDPOINT SECURITY POSTURE ---{self.RESET}")
                for line in self.hardening_report.format_summary().splitlines():
                    print(f"  {line}")
                print(
                    f"  disk_debug_log: [{'ACTIVE (session-only)' if is_file_logging_enabled() else 'DISABLED (default)'}]"
                )
                print(
                    f"  remember_last_key: [{'ENABLED' if self.config.get('remember_last_key') else 'DISABLED (default)'}]"
                )
                degraded = [
                    st for st in self.hardening_report.degraded_controls() if st.state in ("degraded", "failed")
                ]
                if degraded:
                    names = ", ".join(f"{st.name} [{st.state.upper()}]" for st in degraded)
                    print(f"\n  {self.YELLOW}[!] Degraded/Failed controls: {names}{self.RESET}")
                print()
                input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")
            elif chc == "99":
                break
            else:
                print(f"{self.RED}[-] Invalid input.{self.RESET}")

    def run(self) -> None:
        enable_windows_ansi()
        self.force_clear()
        self.print_banner()

        print(
            f"{self.YELLOW}[*]{self.RESET} Initializing Alban v{AlbanCore.PROTOCOL_VERSION} "
            "(Split-Process Vault Agent + Binary v3 Keyring)..."
        )

        if self.selected_key_path.is_file():
            self.unlock_master_key(allow_path_prompt=False)
        else:
            print(
                f"{self.YELLOW}[*]{self.RESET} No Master Key found at {self.selected_key_path}. "
                "Use Option 3 to unlock or generate one."
            )

        while True:
            try:
                self.clear_screen()
                if self.settings["clear_screen_enabled"]:
                    self.print_banner()
                else:
                    print(f"\n{self.CYAN}{'=' * 52}{self.RESET}")

                info = self.keyring_info
                if info is not None:
                    key_state = (
                        f"{self.GREEN}UNLOCKED{self.RESET} "
                        f"({self.selected_key_path.name}, Ep#{info.active_epoch}, PID {info.agent_pid})"
                    )
                else:
                    key_state = f"{self.RED}LOCKED{self.RESET} ({self.selected_key_path.name})"

                print(f"{self.CYAN}--- MAIN MENU ---{self.RESET}")
                print(
                    f"  Key: {key_state} | "
                    f"In: {self.YELLOW}{self.settings['input_format']}{self.RESET} | "
                    f"Out: {self.YELLOW}{self.settings['output_format']}{self.RESET} | "
                    f"Text: {self.YELLOW}{self.text_format}{self.RESET} | "
                    f"File: {self.YELLOW}{self.settings['file_format']}{self.RESET}\n"
                )
                print(f"  {self.BOLD}[ 1 ]{self.RESET} {self.GREEN}Encrypt Data{self.RESET}")
                print(f"  {self.BOLD}[ 2 ]{self.RESET} {self.RED}Decrypt Data{self.RESET}")
                print(f"  {self.BOLD}[ 3 ]{self.RESET} {self.CYAN}Master Keyring Management{self.RESET}")
                print(f"  {self.BOLD}[ 4 ]{self.RESET} {self.YELLOW}Settings{self.RESET}")
                print(f"  {self.BOLD}[ 99 ]{self.RESET} Exit\n")

                chc = input(f"{self.BOLD}ALBAN{self.RESET} > ").strip()

                if chc == "1":
                    if not self.agent.is_unlocked:
                        print(f"\n{self.RED}[-] Master Keyring is locked. Use Option 3 to unlock or generate one.{self.RESET}")
                        continue
                    self._handle_encrypt_flow()
                    input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")

                elif chc == "2":
                    if not self.agent.is_unlocked:
                        print(f"\n{self.RED}[-] Master Keyring is locked. Use Option 3 to unlock or generate one.{self.RESET}")
                        continue
                    self._handle_decrypt_flow()
                    input(f"{self.YELLOW}[Press ENTER to continue]{self.RESET}")

                elif chc == "3":
                    self.key_management_menu()

                elif chc == "4":
                    self.settings_menu()

                elif chc == "99" or chc.lower() == "exit":
                    print(f"\n{self.RED}[!] Terminating Vault Agent and scrubbing memory...{self.RESET}")
                    self.agent.lock()
                    print(f"{self.GREEN}[+] Goodbye.{self.RESET}")
                    sys.exit(0)

                else:
                    print(f"\n{self.RED}[-] Invalid input. Please select a valid option.{self.RESET}")

            except KeyboardInterrupt:
                self.agent.lock()
                print(f"\n\n{self.RED}[!] Process interrupted by user. Vault Agent terminated safely...{self.RESET}")
                sys.exit(0)


def main(argv: Optional[Sequence[str]] = None) -> None:
    cli_args = _parse_cli_args(argv)
    startup_report = HardeningReport()
    startup_report.record_many(harden_process(restrict_dacl=False))
    if cli_args.debug:
        try:
            configure_file_logging(DEFAULT_LOG_PATH)
        except OSError:
            pass
    app = AlbanCLI(hardening_report=startup_report)
    try:
        app.run()
    finally:
        app.agent.lock()


if __name__ == "__main__":
    main()
