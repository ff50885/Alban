import argparse
import collections
import logging
from pathlib import Path
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

import customtkinter as ctk

try:
    from PIL import Image, ImageDraw

    HAS_PIL = True
except ImportError:
    Image = None  # type: ignore[assignment]
    ImageDraw = None  # type: ignore[assignment]
    HAS_PIL = False

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD

    HAS_DND = True

    class AppBase(ctk.CTk, TkinterDnD.DnDWrapper):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.TkdndVersion = TkinterDnD._require(self)

except ImportError:
    HAS_DND = False

    class AppBase(ctk.CTk):
        pass


from alban_agent import AgentKeyringInfo, VaultAgentClient
from alban_core import (
    AlbanCore,
    AlbanDecryptionError,
    DecryptMetadata,
    configure_file_logging,
    disable_file_logging,
    is_file_logging_enabled,
    logger,
)
from alban_security import (
    ClipboardGuard,
    ControlStatus,
    HardeningReport,
    harden_process,
    is_windows_session_locked,
    secure_wipe_buffer,
    set_capture_protection,
)
from alban_vault import (
    APP_DIR,
    AlbanKeyError,
    AlbanPayloadFormatError,
    AlbanVault,
    AlbanVaultError,
    DEFAULT_CLIPBOARD_TIMEOUT,
    DEFAULT_CONFIG_PATH,
    DEFAULT_KEY_FILENAME,
    DEFAULT_LOCK_TIMEOUT,
    DEFAULT_LOG_PATH,
    FileFormat,
    MAX_CLIPBOARD_TIMEOUT,
    MAX_LOCK_TIMEOUT,
    DecryptedPayload,
    TextFormat,
    atomic_write_bytes,
    atomic_write_text,
    clear_traces,
    decode_utf8_prefix,
    default_decrypted_filename,
    estimate_password_entropy,
    generate_strong_password,
    get_default_key_path,
    get_preferred_kdf_profile,
    load_config,
    paths_collide,
    resolve_unique_path,
    save_config,
)

MAX_GUI_LOG_LINES = 500

# ---------------------------------------------------------------------------
# Stitch Design System Tokens (Dual Light / Dark Polarity)
# ---------------------------------------------------------------------------

C = {
    # Surface elevation ladder
    "surface": ("#FAF8FF", "#11131B"),
    "surface_lowest": ("#FFFFFF", "#0C0E16"),
    "surface_low": ("#F3F3FE", "#191B23"),
    "surface_container": ("#EDEDF9", "#1D1F27"),
    "surface_high": ("#E7E7F3", "#282A32"),
    "surface_highest": ("#E1E2ED", "#32343D"),
    # Text & outlines
    "on_surface": ("#191B23", "#E1E2ED"),
    "on_surface_variant": ("#434655", "#C3C6D7"),
    "outline": ("#737686", "#8D90A0"),
    "border": ("#C3C6D7", "#434655"),
    # Brand primary & secondary
    "primary": ("#004AC6", "#B4C5FF"),
    "primary_container": ("#2563EB", "#2563EB"),
    "primary_container_hover": ("#1D4ED8", "#1D4ED8"),
    "on_primary_container": ("#EEEFFF", "#EEEFFF"),
    "secondary_container": ("#ACBFFF", "#33467E"),
    "on_secondary_container": ("#394C84", "#A4B6F5"),
    # Semantic statuses
    "success": ("#10B981", "#10B981"),
    "success_hover": ("#059669", "#059669"),
    "on_success": ("#022C22", "#022C22"),
    "success_container": ("#D1FAE5", "#064E3B"),
    "on_success_container": ("#065F46", "#A7F3D0"),
    "warning": ("#F59E0B", "#F59E0B"),
    "warning_container": ("#FEF3C7", "#78350F"),
    "warning_container_hover": ("#FDE68A", "#92400E"),
    "on_warning_container": ("#78350F", "#FDE68A"),
    "error": ("#BA1A1A", "#FFB4AB"),
    "error_container": ("#FFDAD6", "#93000A"),
    "error_container_hover": ("#FECACA", "#B3000C"),
    "on_error_container": ("#93000A", "#FFDAD6"),
    # Toast surface
    "toast_bg": ("#2E3039", "#282A32"),
    "toast_fg": ("#F0F0FB", "#E1E2ED"),
}


# ---------------------------------------------------------------------------
# Pure-Python 4x Supersampled Anti-Aliased Material-Style Vector Icons
# ---------------------------------------------------------------------------


def _render_icon_rgba(name: str, hex_color: str, size: int = 18) -> "Image.Image":
    """Draw crisp 4x-supersampled geometric monochrome icons matching Material Symbols."""
    scale = 4
    s = size * scale
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    col = hex_color
    w = max(2, int(round(s * 0.085)))

    def p(fx: float, fy: float) -> Tuple[int, int]:
        return (int(round(fx * s)), int(round(fy * s)))

    def box(x0: float, y0: float, x1: float, y1: float) -> Tuple[int, int, int, int]:
        return (int(round(x0 * s)), int(round(y0 * s)), int(round(x1 * s)), int(round(y1 * s)))

    if name in ("shield_lock", "shield", "verified_user"):
        pts = [p(0.50, 0.10), p(0.84, 0.23), p(0.84, 0.50), p(0.76, 0.72), p(0.50, 0.90), p(0.24, 0.72), p(0.16, 0.50), p(0.16, 0.23)]
        d.polygon(pts, outline=col, width=w)
        if name == "verified_user":
            d.line([p(0.34, 0.52), p(0.46, 0.64), p(0.68, 0.39)], fill=col, width=w, joint="curve")
        elif name == "shield_lock":
            d.rounded_rectangle(box(0.38, 0.47, 0.62, 0.68), radius=max(2, w), outline=col, width=max(2, w - 1))
            d.arc(box(0.42, 0.32, 0.58, 0.50), start=180, end=360, fill=col, width=max(2, w - 1))

    elif name in ("vpn_key", "key"):
        d.ellipse(box(0.10, 0.30, 0.46, 0.66), outline=col, width=w)
        d.line([p(0.45, 0.48), p(0.88, 0.48)], fill=col, width=w)
        d.line([p(0.70, 0.48), p(0.70, 0.66)], fill=col, width=w)
        d.line([p(0.84, 0.48), p(0.84, 0.62)], fill=col, width=w)

    elif name in ("lock", "enhanced_encryption"):
        d.arc(box(0.30, 0.12, 0.70, 0.50), start=180, end=360, fill=col, width=w)
        d.line([p(0.30, 0.31), p(0.30, 0.44)], fill=col, width=w)
        d.line([p(0.70, 0.31), p(0.70, 0.44)], fill=col, width=w)
        d.rounded_rectangle(box(0.20, 0.43, 0.80, 0.88), radius=max(3, w + 1), outline=col, width=w)
        if name == "enhanced_encryption":
            d.line([p(0.50, 0.54), p(0.50, 0.76)], fill=col, width=w)
            d.line([p(0.39, 0.65), p(0.61, 0.65)], fill=col, width=w)
        else:
            d.ellipse(box(0.44, 0.59, 0.56, 0.71), fill=col)

    elif name in ("lock_open", "no_encryption"):
        d.arc(box(0.30, 0.12, 0.70, 0.50), start=180, end=340, fill=col, width=w)
        d.line([p(0.30, 0.31), p(0.30, 0.44)], fill=col, width=w)
        d.rounded_rectangle(box(0.20, 0.43, 0.80, 0.88), radius=max(3, w + 1), outline=col, width=w)
        if name == "no_encryption":
            d.line([p(0.16, 0.16), p(0.86, 0.86)], fill=col, width=w)
        else:
            d.ellipse(box(0.44, 0.59, 0.56, 0.71), fill=col)

    elif name in ("folder_zip", "drive_folder_upload"):
        pts = [p(0.12, 0.24), p(0.42, 0.24), p(0.50, 0.34), p(0.88, 0.34), p(0.88, 0.82), p(0.12, 0.82)]
        d.polygon(pts, outline=col, width=w)
        if name == "drive_folder_upload":
            d.line([p(0.50, 0.72), p(0.50, 0.46)], fill=col, width=w)
            d.line([p(0.38, 0.57), p(0.50, 0.45), p(0.62, 0.57)], fill=col, width=w, joint="curve")
        else:
            d.line([p(0.62, 0.40), p(0.62, 0.74)], fill=col, width=w)

    elif name == "tune":
        for y, cx in ((0.26, 0.35), (0.50, 0.67), (0.74, 0.42)):
            d.line([p(0.14, y), p(0.86, y)], fill=col, width=w)
            d.ellipse(box(cx - 0.08, y - 0.08, cx + 0.08, y + 0.08), fill=col)

    elif name == "error":
        d.ellipse(box(0.12, 0.12, 0.88, 0.88), outline=col, width=w)
        d.line([p(0.50, 0.30), p(0.50, 0.56)], fill=col, width=w)
        d.ellipse(box(0.45, 0.65, 0.55, 0.75), fill=col)

    elif name == "add_circle":
        d.ellipse(box(0.12, 0.12, 0.88, 0.88), outline=col, width=w)
        d.line([p(0.50, 0.30), p(0.50, 0.70)], fill=col, width=w)
        d.line([p(0.30, 0.50), p(0.70, 0.50)], fill=col, width=w)

    elif name == "autorenew":
        d.arc(box(0.16, 0.16, 0.84, 0.84), start=210, end=35, fill=col, width=w)
        d.arc(box(0.16, 0.16, 0.84, 0.84), start=30, end=175, fill=col, width=w)
        d.polygon([p(0.84, 0.24), p(0.86, 0.46), p(0.68, 0.38)], fill=col)
        d.polygon([p(0.16, 0.76), p(0.14, 0.54), p(0.32, 0.62)], fill=col)

    elif name == "delete_forever":
        d.line([p(0.20, 0.26), p(0.80, 0.26)], fill=col, width=w)
        d.line([p(0.38, 0.16), p(0.62, 0.16)], fill=col, width=w)
        d.rounded_rectangle(box(0.26, 0.26, 0.74, 0.86), radius=max(2, w), outline=col, width=w)
        d.line([p(0.39, 0.44), p(0.61, 0.68)], fill=col, width=w)
        d.line([p(0.61, 0.44), p(0.39, 0.68)], fill=col, width=w)

    elif name == "upload_file":
        pts = [p(0.22, 0.12), p(0.58, 0.12), p(0.78, 0.32), p(0.78, 0.88), p(0.22, 0.88)]
        d.polygon(pts, outline=col, width=w)
        d.line([p(0.50, 0.72), p(0.50, 0.42)], fill=col, width=w)
        d.line([p(0.38, 0.54), p(0.50, 0.41), p(0.62, 0.54)], fill=col, width=w, joint="curve")

    elif name == "content_copy":
        d.rounded_rectangle(box(0.32, 0.28, 0.82, 0.86), radius=max(2, w), outline=col, width=w)
        d.line([p(0.20, 0.68), p(0.20, 0.16), p(0.66, 0.16)], fill=col, width=w, joint="curve")

    elif name == "save":
        pts = [p(0.16, 0.16), p(0.72, 0.16), p(0.84, 0.28), p(0.84, 0.84), p(0.16, 0.84)]
        d.polygon(pts, outline=col, width=w)
        d.rectangle(box(0.30, 0.16, 0.64, 0.38), outline=col, width=max(2, w - 1))
        d.rectangle(box(0.30, 0.54, 0.70, 0.84), outline=col, width=max(2, w - 1))

    elif name == "cleaning_services":
        d.line([p(0.50, 0.12), p(0.50, 0.46)], fill=col, width=w)
        pts = [p(0.28, 0.46), p(0.72, 0.46), p(0.82, 0.86), p(0.18, 0.86)]
        d.polygon(pts, outline=col, width=w)
        d.line([p(0.38, 0.66), p(0.38, 0.84)], fill=col, width=max(2, w - 1))
        d.line([p(0.62, 0.66), p(0.62, 0.84)], fill=col, width=max(2, w - 1))

    elif name == "help":
        d.ellipse(box(0.12, 0.12, 0.88, 0.88), outline=col, width=w)
        d.arc(box(0.34, 0.25, 0.66, 0.53), start=180, end=25, fill=col, width=w)
        d.line([p(0.64, 0.44), p(0.50, 0.54), p(0.50, 0.60)], fill=col, width=w, joint="curve")
        d.ellipse(box(0.45, 0.67, 0.55, 0.77), fill=col)

    elif name == "info":
        d.ellipse(box(0.12, 0.12, 0.88, 0.88), outline=col, width=w)
        d.ellipse(box(0.45, 0.26, 0.55, 0.36), fill=col)
        d.line([p(0.50, 0.45), p(0.50, 0.73)], fill=col, width=w)

    elif name == "terminal":
        d.rounded_rectangle(box(0.12, 0.18, 0.88, 0.82), radius=max(3, w + 1), outline=col, width=w)
        d.line([p(0.27, 0.38), p(0.43, 0.50), p(0.27, 0.62)], fill=col, width=w, joint="curve")
        d.line([p(0.50, 0.62), p(0.73, 0.62)], fill=col, width=w)

    return img.resize((size, size), Image.Resampling.LANCZOS)


class _IconCache:
    """Lazy cache of dual-mode CTkImage icons (zero external files, auto light/dark switching)."""

    def __init__(self) -> None:
        self._cache: Dict[Tuple[str, Tuple[str, str], int], Optional[ctk.CTkImage]] = {}

    def get(self, name: str, color_pair: Tuple[str, str], size: int = 18) -> Optional[ctk.CTkImage]:
        if not HAS_PIL:
            return None
        key = (name, color_pair, size)
        if key not in self._cache:
            light_img = _render_icon_rgba(name, color_pair[0], size=size)
            dark_img = _render_icon_rgba(name, color_pair[1], size=size)
            self._cache[key] = ctk.CTkImage(light_image=light_img, dark_image=dark_img, size=(size, size))
        return self._cache[key]


def _pick_font_family(candidates: Sequence[str], fallback: str) -> str:
    try:
        available = set(tkfont.families())
        for name in candidates:
            if name in available:
                return name
    except Exception:
        pass
    return fallback


def _parse_gui_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="alban_app",
        description="Alban v2.0 Desktop Encryption Suite",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        help="Enable session-only debug logging to alban_debug.log in the application directory.",
    )
    parser.add_argument(
        "--allow-capture",
        action="store_true",
        help="Session override disabling Windows screen-capture blocking (for screen-sharing or accessibility).",
    )
    return parser.parse_args(argv)


class GUILogHandler(logging.Handler):
    """Thread-safe bounded in-memory log handler queued via deque and drained on the Tk main thread."""

    def __init__(
        self,
        text_widget: ctk.CTkTextbox,
        max_lines: int = MAX_GUI_LOG_LINES,
        on_count_change: Optional[Callable[[int], None]] = None,
    ):
        super().__init__()
        self.text_widget = text_widget
        self.max_lines = max_lines
        self.on_count_change = on_count_change
        self._lock = threading.Lock()
        self._queue: "collections.deque[Tuple[str, str, int, str]]" = collections.deque(maxlen=max_lines)
        self._main_thread_id = threading.get_ident()
        self._drain_scheduled = False
        self._configure_tags()

    def _configure_tags(self) -> None:
        inner = getattr(self.text_widget, "_textbox", None)
        if inner is None:
            return
        try:
            mode = ctk.get_appearance_mode().lower()
            idx = 0 if mode == "light" else 1
            inner.tag_configure("log_ts", foreground=C["on_surface_variant"][idx])
            inner.tag_configure("log_info", foreground=C["primary"][idx])
            inner.tag_configure("log_warn", foreground=C["warning"][idx])
            inner.tag_configure("log_err", foreground=C["error"][idx])
            inner.tag_configure("log_msg", foreground=C["on_surface"][idx])
        except Exception:
            pass

    def refresh_theme_colors(self) -> None:
        self._configure_tags()

    def clear_pending(self) -> None:
        with self._lock:
            self._queue.clear()

    def flush_pending(self) -> None:
        with self._lock:
            self._drain_scheduled = False
            if not self._queue:
                return
            batch = list(self._queue)
            self._queue.clear()

        try:
            if not self.text_widget.winfo_exists():
                return
            inner = getattr(self.text_widget, "_textbox", None)
            self.text_widget.configure(state="normal")
            for ts, lvl, levelno, body in batch:
                if inner is not None:
                    lvl_tag = (
                        "log_err"
                        if levelno >= logging.ERROR
                        else ("log_warn" if levelno >= logging.WARNING else "log_info")
                    )
                    inner.insert("end", ts + "  ", "log_ts")
                    inner.insert("end", f"{lvl:<7} ", lvl_tag)
                    inner.insert("end", body + "\n", "log_msg")
                else:
                    self.text_widget.insert("end", f"{ts}  {lvl:<7} {body}\n")

            line_count = 0
            try:
                line_count = int(self.text_widget.index("end-1c").split(".")[0])
                if line_count > self.max_lines:
                    excess = line_count - self.max_lines
                    self.text_widget.delete("1.0", f"{excess + 1}.0")
                    line_count = self.max_lines
            except Exception:
                pass
            self.text_widget.see("end")
            self.text_widget.configure(state="disabled")
            if self.on_count_change is not None:
                content_non_empty = bool(self.text_widget.get("1.0", "end-1c").strip())
                self.on_count_change(max(0, line_count - 1) if content_non_empty else 0)
        except Exception:
            pass

    def emit(self, record: logging.LogRecord) -> None:
        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(record.created)) + f".{int(record.msecs):03d}"
        lvl = record.levelname
        body = record.getMessage()

        schedule_main = False
        with self._lock:
            self._queue.append((ts, lvl, record.levelno, body))
            if threading.get_ident() == self._main_thread_id and not self._drain_scheduled:
                self._drain_scheduled = True
                schedule_main = True

        if schedule_main:
            try:
                if self.text_widget.winfo_exists():
                    self.text_widget.after(0, self.flush_pending)
            except Exception:
                with self._lock:
                    self._drain_scheduled = False


class _MaskedPasswordDialog(ctk.CTkToplevel):
    """
    Stitch-styled modal password prompt with masked entry (`show='*'`), display-affinity hook,
    and wipeable `bytearray` result (never retains plaintext on the dialog instance).
    """

    def __init__(
        self,
        parent: "AlbanApp",
        *,
        title: str,
        prompt: str,
    ) -> None:
        super().__init__(parent)
        self._result: Optional[bytearray] = None
        self.title(title)
        self.geometry("480x235")
        self.resizable(False, False)
        self.configure(fg_color=C["surface"])
        self.transient(parent)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        card = ctk.CTkFrame(
            self,
            fg_color=C["surface_low"],
            border_width=1,
            border_color=C["border"],
            corner_radius=12,
        )
        card.grid(row=0, column=0, padx=20, pady=20, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            card,
            text=title,
            font=parent.f_title_md,
            text_color=C["on_surface"],
            anchor="w",
        ).grid(row=0, column=0, padx=20, pady=(18, 4), sticky="w")

        ctk.CTkLabel(
            card,
            text=prompt,
            font=parent.f_body_sm,
            text_color=C["on_surface_variant"],
            wraplength=400,
            justify="left",
            anchor="w",
        ).grid(row=1, column=0, padx=20, pady=(0, 12), sticky="w")

        pw_box = ctk.CTkFrame(
            card,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
            height=40,
        )
        pw_box.grid(row=2, column=0, padx=20, pady=(0, 16), sticky="ew")
        pw_box.grid_columnconfigure(0, weight=1)

        self.entry = ctk.CTkEntry(
            pw_box,
            placeholder_text="Enter current master password",
            show="*",
            fg_color="transparent",
            border_width=0,
            text_color=C["on_surface"],
            placeholder_text_color=C["outline"],
            font=parent.f_body_md,
            height=36,
        )
        self.entry.grid(row=0, column=0, padx=(10, 4), pady=2, sticky="ew")
        parent._configure_sensitive_widget(self.entry, protect_copy_label="password")

        self.btn_toggle = ctk.CTkButton(
            pw_box,
            text="Show",
            width=52,
            height=28,
            corner_radius=6,
            fg_color="transparent",
            hover_color=C["surface_high"],
            text_color=C["primary"],
            font=parent.f_label_sm,
            command=self._toggle_show,
        )
        self.btn_toggle.grid(row=0, column=1, padx=(0, 6), pady=4)

        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.grid(row=3, column=0, padx=20, pady=(0, 16), sticky="e")

        ctk.CTkButton(
            btn_row,
            text="Cancel",
            width=96,
            height=36,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=parent.f_label_lg,
            command=self._on_cancel,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text="Confirm",
            width=110,
            height=36,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=parent.f_label_lg,
            command=self._on_ok,
        ).pack(side="left")

        self.entry.bind("<Return>", lambda e: self._on_ok())
        self.bind("<Escape>", lambda e: self._on_cancel())
        self.protocol("WM_DELETE_WINDOW", self._on_cancel)

        self.update_idletasks()
        parent._register_toplevel_for_affinity(self)
        try:
            self.grab_set()
        except Exception:
            pass
        self.after(30, self.entry.focus_set)

    def _toggle_show(self) -> None:
        if self.entry.cget("show") == "*":
            self.entry.configure(show="")
            self.btn_toggle.configure(text="Hide")
        else:
            self.entry.configure(show="*")
            self.btn_toggle.configure(text="Show")

    def _on_ok(self) -> None:
        raw = self.entry.get()
        self.entry.delete(0, "end")
        self._result = bytearray(raw.encode("utf-8")) if raw else None
        self.destroy()

    def _on_cancel(self) -> None:
        if self._result is not None:
            secure_wipe_buffer(self._result)
            self._result = None
        self.entry.delete(0, "end")
        self.destroy()

    def get_input(self) -> Optional[bytearray]:
        self.master.wait_window(self)
        res = self._result
        self._result = None
        return res


class AlbanApp(AppBase):
    THEME_DISPLAY_TO_CFG = {"Light": "light", "Dark": "dark", "System": "system"}
    THEME_CFG_TO_DISPLAY = {"light": "Light", "dark": "Dark", "system": "System"}

    TEXT_FMT_DISPLAY_TO_CFG = {"Base64url": "base64", "Alban Armor": "armor"}
    TEXT_FMT_CFG_TO_DISPLAY = {"base64": "Base64url", "armor": "Alban Armor"}

    FILE_FMT_OPTIONS = ("Raw Binary", "Base64url", "Alban Armor")
    FILE_FMT_DISPLAY_TO_CFG: Dict[str, FileFormat] = {
        "Raw Binary": "binary",
        "Base64url": "base64",
        "Alban Armor": "armor",
    }

    _SIDEBAR_CONTROL_LABELS = {
        "key_page_lock": "Key Pin",
        "key_ram_encryption": "RAM Enc",
        "key_page_protection": "Page Guard",
        "agent_process_dacl": "Agent DACL",
        "screen_capture_block": "Capture Block",
        "session_lock_monitor": "Session Poll",
        "clipboard_protection": "Clipboard",
    }

    CONFLICT_MODES = ("Auto-rename", "Skip existing", "Overwrite")
    SLEEP_JUMP_THRESHOLD_SECONDS = 15.0

    def __init__(
        self,
        *,
        config_file: Path = DEFAULT_CONFIG_PATH,
        hardening_report: Optional[HardeningReport] = None,
        allow_capture_override: bool = False,
    ) -> None:
        super().__init__()

        self.config_file = Path(config_file)
        self.config = load_config(self.config_file)
        self.allow_capture_override = bool(allow_capture_override)
        self.hardening_report = hardening_report if hardening_report is not None else HardeningReport()

        ctk.set_appearance_mode(self.config.get("theme", "dark"))
        ctk.set_default_color_theme("blue")

        self.title("ALBAN v2.0 — Master Keyring & Encryption Suite")
        self.geometry("1240x820")
        self.minsize(1040, 680)
        self.configure(fg_color=C["surface"])

        # Typography tokens matching Stitch scale
        self._font_headline = _pick_font_family(("Alata", "Segoe UI Semibold", "Segoe UI", "Helvetica"), "Segoe UI")
        self._font_ui = _pick_font_family(("Instrument Sans", "Segoe UI", "Inter", "Helvetica"), "Segoe UI")
        self._font_mono = _pick_font_family(("Red Hat Mono", "Cascadia Mono", "Consolas", "Courier"), "Consolas")

        self.f_headline_lg = ctk.CTkFont(family=self._font_headline, size=24, weight="bold")
        self.f_headline_md = ctk.CTkFont(family=self._font_headline, size=19, weight="bold")
        self.f_title_md = ctk.CTkFont(family=self._font_ui, size=15, weight="bold")
        self.f_body_md = ctk.CTkFont(family=self._font_ui, size=13)
        self.f_body_sm = ctk.CTkFont(family=self._font_ui, size=12)
        self.f_label_lg = ctk.CTkFont(family=self._font_ui, size=13, weight="bold")
        self.f_label_sm = ctk.CTkFont(family=self._font_ui, size=11, weight="bold")
        self.f_mono_sm = ctk.CTkFont(family=self._font_mono, size=12)
        self.f_mono_xs = ctk.CTkFont(family=self._font_mono, size=11)

        self._icons = _IconCache()
        self._apply_window_icon()

        self.agent = VaultAgentClient()
        self.keyring_info: Optional[AgentKeyringInfo] = None
        self.unlock_keyfile_path: Optional[Path] = None
        self.gen_keyfile_path: Optional[Path] = None

        self._lock_generation: int = 0
        self._closing: bool = False
        self._workers_lock = threading.Lock()
        self._active_workers: Set[threading.Thread] = set()
        self._tracked_toplevels: Set[ctk.CTkToplevel] = set()

        self.enc_lock = threading.Lock()
        self.dec_lock = threading.Lock()
        self.batch_lock = threading.Lock()

        # In-memory text results
        self.current_enc_result: str = ""
        self.current_dec_payload: Optional[DecryptedPayload] = None

        # Direct streaming single-file state (zero %TEMP% spools)
        self.enc_source_path: Optional[Path] = None
        self.enc_source_size: int = 0
        self.dec_source_path: Optional[Path] = None
        self.dec_source_size: int = 0
        self.last_enc_saved_path: Optional[Path] = None
        self.last_dec_saved_path: Optional[Path] = None

        self.enc_is_processing = False
        self.enc_current_progress = 0
        self.enc_total_progress: Optional[int] = 1
        self.enc_cancel_event = threading.Event()

        self.dec_is_processing = False
        self.dec_current_progress = 0
        self.dec_total_progress: Optional[int] = 1
        self.dec_cancel_event = threading.Event()

        self.batch_is_processing = False
        self.batch_cancel_event = threading.Event()

        self._active_toast: Optional[ctk.CTkFrame] = None
        self._toast_after_id: Optional[str] = None
        self._clipboard_clear_after_id: Optional[str] = None
        self._pwd_eval_after_id: Optional[str] = None
        self._gui_log_handler: Optional[GUILogHandler] = None
        self._active_nav_name: str = "key"
        self._scroll_frames: Dict[ctk.CTkFrame, ctk.CTkScrollableFrame] = {}

        self.clipboard_guard = ClipboardGuard(
            tk_set_text=self.clipboard_append,
            tk_get_text=self.clipboard_get,
            tk_clear=self.clipboard_clear,
        )

        self.MAX_DISPLAY_LENGTH = 5000
        self.TRUNCATION_MARKER = "\n\n... [TEXT TRUNCATED] ..."

        self.ENC_PLACEHOLDER = "Enter plaintext to encrypt..."
        self.DEC_PLACEHOLDER = "Enter ciphertext (Base64url or Alban Armor) to decrypt..."

        self.selected_key_path: Path = get_default_key_path(self.config)

        now = time.time()
        self.last_interaction_time = now
        self._last_tick_time = now
        self.bind_all("<Any-KeyPress>", self.reset_idle_timer)
        self.bind_all("<Any-ButtonPress>", self.reset_idle_timer)
        self.bind_all("<Motion>", self.reset_idle_timer)

        self.bind("<Control-o>", self._on_ctrl_o)
        self.bind("<Control-s>", self._on_ctrl_s)
        self.bind("<Control-l>", lambda e: self.lock_now())
        self.bind("<F1>", lambda e: self.show_help_frame())

        self.protocol("WM_DELETE_WINDOW", self.on_close)

        # Root 2-column layout: Persistent Left Sidebar (268px) + 1px Border + Main Workspace
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=0)
        self.grid_columnconfigure(2, weight=1)

        self._build_sidebar()

        # Crisp 1px vertical sidebar divider
        ctk.CTkFrame(
            self, width=1, corner_radius=0, fg_color=C["border"], bg_color=C["border"]
        ).grid(row=0, column=1, sticky="ns")

        # Workspace frames (column 2)
        self.key_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])
        self.encrypt_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])
        self.decrypt_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])
        self.file_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])
        self.settings_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])
        self.help_frame = ctk.CTkFrame(self, corner_radius=0, fg_color=C["surface"])

        self.build_key_frame()
        self.build_encrypt_frame()
        self.build_decrypt_frame()
        self.build_file_frame()
        self.build_settings_frame()
        self.build_help_frame()

        self._record_session_lock_capability()
        self._sync_agent_posture()
        self._apply_all_window_capture_protection()
        self._emit_startup_hardening_logs()
        self.refresh_security_posture_ui()
        self.update_key_status()

        self.show_key_frame()
        self.safe_after(1000, self.check_idle_timeout)
        self.safe_after(200, self._drain_gui_logs)

    def _drain_gui_logs(self) -> None:
        if self._gui_log_handler is not None:
            self._gui_log_handler.flush_pending()
        self.safe_after(200, self._drain_gui_logs)

    # ------------------------------------------------------------------
    # Stitch UI Builders (Sidebar, Badges, Cards, Dividers, Inputs)
    # ------------------------------------------------------------------

    def _apply_window_icon(self) -> None:
        """Render a crisp ALBAN shield titlebar/taskbar icon in memory via PIL."""
        if not HAS_PIL:
            return
        try:
            s = 64
            bg = Image.new("RGBA", (s, s), (0, 0, 0, 0))
            d = ImageDraw.Draw(bg)
            d.rounded_rectangle((2, 2, s - 3, s - 3), radius=14, fill="#2563EB")
            glyph = _render_icon_rgba("shield_lock", "#EEEFFF", size=40)
            bg.alpha_composite(glyph, dest=(12, 12))
            self._tk_window_icon = tk.PhotoImage(master=self, data=self._pil_to_png_bytes(bg))
            self.iconphoto(True, self._tk_window_icon)
        except Exception:
            pass

    @staticmethod
    def _pil_to_png_bytes(img: "Image.Image") -> bytes:
        import io as _io

        buf = _io.BytesIO()
        img.save(buf, format="PNG")
        return buf.getvalue()

    def _make_pill(
        self,
        parent,
        text: str,
        *,
        bg: Tuple[str, str],
        fg: Tuple[str, str],
        border: Optional[Tuple[str, str]] = None,
        icon_name: Optional[str] = None,
        mono: bool = False,
    ) -> Tuple[ctk.CTkFrame, ctk.CTkLabel]:
        frame = ctk.CTkFrame(
            parent,
            fg_color=bg,
            border_width=1 if border is not None else 0,
            border_color=border if border is not None else bg,
            corner_radius=999,
        )
        img = self._icons.get(icon_name, fg, size=13) if icon_name else None
        lbl = ctk.CTkLabel(
            frame,
            text=text,
            image=img,
            compound="left",
            padx=4 if img else 0,
            font=self.f_mono_xs if mono else self.f_label_sm,
            text_color=fg,
        )
        lbl.pack(padx=9, pady=2)
        return frame, lbl

    def _make_divider(self, parent, *, pady: Tuple[int, int] = (0, 0), padx: int = 0) -> ctk.CTkFrame:
        div = ctk.CTkFrame(
            parent,
            height=1,
            corner_radius=0,
            fg_color=C["border"],
            bg_color=C["border"],
        )
        div.pack(fill="x", padx=padx, pady=pady)
        return div

    def _make_page_header(
        self,
        parent,
        title: str,
        badge_text: str,
        subtitle: str,
    ) -> ctk.CTkLabel:
        hdr = ctk.CTkFrame(parent, fg_color="transparent")
        hdr.pack(fill="x", pady=(0, 18))

        title_row = ctk.CTkFrame(hdr, fg_color="transparent")
        title_row.pack(fill="x")

        ctk.CTkLabel(
            title_row,
            text=title,
            font=self.f_headline_lg,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(side="left", padx=(0, 10))

        badge_frm, badge_lbl = self._make_pill(
            title_row,
            badge_text,
            bg=C["secondary_container"],
            fg=C["on_secondary_container"],
            mono=True,
        )
        badge_frm.pack(side="left", pady=(3, 0))

        ctk.CTkLabel(
            hdr,
            text=subtitle,
            font=self.f_body_md,
            text_color=C["on_surface_variant"],
            anchor="w",
            justify="left",
            wraplength=820,
        ).pack(fill="x", pady=(4, 0))
        return badge_lbl

    def _make_card(
        self,
        parent,
        title: str,
        subtitle: str,
        *,
        pady: Tuple[int, int] = (0, 18),
    ) -> Tuple[ctk.CTkFrame, ctk.CTkFrame, ctk.CTkFrame]:
        """Create a Stitch outlined/action card returning `(card, header_right_slot, body)`."""
        card = ctk.CTkFrame(
            parent,
            fg_color=C["surface_low"],
            border_width=1,
            border_color=C["border"],
            corner_radius=12,
        )
        card.pack(fill="x", pady=pady)

        hdr = ctk.CTkFrame(card, fg_color="transparent", height=0)
        hdr.pack(fill="x", padx=20, pady=(16, 12))

        hdr_left = ctk.CTkFrame(hdr, fg_color="transparent", height=0)
        hdr_left.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            hdr_left,
            text=title,
            font=self.f_title_md,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(anchor="w")

        ctk.CTkLabel(
            hdr_left,
            text=subtitle,
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
            justify="left",
            wraplength=680,
        ).pack(anchor="w", pady=(2, 0))

        hdr_right = ctk.CTkFrame(hdr, fg_color="transparent", width=0, height=0)
        hdr_right.pack(side="right", padx=(12, 0))

        self._make_divider(card, padx=20)

        body = ctk.CTkFrame(card, fg_color="transparent", height=0)
        body.pack(fill="both", expand=True, padx=20, pady=14)
        return card, hdr_right, body

    def _make_scroll_workspace(self, parent_frame: ctk.CTkFrame) -> ctk.CTkFrame:
        parent_frame.grid_rowconfigure(0, weight=1)
        parent_frame.grid_columnconfigure(0, weight=1)
        scroll = ctk.CTkScrollableFrame(
            parent_frame,
            fg_color=C["surface"],
            corner_radius=0,
            scrollbar_button_color=C["surface_high"],
            scrollbar_button_hover_color=C["surface_highest"],
        )
        scroll.grid(row=0, column=0, sticky="nsew")
        scroll.grid_columnconfigure(0, weight=1)
        self._scroll_frames[parent_frame] = scroll

        inner = ctk.CTkFrame(scroll, fg_color="transparent")
        inner.grid(row=0, column=0, sticky="ew", padx=32, pady=24)
        return inner

    def _build_sidebar(self) -> None:
        self.sidebar_frame = ctk.CTkFrame(
            self,
            width=268,
            corner_radius=0,
            fg_color=C["surface_lowest"],
        )
        self.sidebar_frame.grid(row=0, column=0, sticky="nsew")
        self.sidebar_frame.grid_propagate(False)
        self.sidebar_frame.grid_columnconfigure(0, weight=1)
        self.sidebar_frame.grid_rowconfigure(2, weight=1)

        # App Brand Header
        brand = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=16, pady=(18, 22))

        brand_left = ctk.CTkFrame(brand, fg_color="transparent")
        brand_left.pack(side="left")

        logo_box = ctk.CTkFrame(
            brand_left,
            width=32,
            height=32,
            corner_radius=8,
            fg_color=C["primary_container"],
        )
        logo_box.pack(side="left", padx=(0, 10))
        logo_box.pack_propagate(False)
        ctk.CTkLabel(
            logo_box,
            text="",
            image=self._icons.get("shield_lock", C["on_primary_container"], size=18),
        ).pack(expand=True)

        self.logo_label = ctk.CTkLabel(
            brand_left,
            text="ALBAN",
            font=self.f_headline_md,
            text_color=C["on_surface"],
        )
        self.logo_label.pack(side="left")

        ver_pill, _ = self._make_pill(
            brand,
            f"v{AlbanCore.PROTOCOL_VERSION}",
            bg=C["surface_high"],
            fg=C["on_surface_variant"],
            border=C["border"],
            mono=True,
        )
        ver_pill.pack(side="right")

        # Primary Navigation
        nav = ctk.CTkFrame(self.sidebar_frame, fg_color="transparent")
        nav.grid(row=1, column=0, sticky="new", padx=12)
        nav.grid_columnconfigure(0, weight=1)

        self._nav_buttons: Dict[str, Tuple[ctk.CTkButton, str]] = {}
        nav_specs = [
            ("key", "Master Key", "vpn_key", self.show_key_frame),
            ("encrypt", "Encrypt (Text / File)", "enhanced_encryption", self.show_encrypt_frame),
            ("decrypt", "Decrypt (Text / File)", "no_encryption", self.show_decrypt_frame),
            ("file", "Batch Files", "folder_zip", self.show_file_frame),
            ("settings", "Settings & Logs", "tune", self.show_settings_frame),
            ("help", "Help & Guide", "help", self.show_help_frame),
        ]
        for idx, (key_name, label_txt, icon_name, cmd) in enumerate(nav_specs):
            btn = ctk.CTkButton(
                nav,
                text=f"  {label_txt}",
                image=self._icons.get(icon_name, C["on_surface_variant"], size=18),
                compound="left",
                anchor="w",
                height=40,
                corner_radius=8,
                fg_color="transparent",
                hover_color=C["surface_low"],
                text_color=C["on_surface_variant"],
                font=self.f_label_lg,
                command=cmd,
            )
            btn.grid(row=idx, column=0, sticky="ew", pady=2)
            self._nav_buttons[key_name] = (btn, icon_name)

        # Bottom Security Posture & Lock Panel
        bottom_card = ctk.CTkFrame(
            self.sidebar_frame,
            fg_color=C["surface_low"],
            border_width=1,
            border_color=C["border"],
            corner_radius=12,
        )
        bottom_card.grid(row=3, column=0, sticky="sew", padx=14, pady=16)

        row_posture = ctk.CTkFrame(bottom_card, fg_color="transparent")
        row_posture.pack(fill="x", padx=14, pady=(14, 8))
        ctk.CTkLabel(
            row_posture,
            text="Endpoint Posture",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(side="left")

        self.posture_pill_frame, self.posture_badge_label = self._make_pill(
            row_posture,
            "Protected",
            bg=C["success_container"],
            fg=C["on_success_container"],
            icon_name="verified_user",
        )
        self.posture_pill_frame.pack(side="right")

        self.posture_notice_sub = ctk.CTkLabel(
            bottom_card,
            text="",
            font=self.f_label_sm,
            text_color=C["warning"],
            wraplength=210,
            justify="left",
            anchor="w",
        )

        self._row_key = ctk.CTkFrame(bottom_card, fg_color="transparent")
        self._row_key.pack(fill="x", padx=14, pady=(0, 10))
        ctk.CTkLabel(
            self._row_key,
            text="Master Key",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(side="left")

        self.key_pill_frame, self.status_label = self._make_pill(
            self._row_key,
            "LOCKED",
            bg=C["error_container"],
            fg=C["on_error_container"],
            icon_name="lock",
        )
        self.key_pill_frame.pack(side="right")

        self._make_divider(bottom_card, padx=14, pady=(0, 10))

        self.btn_lock_sidebar = ctk.CTkButton(
            bottom_card,
            text=" Lock Key (Ctrl+L)",
            image=self._icons.get("lock", C["on_error_container"], size=16),
            compound="left",
            command=self.lock_now,
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            text_color_disabled=("#B4535A", "#C48A86"),
            font=self.f_label_lg,
            state="disabled",
        )
        self.btn_lock_sidebar.pack(fill="x", padx=14, pady=(0, 14))

    def _update_nav_active_styles(self, active_name: str) -> None:
        self._active_nav_name = active_name
        for name, (btn, icon_name) in self._nav_buttons.items():
            if name == active_name:
                btn.configure(
                    fg_color=C["primary_container"],
                    hover_color=C["primary_container_hover"],
                    text_color=C["on_primary_container"],
                    image=self._icons.get(icon_name, C["on_primary_container"], size=18),
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    hover_color=C["surface_low"],
                    text_color=C["on_surface_variant"],
                    image=self._icons.get(icon_name, C["on_surface_variant"], size=18),
                )

    # ------------------------------------------------------------------
    # Layer 3 Helpers: Sensitive Widgets, Affinity, Clipboard, Workers
    # ------------------------------------------------------------------

    def _is_unlocked(self) -> bool:
        return self.keyring_info is not None and self.agent.is_unlocked

    def _sync_agent_posture(self) -> None:
        self.agent.sync_posture(self.hardening_report)

    def _wipe_current_dec_payload(self) -> None:
        payload = self.current_dec_payload
        self.current_dec_payload = None
        if payload is not None:
            payload.wipe()

    def _get_text_format(self) -> TextFormat:
        fmt = self.config.get("text_format", "base64")
        return "armor" if fmt == "armor" else "base64"

    def _configure_sensitive_widget(
        self,
        widget,
        *,
        protect_copy_label: Optional[str] = None,
        placeholder: Optional[str] = None,
    ) -> None:
        """
        Disable X11 PRIMARY selection export and Tk undo stacks on sensitive text/entry widgets,
        and enforce fail-closed Copy/Cut routing (blocking masked Entries, routing unmasked selections
        through ClipboardGuard when `protect_copy_label` is provided).
        """
        inner_text = getattr(widget, "_textbox", None)
        inner_entry = getattr(widget, "_entry", None)
        inner = inner_text if inner_text is not None else inner_entry
        if inner is None:
            return
        try:
            inner.configure(exportselection=False)
        except Exception:
            pass
        try:
            inner.configure(undo=False)
        except Exception:
            pass

        if inner_entry is not None and protect_copy_label is not None:

            def _handle_entry_clip(is_cut: bool) -> str:
                try:
                    # Fail-closed: never copy or cut while masked (`show="*"`)
                    if bool(inner_entry.cget("show")):
                        return "break"
                    if not inner_entry.selection_present():
                        return "break"
                    start = int(inner_entry.index("sel.first"))
                    end = int(inner_entry.index("sel.last"))
                    selected = inner_entry.get()[start:end]
                except Exception:
                    return "break"
                if selected:
                    self._copy_secret_to_clipboard(selected, protect_copy_label)
                    if is_cut and str(inner_entry.cget("state")) != "disabled":
                        try:
                            inner_entry.delete(start, end)
                        except Exception:
                            pass
                return "break"

            def _on_entry_copy(_event=None) -> str:
                return _handle_entry_clip(False)

            def _on_entry_cut(_event=None) -> str:
                return _handle_entry_clip(True)

            try:
                inner_entry.bind("<<Copy>>", _on_entry_copy)
                inner_entry.bind("<Control-c>", _on_entry_copy)
                inner_entry.bind("<Control-C>", _on_entry_copy)
                inner_entry.bind("<<Cut>>", _on_entry_cut)
                inner_entry.bind("<Control-x>", _on_entry_cut)
                inner_entry.bind("<Control-X>", _on_entry_cut)
            except Exception:
                pass
            return

        if inner_text is not None and protect_copy_label is not None:

            def _handle_text_clip(is_cut: bool) -> str:
                try:
                    if placeholder is not None and widget.get("1.0", "end-1c") == placeholder:
                        return "break"
                    selected = inner_text.get("sel.first", "sel.last")
                except Exception:
                    return "break"
                if selected:
                    self._copy_secret_to_clipboard(selected, protect_copy_label)
                    if is_cut and str(inner_text.cget("state")) != "disabled":
                        try:
                            inner_text.delete("sel.first", "sel.last")
                        except Exception:
                            pass
                return "break"

            def _on_text_copy(_event=None) -> str:
                return _handle_text_clip(False)

            def _on_text_cut(_event=None) -> str:
                return _handle_text_clip(True)

            try:
                inner_text.bind("<<Copy>>", _on_text_copy)
                inner_text.bind("<Control-c>", _on_text_copy)
                inner_text.bind("<Control-C>", _on_text_copy)
                inner_text.bind("<<Cut>>", _on_text_cut)
                inner_text.bind("<Control-x>", _on_text_cut)
                inner_text.bind("<Control-X>", _on_text_cut)
            except Exception:
                pass

    def _get_root_hwnd(self) -> Optional[int]:
        try:
            self.update_idletasks()
            return int(self.winfo_id())
        except Exception:
            return None

    def _effective_capture_block_enabled(self) -> bool:
        if self.allow_capture_override:
            return False
        return bool(self.config.get("block_screen_capture", True))

    def _register_toplevel_for_affinity(self, win: ctk.CTkToplevel) -> None:
        self._tracked_toplevels.add(win)
        self._apply_capture_protection_to_window(win, record_report=False)

        def _cleanup(_event=None) -> None:
            self._tracked_toplevels.discard(win)

        try:
            win.bind("<Destroy>", _cleanup, add="+")
        except Exception:
            pass

    def _apply_capture_protection_to_window(self, win, *, record_report: bool = True) -> ControlStatus:
        try:
            win.update_idletasks()
            hwnd = int(win.winfo_id())
        except Exception:
            hwnd = 0
        status = set_capture_protection(hwnd, self._effective_capture_block_enabled())
        if record_report:
            self.hardening_report.record(status)
        return status

    def _apply_all_window_capture_protection(self) -> None:
        self._apply_capture_protection_to_window(self, record_report=True)
        for sub in list(self._tracked_toplevels):
            try:
                if sub.winfo_exists():
                    self._apply_capture_protection_to_window(sub, record_report=False)
                else:
                    self._tracked_toplevels.discard(sub)
            except Exception:
                self._tracked_toplevels.discard(sub)

    def _record_session_lock_capability(self) -> None:
        if sys.platform != "win32":
            self.hardening_report.record(
                ControlStatus(
                    name="session_lock_monitor",
                    state="unsupported",
                    detail="Windows lock-screen query is Windows only; cross-platform sleep lock active",
                )
            )
            return
        if not self.config.get("lock_on_session_lock", True):
            self.hardening_report.record(
                ControlStatus(
                    name="session_lock_monitor",
                    state="disabled",
                    detail="Windows session-lock auto-lock disabled in Settings",
                )
            )
            return
        probe = is_windows_session_locked()
        if probe is None:
            self.hardening_report.record(
                ControlStatus(
                    name="session_lock_monitor",
                    state="degraded",
                    detail="WTSQuerySessionInformationW unavailable; sleep/idle auto-lock still active",
                )
            )
        else:
            self.hardening_report.record(
                ControlStatus(
                    name="session_lock_monitor",
                    state="active",
                    detail="1s WTS session-lock + cross-platform sleep polling active",
                )
            )

    def _emit_startup_hardening_logs(self) -> None:
        for st in self.hardening_report.controls.values():
            line = st.format_line()
            if st.state in ("failed", "degraded"):
                logger.warning("Layer 3 hardening | %s", line)
            else:
                logger.info("Layer 3 hardening | %s", line)

    def _spawn_worker(self, fn: Callable[[], None]) -> threading.Thread:
        def _wrapped() -> None:
            try:
                fn()
            finally:
                with self._workers_lock:
                    self._active_workers.discard(t)

        t = threading.Thread(target=_wrapped, daemon=True)
        with self._workers_lock:
            self._active_workers.add(t)
        t.start()
        return t

    def _set_keyring_info(self, new_info: Optional[AgentKeyringInfo]) -> None:
        self.keyring_info = new_info
        self._sync_agent_posture()
        self.refresh_security_posture_ui()

    def _cancel_clipboard_timer(self) -> None:
        if self._clipboard_clear_after_id is not None:
            try:
                self.after_cancel(self._clipboard_clear_after_id)
            except Exception:
                pass
            self._clipboard_clear_after_id = None

    def _clear_owned_clipboard(self) -> bool:
        self._cancel_clipboard_timer()
        cleared = self.clipboard_guard.clear_if_owned(root_hwnd=self._get_root_hwnd())
        clip_st = self.hardening_report.get("clipboard_protection")
        if clip_st is not None and clip_st.state in ("degraded", "failed"):
            self.hardening_report.controls.pop("clipboard_protection", None)
        return cleared

    def _on_clipboard_timer(self) -> None:
        self._clipboard_clear_after_id = None
        if self.clipboard_guard.clear_if_owned(root_hwnd=self._get_root_hwnd()):
            self.show_toast("Clipboard auto-cleared.")

    def _copy_secret_to_clipboard(self, text: str, label: str) -> None:
        if not text:
            return
        self._cancel_clipboard_timer()
        st = self.clipboard_guard.copy_text(text, root_hwnd=self._get_root_hwnd())
        self.hardening_report.record(st)
        self.refresh_security_posture_ui()

        timeout = int(self.config.get("clipboard_timeout", DEFAULT_CLIPBOARD_TIMEOUT))
        if timeout > 0:
            self._clipboard_clear_after_id = self.safe_after(timeout * 1000, self._on_clipboard_timer)
            self.show_toast(f"Copied {label} (auto-clears in {timeout}s).")
        else:
            self.show_toast(f"Copied {label} (clipboard auto-clear disabled).")

    def _clear_textbox_safely(self, tb: ctk.CTkTextbox) -> None:
        try:
            prev_state = tb.cget("state")
            tb.configure(state="normal")
            tb.delete("1.0", "end")
            if prev_state == "disabled":
                tb.configure(state="disabled")
        except Exception:
            pass

    def _persist_last_key_if_enabled(self, path: Path) -> None:
        if self.config.get("remember_last_key") is True:
            self.config["last_key_path"] = str(path)
        else:
            self.config["last_key_path"] = None
        self._save_config_safe()

    def on_close(self) -> None:
        self._closing = True
        self._lock_generation += 1
        self.enc_cancel_event.set()
        self.dec_cancel_event.set()
        self.batch_cancel_event.set()
        self.agent.cancel_all()
        self._clear_owned_clipboard()
        self._wipe_current_dec_payload()

        with self._workers_lock:
            workers = list(self._active_workers)
        deadline = time.monotonic() + 1.5
        for worker in workers:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                worker.join(timeout=remaining)
            except Exception:
                pass

        self.agent.lock()
        self._set_keyring_info(None)
        self.clipboard_guard.close()
        if self._gui_log_handler is not None:
            logger.removeHandler(self._gui_log_handler)
            self._gui_log_handler = None
        disable_file_logging()
        self.destroy()

    def _save_config_safe(self) -> bool:
        try:
            save_config(self.config, self.config_file)
            return True
        except OSError:
            logger.warning("Could not write alban_config.json in application directory (read-only path?).")
            return False

    def safe_after(self, ms: int, func, *args) -> Optional[str]:
        if self._closing:
            return None
        try:
            if self.winfo_exists():
                return self.after(ms, func, *args)
        except Exception:
            pass
        return None

    def reset_idle_timer(self, event=None) -> None:
        self.last_interaction_time = time.time()

    def _is_crypto_panel_busy(self) -> bool:
        with self.enc_lock:
            enc_running = self.enc_is_processing
        with self.dec_lock:
            dec_running = self.dec_is_processing
        return enc_running or dec_running

    def _is_any_job_running(self) -> bool:
        return self._is_crypto_panel_busy() or self.batch_is_processing

    def _check_post_modal_lock(self) -> bool:
        now = time.time()
        delta = now - self._last_tick_time
        self._last_tick_time = now

        if not self._is_unlocked():
            return True

        if delta > self.SLEEP_JUMP_THRESHOLD_SECONDS:
            self.lock_now(reason="Automatically locked after system sleep.")
            return True

        if self.config.get("lock_on_session_lock", True) and is_windows_session_locked() is True:
            self.lock_now(reason="Automatically locked on Windows session lock.")
            return True

        timeout = int(self.config.get("lock_timeout", DEFAULT_LOCK_TIMEOUT))
        if timeout > 0 and (now - self.last_interaction_time) > timeout:
            self.lock_now(reason="Automatically locked due to inactivity.")
            return True

        return False

    def check_idle_timeout(self) -> None:
        now = time.time()
        delta = now - self._last_tick_time
        self._last_tick_time = now

        if self._is_unlocked():
            if delta > self.SLEEP_JUMP_THRESHOLD_SECONDS:
                self.lock_now(reason="Automatically locked after system sleep.")
            elif self.config.get("lock_on_session_lock", True) and is_windows_session_locked() is True:
                self.lock_now(reason="Automatically locked on Windows session lock.")
            elif self._is_any_job_running():
                self.last_interaction_time = now
            else:
                timeout = int(self.config.get("lock_timeout", DEFAULT_LOCK_TIMEOUT))
                if timeout > 0 and (now - self.last_interaction_time) > timeout:
                    self.lock_now(reason="Automatically locked due to inactivity.")

        self.safe_after(1000, self.check_idle_timeout)

    def lock_now(self, reason: Optional[str] = None) -> None:
        was_unlocked = self._is_unlocked()
        self._lock_generation += 1
        self.enc_cancel_event.set()
        self.dec_cancel_event.set()
        self.batch_cancel_event.set()
        self.agent.cancel_all()

        if self._pwd_eval_after_id is not None:
            try:
                self.after_cancel(self._pwd_eval_after_id)
            except Exception:
                pass
            self._pwd_eval_after_id = None

        self.agent.lock()
        self._set_keyring_info(None)
        self._clear_owned_clipboard()

        self.unlock_keyfile_path = None
        self.gen_keyfile_path = None
        self.current_enc_result = ""
        self._wipe_current_dec_payload()
        self.last_enc_saved_path = None
        self.last_dec_saved_path = None

        self.clear_input("enc", force=True)
        self.clear_input("dec", force=True)
        self._set_readonly_output(self.enc_output, "")
        self._set_readonly_output(self.dec_output, "")
        self.lbl_dec_status.configure(text="")

        self.enc_aad_entry.delete(0, "end")
        self.dec_aad_entry.delete(0, "end")
        self.batch_aad_entry.delete(0, "end")

        self._reset_batch_view()
        if self._gui_log_handler is not None:
            self._gui_log_handler.clear_pending()
        self._clear_textbox_safely(self.log_output)
        self._update_log_entry_count(0)

        self.password_entry.delete(0, "end")
        self.new_password_entry.delete(0, "end")
        self.confirm_password_entry.delete(0, "end")
        self._reset_password_strength()
        self._refresh_keyfile_labels()
        self._set_key_feedback("", None)

        self.update_key_status()
        self.refresh_security_posture_ui()
        if was_unlocked or reason:
            self.show_toast(reason or "Vault Agent terminated and workspace cleared.")

    def show_toast(self, message: str, duration: int = 3000) -> None:
        if self._toast_after_id is not None:
            try:
                self.after_cancel(self._toast_after_id)
            except Exception:
                pass
            self._toast_after_id = None

        if self._active_toast is not None:
            try:
                if self._active_toast.winfo_exists():
                    self._active_toast.destroy()
            except Exception:
                pass
            self._active_toast = None

        toast = ctk.CTkFrame(
            self,
            fg_color=C["toast_bg"],
            border_width=1,
            border_color=C["border"],
            corner_radius=10,
        )
        ctk.CTkLabel(
            toast,
            text=message,
            font=self.f_body_md,
            text_color=C["toast_fg"],
        ).pack(padx=16, pady=9)
        toast.place(relx=0.58, rely=0.93, anchor="center")
        self._active_toast = toast

        def clear_toast() -> None:
            self._toast_after_id = None
            if self._active_toast is toast:
                self._active_toast = None
            try:
                if toast.winfo_exists():
                    toast.destroy()
            except Exception:
                pass

        self._toast_after_id = self.safe_after(duration, clear_toast)

    def _on_ctrl_o(self, event=None) -> None:
        if self.encrypt_frame.winfo_ismapped():
            self.load_file("enc")
        elif self.decrypt_frame.winfo_ismapped():
            self.load_file("dec")

    def _on_ctrl_s(self, event=None) -> None:
        if self.encrypt_frame.winfo_ismapped():
            self.save_result("enc")
        elif self.decrypt_frame.winfo_ismapped():
            self.save_result("dec")

    def select_frame_by_name(self, name: str) -> None:
        for frame in (
            self.key_frame,
            self.encrypt_frame,
            self.decrypt_frame,
            self.file_frame,
            self.settings_frame,
            self.help_frame,
        ):
            frame.grid_forget()
        frames = {
            "key": self.key_frame,
            "encrypt": self.encrypt_frame,
            "decrypt": self.decrypt_frame,
            "file": self.file_frame,
            "settings": self.settings_frame,
            "help": self.help_frame,
        }
        frames[name].grid(row=0, column=2, sticky="nsew")
        self._update_nav_active_styles(name)

    def show_key_frame(self) -> None:
        self.select_frame_by_name("key")

    def show_encrypt_frame(self) -> None:
        self.select_frame_by_name("encrypt")

    def show_decrypt_frame(self) -> None:
        self.select_frame_by_name("decrypt")

    def show_file_frame(self) -> None:
        self.select_frame_by_name("file")

    def show_settings_frame(self) -> None:
        if self._gui_log_handler is not None:
            self._gui_log_handler.flush_pending()
        self.refresh_security_posture_ui()
        self.select_frame_by_name("settings")

    def show_help_frame(self) -> None:
        self.select_frame_by_name("help")

    # ------------------------------------------------------------------
    # Screen 1: Master Keyring Management
    # ------------------------------------------------------------------

    def create_password_entry(self, parent, placeholder: str):
        box = ctk.CTkFrame(
            parent,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
            height=40,
        )
        box.grid_columnconfigure(0, weight=1)
        entry = ctk.CTkEntry(
            box,
            placeholder_text=placeholder,
            show="*",
            fg_color="transparent",
            border_width=0,
            text_color=C["on_surface"],
            placeholder_text_color=C["outline"],
            font=self.f_body_md,
            height=36,
        )
        self._configure_sensitive_widget(entry, protect_copy_label="password")
        entry.grid(row=0, column=0, padx=(10, 4), pady=2, sticky="ew")

        btn = ctk.CTkButton(
            box,
            text="Show",
            width=50,
            height=28,
            corner_radius=6,
            fg_color="transparent",
            hover_color=C["surface_high"],
            text_color=C["primary"],
            font=self.f_label_sm,
            command=lambda: self.toggle_password(entry, btn),
        )
        btn.grid(row=0, column=1, padx=(0, 6), pady=4)
        return box, entry, btn

    def toggle_password(self, entry: ctk.CTkEntry, btn: ctk.CTkButton) -> None:
        if entry.cget("show") == "*":
            entry.configure(show="")
            btn.configure(text="Hide")
        else:
            entry.configure(show="*")
            btn.configure(text="Show")

    def _set_key_feedback(self, text: str, kind: Optional[str]) -> None:
        if not text:
            self.key_msg_label.configure(text="", text_color=C["on_surface_variant"])
            return
        color = (
            C["success"]
            if kind == "success"
            else (C["error"] if kind == "error" else C["primary"])
        )
        self.key_msg_label.configure(text=text, text_color=color)

    def _reset_password_strength(self) -> None:
        self.pwd_strength_bar.set(0.0)
        self.pwd_strength_bar.configure(progress_color=C["primary_container"])
        self.lbl_pwd_strength.configure(
            text="Strength: - (min 12 chars, >=60 bits)",
            text_color=C["on_surface_variant"],
        )

    def evaluate_password_strength(self, event=None) -> None:
        """Debounce strength checks (250 ms) to avoid spraying per-keystroke password prefixes."""
        if event is None:
            self._run_password_strength_eval()
            return
        if self._pwd_eval_after_id is not None:
            try:
                self.after_cancel(self._pwd_eval_after_id)
            except Exception:
                pass
            self._pwd_eval_after_id = None
        self._pwd_eval_after_id = self.safe_after(250, self._run_password_strength_eval)

    def _run_password_strength_eval(self) -> None:
        self._pwd_eval_after_id = None
        raw = self.new_password_entry.get()
        if not raw:
            self._reset_password_strength()
            return

        pw_buf = bytearray(raw.encode("utf-8"))
        try:
            assessment = estimate_password_entropy(pw_buf)
        finally:
            secure_wipe_buffer(pw_buf)

        colors = [C["error"], C["warning"], C["warning"], C["primary_container"], C["success"]]
        idx = min(max(assessment.score, 0), 4)
        self.pwd_strength_bar.set((idx + 1) / 5.0)
        self.pwd_strength_bar.configure(progress_color=colors[idx])
        status = "OK" if assessment.meets_policy else "Too Weak"
        self.lbl_pwd_strength.configure(
            text=f"Strength: {assessment.label} ({assessment.bits:.0f} bits — {status})",
            text_color=colors[idx],
        )

    def generate_password_into_fields(self) -> None:
        pwd = generate_strong_password(20)
        self.new_password_entry.delete(0, "end")
        self.new_password_entry.insert(0, pwd)
        self.confirm_password_entry.delete(0, "end")
        self.confirm_password_entry.insert(0, pwd)
        if self.new_password_entry.cget("show") == "*":
            self.toggle_password(self.new_password_entry, self.btn_toggle_new_pw)
        self.evaluate_password_strength()
        self.show_toast("Generated 20-character CSPRNG password. Use 'Copy Password' or store safely!")

    def copy_generated_password(self) -> None:
        pwd = self.new_password_entry.get()
        if not pwd:
            self.show_toast("Enter or generate a password first.")
            return
        self._copy_secret_to_clipboard(pwd, "password")

    def _refresh_keyfile_labels(self) -> None:
        if self.unlock_keyfile_path is not None:
            self.lbl_unlock_keyfile.configure(
                text=self.unlock_keyfile_path.name,
                text_color=C["success"],
            )
        else:
            self.lbl_unlock_keyfile.configure(
                text="None (Password-only)",
                text_color=C["on_surface_variant"],
            )

        if self.gen_keyfile_path is not None:
            self.lbl_gen_keyfile.configure(
                text=self.gen_keyfile_path.name,
                text_color=C["success"],
            )
        else:
            self.lbl_gen_keyfile.configure(
                text="None (Password-only)",
                text_color=C["on_surface"],
            )

    def select_keyfile(self, target: str) -> None:
        file_path = filedialog.askopenfilename(
            title="Select 2FA Keyfile",
            filetypes=[("Keyfiles", "*.key *.bin"), ("All files", "*.*")],
        )
        if not file_path:
            return
        if self._is_unlocked() and self._check_post_modal_lock():
            return
        self.reset_idle_timer()
        resolved = Path(file_path).resolve()
        if target == "unlock":
            self.unlock_keyfile_path = resolved
        else:
            self.gen_keyfile_path = resolved
        self._refresh_keyfile_labels()

    def clear_keyfile(self, target: str) -> None:
        if target == "unlock":
            self.unlock_keyfile_path = None
        else:
            self.gen_keyfile_path = None
        self._refresh_keyfile_labels()

    def create_2fa_keyfile(self) -> None:
        file_path = filedialog.asksaveasfilename(
            title="Save New 512-bit 2FA Keyfile",
            defaultextension=".key",
            initialdir=str(APP_DIR),
            initialfile="alban_2fa.key",
            filetypes=[("Keyfiles", "*.key"), ("All files", "*.*")],
        )
        if not file_path:
            return
        if self._is_unlocked() and self._check_post_modal_lock():
            return
        self.reset_idle_timer()
        try:
            target = Path(file_path).resolve()
            AlbanVault.generate_keyfile(target)
            self.gen_keyfile_path = target
            self._refresh_keyfile_labels()
            self._set_key_feedback(f"2FA Keyfile generated and selected: {target.name}", "success")
            self.show_toast("512-bit 2FA Keyfile Created")
        except OSError as exc:
            self._set_key_feedback(f"ERROR: Could not create keyfile: {exc}", "error")

    def build_key_frame(self) -> None:
        ws = self._make_scroll_workspace(self.key_frame)

        self._make_page_header(
            ws,
            "Master Keyring Management",
            get_preferred_kdf_profile().split(":")[0],
            "Unlock an existing keyring, provision new credentials with optional 2FA keyfiles, or manage key epochs.",
        )

        # Dynamic Alert Banner (Keyring File Not Found / Ready)
        self.key_alert_banner = ctk.CTkFrame(
            ws,
            fg_color=C["error_container"],
            border_width=1,
            border_color=C["error"],
            corner_radius=12,
        )
        self.key_alert_banner.pack(fill="x", pady=(0, 18))

        alert_left = ctk.CTkFrame(self.key_alert_banner, fg_color="transparent")
        alert_left.pack(side="left", fill="x", expand=True, padx=16, pady=12)

        self.lbl_alert_icon = ctk.CTkLabel(
            alert_left,
            text="",
            image=self._icons.get("error", C["on_error_container"], size=20),
        )
        self.lbl_alert_icon.pack(side="left", padx=(0, 10))

        alert_text_col = ctk.CTkFrame(alert_left, fg_color="transparent")
        alert_text_col.pack(side="left", fill="x", expand=True)

        self.lbl_alert_title = ctk.CTkLabel(
            alert_text_col,
            text="Keyring File Not Found",
            font=self.f_label_lg,
            text_color=C["on_error_container"],
            anchor="w",
        )
        self.lbl_alert_title.pack(anchor="w")

        self.lbl_key_status_info = ctk.CTkLabel(
            alert_text_col,
            text=str(self.selected_key_path),
            font=self.f_mono_xs,
            text_color=C["on_error_container"],
            anchor="w",
        )
        self.lbl_key_status_info.pack(anchor="w")

        ctk.CTkButton(
            self.key_alert_banner,
            text="Browse Key File",
            command=self.browse_key_file,
            height=32,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            hover_color=C["surface_high"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
        ).pack(side="right", padx=16, pady=12)

        # --- Section 1: Unlock Master Keyring ---
        _, _, unlock_body = self._make_card(
            ws,
            "Unlock Master Keyring",
            "Authenticate with your master passphrase and optional hardware/file 2FA token.",
        )

        meta_grid = ctk.CTkFrame(unlock_body, fg_color="transparent")
        meta_grid.pack(fill="x", pady=(0, 14))
        meta_grid.grid_columnconfigure(0, weight=1, uniform="meta")
        meta_grid.grid_columnconfigure(1, weight=1, uniform="meta")

        # Key File Metadata Box
        kf_box = ctk.CTkFrame(
            meta_grid,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        kf_box.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        kf_info = ctk.CTkFrame(kf_box, fg_color="transparent")
        kf_info.pack(side="left", fill="x", expand=True, padx=14, pady=10)
        ctk.CTkLabel(kf_info, text="Key File", font=self.f_label_sm, text_color=C["on_surface_variant"]).pack(
            anchor="w"
        )
        self.lbl_unlock_path = ctk.CTkLabel(
            kf_info,
            text=self.selected_key_path.name,
            font=self.f_mono_sm,
            text_color=C["on_surface"],
        )
        self.lbl_unlock_path.pack(anchor="w")
        ctk.CTkButton(
            kf_box,
            text="Browse Key File",
            command=self.browse_key_file,
            height=30,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
        ).pack(side="right", padx=12, pady=10)

        # 2FA Keyfile Metadata Box
        tfa_box = ctk.CTkFrame(
            meta_grid,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        tfa_box.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        tfa_info = ctk.CTkFrame(tfa_box, fg_color="transparent")
        tfa_info.pack(side="left", fill="x", expand=True, padx=14, pady=10)
        ctk.CTkLabel(tfa_info, text="2FA Keyfile", font=self.f_label_sm, text_color=C["on_surface_variant"]).pack(
            anchor="w"
        )
        self.lbl_unlock_keyfile = ctk.CTkLabel(
            tfa_info,
            text="None (Password-only)",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        )
        self.lbl_unlock_keyfile.pack(anchor="w")

        tfa_btns = ctk.CTkFrame(tfa_box, fg_color="transparent")
        tfa_btns.pack(side="right", padx=10, pady=10)
        ctk.CTkButton(
            tfa_btns,
            text="Select 2FA",
            width=82,
            height=30,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            command=lambda: self.select_keyfile("unlock"),
        ).pack(side="left", padx=(0, 4))
        ctk.CTkButton(
            tfa_btns,
            text="Clear 2FA",
            width=72,
            height=30,
            corner_radius=6,
            fg_color="transparent",
            hover_color=C["surface_high"],
            text_color=C["on_surface_variant"],
            font=self.f_label_sm,
            command=lambda: self.clear_keyfile("unlock"),
        ).pack(side="left")

        # Password Entry + Unlock CTA Row
        unlock_row = ctk.CTkFrame(unlock_body, fg_color="transparent")
        unlock_row.pack(fill="x")
        unlock_row.grid_columnconfigure(0, weight=1)

        pw_col = ctk.CTkFrame(unlock_row, fg_color="transparent")
        pw_col.grid(row=0, column=0, sticky="ew", padx=(0, 12))
        ctk.CTkLabel(pw_col, text="Password", font=self.f_label_sm, text_color=C["on_surface_variant"]).pack(
            anchor="w", pady=(0, 4)
        )
        pw_box, self.password_entry, _ = self.create_password_entry(pw_col, "Enter master password")
        pw_box.pack(fill="x")
        self.password_entry.bind("<Return>", lambda e: self.unlock_key())

        self.btn_unlock = ctk.CTkButton(
            unlock_row,
            text=" Unlock",
            image=self._icons.get("lock_open", C["on_success"], size=16),
            compound="left",
            command=self.unlock_key,
            width=126,
            height=40,
            corner_radius=8,
            fg_color=C["success"],
            hover_color=C["success_hover"],
            text_color=C["on_success"],
            font=self.f_label_lg,
        )
        self.btn_unlock.grid(row=0, column=1, sticky="s")

        # --- Section 2: Generate New Keyring / Change Password & 2FA ---
        _, _, gen_body = self._make_card(
            ws,
            "Generate New Keyring / Change Password & 2FA",
            "Create a new encrypted Binary v3 keyring or rotate credentials on the currently active keyring.",
        )

        pw_grid = ctk.CTkFrame(gen_body, fg_color="transparent")
        pw_grid.pack(fill="x", pady=(0, 14))
        pw_grid.grid_columnconfigure(0, weight=1, uniform="pwg")
        pw_grid.grid_columnconfigure(1, weight=1, uniform="pwg")

        # Left column: New Password + Generate Strong / Copy Password pills
        npw_col = ctk.CTkFrame(pw_grid, fg_color="transparent")
        npw_col.grid(row=0, column=0, sticky="ew", padx=(0, 8))

        npw_hdr = ctk.CTkFrame(npw_col, fg_color="transparent")
        npw_hdr.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(
            npw_hdr,
            text="New Password (min 12 chars)",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(side="left")

        npw_actions = ctk.CTkFrame(npw_hdr, fg_color="transparent")
        npw_actions.pack(side="right")
        ctk.CTkButton(
            npw_actions,
            text="Generate Strong",
            width=102,
            height=24,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["primary"],
            font=self.f_label_sm,
            command=self.generate_password_into_fields,
        ).pack(side="left", padx=(0, 4))
        ctk.CTkButton(
            npw_actions,
            text="Copy Password",
            width=96,
            height=24,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            command=self.copy_generated_password,
        ).pack(side="left")

        npw_box, self.new_password_entry, self.btn_toggle_new_pw = self.create_password_entry(
            npw_col, "Enter at least 12 characters"
        )
        npw_box.pack(fill="x")
        self.new_password_entry.bind("<KeyRelease>", self.evaluate_password_strength)
        self.new_password_entry.bind("<Return>", lambda e: self.confirm_password_entry.focus_set())

        # Right column: Confirm Password
        cpw_col = ctk.CTkFrame(pw_grid, fg_color="transparent")
        cpw_col.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        ctk.CTkLabel(
            cpw_col,
            text="Confirm New Password",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(2, 6))
        cpw_box, self.confirm_password_entry, _ = self.create_password_entry(cpw_col, "Re-enter new password")
        cpw_box.pack(fill="x")
        self.confirm_password_entry.bind("<Return>", lambda e: self.generate_key())

        # Password Entropy / Strength Meter
        ent_hdr = ctk.CTkFrame(gen_body, fg_color="transparent")
        ent_hdr.pack(fill="x", pady=(0, 4))
        ctk.CTkLabel(
            ent_hdr,
            text="Password Entropy",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(side="left")
        self.lbl_pwd_strength = ctk.CTkLabel(
            ent_hdr,
            text="Strength: - (min 12 chars, >=60 bits)",
            font=self.f_mono_xs,
            text_color=C["on_surface_variant"],
        )
        self.lbl_pwd_strength.pack(side="right")

        self.pwd_strength_bar = ctk.CTkProgressBar(
            gen_body,
            mode="determinate",
            height=8,
            corner_radius=999,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            progress_color=C["primary_container"],
        )
        self.pwd_strength_bar.set(0.0)
        self.pwd_strength_bar.pack(fill="x", pady=(0, 14))

        # 2FA Keyfile Attachment Row
        gen_tfa_row = ctk.CTkFrame(
            gen_body,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        gen_tfa_row.pack(fill="x", pady=(0, 14))

        gen_tfa_left = ctk.CTkFrame(gen_tfa_row, fg_color="transparent")
        gen_tfa_left.pack(side="left", padx=14, pady=10)
        ctk.CTkLabel(
            gen_tfa_left,
            text="",
            image=self._icons.get("key", C["primary"], size=18),
        ).pack(side="left", padx=(0, 10))
        gen_tfa_txt = ctk.CTkFrame(gen_tfa_left, fg_color="transparent")
        gen_tfa_txt.pack(side="left")
        ctk.CTkLabel(
            gen_tfa_txt,
            text="2FA Keyfile Attachment",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w")
        self.lbl_gen_keyfile = ctk.CTkLabel(
            gen_tfa_txt,
            text="None (Password-only)",
            font=self.f_body_sm,
            text_color=C["on_surface"],
        )
        self.lbl_gen_keyfile.pack(anchor="w")

        gen_tfa_btns = ctk.CTkFrame(gen_tfa_row, fg_color="transparent")
        gen_tfa_btns.pack(side="right", padx=12, pady=10)
        ctk.CTkButton(
            gen_tfa_btns,
            text="Select 2FA Keyfile",
            height=30,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            command=lambda: self.select_keyfile("gen"),
        ).pack(side="left", padx=(0, 6))
        ctk.CTkButton(
            gen_tfa_btns,
            text=" Generate 2FA Keyfile",
            image=self._icons.get("add_circle", C["primary"], size=15),
            compound="left",
            height=30,
            corner_radius=6,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            command=self.create_2fa_keyfile,
        ).pack(side="left", padx=(0, 4))
        ctk.CTkButton(
            gen_tfa_btns,
            text="Clear 2FA",
            width=72,
            height=30,
            corner_radius=6,
            fg_color="transparent",
            hover_color=C["surface_high"],
            text_color=C["on_surface_variant"],
            font=self.f_label_sm,
            command=lambda: self.clear_keyfile("gen"),
        ).pack(side="left")

        # Footer Primary & Warning Actions
        self._make_divider(gen_body, pady=(0, 12))
        gen_footer = ctk.CTkFrame(gen_body, fg_color="transparent")
        gen_footer.pack(fill="x")

        self.btn_generate = ctk.CTkButton(
            gen_footer,
            text="Generate & Save New Key",
            command=self.generate_key,
            height=38,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_lg,
        )
        self.btn_generate.pack(side="right")

        self.btn_change_pw = ctk.CTkButton(
            gen_footer,
            text="Re-encrypt Current Keyring",
            command=self.change_master_key_password,
            height=38,
            corner_radius=8,
            fg_color=C["warning_container"],
            hover_color=C["warning_container_hover"],
            border_width=1,
            border_color=C["warning"],
            text_color=C["on_warning_container"],
            font=self.f_label_lg,
        )
        self.btn_change_pw.pack(side="right", padx=(0, 10))

        # --- Section 3: Keyring Lifecycle (Rotation & Epoch Retirement) ---
        life_card = ctk.CTkFrame(
            ws,
            fg_color=C["surface_low"],
            border_width=1,
            border_color=C["border"],
            corner_radius=12,
        )
        life_card.pack(fill="x", pady=(0, 10))

        life_hdr = ctk.CTkFrame(life_card, fg_color="transparent")
        life_hdr.pack(fill="x", padx=20, pady=(16, 12))
        ctk.CTkLabel(
            life_hdr,
            text="Keyring Lifecycle (Rotation & Epoch Retirement)",
            font=self.f_title_md,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(anchor="w")
        self.lbl_keyring_summary = ctk.CTkLabel(
            life_hdr,
            text="Unlock a Master Keyring to view or rotate epochs.",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
        )
        self.lbl_keyring_summary.pack(anchor="w", pady=(2, 0))

        self._make_divider(life_card, padx=20)

        life_footer = ctk.CTkFrame(life_card, fg_color="transparent")
        life_footer.pack(fill="x", padx=20, pady=14)

        self.btn_rotate_key = ctk.CTkButton(
            life_footer,
            text=" Rotate Active Key (New Epoch)",
            image=self._icons.get("autorenew", C["on_surface_variant"], size=16),
            compound="left",
            command=self.rotate_key,
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface_variant"],
            font=self.f_label_lg,
            state="disabled",
        )
        self.btn_rotate_key.pack(side="left", padx=(0, 10))

        self.retire_epoch_var = ctk.StringVar(value="No old epochs")
        self.retire_epoch_menu = ctk.CTkOptionMenu(
            life_footer,
            values=["No old epochs"],
            variable=self.retire_epoch_var,
            width=210,
            height=38,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            button_color=C["surface_high"],
            button_hover_color=C["surface_highest"],
            dropdown_fg_color=C["surface_low"],
            dropdown_hover_color=C["surface_high"],
            dropdown_text_color=C["on_surface"],
            text_color=C["on_surface"],
            font=self.f_body_md,
            state="disabled",
        )
        self.retire_epoch_menu.pack(side="left")

        self.btn_retire_epoch = ctk.CTkButton(
            life_footer,
            text=" Retire Epoch",
            image=self._icons.get("delete_forever", C["on_error_container"], size=16),
            compound="left",
            command=self.retire_selected_epoch,
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            text_color_disabled=("#B4535A", "#C48A86"),
            font=self.f_label_lg,
            state="disabled",
        )
        self.btn_retire_epoch.pack(side="right")

        self.key_msg_label = ctk.CTkLabel(
            ws,
            text="",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
        )
        self.key_msg_label.pack(fill="x", pady=(4, 0))

        self.refresh_key_info()
        self._refresh_keyring_lifecycle_ui()

    def _refresh_keyring_lifecycle_ui(self) -> None:
        info = self.keyring_info if self._is_unlocked() else None
        if info is None:
            self.lbl_keyring_summary.configure(
                text="Unlock a Master Keyring to view or rotate epochs.",
                text_color=C["on_surface_variant"],
            )
            self.btn_rotate_key.configure(
                state="disabled",
                fg_color=C["surface_high"],
                hover_color=C["surface_highest"],
                border_width=1,
                border_color=C["border"],
                text_color=C["on_surface_variant"],
                image=self._icons.get("autorenew", C["on_surface_variant"], size=16),
            )
            self.retire_epoch_menu.configure(values=["No old epochs"], state="disabled")
            self.retire_epoch_var.set("No old epochs")
            self.btn_retire_epoch.configure(state="disabled")
            return

        kf_text = "2FA Keyfile" if info.uses_keyfile else "Password-only"
        self.lbl_keyring_summary.configure(
            text=(
                f"Active: Epoch #{info.active_epoch}  |  Total Epochs: {len(info.epochs)}  |  "
                f"KDF: {info.kdf_profile}  |  Mode: {kf_text}  |  Vault Agent PID: {info.agent_pid}"
            ),
            text_color=C["success"],
        )
        self.btn_rotate_key.configure(
            state="normal",
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            border_width=0,
            text_color=C["on_primary_container"],
            image=self._icons.get("autorenew", C["on_primary_container"], size=16),
        )

        ep_map = info.epoch_map()
        old_epochs = [
            f"Epoch #{eid} ({ep_map[eid].created_at})"
            for eid in info.epoch_ids()
            if eid != info.active_epoch
        ]
        if old_epochs:
            self.retire_epoch_menu.configure(values=old_epochs, state="normal")
            self.retire_epoch_var.set(old_epochs[0])
            self.btn_retire_epoch.configure(state="normal")
        else:
            self.retire_epoch_menu.configure(values=["No old epochs"], state="disabled")
            self.retire_epoch_var.set("No old epochs")
            self.btn_retire_epoch.configure(state="disabled")

    def refresh_key_info(self) -> None:
        if self.selected_key_path.is_file():
            self.key_alert_banner.configure(fg_color=C["success_container"], border_color=C["success"])
            self.lbl_alert_icon.configure(image=self._icons.get("verified_user", C["on_success_container"], size=20))
            self.lbl_alert_title.configure(text="Keyring File Ready", text_color=C["on_success_container"])
            self.lbl_key_status_info.configure(
                text=str(self.selected_key_path), text_color=C["on_success_container"]
            )
        else:
            self.key_alert_banner.configure(fg_color=C["error_container"], border_color=C["error"])
            self.lbl_alert_icon.configure(image=self._icons.get("error", C["on_error_container"], size=20))
            self.lbl_alert_title.configure(text="Keyring File Not Found", text_color=C["on_error_container"])
            self.lbl_key_status_info.configure(
                text=str(self.selected_key_path), text_color=C["on_error_container"]
            )

    def update_key_status(self) -> None:
        if self._is_unlocked() and self.keyring_info is not None:
            self.key_pill_frame.configure(fg_color=C["success_container"])
            self.status_label.configure(
                text=f"Ep#{self.keyring_info.active_epoch}",
                text_color=C["on_success_container"],
                image=self._icons.get("lock_open", C["on_success_container"], size=13),
            )
            self.btn_lock_sidebar.configure(state="normal")
        else:
            self.key_pill_frame.configure(fg_color=C["error_container"])
            self.status_label.configure(
                text="LOCKED",
                text_color=C["on_error_container"],
                image=self._icons.get("lock", C["on_error_container"], size=13),
            )
            self.btn_lock_sidebar.configure(state="disabled")
        self._refresh_keyring_lifecycle_ui()

    def browse_key_file(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Select Master Key File",
            initialdir=str(self.selected_key_path.parent) if self.selected_key_path.parent.exists() else None,
            filetypes=[("Encrypted Key", "*.enc"), ("All files", "*.*")],
        )
        if not file_path:
            return
        self.reset_idle_timer()

        if self._is_unlocked():
            self.lock_now(reason="Selected a different key file. Previous Vault Agent terminated.")

        self.selected_key_path = Path(file_path).resolve()
        self.lbl_unlock_path.configure(text=self.selected_key_path.name)
        self._set_key_feedback("Key file selected. Enter password (and optional 2FA keyfile) to unlock.", "info")
        self.refresh_key_info()
        self._persist_last_key_if_enabled(self.selected_key_path)

    def unlock_key(self) -> None:
        raw_pw = self.password_entry.get()
        self.password_entry.delete(0, "end")
        if not raw_pw:
            self._set_key_feedback("ERROR: Password cannot be empty.", "error")
            return

        if not self.selected_key_path.is_file():
            self._set_key_feedback(f"ERROR: {self.selected_key_path.name} not found.", "error")
            return

        pw_buf = bytearray(raw_pw.encode("utf-8"))
        del raw_pw

        self.btn_unlock.configure(state="disabled")
        self._set_key_feedback("Deriving key in isolated KDF subprocess...", "info")

        target_path = self.selected_key_path
        kf_path = self.unlock_keyfile_path
        start_gen = self._lock_generation

        def worker() -> None:
            try:
                info = self.agent.unlock(pw_buf, target_path, keyfile_path=kf_path)
                self.safe_after(0, self._on_unlock_done, info, target_path, start_gen)
            except AlbanKeyError as exc:
                self.safe_after(0, self._on_unlock_error, f"ERROR: {exc}", start_gen)
            except Exception as exc:
                self.safe_after(0, self._on_unlock_error, f"ERROR: Failed to unlock key: {exc}", start_gen)
            finally:
                secure_wipe_buffer(pw_buf)
                pw_buf.clear()

        self._spawn_worker(worker)

    def _on_unlock_done(self, info: AgentKeyringInfo, key_path: Path, start_gen: int) -> None:
        self.btn_unlock.configure(state="normal")
        if start_gen != self._lock_generation or self._closing:
            self.agent.lock()
            return
        self._set_keyring_info(info)
        self._persist_last_key_if_enabled(key_path)
        self.update_key_status()
        self._set_key_feedback(
            f"Success: Unlocked Epoch #{info.active_epoch} in Vault Agent PID {info.agent_pid} ({info.kdf_profile}).",
            "success",
        )
        self.show_toast(f"Vault Agent Unlocked (Epoch #{info.active_epoch})")

    def _on_unlock_error(self, msg: str, start_gen: int) -> None:
        self.btn_unlock.configure(state="normal")
        self._sync_agent_posture()
        self.refresh_security_posture_ui()
        if start_gen != self._lock_generation:
            return
        self._set_key_feedback(msg, "error")

    def generate_key(self) -> None:
        raw_pw = self.new_password_entry.get()
        raw_cf = self.confirm_password_entry.get()
        pw_buf = bytearray(raw_pw.encode("utf-8"))
        cf_buf = bytearray(raw_cf.encode("utf-8"))
        del raw_pw, raw_cf

        try:
            AlbanVault.validate_password(pw_buf, confirm=cf_buf)
        except AlbanKeyError as exc:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            self._set_key_feedback(f"ERROR: {exc}", "error")
            return

        file_path = filedialog.asksaveasfilename(
            title="Save New Binary v3 Master Keyring",
            defaultextension=".enc",
            initialdir=str(self.selected_key_path.parent) if self.selected_key_path.parent.exists() else str(APP_DIR),
            initialfile=DEFAULT_KEY_FILENAME,
            filetypes=[("Encrypted Key", "*.enc"), ("All files", "*.*")],
        )
        if not file_path:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            return
        self.reset_idle_timer()

        self.new_password_entry.delete(0, "end")
        self.confirm_password_entry.delete(0, "end")
        self._reset_password_strength()

        self.btn_generate.configure(state="disabled")
        self.btn_change_pw.configure(state="disabled")
        self._set_key_feedback("Generating Binary v3 Keyring in Vault Agent...", "info")

        save_path = Path(file_path).resolve()
        kf_path = self.gen_keyfile_path
        start_gen = self._lock_generation

        def worker() -> None:
            try:
                info = self.agent.generate(pw_buf, save_path, confirm=cf_buf, keyfile_path=kf_path)
                self.safe_after(0, self._on_generate_done, info, save_path, kf_path, start_gen)
            except Exception as exc:
                self.safe_after(0, self._on_generate_error, f"ERROR: Failed to save key: {exc}", start_gen)
            finally:
                secure_wipe_buffer(pw_buf)
                secure_wipe_buffer(cf_buf)
                pw_buf.clear()
                cf_buf.clear()

        self._spawn_worker(worker)

    def _on_generate_done(
        self,
        info: AgentKeyringInfo,
        save_path: Path,
        kf_path: Optional[Path],
        start_gen: int,
    ) -> None:
        self.btn_generate.configure(state="normal")
        self.btn_change_pw.configure(state="normal")
        if start_gen != self._lock_generation or self._closing:
            self.agent.lock()
            return
        self._set_keyring_info(info)
        self.selected_key_path = save_path
        self.unlock_keyfile_path = kf_path
        self._refresh_keyfile_labels()
        self._persist_last_key_if_enabled(save_path)
        self.lbl_unlock_path.configure(text=self.selected_key_path.name)
        self.update_key_status()
        self.refresh_key_info()
        self._set_key_feedback(
            f"Success: New Binary v3 Keyring created in Agent PID {info.agent_pid} ({info.kdf_profile}).",
            "success",
        )
        self.show_toast("New Binary v3 Master Keyring Created")

    def _on_generate_error(self, err_msg: str, start_gen: int) -> None:
        self.btn_generate.configure(state="normal")
        self.btn_change_pw.configure(state="normal")
        self._sync_agent_posture()
        self.refresh_security_posture_ui()
        if start_gen != self._lock_generation:
            return
        self._set_key_feedback(err_msg, "error")

    def change_master_key_password(self) -> None:
        info = self.keyring_info if self._is_unlocked() else None
        if info is None:
            self._set_key_feedback("ERROR: Unlock the current Master Keyring first.", "error")
            return

        raw_pw = self.new_password_entry.get()
        raw_cf = self.confirm_password_entry.get()
        pw_buf = bytearray(raw_pw.encode("utf-8"))
        cf_buf = bytearray(raw_cf.encode("utf-8"))
        del raw_pw, raw_cf

        try:
            AlbanVault.validate_password(pw_buf, confirm=cf_buf)
        except AlbanKeyError as exc:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            self._set_key_feedback(f"ERROR: {exc}", "error")
            return

        cur_kf_path: Optional[Path] = None
        if info.uses_keyfile:
            if self.unlock_keyfile_path is not None and self.unlock_keyfile_path.is_file():
                cur_kf_path = self.unlock_keyfile_path
            else:
                picked_kf = filedialog.askopenfilename(
                    title="Select Current 2FA Keyfile",
                    initialdir=str(APP_DIR),
                )
                if not picked_kf or self._check_post_modal_lock():
                    secure_wipe_buffer(pw_buf)
                    secure_wipe_buffer(cf_buf)
                    return
                self.reset_idle_timer()
                cur_kf_path = Path(picked_kf).resolve()
                self.unlock_keyfile_path = cur_kf_path
                self._refresh_keyfile_labels()

        cur_pw_buf = self._prompt_auth_password_dialog(
            "Authorize Password Change",
            "Enter your current Master Key password to authorize re-encryption:",
        )
        if not cur_pw_buf:
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            return
        if self._check_post_modal_lock():
            secure_wipe_buffer(cur_pw_buf)
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            return
        self.reset_idle_timer()

        file_path = filedialog.asksaveasfilename(
            title="Save Re-encrypted Master Keyring",
            defaultextension=".enc",
            initialdir=str(self.selected_key_path.parent) if self.selected_key_path.parent.exists() else str(APP_DIR),
            initialfile=self.selected_key_path.name,
            filetypes=[("Encrypted Key", "*.enc"), ("All files", "*.*")],
        )
        if not file_path or self._check_post_modal_lock():
            secure_wipe_buffer(cur_pw_buf)
            secure_wipe_buffer(pw_buf)
            secure_wipe_buffer(cf_buf)
            return
        self.reset_idle_timer()

        self.new_password_entry.delete(0, "end")
        self.confirm_password_entry.delete(0, "end")
        self._reset_password_strength()

        self.btn_generate.configure(state="disabled")
        self.btn_change_pw.configure(state="disabled")
        self._set_key_feedback("Re-encrypting Master Keyring in Vault Agent...", "info")

        save_path = Path(file_path).resolve()
        src_key_path = self.selected_key_path
        kf_path = self.gen_keyfile_path
        start_gen = self._lock_generation

        def worker() -> None:
            try:
                updated = self.agent.rewrap(
                    cur_pw_buf,
                    pw_buf,
                    save_path,
                    confirm=cf_buf,
                    keyfile_path=kf_path,
                    current_keyfile_path=cur_kf_path,
                    current_key_path=src_key_path,
                )
                self.safe_after(0, self._on_change_pw_done, updated, save_path, kf_path, start_gen)
            except Exception as exc:
                self.safe_after(0, self._on_change_pw_error, f"ERROR: Re-encryption failed: {exc}", start_gen)
            finally:
                secure_wipe_buffer(cur_pw_buf)
                secure_wipe_buffer(pw_buf)
                secure_wipe_buffer(cf_buf)
                cur_pw_buf.clear()
                pw_buf.clear()
                cf_buf.clear()

        self._spawn_worker(worker)

    def _on_change_pw_done(
        self,
        updated: AgentKeyringInfo,
        save_path: Path,
        kf_path: Optional[Path],
        start_gen: int,
    ) -> None:
        self.btn_generate.configure(state="normal")
        self.btn_change_pw.configure(state="normal")
        if start_gen != self._lock_generation or self._closing:
            self.agent.lock()
            return
        self._set_keyring_info(updated)
        self.selected_key_path = save_path
        self.unlock_keyfile_path = kf_path
        self._refresh_keyfile_labels()
        self._persist_last_key_if_enabled(save_path)
        self.lbl_unlock_path.configure(text=self.selected_key_path.name)
        self.update_key_status()
        self.refresh_key_info()
        self._set_key_feedback(f"Success: Master Keyring re-encrypted ({updated.kdf_profile}).", "success")
        self.show_toast("Master Keyring Updated")

    def _on_change_pw_error(self, err_msg: str, start_gen: int) -> None:
        self.btn_generate.configure(state="normal")
        self.btn_change_pw.configure(state="normal")
        if start_gen != self._lock_generation:
            return
        self._set_key_feedback(err_msg, "error")

    def _prompt_auth_password_dialog(self, title: str, prompt: str) -> Optional[bytearray]:
        dialog = _MaskedPasswordDialog(self, title=title, prompt=prompt)
        return dialog.get_input()

    def rotate_key(self) -> None:
        info = self.keyring_info if self._is_unlocked() else None
        if info is None:
            self._set_key_feedback("ERROR: Unlock the Master Keyring first.", "error")
            return

        if info.uses_keyfile and self.unlock_keyfile_path is None:
            self._set_key_feedback("ERROR: Select the current 2FA Keyfile in the Unlock section first.", "error")
            return

        pw_buf = self._prompt_auth_password_dialog(
            "Authorize Key Rotation",
            "Enter your current Master Key password to create a new active 512-bit epoch:",
        )
        if not pw_buf:
            return
        if self._check_post_modal_lock():
            secure_wipe_buffer(pw_buf)
            return
        self.reset_idle_timer()

        self.btn_rotate_key.configure(state="disabled")
        self.btn_retire_epoch.configure(state="disabled")
        self._set_key_feedback("Rotating active key in Vault Agent...", "info")

        target_path = self.selected_key_path
        kf_path = self.unlock_keyfile_path if info.uses_keyfile else None
        start_gen = self._lock_generation

        def worker() -> None:
            try:
                rotated = self.agent.rotate(pw_buf, target_path, keyfile_path=kf_path)
                self.safe_after(
                    0,
                    self._on_lifecycle_done,
                    rotated,
                    f"Rotated to Epoch #{rotated.active_epoch}",
                    start_gen,
                )
            except Exception as exc:
                self.safe_after(0, self._on_lifecycle_error, f"ERROR: Key rotation failed: {exc}", start_gen)
            finally:
                secure_wipe_buffer(pw_buf)
                pw_buf.clear()

        self._spawn_worker(worker)

    def retire_selected_epoch(self) -> None:
        info = self.keyring_info if self._is_unlocked() else None
        if info is None:
            return
        selected = self.retire_epoch_var.get()
        if not selected.startswith("Epoch #"):
            return
        try:
            epoch_id = int(selected.split("#", 1)[1].split(" ", 1)[0])
        except ValueError:
            return

        if info.uses_keyfile and self.unlock_keyfile_path is None:
            self._set_key_feedback("ERROR: Select the current 2FA Keyfile in the Unlock section first.", "error")
            return

        confirmed = messagebox.askyesno(
            "Permanently Retire Epoch",
            f"Retiring Epoch #{epoch_id} permanently destroys its key.\n\n"
            f"Any files or text encrypted under Epoch #{epoch_id} will become UNRECOVERABLE.\n\n"
            "Proceed?",
        )
        if not confirmed:
            return
        if self._check_post_modal_lock():
            return

        pw_buf = self._prompt_auth_password_dialog(
            f"Authorize Retiring Epoch #{epoch_id}",
            f"Enter your current Master Key password to permanently destroy Epoch #{epoch_id}:",
        )
        if not pw_buf:
            return
        if self._check_post_modal_lock():
            secure_wipe_buffer(pw_buf)
            return
        self.reset_idle_timer()

        self.btn_rotate_key.configure(state="disabled")
        self.btn_retire_epoch.configure(state="disabled")
        self._set_key_feedback(f"Retiring Epoch #{epoch_id} in Vault Agent...", "info")

        target_path = self.selected_key_path
        kf_path = self.unlock_keyfile_path if info.uses_keyfile else None
        start_gen = self._lock_generation

        def worker() -> None:
            try:
                updated = self.agent.retire_epoch(epoch_id, pw_buf, target_path, keyfile_path=kf_path)
                self.safe_after(
                    0,
                    self._on_lifecycle_done,
                    updated,
                    f"Epoch #{epoch_id} permanently retired",
                    start_gen,
                )
            except Exception as exc:
                self.safe_after(0, self._on_lifecycle_error, f"ERROR: Epoch retirement failed: {exc}", start_gen)
            finally:
                secure_wipe_buffer(pw_buf)
                pw_buf.clear()

        self._spawn_worker(worker)

    def _on_lifecycle_done(self, updated: AgentKeyringInfo, toast_msg: str, start_gen: int) -> None:
        if start_gen != self._lock_generation or self._closing:
            self.agent.lock()
            return
        self._set_keyring_info(updated)
        self.update_key_status()
        self._set_key_feedback(f"Success: {toast_msg}.", "success")
        self.show_toast(toast_msg)

    def _on_lifecycle_error(self, err_msg: str, start_gen: int) -> None:
        if start_gen != self._lock_generation:
            return
        self._refresh_keyring_lifecycle_ui()
        self._set_key_feedback(err_msg, "error")

    # ------------------------------------------------------------------
    # Screens 2 & 3: Encrypt & Decrypt (Text / File, Spool-Free)
    # ------------------------------------------------------------------

    def _set_readonly_output(self, tb: ctk.CTkTextbox, text: str, *, text_color: Optional[Tuple[str, str]] = None) -> None:
        tb.configure(state="normal")
        tb.delete("1.0", "end")
        if text_color is not None:
            tb.configure(text_color=text_color)
        if text:
            tb.insert("1.0", text)
        tb.configure(state="disabled")

    def _clear_placeholder(self, textbox: ctk.CTkTextbox, placeholder: str) -> None:
        if textbox.cget("state") == "disabled":
            return
        if textbox.get("1.0", "end-1c") == placeholder:
            textbox.delete("1.0", "end")
            textbox.configure(text_color=C["on_surface"])

    def _restore_placeholder(self, textbox: ctk.CTkTextbox, placeholder: str) -> None:
        if textbox.cget("state") == "disabled":
            return
        if not textbox.get("1.0", "end-1c").strip():
            textbox.delete("1.0", "end")
            textbox.insert("1.0", placeholder)
            textbox.configure(text_color=C["outline"])

    def _sync_mode_buttons(self, mode: str) -> None:
        if mode == "enc":
            if self.enc_source_path is not None:
                self.btn_do_encrypt.configure(text=" ENCRYPT TO FILE...")
                self.btn_enc_save.configure(state="disabled")
                if hasattr(self, "enc_file_fmt_row") and not self.enc_file_fmt_row.winfo_ismapped():
                    self.enc_file_fmt_row.pack(fill="x", pady=(0, 14), before=self._enc_foot_divider)
            else:
                self.btn_do_encrypt.configure(text=" ENCRYPT")
                self.btn_enc_save.configure(state="normal")
                if hasattr(self, "enc_file_fmt_row") and self.enc_file_fmt_row.winfo_ismapped():
                    self.enc_file_fmt_row.pack_forget()
        else:
            if self.dec_source_path is not None:
                self.btn_do_decrypt.configure(text=" DECRYPT TO FILE...")
                self.btn_dec_save.configure(state="disabled")
            else:
                self.btn_do_decrypt.configure(text=" DECRYPT")
                self.btn_dec_save.configure(state="normal")

    def _on_input_key_release(self, mode: str) -> None:
        if mode == "enc":
            if self.enc_input.cget("state") != "disabled":
                self.enc_source_path = None
                self.enc_source_size = 0
                self.last_enc_saved_path = None
                self._sync_mode_buttons("enc")
            self.update_char_count("enc")
        else:
            if self.dec_input.cget("state") != "disabled":
                self.dec_source_path = None
                self.dec_source_size = 0
                self.last_dec_saved_path = None
                self._sync_mode_buttons("dec")
            self.update_char_count("dec")

    def update_char_count(self, mode: str) -> None:
        if mode == "enc":
            textbox = self.enc_input
            label = self.lbl_enc_count
            placeholder = self.ENC_PLACEHOLDER
            src_path = self.enc_source_path
            src_size = self.enc_source_size
        else:
            textbox = self.dec_input
            label = self.lbl_dec_count
            placeholder = self.DEC_PLACEHOLDER
            src_path = self.dec_source_path
            src_size = self.dec_source_size

        if src_path is not None:
            label.configure(text=f"File: {src_path.name} ({src_size:,} B)")
            return

        text = textbox.get("1.0", "end-1c")
        if not text or text == placeholder:
            label.configure(text="Chars: 0 | Words: 0")
            return

        chars = len(text)
        words = len(text.split())
        label.configure(text=f"Chars: {chars:,} | Words: {words:,}")

    def build_encrypt_frame(self) -> None:
        ws = self._make_scroll_workspace(self.encrypt_frame)

        self._make_page_header(
            ws,
            "Encrypt (Text / File)",
            "Base64url / Armor",
            "Enter plaintext or load a file from disk to produce authenticated ciphertext bound to your active master keyring.",
        )

        # Card 1: Plaintext Input
        _, hdr_r1, body1 = self._make_card(
            ws,
            "Plaintext Input",
            "Optionally bind encryption to an Associated Authenticated Data (AAD) context string.",
        )

        self.lbl_enc_count = ctk.CTkLabel(
            hdr_r1,
            text="Chars: 0 | Words: 0",
            font=self.f_mono_sm,
            text_color=C["on_surface_variant"],
        )
        self.lbl_enc_count.pack(anchor="e")

        ctk.CTkLabel(
            body1,
            text="Context / AAD (optional)",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(0, 4))
        self.enc_aad_entry = ctk.CTkEntry(
            body1,
            placeholder_text="e.g. invoice-2026 (leave empty for none)",
            height=40,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            placeholder_text_color=C["outline"],
            font=self.f_body_md,
        )
        self._configure_sensitive_widget(self.enc_aad_entry, protect_copy_label="context / AAD")
        self.enc_aad_entry.pack(fill="x", pady=(0, 14))

        ctk.CTkLabel(
            body1,
            text="Plaintext Payload",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(0, 4))
        self.enc_input = ctk.CTkTextbox(
            body1,
            height=165,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["outline"],
            font=self.f_body_md,
        )
        self._configure_sensitive_widget(
            self.enc_input,
            protect_copy_label="plaintext",
            placeholder=self.ENC_PLACEHOLDER,
        )
        self.enc_input.pack(fill="x", pady=(0, 14))
        self.enc_input.insert("1.0", self.ENC_PLACEHOLDER)
        self.enc_input.bind("<FocusIn>", lambda e: self._clear_placeholder(self.enc_input, self.ENC_PLACEHOLDER))
        self.enc_input.bind("<FocusOut>", lambda e: self._restore_placeholder(self.enc_input, self.ENC_PLACEHOLDER))
        self.enc_input.bind("<KeyRelease>", lambda e: self._on_input_key_release("enc"))

        if HAS_DND:
            self.enc_input.drop_target_register(DND_FILES)
            self.enc_input.dnd_bind("<<Drop>>", lambda e: self.handle_drop(e, "enc"))

        # Session-only File Output Format selector (shown dynamically when a file is loaded)
        self.enc_file_fmt_row = ctk.CTkFrame(
            body1,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        ef_left = ctk.CTkFrame(self.enc_file_fmt_row, fg_color="transparent")
        ef_left.pack(side="left", padx=14, pady=10)
        ctk.CTkLabel(
            ef_left,
            text="File Output Format (session-only)",
            font=self.f_label_lg,
            text_color=C["on_surface"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            ef_left,
            text="Raw Binary preserves compact zero-magic-byte .enc output; text formats expand size.",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w")

        self.enc_file_fmt_var = ctk.StringVar(value=self.FILE_FMT_OPTIONS[0])
        self.seg_enc_file_fmt = ctk.CTkSegmentedButton(
            self.enc_file_fmt_row,
            values=list(self.FILE_FMT_OPTIONS),
            variable=self.enc_file_fmt_var,
            fg_color=C["surface_lowest"],
            selected_color=C["primary_container"],
            selected_hover_color=C["primary_container_hover"],
            unselected_color=C["surface_lowest"],
            unselected_hover_color=C["surface_high"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            corner_radius=8,
        )
        self.seg_enc_file_fmt.pack(side="right", padx=14, pady=10)

        self._enc_foot_divider = self._make_divider(body1, pady=(0, 12))
        foot1 = ctk.CTkFrame(body1, fg_color="transparent")
        foot1.pack(fill="x")

        ctk.CTkButton(
            foot1,
            text=" Load File",
            image=self._icons.get("upload_file", C["primary"], size=16),
            compound="left",
            command=lambda: self.load_file("enc"),
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            foot1,
            text="Clear",
            command=lambda: self.clear_input("enc"),
            width=82,
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface_variant"],
            font=self.f_label_lg,
        ).pack(side="left")

        self.btn_do_encrypt = ctk.CTkButton(
            foot1,
            text=" ENCRYPT",
            image=self._icons.get("enhanced_encryption", C["on_primary_container"], size=16),
            compound="left",
            command=self.do_encrypt,
            width=140,
            height=38,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_lg,
        )
        self.btn_do_encrypt.pack(side="right")

        self.btn_enc_cancel = ctk.CTkButton(
            foot1,
            text="Cancel",
            command=lambda: self.enc_cancel_event.set(),
            width=82,
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            font=self.f_label_lg,
        )
        self.enc_progress = ctk.CTkProgressBar(
            foot1,
            mode="determinate",
            width=140,
            height=8,
            fg_color=C["surface_lowest"],
            progress_color=C["primary_container"],
        )
        self.enc_progress.set(0)
        self.lbl_enc_pct = ctk.CTkLabel(foot1, text="0%", font=self.f_mono_sm, text_color=C["on_surface_variant"])

        # Card 2: Encrypted Output
        _, _, body2 = self._make_card(
            ws,
            "Encrypted Output",
            "Authenticated ciphertext encoded in your configured output format.",
            pady=(0, 0),
        )

        self.enc_output = ctk.CTkTextbox(
            body2,
            height=150,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_sm,
            state="disabled",
        )
        self._configure_sensitive_widget(self.enc_output, protect_copy_label="ciphertext")
        self.enc_output.pack(fill="x", pady=(0, 14))

        self._make_divider(body2, pady=(0, 12))
        foot2 = ctk.CTkFrame(body2, fg_color="transparent")
        foot2.pack(fill="x")

        self.btn_enc_save = ctk.CTkButton(
            foot2,
            text=" Save Output",
            image=self._icons.get("save", C["on_primary_container"], size=16),
            compound="left",
            command=lambda: self.save_result("enc"),
            height=38,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_lg,
        )
        self.btn_enc_save.pack(side="right")

        ctk.CTkButton(
            foot2,
            text=" Copy to Clipboard",
            image=self._icons.get("content_copy", C["on_surface"], size=16),
            compound="left",
            command=lambda: self.copy_to_clipboard("enc"),
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        ).pack(side="right", padx=(0, 10))

    def build_decrypt_frame(self) -> None:
        ws = self._make_scroll_workspace(self.decrypt_frame)

        self._make_page_header(
            ws,
            "Decrypt (Text / File)",
            "Base64url / Armor",
            "Paste encoded ciphertext or load an encrypted file from disk to verify and recover plaintext.",
        )

        # Card 1: Ciphertext Input
        _, hdr_r1, body1 = self._make_card(
            ws,
            "Ciphertext Input",
            "Provide matching Associated Authenticated Data (AAD) if it was set during encryption.",
        )

        self.lbl_dec_count = ctk.CTkLabel(
            hdr_r1,
            text="Chars: 0 | Words: 0",
            font=self.f_mono_sm,
            text_color=C["on_surface_variant"],
        )
        self.lbl_dec_count.pack(anchor="e")

        ctk.CTkLabel(
            body1,
            text="Context / AAD (optional)",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(0, 4))
        self.dec_aad_entry = ctk.CTkEntry(
            body1,
            placeholder_text="Must match encryption AAD if set",
            height=40,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            placeholder_text_color=C["outline"],
            font=self.f_body_md,
        )
        self._configure_sensitive_widget(self.dec_aad_entry, protect_copy_label="context / AAD")
        self.dec_aad_entry.pack(fill="x", pady=(0, 14))

        ctk.CTkLabel(
            body1,
            text="Encrypted Payload",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(0, 4))
        self.dec_input = ctk.CTkTextbox(
            body1,
            height=165,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["outline"],
            font=self.f_mono_sm,
        )
        self._configure_sensitive_widget(
            self.dec_input,
            protect_copy_label="ciphertext",
            placeholder=self.DEC_PLACEHOLDER,
        )
        self.dec_input.pack(fill="x", pady=(0, 14))
        self.dec_input.insert("1.0", self.DEC_PLACEHOLDER)
        self.dec_input.bind("<FocusIn>", lambda e: self._clear_placeholder(self.dec_input, self.DEC_PLACEHOLDER))
        self.dec_input.bind("<FocusOut>", lambda e: self._restore_placeholder(self.dec_input, self.DEC_PLACEHOLDER))
        self.dec_input.bind("<KeyRelease>", lambda e: self._on_input_key_release("dec"))

        if HAS_DND:
            self.dec_input.drop_target_register(DND_FILES)
            self.dec_input.dnd_bind("<<Drop>>", lambda e: self.handle_drop(e, "dec"))

        self._make_divider(body1, pady=(0, 12))
        foot1 = ctk.CTkFrame(body1, fg_color="transparent")
        foot1.pack(fill="x")

        ctk.CTkButton(
            foot1,
            text=" Load File",
            image=self._icons.get("upload_file", C["primary"], size=16),
            compound="left",
            command=lambda: self.load_file("dec"),
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            foot1,
            text="Clear",
            command=lambda: self.clear_input("dec"),
            width=82,
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface_variant"],
            font=self.f_label_lg,
        ).pack(side="left")

        self.btn_do_decrypt = ctk.CTkButton(
            foot1,
            text=" DECRYPT",
            image=self._icons.get("lock_open", C["on_error_container"], size=16),
            compound="left",
            command=self.do_decrypt,
            width=140,
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            font=self.f_label_lg,
        )
        self.btn_do_decrypt.pack(side="right")

        self.btn_dec_cancel = ctk.CTkButton(
            foot1,
            text="Cancel",
            command=lambda: self.dec_cancel_event.set(),
            width=82,
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        )
        self.dec_progress = ctk.CTkProgressBar(
            foot1,
            mode="determinate",
            width=140,
            height=8,
            fg_color=C["surface_lowest"],
            progress_color=C["primary_container"],
        )
        self.dec_progress.set(0)
        self.lbl_dec_pct = ctk.CTkLabel(foot1, text="0%", font=self.f_mono_sm, text_color=C["on_surface_variant"])

        # Card 2: Decrypted Output
        _, hdr_r2, body2 = self._make_card(
            ws,
            "Decrypted Output",
            "Verified plaintext appears here once authenticated decryption succeeds.",
            pady=(0, 0),
        )

        self.lbl_dec_status = ctk.CTkLabel(
            hdr_r2,
            text="",
            font=self.f_mono_xs,
            text_color=C["on_surface_variant"],
        )
        self.lbl_dec_status.pack(anchor="e")

        self.dec_output = ctk.CTkTextbox(
            body2,
            height=150,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_sm,
            state="disabled",
        )
        self._configure_sensitive_widget(self.dec_output, protect_copy_label="decrypted text")
        self.dec_output.pack(fill="x", pady=(0, 14))

        self._make_divider(body2, pady=(0, 12))
        foot2 = ctk.CTkFrame(body2, fg_color="transparent")
        foot2.pack(fill="x")

        self.btn_dec_save = ctk.CTkButton(
            foot2,
            text=" Save Output",
            image=self._icons.get("save", C["on_primary_container"], size=16),
            compound="left",
            command=lambda: self.save_result("dec"),
            height=38,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_lg,
        )
        self.btn_dec_save.pack(side="right")

        ctk.CTkButton(
            foot2,
            text=" Copy to Clipboard",
            image=self._icons.get("content_copy", C["on_surface"], size=16),
            compound="left",
            command=lambda: self.copy_to_clipboard("dec"),
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        ).pack(side="right", padx=(0, 10))

    def handle_drop(self, event, mode: str) -> None:
        if self._is_crypto_panel_busy():
            self.show_toast("Wait for the active operation to finish.")
            return
        paths = self.tk.splitlist(event.data)
        if not paths:
            return
        first_path = paths[0]
        if len(paths) > 1:
            self.show_toast(f"Loaded first file ({Path(first_path).name}). Use Batch Files for multiple files.")
        self._load_file_worker(first_path, mode)

    def copy_to_clipboard(self, mode: str) -> None:
        if mode == "enc":
            if self.enc_source_path is not None:
                self.show_toast("File mode streams encrypted output directly to disk; use Text mode to copy ciphertext.")
                return
            if not self.current_enc_result:
                return
            self._copy_secret_to_clipboard(self.current_enc_result, "ciphertext")
            return

        if self.dec_source_path is not None:
            self.show_toast("File mode streams directly to the saved file; use Text mode to copy text.")
            return

        payload = self.current_dec_payload
        if payload is None:
            return
        text_val = payload.decode_text()
        if text_val is None:
            self.show_toast("Binary data cannot be copied to clipboard. Use 'Save Output'.")
            return
        self._copy_secret_to_clipboard(text_val, "decrypted text")

    def clear_input(self, mode: str, *, force: bool = False) -> None:
        if not force and self._is_crypto_panel_busy():
            self.show_toast("Wait for the active operation to finish.")
            return
        textbox = self.enc_input if mode == "enc" else self.dec_input
        textbox.configure(state="normal")
        textbox.delete("1.0", "end")
        if mode == "enc":
            self.enc_source_path = None
            self.enc_source_size = 0
            self.last_enc_saved_path = None
            self.current_enc_result = ""
            self._set_readonly_output(self.enc_output, "")
            self._sync_mode_buttons("enc")
            self._restore_placeholder(self.enc_input, self.ENC_PLACEHOLDER)
            self.update_char_count("enc")
        else:
            self.dec_source_path = None
            self.dec_source_size = 0
            self.last_dec_saved_path = None
            self._wipe_current_dec_payload()
            self._set_readonly_output(self.dec_output, "")
            self.lbl_dec_status.configure(text="")
            self._sync_mode_buttons("dec")
            self._restore_placeholder(self.dec_input, self.DEC_PLACEHOLDER)
            self.update_char_count("dec")

    def do_encrypt(self) -> None:
        if self._is_crypto_panel_busy():
            self.show_toast("An encryption or decryption operation is already running.")
            return
        if not self._is_unlocked():
            self._set_readonly_output(
                self.enc_output, "ERROR: Unlock the Master Keyring first.", text_color=C["error"]
            )
            return

        src_path = self.enc_source_path
        data_str = self.enc_input.get("1.0", "end-1c")
        if src_path is None and (not data_str or data_str == self.ENC_PLACEHOLDER):
            return

        aad_raw = self.enc_aad_entry.get()
        aad = aad_raw.encode("utf-8") if aad_raw else b""
        text_format = self._get_text_format()
        file_fmt_label = self.enc_file_fmt_var.get()
        file_out_fmt: FileFormat = self.FILE_FMT_DISPLAY_TO_CFG.get(file_fmt_label, "binary")

        dst_path: Optional[Path] = None
        if src_path is not None:
            chosen = filedialog.asksaveasfilename(
                title="Select Encrypted Output Destination",
                defaultextension=".enc",
                initialdir=str(src_path.parent),
                initialfile=f"{src_path.name}.enc",
                filetypes=[("Encrypted Files", "*.enc"), ("All Files", "*.*")],
            )
            if not chosen:
                return
            if self._check_post_modal_lock():
                return
            self.reset_idle_timer()
            dst_path = Path(chosen).resolve()
            if paths_collide(src_path, dst_path):
                self._set_readonly_output(
                    self.enc_output,
                    "ERROR: Destination path cannot be the same as the source file.",
                    text_color=C["error"],
                )
                return

        self.current_enc_result = ""
        self.last_enc_saved_path = None

        self.btn_do_encrypt.configure(state="disabled")
        self.btn_do_decrypt.configure(state="disabled")
        self.seg_enc_file_fmt.configure(state="disabled")
        self.enc_cancel_event.clear()

        plain_buf: Optional[bytearray] = None
        if src_path is None:
            plain_buf = bytearray(data_str.encode("utf-8"))
            del data_str
            payload_size = len(plain_buf)
        else:
            payload_size = self.enc_source_size

        if payload_size >= 32768:
            self.btn_enc_cancel.pack(side="right", padx=(0, 8))
        else:
            self.btn_enc_cancel.pack_forget()

        self.enc_progress.set(0)
        self.lbl_enc_pct.configure(text="0%")
        self.lbl_enc_pct.pack(side="right", padx=(0, 10))
        self.enc_progress.pack(side="right", padx=(0, 8))

        with self.enc_lock:
            self.enc_is_processing = True
            self.enc_current_progress = 0
            self.enc_total_progress = max(payload_size, 1)

        self._set_readonly_output(
            self.enc_output, "Processing in isolated Vault Agent...", text_color=C["primary"]
        )
        self.safe_after(100, self._poll_enc_progress)

        start_gen = self._lock_generation

        def progress_callback(current: int, total: Optional[int]) -> None:
            if self.enc_cancel_event.is_set():
                raise InterruptedError("Operation cancelled.")
            with self.enc_lock:
                self.enc_current_progress = current
                self.enc_total_progress = total

        def worker() -> None:
            try:
                if src_path is not None and dst_path is not None:
                    self.agent.encrypt_file(
                        src_path,
                        dst_path,
                        aad=aad,
                        output_format=file_out_fmt,
                        progress_cb=progress_callback,
                        cancel_event=self.enc_cancel_event,
                    )
                    self.safe_after(0, self._on_encrypt_file_done, dst_path, file_fmt_label, None, start_gen)
                else:
                    assert plain_buf is not None
                    result = self.agent.encrypt_text(
                        plain_buf,
                        aad=aad,
                        text_format=text_format,
                        progress_cb=progress_callback,
                        cancel_event=self.enc_cancel_event,
                    )
                    self.safe_after(0, self._on_encrypt_text_done, result, None, start_gen)
            except Exception as exc:
                if src_path is not None:
                    self.safe_after(0, self._on_encrypt_file_done, dst_path, file_fmt_label, str(exc), start_gen)
                else:
                    self.safe_after(0, self._on_encrypt_text_done, None, str(exc), start_gen)
            finally:
                if plain_buf is not None:
                    secure_wipe_buffer(plain_buf)
                    plain_buf.clear()

        self._spawn_worker(worker)

    def _poll_enc_progress(self) -> None:
        with self.enc_lock:
            processing = self.enc_is_processing
            cur = self.enc_current_progress
            tot = self.enc_total_progress

        if processing:
            pct = cur / max(tot or 1, 1)
            pct = min(max(pct, 0.0), 1.0)
            self.enc_progress.set(pct)
            self.lbl_enc_pct.configure(text=f"{int(pct * 100)}%")
            self.safe_after(100, self._poll_enc_progress)

    def _finish_enc_ui(self) -> None:
        with self.enc_lock:
            self.enc_is_processing = False
        self.enc_progress.pack_forget()
        self.lbl_enc_pct.pack_forget()
        self.btn_enc_cancel.pack_forget()
        self.btn_do_encrypt.configure(state="normal")
        self.btn_do_decrypt.configure(state="normal")
        self.seg_enc_file_fmt.configure(state="normal")

    def _on_encrypt_text_done(self, result: Optional[str], error_msg: Optional[str], start_gen: int) -> None:
        self._finish_enc_ui()
        if start_gen != self._lock_generation:
            return
        if error_msg is not None or result is None:
            self.current_enc_result = ""
            self._set_readonly_output(
                self.enc_output, f"ERROR: {error_msg or 'Encryption failed.'}", text_color=C["error"]
            )
            return

        self.current_enc_result = result
        display_text = result
        if len(result) > self.MAX_DISPLAY_LENGTH:
            display_text = (
                result[: self.MAX_DISPLAY_LENGTH]
                + self.TRUNCATION_MARKER
                + "\n[Use 'Save Output' or 'Copy to Clipboard' for the complete ciphertext.]"
            )
        self._set_readonly_output(self.enc_output, display_text, text_color=C["on_surface"])
        self.show_toast(f"Encryption Complete ({self._get_text_format()})")

    def _on_encrypt_file_done(
        self,
        dst_path: Optional[Path],
        fmt_label: str,
        error_msg: Optional[str],
        start_gen: int,
    ) -> None:
        self._finish_enc_ui()
        if start_gen != self._lock_generation:
            return
        if error_msg is not None or dst_path is None:
            self.last_enc_saved_path = None
            self._set_readonly_output(
                self.enc_output,
                f"ERROR: {error_msg or 'File encryption failed.'}\n[Destination file was not created or modified.]",
                text_color=C["error"],
            )
            return

        self.last_enc_saved_path = dst_path
        try:
            out_size = dst_path.stat().st_size
        except OSError:
            out_size = 0
        src_name = self.enc_source_path.name if self.enc_source_path else "file"
        self._set_readonly_output(
            self.enc_output,
            f"[ENCRYPTED FILE SAVED DIRECTLY — {out_size:,} BYTES]\n"
            f"Source: {src_name}\n"
            f"Saved To: {dst_path}\n"
            f"Format: Alban v2.0 {fmt_label} (zero %TEMP% spools, PADME-padded, CMT-4 authenticated)",
            text_color=C["success"],
        )
        self.show_toast(f"Encrypted ({fmt_label}) -> {dst_path.name}")

    def do_decrypt(self) -> None:
        if self._is_crypto_panel_busy():
            self.show_toast("An encryption or decryption operation is already running.")
            return
        if not self._is_unlocked():
            self._set_readonly_output(
                self.dec_output, "ERROR: Unlock the Master Keyring first.", text_color=C["error"]
            )
            return

        src_path = self.dec_source_path
        cipher_str = self.dec_input.get("1.0", "end-1c")
        if src_path is None and (not cipher_str.strip() or cipher_str == self.DEC_PLACEHOLDER):
            return

        if src_path is not None and self.batch_is_processing:
            self.lbl_dec_status.configure(text="Batch Operation Active", text_color=C["warning"])
            self._set_readonly_output(
                self.dec_output,
                "ERROR: Wait for the active batch operation to finish before starting single-file decryption.",
                text_color=C["error"],
            )
            return

        aad_raw = self.dec_aad_entry.get()
        aad = aad_raw.encode("utf-8") if aad_raw else b""

        dst_path: Optional[Path] = None
        if src_path is not None:
            try:
                hdr_meta = self.agent.verify_file_header(src_path, aad=aad)
            except (AlbanDecryptionError, AlbanPayloadFormatError, AlbanVaultError, OSError) as exc:
                self.lbl_dec_status.configure(text="Pre-Flight Authentication Failed", text_color=C["error"])
                self._set_readonly_output(self.dec_output, f"ERROR: {exc}", text_color=C["error"])
                return
            ep_hdr = f"Epoch #{hdr_meta.epoch_id} | " if hdr_meta.epoch_id is not None else ""
            self.lbl_dec_status.configure(
                text=f"{ep_hdr}Header Verified — Choose destination",
                text_color=C["primary"],
            )

            chosen = filedialog.asksaveasfilename(
                title="Select Decrypted Output Destination",
                initialdir=str(src_path.parent),
                initialfile=default_decrypted_filename(src_path.name),
                filetypes=[("All Files", "*.*"), ("Text Files", "*.txt")],
            )
            if not chosen:
                return
            if self._check_post_modal_lock():
                return
            self.reset_idle_timer()
            dst_path = Path(chosen).resolve()
            if paths_collide(src_path, dst_path):
                self.lbl_dec_status.configure(text="Invalid Destination Path", text_color=C["error"])
                self._set_readonly_output(
                    self.dec_output,
                    "ERROR: Destination path cannot be the same as the source file.",
                    text_color=C["error"],
                )
                return

        self._wipe_current_dec_payload()
        self.last_dec_saved_path = None

        self.btn_do_encrypt.configure(state="disabled")
        self.btn_do_decrypt.configure(state="disabled")
        self.dec_cancel_event.clear()

        input_size = self.dec_source_size if src_path is not None else len(cipher_str)
        if input_size >= 32768:
            self.btn_dec_cancel.pack(side="right", padx=(0, 8))
        else:
            self.btn_dec_cancel.pack_forget()

        self.dec_progress.set(0)
        self.lbl_dec_pct.configure(text="0%")
        self.lbl_dec_pct.pack(side="right", padx=(0, 10))
        self.dec_progress.pack(side="right", padx=(0, 8))

        with self.dec_lock:
            self.dec_is_processing = True
            self.dec_current_progress = 0
            self.dec_total_progress = max(input_size, 1)

        self.lbl_dec_status.configure(text="", text_color=C["on_surface_variant"])
        self._set_readonly_output(
            self.dec_output, "Processing in isolated Vault Agent...", text_color=C["primary"]
        )
        self.safe_after(100, self._poll_dec_progress)

        start_gen = self._lock_generation

        def progress_callback(current: int, total: Optional[int]) -> None:
            if self.dec_cancel_event.is_set():
                raise InterruptedError("Operation cancelled.")
            with self.dec_lock:
                self.dec_current_progress = current
                self.dec_total_progress = total

        def worker() -> None:
            t0 = time.perf_counter()
            try:
                if src_path is not None and dst_path is not None:
                    meta = self.agent.decrypt_file(
                        src_path,
                        dst_path,
                        aad=aad,
                        progress_cb=progress_callback,
                        cancel_event=self.dec_cancel_event,
                    )
                    elapsed_s = time.perf_counter() - t0
                    preview_bytes = b""
                    preview_locked = False
                    try:
                        with open(dst_path, "rb") as handle:
                            preview_bytes = handle.read(self.MAX_DISPLAY_LENGTH + 4)
                    except OSError:
                        preview_locked = True
                    self.safe_after(
                        0,
                        self._on_decrypt_file_done,
                        dst_path,
                        meta,
                        preview_bytes,
                        preview_locked,
                        elapsed_s,
                        None,
                        start_gen,
                    )
                else:
                    payload = self.agent.decrypt_payload(
                        cipher_str,
                        aad=aad,
                        progress_cb=progress_callback,
                        cancel_event=self.dec_cancel_event,
                    )
                    elapsed_s = time.perf_counter() - t0
                    self.safe_after(0, self._on_decrypt_text_done, payload, elapsed_s, None, start_gen)
            except (AlbanDecryptionError, AlbanPayloadFormatError, AlbanVaultError, InterruptedError, OSError) as exc:
                if src_path is not None:
                    self.safe_after(0, self._on_decrypt_file_done, dst_path, None, b"", False, 0.0, str(exc), start_gen)
                else:
                    self.safe_after(0, self._on_decrypt_text_done, None, 0.0, str(exc), start_gen)
            except Exception as exc:
                if src_path is not None:
                    self.safe_after(
                        0,
                        self._on_decrypt_file_done,
                        dst_path,
                        None,
                        b"",
                        False,
                        0.0,
                        f"Unexpected error: {exc}",
                        start_gen,
                    )
                else:
                    self.safe_after(0, self._on_decrypt_text_done, None, 0.0, f"Unexpected error: {exc}", start_gen)

        self._spawn_worker(worker)

    def _poll_dec_progress(self) -> None:
        with self.dec_lock:
            processing = self.dec_is_processing
            cur = self.dec_current_progress
            tot = self.dec_total_progress

        if processing:
            if tot and tot > 0:
                pct = min(max(cur / tot, 0.0), 1.0)
                self.dec_progress.set(pct)
                self.lbl_dec_pct.configure(text=f"{int(pct * 100)}%")
            else:
                self.lbl_dec_pct.configure(text=f"{cur // 1024} KiB")
            self.safe_after(100, self._poll_dec_progress)

    def _finish_dec_ui(self) -> None:
        with self.dec_lock:
            self.dec_is_processing = False
        self.dec_progress.pack_forget()
        self.lbl_dec_pct.pack_forget()
        self.btn_dec_cancel.pack_forget()
        self.btn_do_encrypt.configure(state="normal")
        self.btn_do_decrypt.configure(state="normal")

    def _on_decrypt_text_done(
        self,
        payload: Optional[DecryptedPayload],
        elapsed_s: float,
        error_msg: Optional[str],
        start_gen: int,
    ) -> None:
        self._finish_dec_ui()
        if start_gen != self._lock_generation:
            if payload is not None:
                payload.wipe()
            return
        if error_msg is not None or payload is None:
            self._wipe_current_dec_payload()
            self.lbl_dec_status.configure(text="Authentication / Decryption Failed", text_color=C["error"])
            self._set_readonly_output(
                self.dec_output, f"ERROR: {error_msg or 'Decryption failed.'}", text_color=C["error"]
            )
            return

        self._wipe_current_dec_payload()
        self.current_dec_payload = payload
        ep_prefix = f"Epoch #{payload.epoch_id} | " if payload.epoch_id is not None else ""
        preview = payload.preview_text(self.MAX_DISPLAY_LENGTH + 1)
        if preview is None:
            display_text = (
                f"[BINARY DATA DECRYPTED - {len(payload.data):,} BYTES]\n"
                "Click 'Save Output' to write the original file to disk."
            )
            status_text = f"{ep_prefix}CMT-4 & HMAC Verified | Binary ({len(payload.data):,} B) | {elapsed_s:.2f}s"
        else:
            if len(preview) > self.MAX_DISPLAY_LENGTH:
                display_text = (
                    preview[: self.MAX_DISPLAY_LENGTH]
                    + self.TRUNCATION_MARKER
                    + "\n[Use 'Save Output' or 'Copy to Clipboard' for the full decrypted text.]"
                )
            else:
                display_text = preview
            kind_label = "File (UTF-8)" if payload.kind == "binary" else "Text"
            status_text = (
                f"{ep_prefix}CMT-4 & HMAC Verified | {kind_label} ({len(payload.data):,} B) | {elapsed_s:.2f}s"
            )

        self._set_readonly_output(self.dec_output, display_text, text_color=C["on_surface"])
        self.lbl_dec_status.configure(text=status_text, text_color=C["success"])
        self.show_toast("Decryption Complete (Verified)")

    def _on_decrypt_file_done(
        self,
        dst_path: Optional[Path],
        meta: Optional[DecryptMetadata],
        preview_bytes: bytes,
        preview_locked: bool,
        elapsed_s: float,
        error_msg: Optional[str],
        start_gen: int,
    ) -> None:
        self._finish_dec_ui()
        if start_gen != self._lock_generation:
            return
        if error_msg is not None or dst_path is None or meta is None:
            self.last_dec_saved_path = None
            self.lbl_dec_status.configure(text="Authentication / Decryption Failed", text_color=C["error"])
            self._set_readonly_output(
                self.dec_output,
                f"ERROR: {error_msg or 'Decryption failed.'}\n[Destination file was not created or modified.]",
                text_color=C["error"],
            )
            return

        self.last_dec_saved_path = dst_path
        truncated = meta.plain_len > self.MAX_DISPLAY_LENGTH
        ep_prefix = f"Epoch #{meta.epoch_id} | " if meta.epoch_id is not None else ""
        preview_text: Optional[str] = None
        if not preview_locked and preview_bytes:
            preview_text = decode_utf8_prefix(preview_bytes, may_be_truncated=truncated)

        if preview_locked:
            display_text = (
                f"[DECRYPTED FILE SAVED DIRECTLY — {meta.plain_len:,} BYTES]\n"
                f"Saved To: {dst_path}\n"
                "[Preview skipped because another process is scanning the saved file.]"
            )
            status_text = (
                f"{ep_prefix}CMT-4 & HMAC Verified | Saved to {dst_path.name} ({meta.plain_len:,} B) | {elapsed_s:.2f}s"
            )
        elif preview_text is None:
            display_text = (
                f"[BINARY FILE DECRYPTED & SAVED — {meta.plain_len:,} BYTES]\n"
                f"Saved To: {dst_path}"
            )
            status_text = (
                f"{ep_prefix}CMT-4 & HMAC Verified | Binary saved ({meta.plain_len:,} B) | {elapsed_s:.2f}s"
            )
        else:
            body = (
                preview_text[: self.MAX_DISPLAY_LENGTH] + self.TRUNCATION_MARKER
                if (truncated or len(preview_text) > self.MAX_DISPLAY_LENGTH)
                else preview_text
            )
            display_text = f"[SAVED TO: {dst_path}]\n\n{body}"
            kind_label = "Text" if meta.flags == AlbanCore.FLAG_TEXT else "File (UTF-8)"
            status_text = (
                f"{ep_prefix}CMT-4 & HMAC Verified | {kind_label} saved ({meta.plain_len:,} B) | {elapsed_s:.2f}s"
            )

        self._set_readonly_output(self.dec_output, display_text, text_color=C["on_surface"])
        self.lbl_dec_status.configure(text=status_text, text_color=C["success"])
        self.show_toast(f"Decrypted -> {dst_path.name}")

    def load_file(self, mode: str) -> None:
        if self._is_crypto_panel_busy():
            self.show_toast("Wait for the active operation to finish.")
            return
        file_path = filedialog.askopenfilename(title="Select Input File")
        if not file_path:
            return
        if self._is_unlocked() and self._check_post_modal_lock():
            return
        self.reset_idle_timer()
        self._load_file_worker(file_path, mode)

    def _load_file_worker(self, file_path: str, mode: str) -> None:
        self.btn_do_encrypt.configure(state="disabled")
        self.btn_do_decrypt.configure(state="disabled")
        textbox = self.enc_input if mode == "enc" else self.dec_input
        textbox.configure(state="normal", text_color=C["primary"])
        textbox.delete("1.0", "end")
        textbox.insert("1.0", "Inspecting file preview... please wait.")

        def worker() -> None:
            try:
                path = Path(file_path).resolve()
                size = path.stat().st_size
                with open(path, "rb") as handle:
                    preview_bytes = handle.read(self.MAX_DISPLAY_LENGTH + 4)
                self.safe_after(0, self._on_file_loaded, mode, path, size, preview_bytes)
            except Exception as exc:
                self.safe_after(0, self._on_file_error, mode, str(exc))

        self._spawn_worker(worker)

    def _on_file_error(self, mode: str, err_msg: str) -> None:
        if not self._is_crypto_panel_busy():
            self.btn_do_encrypt.configure(state="normal")
            self.btn_do_decrypt.configure(state="normal")
        textbox = self.enc_input if mode == "enc" else self.dec_input
        if mode == "enc":
            self.enc_source_path = None
            self.enc_source_size = 0
            self._sync_mode_buttons("enc")
        else:
            self.dec_source_path = None
            self.dec_source_size = 0
            self._sync_mode_buttons("dec")
        textbox.configure(state="normal", text_color=C["error"])
        textbox.delete("1.0", "end")
        textbox.insert("1.0", f"ERROR: Failed to read file: {err_msg}")
        self.update_char_count(mode)

    def _on_file_loaded(self, mode: str, path: Path, size: int, preview_bytes: bytes) -> None:
        if not self._is_crypto_panel_busy():
            self.btn_do_encrypt.configure(state="normal")
            self.btn_do_decrypt.configure(state="normal")

        textbox = self.enc_input if mode == "enc" else self.dec_input
        if mode == "enc":
            self.enc_source_path = path
            self.enc_source_size = size
            self.last_enc_saved_path = None
            self._sync_mode_buttons("enc")
        else:
            self.dec_source_path = path
            self.dec_source_size = size
            self.last_dec_saved_path = None
            self._sync_mode_buttons("dec")

        textbox.configure(state="normal", text_color=C["on_surface"])
        textbox.delete("1.0", "end")

        truncated = size > self.MAX_DISPLAY_LENGTH
        preview_text = decode_utf8_prefix(preview_bytes, may_be_truncated=truncated) if preview_bytes else ""

        if preview_text is None:
            preview = (
                f"[BINARY FILE LOADED: {path.name} - {size:,} BYTES]\n\n"
                "[Streams directly to chosen destination in O(1) RAM with zero %TEMP% spools. Editing disabled.]"
            )
        else:
            if truncated or len(preview_text) > self.MAX_DISPLAY_LENGTH:
                preview = (
                    preview_text[: self.MAX_DISPLAY_LENGTH]
                    + self.TRUNCATION_MARKER
                    + f"\n\n[FILE: {path.name} ({size:,} bytes)]\n"
                    "[Streams directly to chosen destination in O(1) RAM. Click 'Clear' to type text instead.]"
                )
            else:
                preview = (
                    preview_text
                    + f"\n\n[FILE: {path.name} ({size:,} bytes) — Direct file streaming active. Click 'Clear' to edit text.]"
                )

        textbox.insert("1.0", preview)
        textbox.configure(state="disabled")
        self.update_char_count(mode)

    def save_result(self, mode: str) -> None:
        if mode == "enc":
            if self.enc_source_path is not None:
                if self.last_enc_saved_path is not None:
                    self.show_toast(f"File output is already saved to {self.last_enc_saved_path.name}.")
                else:
                    self.show_toast("Click 'ENCRYPT TO FILE...' to select destination and stream directly.")
                return

            if not self.current_enc_result:
                return
            file_path = filedialog.asksaveasfilename(
                title="Save Encrypted Text",
                defaultextension=".enc",
                initialfile="encrypted_output.enc",
                filetypes=[("Encrypted Files", "*.enc"), ("Text Files", "*.txt"), ("All Files", "*.*")],
            )
            if not file_path:
                return
            if self._check_post_modal_lock():
                return
            self.reset_idle_timer()
            try:
                atomic_write_text(Path(file_path), self.current_enc_result)
                messagebox.showinfo("Saved", "Encrypted output saved successfully.")
                self.show_toast("File Saved")
            except OSError as exc:
                messagebox.showerror("Save Error", f"Could not save file:\n{exc}")
            return

        if self.dec_source_path is not None:
            if self.last_dec_saved_path is not None:
                self.show_toast(f"Decrypted output is already saved to {self.last_dec_saved_path.name}.")
            else:
                self.show_toast("Click 'DECRYPT TO FILE...' to select destination and stream directly.")
            return

        payload = self.current_dec_payload
        if payload is None:
            return

        file_path = filedialog.asksaveasfilename(
            title="Save Decrypted Output",
            initialfile="decrypted_output.txt",
            filetypes=[("All Files", "*.*"), ("Text Files", "*.txt")],
        )
        if not file_path:
            return
        if self._check_post_modal_lock():
            return
        self.reset_idle_timer()

        try:
            atomic_write_bytes(Path(file_path), payload.data)
            messagebox.showinfo("Saved", "Decrypted output saved successfully.")
            self.show_toast("File Saved")
        except OSError as exc:
            messagebox.showerror("Save Error", f"Could not save file:\n{exc}")

    # ------------------------------------------------------------------
    # Screen 4: Direct & Batch File Operations
    # ------------------------------------------------------------------

    def build_file_frame(self) -> None:
        ws = self._make_scroll_workspace(self.file_frame)

        self._make_page_header(
            ws,
            "Direct & Batch File Operations",
            "O(1) RAM",
            "Stream-encrypt or decrypt multiple files directly from disk in O(1) RAM. Defaults to Raw Binary .enc (zero magic bytes), with session-only Base64url and Alban Armor options.",
        )

        # Card 1: Batch Parameters & Execution
        _, _, body1 = self._make_card(
            ws,
            "Batch Parameters & Execution",
            "Configure optional Associated Authenticated Data (AAD), session output format, and collision handling before selecting files.",
        )

        ctk.CTkLabel(
            body1,
            text="Context / AAD (optional)",
            font=self.f_label_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w", pady=(0, 4))
        self.batch_aad_entry = ctk.CTkEntry(
            body1,
            placeholder_text="Applied to all files in this batch",
            height=40,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            placeholder_text_color=C["outline"],
            font=self.f_body_md,
        )
        self._configure_sensitive_widget(self.batch_aad_entry, protect_copy_label="context / AAD")
        self.batch_aad_entry.pack(fill="x", pady=(0, 14))

        # Session-only Output Format Row (Batch Encrypt)
        fmt_row = ctk.CTkFrame(
            body1,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        fmt_row.pack(fill="x", pady=(0, 10))

        fmt_left = ctk.CTkFrame(fmt_row, fg_color="transparent")
        fmt_left.pack(side="left", padx=14, pady=12)
        ctk.CTkLabel(
            fmt_left,
            text="Output Format (Encrypt, session-only)",
            font=self.f_label_lg,
            text_color=C["on_surface"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            fmt_left,
            text="Decryption automatically detects Raw Binary, Base64url, or Alban Armor per file.",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w")

        self.batch_output_fmt_var = ctk.StringVar(value=self.FILE_FMT_OPTIONS[0])
        self.seg_batch_output_fmt = ctk.CTkSegmentedButton(
            fmt_row,
            values=list(self.FILE_FMT_OPTIONS),
            variable=self.batch_output_fmt_var,
            fg_color=C["surface_lowest"],
            selected_color=C["primary_container"],
            selected_hover_color=C["primary_container_hover"],
            unselected_color=C["surface_lowest"],
            unselected_hover_color=C["surface_high"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            corner_radius=8,
        )
        self.seg_batch_output_fmt.pack(side="right", padx=14, pady=12)

        # Collision Policy Segmented Control Row
        pol_row = ctk.CTkFrame(
            body1,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        pol_row.pack(fill="x", pady=(0, 14))

        pol_left = ctk.CTkFrame(pol_row, fg_color="transparent")
        pol_left.pack(side="left", padx=14, pady=12)
        ctk.CTkLabel(
            pol_left,
            text="If output file exists",
            font=self.f_label_lg,
            text_color=C["on_surface"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            pol_left,
            text="Choose how filename collisions are resolved during batch streaming.",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
        ).pack(anchor="w")

        self.batch_conflict_var = ctk.StringVar(value=self.CONFLICT_MODES[0])
        self.seg_batch_conflict = ctk.CTkSegmentedButton(
            pol_row,
            values=list(self.CONFLICT_MODES),
            variable=self.batch_conflict_var,
            fg_color=C["surface_lowest"],
            selected_color=C["primary_container"],
            selected_hover_color=C["primary_container_hover"],
            unselected_color=C["surface_lowest"],
            unselected_hover_color=C["surface_high"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            corner_radius=8,
        )
        self.seg_batch_conflict.pack(side="right", padx=14, pady=12)

        self._make_divider(body1, pady=(0, 12))
        foot1 = ctk.CTkFrame(body1, fg_color="transparent")
        foot1.pack(fill="x")

        self.btn_batch_enc = ctk.CTkButton(
            foot1,
            text=" Encrypt Files",
            image=self._icons.get("enhanced_encryption", C["on_primary_container"], size=16),
            compound="left",
            command=lambda: self.batch_process("enc"),
            height=38,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_lg,
        )
        self.btn_batch_enc.pack(side="right")

        self.btn_batch_dec = ctk.CTkButton(
            foot1,
            text=" Decrypt Files",
            image=self._icons.get("no_encryption", C["on_error_container"], size=16),
            compound="left",
            command=lambda: self.batch_process("dec"),
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            font=self.f_label_lg,
        )
        self.btn_batch_dec.pack(side="right", padx=(0, 10))

        self.btn_batch_cancel = ctk.CTkButton(
            foot1,
            text="Cancel Batch",
            command=lambda: self.batch_cancel_event.set(),
            height=38,
            corner_radius=8,
            fg_color=C["surface_high"],
            hover_color=C["surface_highest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_lg,
        )

        # Card 2: Batch Queue & Stream Output
        _, hdr_r2, body2 = self._make_card(
            ws,
            "Batch Queue & Stream Output",
            "Per-file streaming progress, output paths, and integrity verification results.",
            pady=(0, 0),
        )

        batch_pill, self.lbl_batch_badge = self._make_pill(
            hdr_r2,
            "0 files queued",
            bg=C["secondary_container"],
            fg=C["on_secondary_container"],
            mono=True,
        )
        batch_pill.pack(anchor="e")

        # Empty Queue State (exact Stitch empty state!)
        self.batch_empty_state = ctk.CTkFrame(
            body2,
            height=240,
            corner_radius=10,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
        )
        self.batch_empty_state.pack(fill="x")
        self.batch_empty_state.pack_propagate(False)

        empty_center = ctk.CTkFrame(self.batch_empty_state, fg_color="transparent")
        empty_center.place(relx=0.5, rely=0.5, anchor="center")

        icon_circle = ctk.CTkFrame(
            empty_center,
            width=48,
            height=48,
            corner_radius=24,
            fg_color=C["surface_high"],
            border_width=1,
            border_color=C["border"],
        )
        icon_circle.pack(pady=(0, 10))
        icon_circle.pack_propagate(False)
        ctk.CTkLabel(
            icon_circle,
            text="",
            image=self._icons.get("drive_folder_upload", C["primary"], size=22),
        ).pack(expand=True)

        ctk.CTkLabel(
            empty_center,
            text="No files in batch queue",
            font=self.f_title_md,
            text_color=C["on_surface"],
        ).pack(pady=(0, 4))
        ctk.CTkLabel(
            empty_center,
            text=(
                "Choose Encrypt Files or Decrypt Files above to select one or more files from disk.\n"
                "Streaming runs in constant O(1) memory without temporary plaintext copies."
            ),
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            justify="center",
        ).pack()

        self.batch_status = ctk.CTkTextbox(
            body2,
            height=240,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_sm,
            state="disabled",
        )
        self._configure_sensitive_widget(self.batch_status)

    def _show_batch_log_view(self) -> None:
        self.batch_empty_state.pack_forget()
        if not self.batch_status.winfo_ismapped():
            self.batch_status.pack(fill="x")

    def _reset_batch_view(self) -> None:
        self._clear_textbox_safely(self.batch_status)
        self.batch_status.pack_forget()
        if not self.batch_empty_state.winfo_ismapped():
            self.batch_empty_state.pack(fill="x")
        self.lbl_batch_badge.configure(text="0 files queued")

    def log_batch(self, msg: str, start_gen: int) -> None:
        self.safe_after(0, self._append_batch_log, msg, start_gen)

    def _append_batch_log(self, msg: str, start_gen: int) -> None:
        if start_gen != self._lock_generation:
            return
        self._show_batch_log_view()
        self.batch_status.configure(state="normal")
        self.batch_status.insert("end", msg + "\n")
        try:
            line_count = int(self.batch_status.index("end-1c").split(".")[0])
            if line_count > MAX_GUI_LOG_LINES:
                excess = line_count - MAX_GUI_LOG_LINES
                self.batch_status.delete("1.0", f"{excess + 1}.0")
        except Exception:
            pass
        self.batch_status.see("end")
        self.batch_status.configure(state="disabled")

    def _update_batch_progress_badge(self, badge_txt: str, start_gen: int) -> None:
        if start_gen == self._lock_generation and self.batch_is_processing:
            self.lbl_batch_badge.configure(text=badge_txt)

    def _on_batch_done(self, toast_msg: str, badge_txt: str, start_gen: int) -> None:
        self.batch_is_processing = False
        self.btn_batch_enc.configure(state="normal")
        self.btn_batch_dec.configure(state="normal")
        self.seg_batch_conflict.configure(state="normal")
        self.seg_batch_output_fmt.configure(state="normal")
        self.btn_batch_cancel.pack_forget()
        if start_gen == self._lock_generation:
            self.lbl_batch_badge.configure(text=badge_txt)
            self.show_toast(toast_msg)

    def batch_process(self, mode: str) -> None:
        if self.batch_is_processing:
            self.show_toast("A batch operation is already running.")
            return

        if not self._is_unlocked():
            messagebox.showwarning("Locked", "Unlock the Master Keyring first.")
            return

        files = filedialog.askopenfilenames(title="Select Files to Process")
        if not files:
            return
        if self._check_post_modal_lock():
            return

        out_dir = filedialog.askdirectory(title="Select Output Directory")
        if not out_dir:
            return
        if self._check_post_modal_lock():
            return
        self.reset_idle_timer()

        conflict_mode = self.batch_conflict_var.get()
        batch_fmt_label = self.batch_output_fmt_var.get()
        batch_out_fmt: FileFormat = self.FILE_FMT_DISPLAY_TO_CFG.get(batch_fmt_label, "binary")
        aad_raw = self.batch_aad_entry.get()
        batch_aad = aad_raw.encode("utf-8") if aad_raw else b""

        self.batch_is_processing = True
        self.batch_cancel_event.clear()
        self.btn_batch_enc.configure(state="disabled")
        self.btn_batch_dec.configure(state="disabled")
        self.seg_batch_conflict.configure(state="disabled")
        self.seg_batch_output_fmt.configure(state="disabled")
        self.btn_batch_cancel.pack(side="left")

        self._clear_textbox_safely(self.batch_status)
        self._show_batch_log_view()
        self.lbl_batch_badge.configure(text=f"{len(files)} file(s) queued")
        start_gen = self._lock_generation
        fmt_note = f", format: {batch_fmt_label}" if mode == "enc" else ""
        self.log_batch(
            f"Starting batch operation ({len(files)} files{fmt_note}, conflict policy: {conflict_mode})...",
            start_gen,
        )

        active_file_info: List[Union[int, str]] = [1, ""]
        last_badge_ts = [0.0]

        def batch_progress_cb(current: int, total: Optional[int]) -> None:
            if self.batch_cancel_event.is_set():
                raise InterruptedError("Batch cancelled.")
            now = time.monotonic()
            if (total is not None and current >= total) or (now - last_badge_ts[0] >= 0.1):
                last_badge_ts[0] = now
                if total is not None and total > 0:
                    prog_txt = f"{min(100, int(current * 100 / total))}%"
                else:
                    prog_txt = f"{current / 1024:.1f} KiB"
                badge_str = f"[{active_file_info[0]}/{len(files)}] {active_file_info[1]} — {prog_txt}"
                self.safe_after(0, self._update_batch_progress_badge, badge_str, start_gen)

        def resolve_output_target(target: Path) -> Optional[Path]:
            if not target.exists():
                return target
            if conflict_mode == "Overwrite":
                return target
            if conflict_mode == "Skip existing":
                return None
            return resolve_unique_path(target)

        def worker() -> None:
            cancelled = False
            succeeded = 0
            skipped = 0
            failed = 0
            with self.batch_lock:
                for idx, path_str in enumerate(files, 1):
                    if self.batch_cancel_event.is_set():
                        cancelled = True
                        self.log_batch("Batch operation cancelled.", start_gen)
                        break

                    src = Path(path_str)
                    active_file_info[0] = idx
                    active_file_info[1] = src.name
                    last_badge_ts[0] = 0.0
                    self.log_batch(f"[{idx}/{len(files)}] Processing: {src.name}", start_gen)
                    t_file = time.perf_counter()
                    try:
                        if mode == "enc":
                            raw_target = Path(out_dir) / (src.name + ".enc")
                            out_path = resolve_output_target(raw_target)
                            if out_path is None:
                                skipped += 1
                                self.log_batch(f"  -> Skipped (already exists): {raw_target.name}", start_gen)
                                continue

                            self.agent.encrypt_file(
                                src,
                                out_path,
                                aad=batch_aad,
                                output_format=batch_out_fmt,
                                progress_cb=batch_progress_cb,
                                cancel_event=self.batch_cancel_event,
                            )
                            elapsed_f = time.perf_counter() - t_file
                            succeeded += 1
                            self.log_batch(
                                f"  -> Success ({batch_fmt_label}, {elapsed_f:.2f}s): {out_path.name}",
                                start_gen,
                            )
                        else:
                            out_name = default_decrypted_filename(src.name)
                            raw_target = Path(out_dir) / out_name
                            out_path = resolve_output_target(raw_target)
                            if out_path is None:
                                skipped += 1
                                self.log_batch(f"  -> Skipped (already exists): {raw_target.name}", start_gen)
                                continue

                            meta = self.agent.decrypt_file(
                                src,
                                out_path,
                                aad=batch_aad,
                                progress_cb=batch_progress_cb,
                                cancel_event=self.batch_cancel_event,
                            )
                            elapsed_f = time.perf_counter() - t_file
                            succeeded += 1
                            ep_tag = f"Epoch #{meta.epoch_id}, " if meta.epoch_id is not None else ""
                            self.log_batch(
                                f"  -> Success ({ep_tag}CMT-4 & HMAC verified, "
                                f"{meta.plain_len:,} B / padded {meta.padded_len:,} B, {elapsed_f:.2f}s): {out_path.name}",
                                start_gen,
                            )
                    except InterruptedError:
                        cancelled = True
                        self.log_batch(f"  -> Cancelled during {src.name}.", start_gen)
                        break
                    except Exception as exc:
                        failed += 1
                        self.log_batch(f"  -> ERROR: Could not process {src.name} ({exc})", start_gen)

            summary = f"Batch finished. Succeeded: {succeeded}, Skipped: {skipped}, Failed: {failed}."
            self.log_batch(summary, start_gen)
            toast = "Batch Cancelled" if cancelled else "Batch Complete"
            badge = f"{succeeded}/{len(files)} completed"
            self.safe_after(0, self._on_batch_done, toast, badge, start_gen)

        self._spawn_worker(worker)

    # ------------------------------------------------------------------
    # Screen 5: Settings, Endpoint Security & Core Logs
    # ------------------------------------------------------------------

    def _make_setting_row(
        self,
        parent,
        title: str,
        subtitle: str,
        *,
        divider_below: bool = True,
    ) -> ctk.CTkFrame:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=10)

        left = ctk.CTkFrame(row, fg_color="transparent")
        left.pack(side="left", fill="x", expand=True, padx=(0, 14))
        ctk.CTkLabel(left, text=title, font=self.f_label_lg, text_color=C["on_surface"], anchor="w").pack(anchor="w")
        ctk.CTkLabel(
            left,
            text=subtitle,
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
            wraplength=520,
            justify="left",
        ).pack(anchor="w", pady=(1, 0))

        right = ctk.CTkFrame(row, fg_color="transparent")
        right.pack(side="right")

        if divider_below:
            self._make_divider(parent)
        return right

    def _update_log_entry_count(self, count: int) -> None:
        if hasattr(self, "lbl_log_count_badge"):
            self.lbl_log_count_badge.configure(text=f"{count} entries")

    def build_settings_frame(self) -> None:
        ws = self._make_scroll_workspace(self.settings_frame)

        self._make_page_header(
            ws,
            "Settings, Endpoint Security & Core Logs",
            "Layer 3",
            "Configure application defaults, Windows Layer 3 hardening policies, and inspect the in-memory session log buffer.",
        )

        # --- Section 1: General ---
        _, _, gen_body = self._make_card(
            ws,
            "General",
            "Appearance preferences, default ciphertext encoding, and idle lock behavior.",
        )

        r_theme = self._make_setting_row(
            gen_body,
            "Appearance Theme",
            "Choose interface color polarity or follow OS settings.",
        )
        initial_theme_display = self.THEME_CFG_TO_DISPLAY.get(self.config.get("theme", "dark"), "Dark")
        self.theme_var = ctk.StringVar(value=initial_theme_display)
        ctk.CTkSegmentedButton(
            r_theme,
            values=list(self.THEME_DISPLAY_TO_CFG.keys()),
            variable=self.theme_var,
            command=self.change_theme,
            fg_color=C["surface_lowest"],
            selected_color=C["primary_container"],
            selected_hover_color=C["primary_container_hover"],
            unselected_color=C["surface_lowest"],
            unselected_hover_color=C["surface_high"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            corner_radius=8,
        ).pack(side="right")

        r_fmt = self._make_setting_row(
            gen_body,
            "Text Output Format",
            "Default encoding used when copying or exporting encrypted text payloads.",
        )
        initial_text_fmt = self.TEXT_FMT_CFG_TO_DISPLAY.get(self.config.get("text_format", "base64"), "Base64url")
        self.text_format_var = ctk.StringVar(value=initial_text_fmt)
        ctk.CTkSegmentedButton(
            r_fmt,
            values=list(self.TEXT_FMT_DISPLAY_TO_CFG.keys()),
            variable=self.text_format_var,
            command=self.change_text_format,
            fg_color=C["surface_lowest"],
            selected_color=C["primary_container"],
            selected_hover_color=C["primary_container_hover"],
            unselected_color=C["surface_lowest"],
            unselected_hover_color=C["surface_high"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
            corner_radius=8,
        ).pack(side="right")

        r_lock = self._make_setting_row(
            gen_body,
            "Auto-Lock Timeout",
            f"Range: 0..{MAX_LOCK_TIMEOUT}s (0 = disabled)",
            divider_below=False,
        )
        self.lock_entry = ctk.CTkEntry(
            r_lock,
            width=96,
            height=34,
            corner_radius=8,
            justify="right",
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_sm,
        )
        self.lock_entry.insert(0, str(self.config.get("lock_timeout", DEFAULT_LOCK_TIMEOUT)))
        self.lock_entry.pack(side="left", padx=(0, 6))
        self.lock_entry.bind("<FocusOut>", self.save_timeout_setting)
        self.lock_entry.bind("<Return>", self.save_timeout_setting)
        ctk.CTkLabel(r_lock, text="sec", font=self.f_mono_sm, text_color=C["on_surface_variant"]).pack(side="left")

        # --- Section 2: Privacy & Endpoint Security (Layer 3) ---
        _, priv_hdr_r, priv_body = self._make_card(
            ws,
            "Privacy & Endpoint Security (Layer 3)",
            "OS-level memory, clipboard, and screen-capture hardening controls.",
        )

        self.hardening_pill_frame, self.hardening_pill_lbl = self._make_pill(
            priv_hdr_r,
            "Hardening Active",
            bg=C["success_container"],
            fg=C["on_success_container"],
            icon_name="shield",
        )
        self.hardening_pill_frame.pack(anchor="e")

        r_clip = self._make_setting_row(
            priv_body,
            "Clipboard Auto-Clear",
            f"Range: 0..{MAX_CLIPBOARD_TIMEOUT}s (0 = disabled)",
        )
        self.clipboard_entry = ctk.CTkEntry(
            r_clip,
            width=96,
            height=34,
            corner_radius=8,
            justify="right",
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_sm,
        )
        self.clipboard_entry.insert(0, str(self.config.get("clipboard_timeout", DEFAULT_CLIPBOARD_TIMEOUT)))
        self.clipboard_entry.pack(side="left", padx=(0, 6))
        self.clipboard_entry.bind("<FocusOut>", self.save_clipboard_timeout_setting)
        self.clipboard_entry.bind("<Return>", self.save_clipboard_timeout_setting)
        ctk.CTkLabel(r_clip, text="sec", font=self.f_mono_sm, text_color=C["on_surface_variant"]).pack(side="left")

        r_rem = self._make_setting_row(
            priv_body,
            "Remember Last Key Path in alban_config.json",
            "Persists the most recently opened keyring path across restarts.",
        )
        self.remember_key_var = ctk.BooleanVar(value=bool(self.config.get("remember_last_key", False)))
        self.sw_remember_key = ctk.CTkSwitch(
            r_rem,
            text="",
            variable=self.remember_key_var,
            command=self.toggle_remember_last_key,
            width=46,
            fg_color=C["surface_highest"],
            progress_color=C["primary_container"],
            button_color=C["on_primary_container"],
            button_hover_color=C["on_primary_container"],
        )
        self.sw_remember_key.pack(side="right")

        is_win = sys.platform == "win32"

        r_cap = self._make_setting_row(
            priv_body,
            "Block Screen Capture & Screenshots (Windows)"
            if is_win
            else "Block Screen Capture (Windows only — unavailable on this OS)",
            "Applies WDA_EXCLUDEFROMCAPTURE to hide sensitive windows from capture tools.",
        )
        self.capture_block_var = ctk.BooleanVar(
            value=self._effective_capture_block_enabled() if is_win else False
        )
        self.sw_capture_block = ctk.CTkSwitch(
            r_cap,
            text="",
            variable=self.capture_block_var,
            command=self.toggle_capture_protection,
            state="normal" if is_win else "disabled",
            width=46,
            fg_color=C["surface_highest"],
            progress_color=C["primary_container"],
            button_color=C["on_primary_container"],
            button_hover_color=C["on_primary_container"],
        )
        self.sw_capture_block.pack(side="right")

        r_sess = self._make_setting_row(
            priv_body,
            "Auto-Lock on Windows Lock Screen (Win+L)"
            if is_win
            else "Auto-Lock on OS Lock Screen (Windows only — sleep lock active)",
            "Monitors WTS session events and immediately terminates the Vault Agent on OS lock.",
        )
        self.session_lock_var = ctk.BooleanVar(
            value=bool(self.config.get("lock_on_session_lock", True)) if is_win else False
        )
        self.sw_session_lock = ctk.CTkSwitch(
            r_sess,
            text="",
            variable=self.session_lock_var,
            command=self.toggle_session_lock_setting,
            state="normal" if is_win else "disabled",
            width=46,
            fg_color=C["surface_highest"],
            progress_color=C["primary_container"],
            button_color=C["on_primary_container"],
            button_hover_color=C["on_primary_container"],
        )
        self.sw_session_lock.pack(side="right")

        r_dbg = self._make_setting_row(
            priv_body,
            "Write Debug Log to Disk",
            "Writes alban_debug.log (session-only, resets on restart).",
            divider_below=False,
        )
        self.disk_log_var = ctk.BooleanVar(value=is_file_logging_enabled())
        self.sw_disk_log = ctk.CTkSwitch(
            r_dbg,
            text="",
            variable=self.disk_log_var,
            command=self.toggle_session_disk_logging,
            width=46,
            fg_color=C["surface_highest"],
            progress_color=C["primary_container"],
            button_color=C["on_primary_container"],
            button_hover_color=C["on_primary_container"],
        )
        self.sw_disk_log.pack(side="right")

        self._make_divider(priv_body, pady=(8, 12))
        priv_foot = ctk.CTkFrame(priv_body, fg_color="transparent")
        priv_foot.pack(fill="x")

        self.lbl_settings_feedback = ctk.CTkLabel(
            priv_foot,
            text="",
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
        )
        self.lbl_settings_feedback.pack(side="left", fill="x", expand=True)

        ctk.CTkButton(
            priv_foot,
            text=" Clear Local Traces",
            image=self._icons.get("cleaning_services", C["on_error_container"], size=16),
            compound="left",
            command=self.on_clear_traces,
            height=38,
            corner_radius=8,
            fg_color=C["error_container"],
            hover_color=C["error_container_hover"],
            border_width=1,
            border_color=C["error"],
            text_color=C["on_error_container"],
            font=self.f_label_lg,
        ).pack(side="right")

        # --- Section 3: Live Endpoint Security Posture ---
        _, _, posture_body = self._make_card(
            ws,
            "Live Endpoint Security Posture",
            "Active OS memory, process DACL, Vault Agent isolation, and endpoint controls.",
        )

        posture_box = ctk.CTkFrame(
            posture_body,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            corner_radius=8,
        )
        posture_box.pack(fill="x")
        self.lbl_posture_details = ctk.CTkLabel(
            posture_box,
            text="",
            justify="left",
            anchor="w",
            font=self.f_mono_xs,
            text_color=C["on_surface"],
            wraplength=800,
        )
        self.lbl_posture_details.pack(fill="x", padx=14, pady=12)

        # --- Section 4: Core Logs (in-memory session buffer) ---
        _, log_hdr_r, log_body = self._make_card(
            ws,
            "Core Logs (in-memory session buffer)",
            f"Real-time Layer 3 hardening and session diagnostics retained only in volatile memory (max {MAX_GUI_LOG_LINES} lines).",
            pady=(0, 0),
        )

        log_pill, self.lbl_log_count_badge = self._make_pill(
            log_hdr_r,
            "0 entries",
            bg=C["secondary_container"],
            fg=C["on_secondary_container"],
            mono=True,
        )
        log_pill.pack(anchor="e")

        self.log_output = ctk.CTkTextbox(
            log_body,
            state="disabled",
            height=190,
            corner_radius=8,
            fg_color=C["surface_lowest"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_mono_xs,
        )
        self._configure_sensitive_widget(self.log_output)
        self.log_output.pack(fill="x")

        gui_handler = GUILogHandler(
            self.log_output,
            max_lines=MAX_GUI_LOG_LINES,
            on_count_change=self._update_log_entry_count,
        )
        gui_handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
        logger.addHandler(gui_handler)
        logger.setLevel(logging.DEBUG)
        self._gui_log_handler = gui_handler

    def refresh_security_posture_ui(self) -> None:
        if not hasattr(self, "lbl_posture_details"):
            return

        self._sync_agent_posture()

        if hasattr(self, "disk_log_var"):
            self.disk_log_var.set(is_file_logging_enabled())

        policy_lines = [
            f"disk_debug_log: [{'ACTIVE (session-only)' if is_file_logging_enabled() else 'DISABLED (default)'}]",
            f"clipboard_auto_clear: ["
            f"{'ACTIVE (' + str(self.config.get('clipboard_timeout', DEFAULT_CLIPBOARD_TIMEOUT)) + 's)' if int(self.config.get('clipboard_timeout', DEFAULT_CLIPBOARD_TIMEOUT)) > 0 else 'DISABLED'}]",
            f"idle_auto_lock: ["
            f"{'ACTIVE (' + str(self.config.get('lock_timeout', DEFAULT_LOCK_TIMEOUT)) + 's)' if int(self.config.get('lock_timeout', DEFAULT_LOCK_TIMEOUT)) > 0 else 'DISABLED'}]",
        ]
        summary_block = self.hardening_report.format_summary()
        self.lbl_posture_details.configure(text=summary_block + "\n" + "\n".join(policy_lines))

        warnings: List[str] = []
        if int(self.config.get("lock_timeout", DEFAULT_LOCK_TIMEOUT)) == 0:
            warnings.append("Idle Lock OFF")
        if int(self.config.get("clipboard_timeout", DEFAULT_CLIPBOARD_TIMEOUT)) == 0:
            warnings.append("Clip Clear OFF")
        if is_file_logging_enabled():
            warnings.append("Disk Log ON")
        if sys.platform == "win32":
            if not self._effective_capture_block_enabled():
                warnings.append("Capture Block OFF")
            if not self.config.get("lock_on_session_lock", True):
                warnings.append("Win+L Lock OFF")

        for st in self.hardening_report.degraded_controls():
            if st.state not in ("degraded", "failed"):
                continue
            if st.name == "screen_capture_block" and "Capture Block OFF" in warnings:
                continue
            short_lbl = self._SIDEBAR_CONTROL_LABELS.get(st.name, st.name)
            suffix = "Failed" if st.state == "failed" else "Degraded"
            warnings.append(f"{short_lbl} {suffix}")

        if len(warnings) > 4:
            extra_count = len(warnings) - 4
            display_warnings = warnings[:4] + [f"+{extra_count} more"]
        else:
            display_warnings = warnings

        if display_warnings:
            self.posture_pill_frame.configure(fg_color=C["warning_container"])
            self.posture_badge_label.configure(
                text="Notice",
                text_color=C["on_warning_container"],
                image=self._icons.get("error", C["on_warning_container"], size=13),
            )
            self.posture_notice_sub.configure(text=" | ".join(display_warnings))
            if not self.posture_notice_sub.winfo_ismapped():
                self.posture_notice_sub.pack(fill="x", padx=14, pady=(0, 6), before=self._row_key)
            self.hardening_pill_frame.configure(fg_color=C["warning_container"])
            self.hardening_pill_lbl.configure(
                text="Notice",
                text_color=C["on_warning_container"],
                image=self._icons.get("error", C["on_warning_container"], size=13),
            )
        else:
            self.posture_pill_frame.configure(fg_color=C["success_container"])
            self.posture_badge_label.configure(
                text="Protected",
                text_color=C["on_success_container"],
                image=self._icons.get("verified_user", C["on_success_container"], size=13),
            )
            self.posture_notice_sub.pack_forget()
            self.hardening_pill_frame.configure(fg_color=C["success_container"])
            self.hardening_pill_lbl.configure(
                text="Hardening Active",
                text_color=C["on_success_container"],
                image=self._icons.get("shield", C["on_success_container"], size=13),
            )

    def change_theme(self, choice: str) -> None:
        selected = self.THEME_DISPLAY_TO_CFG.get(choice, "dark")
        ctk.set_appearance_mode(selected)
        self.config["theme"] = selected
        self._save_config_safe()
        if self._gui_log_handler is not None:
            self._gui_log_handler.refresh_theme_colors()
        self.safe_after(50, self._apply_all_window_capture_protection)

    def change_text_format(self, choice: str) -> None:
        selected = self.TEXT_FMT_DISPLAY_TO_CFG.get(choice, "base64")
        self.config["text_format"] = selected
        self._save_config_safe()

    def save_timeout_setting(self, event=None) -> None:
        val = self.lock_entry.get().strip()
        if val.isascii() and val.isdigit():
            parsed = int(val)
            if 0 <= parsed <= MAX_LOCK_TIMEOUT:
                self.config["lock_timeout"] = parsed
                self._save_config_safe()
                self.lbl_settings_feedback.configure(
                    text=f"Saved Auto-Lock timeout ({parsed}s).", text_color=C["success"]
                )
                self.refresh_security_posture_ui()
                return
        self.lock_entry.delete(0, "end")
        self.lock_entry.insert(0, str(self.config.get("lock_timeout", DEFAULT_LOCK_TIMEOUT)))
        self.lbl_settings_feedback.configure(
            text=f"Invalid Auto-Lock timeout; enter 0..{MAX_LOCK_TIMEOUT}.", text_color=C["error"]
        )

    def save_clipboard_timeout_setting(self, event=None) -> None:
        val = self.clipboard_entry.get().strip()
        if val.isascii() and val.isdigit():
            parsed = int(val)
            if 0 <= parsed <= MAX_CLIPBOARD_TIMEOUT:
                self.config["clipboard_timeout"] = parsed
                self._save_config_safe()
                self.lbl_settings_feedback.configure(
                    text=f"Saved Clipboard auto-clear timeout ({parsed}s).", text_color=C["success"]
                )
                self.refresh_security_posture_ui()
                return
        self.clipboard_entry.delete(0, "end")
        self.clipboard_entry.insert(0, str(self.config.get("clipboard_timeout", DEFAULT_CLIPBOARD_TIMEOUT)))
        self.lbl_settings_feedback.configure(
            text=f"Invalid Clipboard timeout; enter 0..{MAX_CLIPBOARD_TIMEOUT}.", text_color=C["error"]
        )

    def toggle_remember_last_key(self) -> None:
        enabled = bool(self.remember_key_var.get())
        self.config["remember_last_key"] = enabled
        if enabled and self._is_unlocked():
            self.config["last_key_path"] = str(self.selected_key_path)
        else:
            self.config["last_key_path"] = None
        self._save_config_safe()
        state_txt = "enabled" if enabled else "disabled (last_key_path scrubbed)"
        self.lbl_settings_feedback.configure(text=f"Remember Last Key {state_txt}.", text_color=C["success"])

    def toggle_capture_protection(self) -> None:
        if sys.platform != "win32":
            return
        enabled = bool(self.capture_block_var.get())
        self.allow_capture_override = False
        self.config["block_screen_capture"] = enabled
        self._save_config_safe()
        self._apply_all_window_capture_protection()
        self.refresh_security_posture_ui()
        st = self.hardening_report.get("screen_capture_block")
        self.lbl_settings_feedback.configure(
            text=st.detail if st else "Updated capture protection.",
            text_color=C["success"] if enabled else C["warning"],
        )

    def toggle_session_lock_setting(self) -> None:
        if sys.platform != "win32":
            return
        enabled = bool(self.session_lock_var.get())
        self.config["lock_on_session_lock"] = enabled
        self._save_config_safe()
        self._record_session_lock_capability()
        self.refresh_security_posture_ui()
        self.lbl_settings_feedback.configure(
            text="Windows session-lock auto-lock enabled." if enabled else "Windows session-lock auto-lock disabled.",
            text_color=C["success"] if enabled else C["warning"],
        )

    def toggle_session_disk_logging(self) -> None:
        want_on = bool(self.disk_log_var.get())
        if want_on:
            try:
                configure_file_logging(DEFAULT_LOG_PATH)
                self.lbl_settings_feedback.configure(
                    text=f"Session disk log active: {DEFAULT_LOG_PATH.name} (resets OFF on restart).",
                    text_color=C["warning"],
                )
            except OSError as exc:
                self.disk_log_var.set(False)
                self.lbl_settings_feedback.configure(
                    text=f"Could not open debug log: {exc}", text_color=C["error"]
                )
        else:
            disable_file_logging()
            self.lbl_settings_feedback.configure(text="Session disk debug logging disabled.", text_color=C["success"])
        self.refresh_security_posture_ui()

    def on_clear_traces(self) -> None:
        res = clear_traces(self.config, config_path=self.config_file, log_path=DEFAULT_LOG_PATH)
        self._clear_owned_clipboard()
        if self._gui_log_handler is not None:
            self._gui_log_handler.clear_pending()
        self._clear_textbox_safely(self.log_output)
        self._update_log_entry_count(0)
        self._reset_batch_view()
        if not self._is_unlocked():
            self.selected_key_path = APP_DIR / DEFAULT_KEY_FILENAME
            self.lbl_unlock_path.configure(text=self.selected_key_path.name)
            self.refresh_key_info()
        self.refresh_security_posture_ui()
        if res.warning:
            self.lbl_settings_feedback.configure(text=f"Traces cleared with warning: {res.warning}", text_color=C["warning"])
        else:
            log_state = "deleted" if res.log_deleted else "none present"
            key_state = "cleared" if res.last_key_cleared else "none present"
            self.lbl_settings_feedback.configure(
                text=f"Local traces cleared (debug log: {log_state}, last_key_path: {key_state}, clipboard & log panes scrubbed).",
                text_color=C["success"],
            )
        self.show_toast("Local Traces Cleared")

    # ------------------------------------------------------------------
    # Screen 6: Help & User Guide
    # ------------------------------------------------------------------

    def _on_help_ws_configure(self, event=None) -> None:
        if event is None:
            return
        w = int(getattr(event, "width", 0))
        if w < 300 or abs(w - self._help_last_wrap_w) < 12:
            return
        self._help_last_wrap_w = w
        for lbl, inset, min_wrap in self._help_wrap_targets:
            target_wrap = max(min_wrap, min(920, w - inset))
            try:
                lbl.configure(wraplength=target_wrap)
            except Exception:
                pass
        step_wrap = max(120, min(220, (w - 110) // 4 - 24))
        for lbl in self._help_step_labels:
            try:
                lbl.configure(wraplength=step_wrap)
            except Exception:
                pass

    def _scroll_help_to(self, target_widget: Optional[ctk.CTkFrame]) -> None:
        scroll = self._scroll_frames.get(self.help_frame)
        if scroll is None:
            return
        canvas = getattr(scroll, "_parent_canvas", None)
        if canvas is None:
            return
        if target_widget is None:
            canvas.yview_moveto(0.0)
            return
        self.update_idletasks()
        bbox = canvas.bbox("all")
        if not bbox:
            return
        total_h = max(1, bbox[3] - bbox[1])
        view_h = max(1, canvas.winfo_height())
        if total_h <= view_h:
            canvas.yview_moveto(0.0)
            return
        inner = target_widget.master
        y_pos = max(0, inner.winfo_y() + target_widget.winfo_y() - 12)
        frac = max(0.0, min(1.0, y_pos / float(total_h)))
        canvas.yview_moveto(frac)

    def _help_section_card(
        self,
        ws: ctk.CTkFrame,
        *,
        badge: str,
        icon_name: str,
        title: str,
        subtitle: str,
        pill_bg: Tuple[str, str] = C["secondary_container"],
        pill_fg: Tuple[str, str] = C["on_secondary_container"],
    ) -> Tuple[ctk.CTkFrame, ctk.CTkFrame]:
        card, hdr_right, body = self._make_card(ws, title, subtitle)
        pill, _ = self._make_pill(
            hdr_right,
            badge,
            bg=pill_bg,
            fg=pill_fg,
            icon_name=icon_name,
            mono=True,
        )
        pill.pack(side="right")
        return card, body

    def _help_item(
        self,
        parent: ctk.CTkFrame,
        heading: str,
        description: str,
        *,
        tag: Optional[str] = None,
        tag_mono: bool = True,
        tag_tone: str = "neutral",
        divider_below: bool = True,
    ) -> None:
        tone_map = {
            "neutral": (C["surface_high"], C["on_surface_variant"], C["border"]),
            "primary": (C["secondary_container"], C["on_secondary_container"], None),
            "success": (C["success_container"], C["on_success_container"], None),
            "warning": (C["warning_container"], C["on_warning_container"], None),
        }
        bg, fg, border = tone_map.get(tag_tone, tone_map["neutral"])

        row = ctk.CTkFrame(parent, fg_color="transparent", height=0)
        row.pack(fill="x", pady=(6, 8))

        title_row = ctk.CTkFrame(row, fg_color="transparent", height=0)
        title_row.pack(fill="x")

        ctk.CTkLabel(
            title_row,
            text=heading,
            font=self.f_label_lg,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(side="left")

        if tag:
            pill, _ = self._make_pill(
                title_row,
                tag,
                bg=bg,
                fg=fg,
                border=border,
                mono=tag_mono,
            )
            pill.pack(side="right")

        desc_lbl = ctk.CTkLabel(
            row,
            text=description,
            font=self.f_body_sm,
            text_color=C["on_surface_variant"],
            anchor="w",
            justify="left",
            wraplength=760,
        )
        desc_lbl.pack(fill="x", anchor="w", pady=(4, 0))
        self._help_wrap_targets.append((desc_lbl, 80, 420))

        if divider_below:
            self._make_divider(parent, pady=(2, 2))

    def _help_callout(
        self,
        parent: ctk.CTkFrame,
        title: str,
        text: str,
        *,
        tone: str = "warning",
        pady: Tuple[int, int] = (10, 4),
    ) -> None:
        styles = {
            "warning": (
                C["warning_container"],
                C["warning"],
                C["on_warning_container"],
                C["on_warning_container"],
                C["on_warning_container"],
                "error",
            ),
            "error": (
                C["error_container"],
                C["error"],
                C["on_error_container"],
                C["on_error_container"],
                C["on_error_container"],
                "error",
            ),
        }
        bg, border, icon_col, title_col, body_col, icon_name = styles.get(tone, styles["warning"])

        box = ctk.CTkFrame(
            parent,
            fg_color=bg,
            border_width=1,
            border_color=border,
            corner_radius=10,
            height=0,
        )
        box.pack(fill="x", pady=pady)

        inner = ctk.CTkFrame(box, fg_color="transparent", height=0)
        inner.pack(fill="x", padx=14, pady=12)

        ctk.CTkLabel(
            inner,
            text="",
            image=self._icons.get(icon_name, icon_col, size=18),
        ).pack(side="left", anchor="n", padx=(0, 10), pady=(2, 0))

        col = ctk.CTkFrame(inner, fg_color="transparent", height=0)
        col.pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            col,
            text=title,
            font=self.f_label_lg,
            text_color=title_col,
            anchor="w",
        ).pack(anchor="w")

        msg_lbl = ctk.CTkLabel(
            col,
            text=text,
            font=self.f_body_sm,
            text_color=body_col,
            anchor="w",
            justify="left",
            wraplength=700,
        )
        msg_lbl.pack(fill="x", anchor="w", pady=(2, 0))
        self._help_wrap_targets.append((msg_lbl, 148, 360))

    def _help_kv_table(
        self,
        parent: ctk.CTkFrame,
        rows: Sequence[Tuple[str, str]],
        *,
        col0_width: int = 210,
        col0_mono: bool = True,
        pady: Tuple[int, int] = (4, 6),
    ) -> None:
        table = ctk.CTkFrame(
            parent,
            fg_color=C["surface_container"],
            border_width=1,
            border_color=C["border"],
            corner_radius=10,
            height=0,
        )
        table.pack(fill="x", pady=pady)

        for idx, (key_txt, val_txt) in enumerate(rows):
            row = ctk.CTkFrame(table, fg_color="transparent", height=0)
            row.pack(fill="x", padx=14, pady=9)
            row.grid_columnconfigure(0, minsize=col0_width, weight=0)
            row.grid_columnconfigure(1, weight=1)

            key_wrap = ctk.CTkFrame(row, fg_color="transparent", height=0)
            key_wrap.grid(row=0, column=0, sticky="nw", padx=(0, 14))
            pill, _ = self._make_pill(
                key_wrap,
                key_txt,
                bg=C["surface_lowest"],
                fg=C["primary"],
                border=C["border"],
                mono=col0_mono,
            )
            pill.pack(anchor="w")

            val_lbl = ctk.CTkLabel(
                row,
                text=val_txt,
                font=self.f_body_sm,
                text_color=C["on_surface_variant"],
                anchor="w",
                justify="left",
                wraplength=540,
            )
            val_lbl.grid(row=0, column=1, sticky="ew")
            self._help_wrap_targets.append((val_lbl, col0_width + 130, 260))

            if idx < len(rows) - 1:
                self._make_divider(table, padx=14)

    def build_help_frame(self) -> None:
        ws = self._make_scroll_workspace(self.help_frame)
        self._help_wrap_targets: List[Tuple[ctk.CTkLabel, int, int]] = []
        self._help_step_labels: List[ctk.CTkLabel] = []
        self._help_last_wrap_w: int = 0
        self._help_sections: Dict[str, ctk.CTkFrame] = {}

        self._make_page_header(
            ws,
            "Help & User Guide",
            f"v{AlbanCore.PROTOCOL_VERSION} / ABK3",
            "Complete operational reference covering Master Keyring management, 2FA keyfiles, streaming text & file encryption, cryptographic architecture, split-process isolation, and shortcuts.",
        )

        # --- Quick-Jump Navigation Index ---
        _, toc_right, toc_body = self._make_card(
            ws,
            "Quick-Jump Contents",
            "Select any topic below to jump straight to its detailed instructions and security reference.",
        )
        f1_pill, _ = self._make_pill(
            toc_right,
            "Press F1 anytime",
            bg=C["surface_high"],
            fg=C["on_surface_variant"],
            border=C["border"],
            mono=True,
        )
        f1_pill.pack(side="right")

        toc_grid = ctk.CTkFrame(toc_body, fg_color="transparent", height=0)
        toc_grid.pack(fill="x")
        for col_idx in range(4):
            toc_grid.grid_columnconfigure(col_idx, weight=1, uniform="help_toc")

        toc_specs = [
            ("workflow", "01 · Getting Started", "info"),
            ("keyring", "02 · Master Keyring", "vpn_key"),
            ("textfile", "03 · Encrypt & Decrypt", "enhanced_encryption"),
            ("batch", "04 · Batch Files", "folder_zip"),
            ("crypto", "05 · Crypto Protocol", "shield_lock"),
            ("security", "06 · Endpoint Security", "verified_user"),
            ("shortcuts", "07 · Shortcuts & CLI", "terminal"),
            ("troubleshooting", "08 · Best Practices", "error"),
        ]
        for idx, (sec_key, label_txt, icon_name) in enumerate(toc_specs):
            r, c = divmod(idx, 4)
            btn = ctk.CTkButton(
                toc_grid,
                text=f" {label_txt}",
                image=self._icons.get(icon_name, C["on_surface"], size=15),
                compound="left",
                anchor="w",
                height=36,
                corner_radius=8,
                fg_color=C["surface_container"],
                hover_color=C["surface_high"],
                border_width=1,
                border_color=C["border"],
                text_color=C["on_surface"],
                font=self.f_label_sm,
                command=lambda k=sec_key: self._scroll_help_to(self._help_sections.get(k)),
            )
            btn.grid(row=r, column=c, sticky="ew", padx=(0 if c == 0 else 4, 0 if c == 3 else 4), pady=(0 if r == 0 else 4, 4 if r == 0 else 0))

        # --- Section 1: Getting Started & Core Workflow ---
        sec_workflow, b1 = self._help_section_card(
            ws,
            badge="01 · WORKFLOW",
            icon_name="info",
            title="Getting Started & Core Workflow",
            subtitle="How Alban's four-stage lifecycle protects keys from creation through lock and memory scrubbing.",
        )
        self._help_sections["workflow"] = sec_workflow

        steps_grid = ctk.CTkFrame(b1, fg_color="transparent", height=0)
        steps_grid.pack(fill="x", pady=(2, 10))
        for col_idx in range(4):
            steps_grid.grid_columnconfigure(col_idx, weight=1, uniform="help_steps")

        workflow_steps = [
            ("STEP 1", "Create Keyring", "Open Master Key and generate master.key.enc with a strong password and optional 2FA keyfile."),
            ("STEP 2", "Unlock Vault", "Enter your credentials to spawn the isolated Vault Agent holding your 512-bit keys in locked RAM."),
            ("STEP 3", "Encrypt / Decrypt", "Process text, stream multi-GB single files, or run batch .enc operations with optional AAD context."),
            ("STEP 4", "Lock & Scrub", "Press Ctrl+L (or let idle/Win+L/sleep trigger) to wipe arenas and terminate the Vault Agent process."),
        ]
        for idx, (step_no, step_title, step_desc) in enumerate(workflow_steps):
            tile = ctk.CTkFrame(
                steps_grid,
                fg_color=C["surface_container"],
                border_width=1,
                border_color=C["border"],
                corner_radius=10,
                height=0,
            )
            tile.grid(row=0, column=idx, sticky="nsew", padx=(0 if idx == 0 else 5, 0 if idx == 3 else 5))

            t_inner = ctk.CTkFrame(tile, fg_color="transparent", height=0)
            t_inner.pack(fill="both", expand=True, padx=12, pady=12)

            p_frame, _ = self._make_pill(
                t_inner,
                step_no,
                bg=C["secondary_container"],
                fg=C["on_secondary_container"],
                mono=True,
            )
            p_frame.pack(anchor="w")

            ctk.CTkLabel(
                t_inner,
                text=step_title,
                font=self.f_label_lg,
                text_color=C["on_surface"],
                anchor="w",
            ).pack(anchor="w", pady=(8, 3))

            s_lbl = ctk.CTkLabel(
                t_inner,
                text=step_desc,
                font=self.f_body_sm,
                text_color=C["on_surface_variant"],
                anchor="w",
                justify="left",
                wraplength=175,
            )
            s_lbl.pack(fill="x", anchor="w")
            self._help_step_labels.append(s_lbl)

        self._help_item(
            b1,
            "On-Demand Vault Agent Lifecycle",
            "While the sidebar Master Key indicator shows LOCKED, zero cryptographic agent processes exist on your machine and no key material is loaded. All Encrypt, Decrypt, and Batch screens require an unlocked keyring and will prompt you to unlock on the Master Key screen.",
            tag="Zero Idle Footprint",
            tag_tone="success",
        )
        self._help_item(
            b1,
            "Portable Configuration File",
            "UI preferences (appearance theme, default text format, auto-lock and clipboard timeouts, and security toggles) are saved to alban_config.json inside the application directory. No passwords, keys, or plaintext are ever written to config.",
            tag="alban_config.json",
            divider_below=False,
        )

        # --- Section 2: Master Keyring Management & 2FA Keyfiles ---
        sec_keyring, b2 = self._help_section_card(
            ws,
            badge="02 · KEYRING",
            icon_name="vpn_key",
            title="Master Keyring Management & 2FA Keyfiles",
            subtitle="Provisioning binary v3 (ABK3) keyrings, password policies, optional 2FA keyfiles, re-encryption, and epoch lifecycle.",
        )
        self._help_sections["keyring"] = sec_keyring

        self._help_item(
            b2,
            "Binary v3 Keyring Format (ABK3) & 512-Bit Epoch Keys",
            "Alban stores your master keyring in master.key.enc as a 32-byte random salt followed by an authenticated binary v3 (ABK3) payload—zero JSON and zero Python string key copies. Each epoch holds a raw 512-bit (64-byte) CSPRNG key generated straight into OS-locked RAM and persisted via atomic same-directory rename.",
            tag="ABK3 · 512-bit",
            tag_tone="primary",
        )
        self._help_item(
            b2,
            "KDF Strength & Password Policy",
            "Keyrings are wrapped using Argon2id (RFC 9106: 256 MiB RAM, 3 iterations, 4 parallel lanes) with a strengthened stdlib scrypt fallback (256 MiB, N=2^18, r=8, p=1). Passwords must be at least 12 characters long and reach at least 60 bits of estimated entropy. A 250 ms debounced meter guides strength; click Generate Strong to create a random password and Copy Password to copy it via the protected clipboard.",
            tag="Argon2id · 256 MiB",
            tag_tone="primary",
        )
        self._help_item(
            b2,
            "Optional 2FA Keyfile (Two-Factor Protection)",
            "Click Generate 2FA Keyfile to create a 64-byte (512-bit) high-entropy keyfile, or Select 2FA Keyfile to link any existing file. Both your password and the SHA-256 hash of the keyfile are mixed into the KDF wrapping key. Always attach the same keyfile when unlocking a keyfile-protected keyring.",
            tag="Optional 2FA",
            tag_tone="success",
        )
        self._help_item(
            b2,
            "Unlocking & Browsing Keyrings",
            "Use Browse to select any .key.enc keyring file on disk. Password entries are scrubbed immediately on submit. Enable Remember Last Key Path in Settings if you keep your keyring outside the app directory; disabling it resets the path to master.key.enc on every launch.",
            tag="Instant Scrub",
        )
        self._help_item(
            b2,
            "Re-encrypt Current Keyring (Password / Keyfile Update)",
            "Available while unlocked. Changes your wrapping password and/or attaches, swaps, or removes a 2FA keyfile without changing any internal encryption epochs—so all previously encrypted files remain decryptable. You will be prompted to confirm your current password first.",
            tag="Non-Destructive",
        )
        self._help_item(
            b2,
            "Key Rotation vs. Epoch Retirement (Forward Secrecy)",
            "Rotate Active Key appends a brand-new 512-bit epoch (#N+1) and sets it active for all future encryptions while preserving older epochs for seamless decryption. Retire Selected Epoch permanently deletes an older inactive epoch from the keyring so past ciphertexts under that epoch can never be decrypted again (the active epoch cannot be retired).",
            tag="Key Lifecycle",
            tag_tone="warning",
            divider_below=False,
        )
        self._help_callout(
            b2,
            "Irreversible Action — Epoch Retirement & 2FA Keyfile Loss",
            "Retiring an epoch permanently removes its 512-bit key from master.key.enc. Always verify no remaining files depend on an old epoch—or archive an offline backup of master.key.enc first. Likewise, losing either your master password or an attached 2FA keyfile makes recovery mathematically impossible.",
            tone="error",
        )

        # --- Section 3: Encrypt & Decrypt (Text & Single File) ---
        sec_textfile, b3 = self._help_section_card(
            ws,
            badge="03 · TEXT & FILE",
            icon_name="enhanced_encryption",
            title="Encrypt & Decrypt (Text & Single File)",
            subtitle="In-memory text encoding, O(1) RAM direct single-file streaming, Context/AAD binding, and pre-flight verification.",
        )
        self._help_sections["textfile"] = sec_textfile

        self._help_item(
            b3,
            "Text Mode & Output Encodings",
            "Type or paste directly into the input box to encrypt or decrypt in memory. Choose Base64url (compact URL-safe ASCII) or Alban Armor (canonical Base-512 v2 over 512 non-emoji Unicode symbols with '𐕯' prefix, 11.1% fewer characters per 9-byte block) in Settings. Displayed previews truncate at 5,000 characters, while Copy to Clipboard and Save Output export the complete un-truncated payload.",
            tag="Base64url / Armor",
            tag_tone="primary",
        )
        self._help_item(
            b3,
            "Single-File Direct Streaming (Zero %TEMP% Spools)",
            "Click Load File (Ctrl+O) or Drag & Drop a file onto the input pane to enter Direct File Streaming Mode. Choose Raw Binary (default, compact random-noise .enc), Base64url, or Alban Armor for the current session; files stream in 64 KiB chunks directly between disk and the Vault Agent in O(1) RAM without %TEMP% spools.",
            tag="O(1) RAM · 64 KiB",
            tag_tone="success",
        )
        self._help_item(
            b3,
            "Context / Associated Data (AAD) Binding",
            "Optionally supply a short unencrypted context string (e.g., 'Tax-2026' or 'Client-A'). AAD is cryptographically authenticated inside the header MAC and every chunk MAC via HMAC-SHA256. Decryption strictly requires the identical AAD string (leaving AAD blank requires blank AAD on decrypt).",
            tag="Authenticated AAD",
        )
        self._help_item(
            b3,
            "O(1) Pre-Flight Header Verification (Decrypt)",
            "Before opening the Save File dialog during single-file decryption, Alban validates the 112-byte wire header, CMT-4 key commitment, and AAD in constant time. Wrong keys, mismatched AADs, or corrupted files fail immediately without leaving empty output files on disk.",
            tag="Fast Fail",
            tag_tone="success",
        )
        self._help_item(
            b3,
            "Progress Monitoring, Mid-Stream Cancel & Atomic Commits",
            "Operations on files >= 32 KiB display a live progress bar with a Cancel button that sends MSG_CANCEL mid-stream to the Vault Agent. Output writes to a same-directory .tmp file and atomically renames to the final destination only after full authentication; cancelling or failing unlinks .tmp immediately.",
            tag="Atomic .tmp",
            divider_below=False,
        )
        self._help_callout(
            b3,
            "Source / Destination Collision Protection",
            "Alban prevents overwriting the currently open source file directly during single-file Encrypt or Decrypt. Always choose a distinct output filename or directory.",
            tone="warning",
        )

        # --- Section 4: Direct & Batch File Operations ---
        sec_batch, b4 = self._help_section_card(
            ws,
            badge="04 · BATCH",
            icon_name="folder_zip",
            title="Direct & Batch File Operations",
            subtitle="Multi-file O(1) RAM streaming with Raw Binary default, session-only Base64url/Armor options, shared AAD, collision policies, and verification logs.",
        )
        self._help_sections["batch"] = sec_batch

        self._help_item(
            b4,
            "Multi-File Streaming & Session Output Formats",
            "Select any number of files via Encrypt Files or Decrypt Files. Batch encryption defaults to Raw Binary Protocol v2.0 ciphertexts (zero magic headers or filename metadata), with session-only Base64url and Alban Armor options; decryption auto-detects the format of each input file.",
            tag="Raw Binary Default",
            tag_tone="primary",
        )
        self._help_item(
            b4,
            "Shared Batch Context (AAD) & Live Verification Log",
            "Any string entered in Batch Context / AAD applies uniformly to every file in the selected batch. Each file logs its live OK / SKIP / ERR status, matched Epoch ID (on decrypt), and elapsed time into a bounded 500-line log panel. Click Cancel mid-batch to stop cleanly after removing any partial .tmp file.",
            tag="500-Line Bounded",
        )

        ctk.CTkLabel(
            b4,
            text="Filename Collision Policies",
            font=self.f_label_lg,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(anchor="w", pady=(8, 4))

        self._help_kv_table(
            b4,
            [
                ("Auto-rename", "Default. Appends an incrementing suffix such as ' (1)', ' (2)' so existing destination files are never overwritten."),
                ("Skip existing", "Leaves any already-existing output path untouched and marks that entry as SKIPPED in the batch log."),
                ("Overwrite", "Replaces the destination path atomically only after cryptographic encryption or authentication succeeds completely."),
            ],
            col0_width=155,
            col0_mono=False,
        )

        # --- Section 5: Cryptographic Architecture (Protocol v2.0) ---
        sec_crypto, b5 = self._help_section_card(
            ws,
            badge="05 · CRYPTO",
            icon_name="shield_lock",
            title="Cryptographic Architecture (Protocol v2.0)",
            subtitle="Pure-Python-stdlib streaming AEAD design, key commitment, length hiding, and zero-copy in-place XOR processing.",
        )
        self._help_sections["crypto"] = sec_crypto

        self._help_kv_table(
            b5,
            [
                ("Cipher Construction", "1-Pass Chunk-Chained SIV AEAD with a 112-byte wire header (32B CSPRNG Nonce || 32B CMT-4 Commitment || 16B Encrypted Header || 32B Header MAC)."),
                ("Session Subkeys", "HKDF-SHA256 with strict domain separation (ALBAN-v2.0| and ALBAN-v2.0-MASTER) deriving independent encryption, MAC, and commitment subkeys per message."),
                ("Keystream & XOR", "Per-chunk SHAKE-256 keystreams (64 KiB default chunks, configurable 1 KiB–16 MiB) applied via in-place 64-bit word XOR inside a locked SecureScratchBuffer (zero big-int churn)."),
                ("Integrity & CMT-4", "HMAC-SHA256 authenticates the header, AAD, and every chained chunk in sequence. CMT-4 key commitment prevents multi-key / invisible-salamander ciphertext ambiguity."),
                ("Length Hiding", "Canonical PADMÉ deterministic zero-padding (minimum 64 bytes) hides exact plaintext lengths while verifying trailing padding bytes in constant time on decryption."),
                ("Text Encodings", "Strict padded Base64url (RFC 4648) or Base-512 Alban Unicode Armor v2 ('𐕯' prefix + 512 non-emoji Unicode symbols, 9 bits/symbol, optional trailing '=', ignoring ASCII whitespace and U+FE0F on decode)."),
                ("Keyring Wrapping", "Binary v3 (ABK3) keyring protected by Argon2id (256 MiB, t=3, p=4) or stdlib scrypt (256 MiB, N=2^18, r=8, p=1) plus optional SHA-256 2FA keyfile mixing."),
            ],
            col0_width=185,
            col0_mono=True,
        )

        # --- Section 6: Split-Process Isolation & Endpoint Security ---
        sec_security, b6 = self._help_section_card(
            ws,
            badge="06 · SECURITY",
            icon_name="verified_user",
            title="Split-Process Isolation & Endpoint Security",
            subtitle="Multi-layer memory hardening, process isolation, anti-capture shields, auto-lock triggers, and trace scrubbing.",
            pill_bg=C["success_container"],
            pill_fg=C["on_success_container"],
        )
        self._help_sections["security"] = sec_security

        self._help_item(
            b6,
            "Split-Process Headless Vault Agent & Ephemeral KDF",
            "The GUI process never holds your master keys. Unlocking launches a headless stdlib-only Vault Agent (--mode agent) communicating over private inherited anonymous pipes (zero TCP sockets, zero named pipes). Every 256 MiB Argon2id/scrypt derivation runs in a short-lived Ephemeral KDF Subprocess (--mode kdf) that exits immediately after returning its result. On Lock or Exit, the Vault Agent wipes its arenas and calls os._exit(0) so the OS reclaims the entire address space.",
            tag="Split-Process",
            tag_tone="success",
        )
        self._help_item(
            b6,
            "SecureKeyArena — Guard Pages, RAM Pinning & Idle Encryption",
            "Epoch keys reside in OS page-aligned memory flanked by PAGE_NOACCESS / PROT_NONE guard pages, pinned against paging/swapping (VirtualLock / mlock + MADV_DONTDUMP + MADV_WIPEONFORK), encrypted in RAM while idle via Windows CryptProtectMemory, and switched to PAGE_NOACCESS while idle (PAGE_READONLY only during active cryptographic borrows) before ctypes.memset wiping.",
            tag="SecureKeyArena",
            tag_tone="primary",
        )
        self._help_item(
            b6,
            "Process DACL, Crash-Dump & Screen-Capture Shields",
            "The Vault Agent applies a hardened Windows Process DACL blocking same-user OpenProcess(PROCESS_VM_READ/WRITE/DUP_HANDLE) reads, enables ProcessExtensionPointDisablePolicy, and suppresses crash dumps (SetErrorMode / WerSetFlags / RLIMIT_CORE=0). On Windows, Block Screen Capture enforces WDA_EXCLUDEFROMCAPTURE across main and modal windows.",
            tag="Layer 0 + Layer 3",
            tag_tone="success",
        )
        self._help_item(
            b6,
            "Automatic Lock Policies (Idle, Win+L, Sleep)",
            "Alban automatically locks and terminates the Vault Agent when: (1) user inactivity exceeds your Auto-Lock Timeout (0–86,400 s, 0 = disabled, default 300 s), (2) Windows session lock (Win+L) is detected via 1-second polling, (3) a system sleep/suspend wall-clock jump (time.time() delta > 15 s) occurs, or (4) you press Ctrl+L.",
            tag="Auto-Lock",
        )
        self._help_item(
            b6,
            "Hardened Clipboard Guard & Clear Local Traces",
            "Copied secrets use an arena-backed HMAC guard, attach Windows clipboard history, monitor, and cloud-sync exclusion formats atomically, and auto-clear after Clipboard Clear Timeout (0–3,600 s, 0 = disabled, default 30 s) only if the clipboard still holds Alban's secret. Clear Local Traces wipes alban_debug.log, last_key_path, owned clipboard, and all log viewports.",
            tag="Clipboard Guard",
        )
        self._help_item(
            b6,
            "Bounded Core Logs & Session-Only Disk Debugging",
            "The Settings & Logs screen displays up to 500 volatile in-memory log entries. Enabling Debug Disk Logging writes alban_debug.log for the current session only and automatically resets to OFF on the next application startup.",
            tag="Session-Only",
            divider_below=False,
        )
        self._help_callout(
            b6,
            "Honest Threat Boundaries",
            "Alban mitigates accidental plaintext spills, swap leakage, clipboard history exposure, screen capture, and non-elevated same-user memory inspection. Elevated administrators (SeDebugPrivilege), kernel-level malware, physical cold-boot attacks, and OS hibernation files (hiberfil.sys) remain outside user-mode boundaries—always pair Alban with full-disk encryption (BitLocker or LUKS).",
            tone="warning",
        )

        # --- Section 7: Keyboard Shortcuts, Launch Flags & Companion CLI ---
        sec_shortcuts, b7 = self._help_section_card(
            ws,
            badge="07 · SHORTCUTS & CLI",
            icon_name="terminal",
            title="Keyboard Shortcuts, Launch Flags & Companion CLI",
            subtitle="Fast desktop keybindings, command-line startup overrides, and the interactive terminal companion.",
        )
        self._help_sections["shortcuts"] = sec_shortcuts

        ctk.CTkLabel(
            b7,
            text="Desktop Keyboard Shortcuts",
            font=self.f_label_lg,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(anchor="w", pady=(2, 4))

        self._help_kv_table(
            b7,
            [
                ("Ctrl + L", "Immediately lock the Master Key, scrub decrypted UI buffers, clear owned clipboard, and terminate the Vault Agent."),
                ("Ctrl + O", "Open the Load File dialog when Encrypt or Decrypt is the active screen."),
                ("Ctrl + S", "Open the Save Output dialog for the current encrypted or decrypted output."),
                ("Ctrl + C / Ctrl + X", "Routes selected text in sensitive panes through Clipboard Guard (and blocks copy/cut while password entries are masked)."),
                ("Enter", "Submits the Unlock Master Key form or active masked password confirmation dialog."),
                ("Esc", "Cancels the active masked password dialog and wipes any typed characters."),
                ("F1", "Opens this Help & User Guide screen from anywhere in the application."),
            ],
            col0_width=155,
            col0_mono=True,
        )

        ctk.CTkLabel(
            b7,
            text="Launch Flags & Interactive CLI",
            font=self.f_label_lg,
            text_color=C["on_surface"],
            anchor="w",
        ).pack(anchor="w", pady=(12, 4))

        self._help_kv_table(
            b7,
            [
                ("alban_app.py --debug", "Starts the desktop GUI with session-only verbose logging written to alban_debug.log (resets OFF on next start)."),
                ("alban_app.py --allow-capture", "Session-only override disabling Windows WDA_EXCLUDEFROMCAPTURE (useful for screen sharing or accessibility tools)."),
                ("python alban_cli.py", "Interactive terminal client sharing VaultAgentClient, ABK3 keyrings, wipeable bytearray password input (no getpass prefix strings), direct file encryption streaming, and a 1 MiB console decrypt cap."),
            ],
            col0_width=245,
            col0_mono=True,
        )

        # --- Section 8: Troubleshooting & Operational Best Practices ---
        sec_trouble, b8 = self._help_section_card(
            ws,
            badge="08 · BEST PRACTICES",
            icon_name="error",
            title="Troubleshooting & Operational Best Practices",
            subtitle="Diagnosing common authentication errors and safeguarding long-term keyring recovery.",
            pill_bg=C["warning_container"],
            pill_fg=C["on_warning_container"],
        )
        self._help_sections["troubleshooting"] = sec_trouble

        self._help_item(
            b8,
            "Decryption or Pre-Flight Authentication Failed",
            "Check four items in order: (1) confirm you unlocked the exact master.key.enc used to encrypt the payload, (2) verify the Context / AAD field matches character-for-character (including empty vs. non-empty and trailing spaces), (3) ensure the encrypting epoch was not retired, and (4) confirm pasted Base64url or Alban Armor text was not truncated.",
            tag="Auth Error",
            tag_tone="warning",
        )
        self._help_item(
            b8,
            "Keyring Unlock Rejected",
            "Double-check Caps Lock / keyboard layout and confirm whether the keyring was created with a 2FA Keyfile—if so, you must attach the exact same keyfile before clicking Unlock. Failed unlock attempts immediately terminate the temporary Vault Agent process.",
            tag="Unlock Error",
            tag_tone="warning",
        )
        self._help_item(
            b8,
            "Backup & Physical Keyfile Separation",
            "Maintain an offline encrypted backup of master.key.enc (especially before retiring an old epoch). Whenever you use a 2FA Keyfile, store the keyfile on a separate physical medium (such as a dedicated USB drive) rather than in the same folder as master.key.enc.",
            tag="Recommended",
            tag_tone="success",
        )
        self._help_item(
            b8,
            "Endpoint Posture Badges in Settings & Sidebar",
            "Check Settings & Logs -> Live Endpoint Security Posture to inspect every active Layer 0/2.5/3 control (Vault Agent DACL, RAM pinning, CryptProtectMemory, Guard Pages, Capture Blocking, and Session Lock). Any degraded or overridden control (such as --allow-capture) is surfaced immediately in the sidebar status badge.",
            tag="Auditability",
            divider_below=False,
        )

        # --- Bottom Quick Action Bar ---
        footer = ctk.CTkFrame(
            ws,
            fg_color=C["surface_low"],
            border_width=1,
            border_color=C["border"],
            corner_radius=12,
            height=0,
        )
        footer.pack(fill="x", pady=(0, 8))

        f_inner = ctk.CTkFrame(footer, fg_color="transparent", height=0)
        f_inner.pack(fill="x", padx=20, pady=12)

        ctk.CTkLabel(
            f_inner,
            text=f"ALBAN Protocol v{AlbanCore.PROTOCOL_VERSION}  ·  Binary Keyring ABK3  ·  Split-Process Vault Agent",
            font=self.f_mono_xs,
            text_color=C["on_surface_variant"],
            anchor="w",
        ).pack(side="left")

        f_btns = ctk.CTkFrame(f_inner, fg_color="transparent", height=0)
        f_btns.pack(side="right")

        ctk.CTkButton(
            f_btns,
            text="Master Key",
            command=self.show_key_frame,
            height=32,
            width=104,
            corner_radius=8,
            fg_color=C["surface_container"],
            hover_color=C["surface_high"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            f_btns,
            text="Settings & Logs",
            command=self.show_settings_frame,
            height=32,
            width=120,
            corner_radius=8,
            fg_color=C["surface_container"],
            hover_color=C["surface_high"],
            border_width=1,
            border_color=C["border"],
            text_color=C["on_surface"],
            font=self.f_label_sm,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            f_btns,
            text="Back to Top",
            command=lambda: self._scroll_help_to(None),
            height=32,
            width=104,
            corner_radius=8,
            fg_color=C["primary_container"],
            hover_color=C["primary_container_hover"],
            text_color=C["on_primary_container"],
            font=self.f_label_sm,
        ).pack(side="left")

        ws.bind("<Configure>", self._on_help_ws_configure)


def main(argv: Optional[Sequence[str]] = None) -> None:
    gui_args = _parse_gui_args(argv)
    startup_report = HardeningReport()
    startup_report.record_many(harden_process(restrict_dacl=False))
    if gui_args.debug:
        try:
            configure_file_logging(DEFAULT_LOG_PATH)
        except OSError:
            pass
    app = AlbanApp(
        hardening_report=startup_report,
        allow_capture_override=bool(gui_args.allow_capture),
    )
    app.mainloop()


if __name__ == "__main__":
    main()
