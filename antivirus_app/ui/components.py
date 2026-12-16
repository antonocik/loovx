"""Reusable CustomTkinter pieces: stat cards, tables, progress panel, toasts."""

from __future__ import annotations

import sys
import tkinter as tk
from collections.abc import Callable, Iterable, Sequence
from tkinter import ttk

import customtkinter as ctk

PALETTE = {
    "bg": "#0d1014",
    "sidebar": "#12161c",
    "panel": "#161b23",
    "card": "#1b212b",
    "card_hover": "#222a36",
    "border": "#232b36",
    "text": "#e7ebf2",
    "muted": "#8b93a1",
    "accent": "#3b82f6",
    "accent_hover": "#2f6fd0",
    "ok": "#22c55e",
    "warn": "#f59e0b",
    "danger": "#ef4444",
    "danger_soft": "#3a1d22",
}

FONT_FAMILY = "Segoe UI" if sys.platform == "win32" else "DejaVu Sans"


def heading_font(size: int = 16, weight: str = "bold") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def body_font(size: int = 13, weight: str = "normal") -> ctk.CTkFont:
    return ctk.CTkFont(family=FONT_FAMILY, size=size, weight=weight)


def style_treeview(widget: tk.Misc) -> None:
    """Make ttk.Treeview blend into the dark shell."""
    style = ttk.Style(widget)
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass
    style.configure(
        "Vigil.Treeview",
        background=PALETTE["panel"],
        fieldbackground=PALETTE["panel"],
        foreground=PALETTE["text"],
        bordercolor=PALETTE["border"],
        borderwidth=0,
        rowheight=26,
        font=(FONT_FAMILY, 10),
    )
    style.configure(
        "Vigil.Treeview.Heading",
        background=PALETTE["card"],
        foreground=PALETTE["muted"],
        relief="flat",
        font=(FONT_FAMILY, 10, "bold"),
    )
    style.map(
        "Vigil.Treeview",
        background=[("selected", PALETTE["accent"])],
        foreground=[("selected", "#ffffff")],
    )
    style.map("Vigil.Treeview.Heading", background=[("active", PALETTE["card_hover"])])


class StatCard(ctk.CTkFrame):
    """A number with a label, the way every security console shows counters."""

    def __init__(self, master: tk.Misc, title: str, value: str = "0", subtitle: str = "", accent: str | None = None) -> None:
        super().__init__(master, fg_color=PALETTE["card"], corner_radius=14, border_width=1, border_color=PALETTE["border"])
        self.grid_columnconfigure(0, weight=1)
        self._accent = accent or PALETTE["accent"]

        self.title_label = ctk.CTkLabel(self, text=title.upper(), font=body_font(11, "bold"), text_color=PALETTE["muted"])
        self.title_label.grid(row=0, column=0, sticky="w", padx=18, pady=(16, 2))

        self.value_label = ctk.CTkLabel(self, text=value, font=heading_font(30), text_color=PALETTE["text"])
        self.value_label.grid(row=1, column=0, sticky="w", padx=18, pady=(0, 2))

        self.subtitle_label = ctk.CTkLabel(self, text=subtitle, font=body_font(11), text_color=PALETTE["muted"])
        self.subtitle_label.grid(row=2, column=0, sticky="w", padx=18, pady=(0, 14))

        self._bar = ctk.CTkFrame(self, height=3, fg_color=self._accent, corner_radius=2)
        self._bar.grid(row=3, column=0, sticky="ew", padx=18, pady=(0, 14))

    def set_value(self, value: str | int, subtitle: str | None = None) -> None:
        self.value_label.configure(text=str(value))
        if subtitle is not None:
            self.subtitle_label.configure(text=subtitle)

    def set_accent(self, color: str) -> None:
        self._bar.configure(fg_color=color)


class SidebarButton(ctk.CTkButton):
    """Navigation entry that knows whether it is the active page."""

    def __init__(self, master: tk.Misc, text: str, command: Callable[[], None]) -> None:
        super().__init__(
            master,
            text=text,
            anchor="w",
            height=40,
            corner_radius=10,
            fg_color="transparent",
            hover_color=PALETTE["card_hover"],
            text_color=PALETTE["muted"],
            font=body_font(13),
            command=command,
        )

    def set_active(self, active: bool) -> None:
        if active:
            self.configure(fg_color=PALETTE["card"], text_color=PALETTE["text"])
        else:
            self.configure(fg_color="transparent", text_color=PALETTE["muted"])


class SectionHeader(ctk.CTkFrame):
    def __init__(self, master: tk.Misc, title: str, subtitle: str = "") -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(self, text=title, font=heading_font(22), text_color=PALETTE["text"]).grid(
            row=0, column=0, sticky="w"
        )
        if subtitle:
            ctk.CTkLabel(self, text=subtitle, font=body_font(12), text_color=PALETTE["muted"]).grid(
                row=1, column=0, sticky="w", pady=(2, 0)
            )


class ScanProgress(ctk.CTkFrame):
    """Progress bar, percentage, current path and counters."""

    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master, fg_color=PALETTE["card"], corner_radius=14, border_width=1, border_color=PALETTE["border"])
        self.grid_columnconfigure(0, weight=1)

        self.state_label = ctk.CTkLabel(self, text="Idle", font=body_font(13, "bold"), text_color=PALETTE["text"])
        self.state_label.grid(row=0, column=0, sticky="w", padx=18, pady=(16, 4))

        self.percent_label = ctk.CTkLabel(self, text="0%", font=heading_font(20), text_color=PALETTE["accent"])
        self.percent_label.grid(row=0, column=1, sticky="e", padx=18, pady=(16, 4))

        self.bar = ctk.CTkProgressBar(self, height=10, corner_radius=6, progress_color=PALETTE["accent"])
        self.bar.set(0)
        self.bar.grid(row=1, column=0, columnspan=2, sticky="ew", padx=18, pady=(0, 10))

        self.path_label = ctk.CTkLabel(
            self, text="Ready when you are.", font=body_font(11), text_color=PALETTE["muted"], anchor="w"
        )
        self.path_label.grid(row=2, column=0, columnspan=2, sticky="ew", padx=18)

        self.counter_label = ctk.CTkLabel(self, text="0 scanned · 0 threats", font=body_font(11), text_color=PALETTE["muted"])
        self.counter_label.grid(row=3, column=0, columnspan=2, sticky="w", padx=18, pady=(2, 16))

    def update_progress(self, scanned: int, total: int, current: str, threats: int = 0) -> None:
        fraction = (scanned / total) if total else 0.0
        self.bar.set(max(0.0, min(1.0, fraction)))
        self.percent_label.configure(text=f"{fraction * 100:.0f}%")
        if current:
            self.path_label.configure(text=_shorten(current, 96))
        self.counter_label.configure(text=f"{scanned} scanned · {threats} threats")

    def set_state(self, text: str, colour: str | None = None) -> None:
        self.state_label.configure(text=text, text_color=colour or PALETTE["text"])

    def reset(self) -> None:
        self.bar.set(0)
        self.percent_label.configure(text="0%")
        self.state_label.configure(text="Idle", text_color=PALETTE["text"])
        self.path_label.configure(text="Ready when you are.")
        self.counter_label.configure(text="0 scanned · 0 threats")


class DataTable(ctk.CTkFrame):
    """A themed Treeview with a scrollbar and row id bookkeeping."""

    def __init__(
        self,
        master: tk.Misc,
        columns: Sequence[tuple[str, str, int]],
        height: int = 12,
        on_select: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(master, fg_color=PALETTE["panel"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        style_treeview(self)

        keys = [key for key, _heading, _width in columns]
        self.tree = ttk.Treeview(
            self,
            columns=keys,
            show="headings",
            style="Vigil.Treeview",
            height=height,
            selectmode="browse",
        )
        for key, heading, width in columns:
            self.tree.heading(key, text=heading, anchor="w")
            self.tree.column(key, width=width, anchor="w", stretch=(key == keys[-1]))
        self.tree.grid(row=0, column=0, sticky="nsew", padx=(10, 0), pady=10)

        scrollbar = ctk.CTkScrollbar(self, command=self.tree.yview, fg_color="transparent")
        scrollbar.grid(row=0, column=1, sticky="ns", padx=(0, 6), pady=10)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self._ids: dict[str, str] = {}
        self._on_select = on_select
        if on_select is not None:
            self.tree.bind("<<TreeviewSelect>>", self._selected)

    def _selected(self, _event: object) -> None:
        if self._on_select is None:
            return
        selection = self.tree.selection()
        if not selection:
            return
        self._on_select(self._ids.get(selection[0], ""))

    def set_rows(self, rows: Iterable[tuple[str, Sequence[str]]]) -> None:
        """``rows`` yields ``(row_id, values)``."""
        self.clear()
        for row_id, values in rows:
            item = self.tree.insert("", "end", values=tuple(values))
            self._ids[item] = row_id

    def clear(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._ids.clear()

    def selected_id(self) -> str | None:
        selection = self.tree.selection()
        if not selection:
            return None
        return self._ids.get(selection[0])


def show_toast(master: tk.Misc, message: str, kind: str = "info", duration: int = 5000) -> None:
    """Transient banner in the top-right corner."""
    colours = {
        "info": PALETTE["accent"],
        "success": PALETTE["ok"],
        "warning": PALETTE["warn"],
        "danger": PALETTE["danger"],
    }
    frame = ctk.CTkFrame(
        master,
        fg_color=PALETTE["card"],
        corner_radius=12,
        border_width=2,
        border_color=colours.get(kind, PALETTE["accent"]),
    )
    ctk.CTkLabel(
        frame,
        text=_shorten(message, 78),
        font=body_font(12),
        text_color=PALETTE["text"],
        wraplength=380,
        justify="left",
    ).pack(padx=16, pady=12)
    frame.place(relx=0.985, rely=0.975, anchor="se")
    frame.lift()
    master.after(duration, frame.destroy)


def _shorten(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def severity_colour(severity: str) -> str:
    return {"malicious": PALETTE["danger"], "suspicious": PALETTE["warn"]}.get(severity, PALETTE["ok"])


def badge(master: tk.Misc, text: str, severity: str = "clean") -> ctk.CTkLabel:
    return ctk.CTkLabel(
        master,
        text=text.upper(),
        font=body_font(10, "bold"),
        text_color="#ffffff",
        fg_color=severity_colour(severity),
        corner_radius=6,
        padx=8,
        pady=2,
    )
