"""Main window: sidebar navigation, dashboard, scan control and data views."""

from __future__ import annotations

import os
import queue
import subprocess
import threading
import urllib.request
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from tkinter import filedialog, messagebox

import customtkinter as ctk

import config
from core.detector import Detection, Detector, capabilities
from core.process_monitor import ProcessAlert, ProcessMonitor
from core.quarantine import QuarantineError, QuarantineManager
from core.realtime import RealtimeProtection
from core.scanner import ScanEngine, ScanResult
from database.db_manager import DatabaseManager, parse_signature_text
from ui.components import (
    PALETTE,
    DataTable,
    ScanProgress,
    SectionHeader,
    SidebarButton,
    StatCard,
    body_font,
    heading_font,
    show_toast,
)

PAGES = [
    ("dashboard", "Dashboard"),
    ("scan", "Scan"),
    ("quarantine", "Quarantine"),
    ("whitelist", "Exclusions"),
    ("history", "History"),
    ("processes", "Processes"),
    ("settings", "Settings"),
]


class VigilApp(ctk.CTk):
    """The whole console. Every long job runs off the Tk thread."""

    def __init__(self) -> None:
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")
        self.title(f"{config.APP_NAME} {config.APP_VERSION} · {config.APP_TAGLINE}")
        self.geometry("1220x780")
        self.minsize(1040, 680)
        self.configure(fg_color=PALETTE["bg"])

        config.ensure_directories()
        self.database = DatabaseManager(config.DB_PATH)
        self._seed_signatures()
        self.detector = Detector(self.database)
        self.quarantine = QuarantineManager(self.database)
        self.realtime = RealtimeProtection(
            self.database,
            self.detector,
            self.quarantine,
            config.user_data_dirs(),
            on_threat=self._on_realtime_threat,
            on_event=self._on_realtime_event,
        )
        self.process_monitor = ProcessMonitor(on_alert=self._on_process_alert)

        self.events: queue.Queue[tuple] = queue.Queue()
        self.engine: ScanEngine | None = None
        self.scan_thread: threading.Thread | None = None
        self.scan_detections: list[tuple[Detection, str]] = []
        self.process_alerts: list[ProcessAlert] = []
        self.current_page = "dashboard"
        self._nav_buttons: dict[str, SidebarButton] = {}

        self._build_layout()
        self._build_pages()
        self._select_page("dashboard")
        self._refresh_all()
        self.after(120, self._drain_events)
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ------------------------------------------------------------------ startup

    def _seed_signatures(self) -> None:
        if self.database.signature_count() > 0:
            return
        if not config.SIGNATURE_SOURCE.exists():
            return
        try:
            count = self._import_signatures(config.SIGNATURE_SOURCE.read_text(encoding="utf-8"), "starter")
        except Exception:
            return
        if count:
            self.database.set_setting("seed_imported", datetime.now(UTC).isoformat(timespec="seconds"))

    # -------------------------------------------------------------------- layout

    def _build_layout(self) -> None:
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        sidebar = ctk.CTkFrame(self, width=230, fg_color=PALETTE["sidebar"], corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(len(PAGES) + 2, weight=1)

        brand = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand.grid(row=0, column=0, sticky="ew", padx=18, pady=(22, 18))
        ctk.CTkLabel(brand, text=config.APP_NAME.upper(), font=heading_font(20), text_color=PALETTE["text"]).pack(anchor="w")
        ctk.CTkLabel(brand, text=config.APP_TAGLINE, font=body_font(11), text_color=PALETTE["muted"]).pack(anchor="w")

        for index, (key, label) in enumerate(PAGES, start=1):
            button = SidebarButton(sidebar, text=f"  {label}", command=lambda page=key: self._select_page(page))
            button.grid(row=index, column=0, sticky="ew", padx=12, pady=2)
            self._nav_buttons[key] = button

        footer = ctk.CTkFrame(sidebar, fg_color="transparent")
        footer.grid(row=len(PAGES) + 3, column=0, sticky="ew", padx=18, pady=(0, 18))
        self.sidebar_status = ctk.CTkLabel(footer, text="Protection off", font=body_font(11), text_color=PALETTE["warn"])
        self.sidebar_status.pack(anchor="w")
        ctk.CTkLabel(
            footer,
            text=f"v{config.APP_VERSION} · {config.SYSTEM}",
            font=body_font(10),
            text_color=PALETTE["muted"],
        ).pack(anchor="w", pady=(4, 0))

        self.content = ctk.CTkFrame(self, fg_color=PALETTE["bg"], corner_radius=0)
        self.content.grid(row=0, column=1, sticky="nsew", padx=18, pady=18)
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        self.status_bar = ctk.CTkLabel(
            self, text="", font=body_font(11), text_color=PALETTE["muted"], anchor="w"
        )
        self.status_bar.grid(row=1, column=1, sticky="w", padx=20, pady=(0, 8))
        self.grid_rowconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=0)

    def _build_pages(self) -> None:
        self.pages: dict[str, ctk.CTkFrame] = {}
        builders = {
            "dashboard": self._build_dashboard,
            "scan": self._build_scan,
            "quarantine": self._build_quarantine,
            "whitelist": self._build_whitelist,
            "history": self._build_history,
            "processes": self._build_processes,
            "settings": self._build_settings,
        }
        for key, builder in builders.items():
            frame = ctk.CTkFrame(self.content, fg_color="transparent")
            frame.grid(row=0, column=0, sticky="nsew")
            frame.grid_columnconfigure(0, weight=1)
            builder(frame)
            self.pages[key] = frame

    def _select_page(self, key: str) -> None:
        self.current_page = key
        for name, button in self._nav_buttons.items():
            button.set_active(name == key)
        self.pages[key].tkraise()
        self._refresh_page(key)

    # ----------------------------------------------------------------- dashboard

    def _build_dashboard(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(3, weight=1)
        SectionHeader(
            parent, "Dashboard", f"Local scanning on {config.SYSTEM} · everything stays on this machine"
        ).grid(row=0, column=0, sticky="ew", pady=(0, 14))

        self.banner = ctk.CTkFrame(
            parent, fg_color=PALETTE["card"], corner_radius=14, border_width=1, border_color=PALETTE["border"]
        )
        self.banner.grid(row=1, column=0, sticky="ew", pady=(0, 14))
        self.banner.grid_columnconfigure(0, weight=1)
        self.banner_title = ctk.CTkLabel(self.banner, text="Checking status…", font=heading_font(24), text_color=PALETTE["text"])
        self.banner_title.grid(row=0, column=0, sticky="w", padx=20, pady=(18, 2))
        self.banner_subtitle = ctk.CTkLabel(
            self.banner, text="", font=body_font(12), text_color=PALETTE["muted"]
        )
        self.banner_subtitle.grid(row=1, column=0, sticky="w", padx=20, pady=(0, 18))
        actions = ctk.CTkFrame(self.banner, fg_color="transparent")
        actions.grid(row=0, column=1, rowspan=2, sticky="e", padx=20)
        ctk.CTkButton(
            actions, text="Quick scan", command=lambda: self._start_scan("quick", config.quick_scan_targets()),
            fg_color=PALETTE["accent"], hover_color=PALETTE["accent_hover"], height=38, corner_radius=10,
        ).pack(side="left", padx=(0, 8))
        ctk.CTkButton(
            actions, text="Full scan", command=lambda: self._start_scan("full", config.full_scan_roots()),
            fg_color=PALETTE["card_hover"], hover_color=PALETTE["border"], height=38, corner_radius=10,
        ).pack(side="left")

        cards = ctk.CTkFrame(parent, fg_color="transparent")
        cards.grid(row=2, column=0, sticky="ew", pady=(0, 14))
        for column in range(4):
            cards.grid_columnconfigure(column, weight=1, uniform="cards")
        self.card_files = StatCard(cards, "Files scanned", "0", "since install")
        self.card_threats = StatCard(cards, "Threats detected", "0", "all time", PALETTE["danger"])
        self.card_quarantine = StatCard(cards, "In quarantine", "0", "isolated files", PALETTE["warn"])
        self.card_signatures = StatCard(cards, "Signatures", "0", "never updated", PALETTE["ok"])
        for column, card in enumerate((self.card_files, self.card_threats, self.card_quarantine, self.card_signatures)):
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 10, 0))

        split = ctk.CTkFrame(parent, fg_color="transparent")
        split.grid(row=3, column=0, sticky="nsew")
        split.grid_columnconfigure(0, weight=3, uniform="split")
        split.grid_columnconfigure(1, weight=2, uniform="split")
        split.grid_rowconfigure(1, weight=1)

        ctk.CTkLabel(split, text="Recent detections", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )
        self.dashboard_detections = DataTable(
            split,
            columns=[("time", "Time", 120), ("path", "Path", 250), ("severity", "Severity", 80), ("action", "Action", 90)],
            height=10,
        )
        self.dashboard_detections.grid(row=1, column=0, sticky="nsew", padx=(0, 10))

        side = ctk.CTkFrame(split, fg_color=PALETTE["panel"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        side.grid(row=0, column=1, rowspan=2, sticky="nsew")
        side.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(side, text="Protection", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=0, column=0, sticky="w", padx=16, pady=(16, 10)
        )
        self.realtime_switch = ctk.CTkSwitch(
            side, text="Real-time file monitoring", command=self._toggle_realtime,
            progress_color=PALETTE["accent"], font=body_font(12), text_color=PALETTE["text"],
        )
        self.realtime_switch.grid(row=1, column=0, sticky="w", padx=16, pady=6)
        self.monitor_switch = ctk.CTkSwitch(
            side, text="Process monitor", command=self._toggle_process_monitor,
            progress_color=PALETTE["accent"], font=body_font(12), text_color=PALETTE["text"],
        )
        self.monitor_switch.grid(row=2, column=0, sticky="w", padx=16, pady=6)
        self.realtime_detail = ctk.CTkLabel(
            side, text="Watching 0 location(s)", font=body_font(11), text_color=PALETTE["muted"],
            justify="left", anchor="w", wraplength=250,
        )
        self.realtime_detail.grid(row=3, column=0, sticky="w", padx=16, pady=(6, 0))
        ctk.CTkLabel(
            side,
            text="Real-time monitoring checks new files once they stop growing.\n"
            "It runs in user space: it is not a kernel filter driver.",
            font=body_font(11),
            text_color=PALETTE["muted"],
            justify="left",
            anchor="w",
            wraplength=250,
        ).grid(row=4, column=0, sticky="w", padx=16, pady=(10, 16))

    # ---------------------------------------------------------------------- scan

    def _build_scan(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(3, weight=1)
        SectionHeader(parent, "Scan", "Pick a target, watch the counters, stop whenever you like").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        controls = ctk.CTkFrame(parent, fg_color="transparent")
        controls.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        definitions = [
            ("Quick scan", lambda: self._start_scan("quick", config.quick_scan_targets()), PALETTE["accent"]),
            ("Full scan", lambda: self._start_scan("full", config.full_scan_roots()), PALETTE["card_hover"]),
            ("Custom folder…", self._choose_folder_scan, PALETTE["card_hover"]),
            ("Custom file…", self._choose_file_scan, PALETTE["card_hover"]),
        ]
        for index, (label, command, colour) in enumerate(definitions):
            controls.grid_columnconfigure(index, weight=1)
            ctk.CTkButton(
                controls, text=label, command=command, height=36, corner_radius=10,
                fg_color=colour, hover_color=PALETTE["accent_hover"] if colour == PALETTE["accent"] else PALETTE["border"],
            ).grid(row=0, column=index, sticky="ew", padx=(0 if index == 0 else 8, 0))

        self.scan_progress = ScanProgress(parent)
        self.scan_progress.grid(row=2, column=0, sticky="ew", pady=(0, 12))

        results = ctk.CTkFrame(parent, fg_color="transparent")
        results.grid(row=3, column=0, sticky="nsew")
        results.grid_columnconfigure(0, weight=1)
        results.grid_rowconfigure(1, weight=1)

        header = ctk.CTkFrame(results, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(header, text="Results", font=heading_font(15), text_color=PALETTE["text"]).grid(row=0, column=0, sticky="w")
        self.pause_button = ctk.CTkButton(
            header, text="Pause", width=90, height=30, corner_radius=8, fg_color=PALETTE["card_hover"],
            hover_color=PALETTE["border"], command=self._toggle_pause, state="disabled",
        )
        self.pause_button.grid(row=0, column=1, padx=(0, 8))
        self.stop_button = ctk.CTkButton(
            header, text="Stop", width=90, height=30, corner_radius=8, fg_color=PALETTE["danger"],
            hover_color="#c23636", command=self._stop_scan, state="disabled",
        )
        self.stop_button.grid(row=0, column=2)

        self.scan_table = DataTable(
            results,
            columns=[
                ("path", "File", 280),
                ("severity", "Severity", 80),
                ("method", "Layer", 80),
                ("reason", "Reason", 300),
                ("action", "Action", 100),
            ],
            height=12,
        )
        self.scan_table.grid(row=1, column=0, sticky="nsew")
        self.scan_summary = ctk.CTkLabel(results, text="No scan yet.", font=body_font(11), text_color=PALETTE["muted"])
        self.scan_summary.grid(row=2, column=0, sticky="w", pady=(8, 0))

    # ---------------------------------------------------------------- quarantine

    def _build_quarantine(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(2, weight=1)
        SectionHeader(parent, "Quarantine", "Encrypted at rest; restore puts a file back byte for byte").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        bar.grid_columnconfigure(0, weight=1)
        self.quarantine_info = ctk.CTkLabel(bar, text="", font=body_font(12), text_color=PALETTE["muted"])
        self.quarantine_info.grid(row=0, column=0, sticky="w")
        for column, (label, command, colour) in enumerate(
            [
                ("Restore", self._restore_selected, PALETTE["card_hover"]),
                ("Delete permanently", self._delete_selected, PALETTE["danger"]),
                ("Empty vault", self._purge_quarantine, PALETTE["card_hover"]),
                ("Refresh", lambda: self._refresh_quarantine(), PALETTE["card_hover"]),
            ],
            start=1,
        ):
            ctk.CTkButton(
                bar, text=label, command=command, height=32, corner_radius=8, fg_color=colour,
                hover_color=PALETTE["border"] if colour != PALETTE["danger"] else "#c23636",
            ).grid(row=0, column=column, padx=(8, 0))

        self.quarantine_table = DataTable(
            parent,
            columns=[
                ("original", "Original path", 420),
                ("reason", "Reason", 340),
                ("size", "Size", 90),
                ("when", "Quarantined", 160),
            ],
            height=14,
        )
        self.quarantine_table.grid(row=2, column=0, sticky="nsew")

    # ----------------------------------------------------------------- whitelist

    def _build_whitelist(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(3, weight=1)
        SectionHeader(parent, "Exclusions", "Paths here are skipped by every scan and by real-time monitoring").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        entry_row = ctk.CTkFrame(parent, fg_color="transparent")
        entry_row.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        entry_row.grid_columnconfigure(0, weight=1)
        self.whitelist_entry = ctk.CTkEntry(
            entry_row, placeholder_text="Full path to a file or folder", height=34, corner_radius=8
        )
        self.whitelist_entry.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkButton(
            entry_row, text="Add path", width=100, height=34, corner_radius=8,
            fg_color=PALETTE["accent"], hover_color=PALETTE["accent_hover"], command=self._add_whitelist_entry,
        ).grid(row=0, column=1, padx=(0, 8))
        ctk.CTkButton(
            entry_row, text="Browse file…", width=110, height=34, corner_radius=8,
            fg_color=PALETTE["card_hover"], hover_color=PALETTE["border"], command=lambda: self._browse_whitelist("file"),
        ).grid(row=0, column=2, padx=(0, 8))
        ctk.CTkButton(
            entry_row, text="Browse folder…", width=120, height=34, corner_radius=8,
            fg_color=PALETTE["card_hover"], hover_color=PALETTE["border"], command=lambda: self._browse_whitelist("dir"),
        ).grid(row=0, column=3)

        actions = ctk.CTkFrame(parent, fg_color="transparent")
        actions.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        actions.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(actions, text="", font=body_font(11)).grid(row=0, column=0, sticky="w")
        ctk.CTkButton(
            actions, text="Remove selected", height=32, corner_radius=8, fg_color=PALETTE["danger"],
            hover_color="#c23636", command=self._remove_whitelist_selected,
        ).grid(row=0, column=1, padx=(8, 0))
        ctk.CTkButton(
            actions, text="Refresh", height=32, corner_radius=8, fg_color=PALETTE["card_hover"],
            hover_color=PALETTE["border"], command=lambda: self._refresh_whitelist(),
        ).grid(row=0, column=2, padx=(8, 0))

        self.whitelist_table = DataTable(
            parent,
            columns=[("path", "Path", 560), ("kind", "Kind", 90), ("added", "Added", 190)],
            height=14,
        )
        self.whitelist_table.grid(row=3, column=0, sticky="nsew")

    # ------------------------------------------------------------------- history

    def _build_history(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(2, weight=1)
        parent.grid_rowconfigure(4, weight=1)
        SectionHeader(parent, "History", "Every scan and every detection, newest first").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        scans_header = ctk.CTkFrame(parent, fg_color="transparent")
        scans_header.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        scans_header.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(scans_header, text="Scans", font=heading_font(15), text_color=PALETTE["text"]).grid(row=0, column=0, sticky="w")
        ctk.CTkButton(
            scans_header, text="Refresh", height=30, corner_radius=8, fg_color=PALETTE["card_hover"],
            hover_color=PALETTE["border"], command=lambda: self._refresh_history(),
        ).grid(row=0, column=1)

        self.scan_history_table = DataTable(
            parent,
            columns=[
                ("mode", "Mode", 90),
                ("target", "Target", 380),
                ("started", "Started", 170),
                ("files", "Files", 80),
                ("threats", "Threats", 80),
                ("status", "Status", 90),
            ],
            height=6,
        )
        self.scan_history_table.grid(row=2, column=0, sticky="nsew")

        ctk.CTkLabel(parent, text="Detections", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=3, column=0, sticky="w", pady=(14, 8)
        )
        self.detection_table = DataTable(
            parent,
            columns=[
                ("when", "Time", 170),
                ("path", "Path", 380),
                ("severity", "Severity", 90),
                ("reason", "Reason", 340),
                ("action", "Action", 120),
            ],
            height=6,
        )
        self.detection_table.grid(row=4, column=0, sticky="nsew")

    # ----------------------------------------------------------------- processes

    def _build_processes(self, parent: ctk.CTkFrame) -> None:
        parent.grid_rowconfigure(3, weight=1)
        SectionHeader(parent, "Processes", "Names, command lines and resource use that look off").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        bar.grid_columnconfigure(0, weight=1)
        self.process_info = ctk.CTkLabel(bar, text="", font=body_font(12), text_color=PALETTE["muted"])
        self.process_info.grid(row=0, column=0, sticky="w")
        ctk.CTkButton(
            bar, text="Refresh snapshot", height=32, corner_radius=8, fg_color=PALETTE["card_hover"],
            hover_color=PALETTE["border"], command=self._refresh_processes,
        ).grid(row=0, column=1)

        ctk.CTkLabel(parent, text="Alerts", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=2, column=0, sticky="w", pady=(0, 8)
        )
        self.alert_table = DataTable(
            parent,
            columns=[("pid", "PID", 70), ("name", "Process", 160), ("reason", "Reason", 460), ("severity", "Severity", 100)],
            height=5,
        )
        self.alert_table.grid(row=3, column=0, sticky="nsew")

        self.process_table = DataTable(
            parent,
            columns=[("pid", "PID", 70), ("name", "Name", 180), ("cpu", "CPU %", 80), ("memory", "Memory %", 90), ("exe", "Executable", 480)],
            height=10,
        )
        self.process_table.grid(row=4, column=0, sticky="nsew", pady=(12, 0))
        parent.grid_rowconfigure(4, weight=2)

    # ------------------------------------------------------------------ settings

    def _build_settings(self, parent: ctk.CTkFrame) -> None:
        SectionHeader(parent, "Settings", "Signature updates, detection layers and where the data lives").grid(
            row=0, column=0, sticky="ew", pady=(0, 14)
        )

        updates = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        updates.grid(row=1, column=0, sticky="ew", pady=(0, 12))
        updates.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(updates, text="Signature database", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=0, column=0, sticky="w", padx=16, pady=(14, 4)
        )
        self.signature_info = ctk.CTkLabel(updates, text="", font=body_font(12), text_color=PALETTE["muted"])
        self.signature_info.grid(row=1, column=0, sticky="w", padx=16, pady=(0, 10))
        buttons = ctk.CTkFrame(updates, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="w", padx=16, pady=(0, 16))
        for label, command, colour in [
            ("Update from file…", self._update_from_file, PALETTE["accent"]),
            ("Update from URL…", self._update_from_url, PALETTE["card_hover"]),
            ("Reload starter set", self._reload_starter, PALETTE["card_hover"]),
        ]:
            ctk.CTkButton(
                buttons, text=label, command=command, height=32, corner_radius=8, fg_color=colour,
                hover_color=PALETTE["accent_hover"] if colour == PALETTE["accent"] else PALETTE["border"],
            ).pack(side="left", padx=(0, 8))

        layers = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        layers.grid(row=2, column=0, sticky="ew", pady=(0, 12))
        ctk.CTkLabel(layers, text="Detection layers", font=heading_font(15), text_color=PALETTE["text"]).pack(
            anchor="w", padx=16, pady=(14, 6)
        )
        self.layers_label = ctk.CTkLabel(layers, text="", font=body_font(12), text_color=PALETTE["muted"], justify="left")
        self.layers_label.pack(anchor="w", padx=16, pady=(0, 14))

        paths = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=12, border_width=1, border_color=PALETTE["border"])
        paths.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        paths.grid_columnconfigure(0, weight=1)
        ctk.CTkLabel(paths, text="Storage", font=heading_font(15), text_color=PALETTE["text"]).grid(
            row=0, column=0, sticky="w", padx=16, pady=(14, 6)
        )
        self.paths_label = ctk.CTkLabel(paths, text="", font=body_font(12), text_color=PALETTE["muted"], justify="left")
        self.paths_label.grid(row=1, column=0, sticky="w", padx=16, pady=(0, 10))
        ctk.CTkButton(
            paths, text="Open data folder", height=32, corner_radius=8, fg_color=PALETTE["card_hover"],
            hover_color=PALETTE["border"], command=self._open_data_folder,
        ).grid(row=2, column=0, sticky="w", padx=16, pady=(0, 16))

        ctk.CTkLabel(
            parent,
            text=f"{config.APP_NAME} {config.APP_VERSION} · local only · no telemetry, no cloud lookups",
            font=body_font(11),
            text_color=PALETTE["muted"],
        ).grid(row=4, column=0, sticky="w", pady=(4, 0))

    # ------------------------------------------------------------------- actions

    def _choose_folder_scan(self) -> None:
        folder = filedialog.askdirectory(title="Choose a folder to scan")
        if folder:
            self._start_scan("custom", [Path(folder)])

    def _choose_file_scan(self) -> None:
        selection = filedialog.askopenfilename(title="Choose a file to scan")
        if selection:
            self._start_scan("custom", [Path(selection)])

    def _start_scan(self, mode: str, targets: Sequence[Path]) -> None:
        if self.scan_thread is not None and self.scan_thread.is_alive():
            show_toast(self, "A scan is already running.", "warning")
            return
        targets = [Path(target) for target in targets if Path(target).exists()]
        if not targets:
            show_toast(self, "Nothing to scan: those paths do not exist here.", "warning")
            return
        self.engine = ScanEngine(self.database, self.detector, self.quarantine)
        self.scan_detections = []
        self.scan_table.clear()
        self.scan_progress.reset()
        self.scan_progress.set_state(f"{mode.title()} scan running…", PALETTE["accent"])
        self.scan_summary.configure(text=f"Scanning {len(targets)} target(s)…")
        self.pause_button.configure(state="normal", text="Pause")
        self.stop_button.configure(state="normal")
        self._select_page("scan")
        self.scan_thread = threading.Thread(
            target=self._run_scan, args=(mode, targets), name="vigil-scan", daemon=True
        )
        self.scan_thread.start()

    def _run_scan(self, mode: str, targets: Sequence[Path]) -> None:
        assert self.engine is not None
        counter = {"threats": 0}

        def on_progress(scanned: int, total: int, current: str) -> None:
            self.events.put(("progress", scanned, total, current, counter["threats"]))

        def on_detection(detection: Detection, action: str) -> None:
            counter["threats"] += 1
            self.events.put(("detection", detection, action))

        def on_finished(result: ScanResult) -> None:
            self.events.put(("finished", result))

        try:
            self.engine.run(
                mode,
                targets,
                on_progress=on_progress,
                on_detection=on_detection,
                on_finished=on_finished,
            )
        except Exception as error:  # surface unexpected failures in the UI
            self.events.put(("scan_error", str(error)))

    def _toggle_pause(self) -> None:
        if self.engine is None:
            return
        self.engine.toggle_pause()
        paused = self.engine.state.value == "paused"
        self.pause_button.configure(text="Resume" if paused else "Pause")
        self.scan_progress.set_state("Paused" if paused else "Scanning…", PALETTE["warn"] if paused else PALETTE["accent"])

    def _stop_scan(self) -> None:
        if self.engine is None:
            return
        self.engine.stop()
        self.scan_progress.set_state("Stopping…", PALETTE["warn"])
        self.stop_button.configure(state="disabled")

    # ---------------------------------------------------------------- event pump

    def _drain_events(self) -> None:
        try:
            while True:
                event = self.events.get_nowait()
                self._handle_event(event)
        except queue.Empty:
            pass
        finally:
            self.after(120, self._drain_events)

    def _handle_event(self, event: tuple) -> None:
        kind = event[0]
        if kind == "progress":
            _kind, scanned, total, current, threats = event
            self.scan_progress.update_progress(scanned, total, current, threats)
        elif kind == "detection":
            _kind, detection, action = event
            self.scan_detections.append((detection, action))
            self.scan_table.set_rows(
                [
                    (
                        str(index),
                        (
                            str(item.path),
                            item.severity,
                            item.primary_method,
                            item.summary,
                            item_action,
                        ),
                    )
                    for index, (item, item_action) in enumerate(self.scan_detections)
                ]
            )
            show_toast(self, f"{detection.severity.title()}: {detection.path.name} → {action}", detection.severity if detection.severity == "suspicious" else "danger")
        elif kind == "finished":
            _kind, result = event
            self._finish_scan(result)
        elif kind == "scan_error":
            show_toast(self, f"Scan failed: {event[1]}", "danger")
            self._reset_scan_controls()
        elif kind == "realtime_threat":
            _kind, detection, action = event
            show_toast(self, f"Real-time: {detection.path.name} → {action}", "danger")
            self._refresh_all()
        elif kind == "realtime_event":
            _kind, path, action = event
            self.realtime_detail.configure(text=f"Last event: {action}\n{path.name}")
        elif kind == "process_alert":
            _kind, alert = event
            self.process_alerts.insert(0, alert)
            self.process_alerts = self.process_alerts[:50]
            self._refresh_process_alerts()
            show_toast(self, f"Process alert: {alert.name} — {alert.reason}", "warning")
        elif kind == "toast":
            _kind, message, level = event
            show_toast(self, message, level)

    def _finish_scan(self, result: ScanResult) -> None:
        self._reset_scan_controls()
        state = "stopped" if result.stopped else "finished"
        colour = PALETTE["ok"] if result.clean else PALETTE["danger"]
        self.scan_progress.set_state(f"Scan {state}", colour)
        if result.scanned:
            self.scan_progress.update_progress(result.scanned, result.scanned, "", result.threats)
        self.scan_summary.configure(
            text=(
                f"{result.scanned} file(s) in {result.duration:.1f}s · {result.threats} detection(s) · "
                f"{result.skipped} skipped · {len(result.errors)} error(s)"
            )
        )
        if result.clean:
            show_toast(self, f"Scan {state}: nothing found.", "success")
        else:
            show_toast(self, f"Scan {state}: {result.threats} threat(s) handled.", "danger")
        self._refresh_all()

    def _reset_scan_controls(self) -> None:
        self.pause_button.configure(state="disabled", text="Pause")
        self.stop_button.configure(state="disabled")

    # ----------------------------------------------------------------- protection

    def _toggle_realtime(self) -> None:
        if self.realtime.running:
            self.realtime.stop()
            show_toast(self, "Real-time monitoring stopped.", "warning")
        else:
            self.realtime.start()
            show_toast(self, "Real-time monitoring started.", "success")
        self._refresh_protection_state()

    def _toggle_process_monitor(self) -> None:
        if self.process_monitor.running:
            self.process_monitor.stop()
            show_toast(self, "Process monitor stopped.", "warning")
        else:
            self.process_monitor.start()
            show_toast(self, "Process monitor started.", "success")
        self._refresh_protection_state()

    def _on_realtime_threat(self, detection: Detection, action: str) -> None:
        self.events.put(("realtime_threat", detection, action))

    def _on_realtime_event(self, path: Path, action: str) -> None:
        self.events.put(("realtime_event", path, action))

    def _on_process_alert(self, alert: ProcessAlert) -> None:
        self.events.put(("process_alert", alert))

    # -------------------------------------------------------------------- refresh

    def _refresh_all(self) -> None:
        self._refresh_dashboard()
        self._refresh_quarantine()
        self._refresh_whitelist()
        self._refresh_history()
        self._refresh_protection_state()
        self._refresh_settings()
        self._refresh_process_alerts()

    def _refresh_page(self, key: str) -> None:
        refreshers = {
            "dashboard": self._refresh_dashboard,
            "quarantine": self._refresh_quarantine,
            "whitelist": self._refresh_whitelist,
            "history": self._refresh_history,
            "processes": self._refresh_processes,
            "settings": self._refresh_settings,
        }
        refresher = refreshers.get(key)
        if refresher:
            refresher()

    def _refresh_dashboard(self) -> None:
        stats = self.database.statistics()
        self.card_files.set_value(f"{stats['files_scanned']:,}", f"{stats['scans']} scan(s) recorded")
        self.card_threats.set_value(f"{stats['detections']:,}", "all time")
        self.card_quarantine.set_value(f"{stats['quarantined']:,}", "isolated files")
        last_update = self.database.last_signature_update()
        self.card_signatures.set_value(
            f"{self.database.signature_count():,}", self._format_stamp(last_update) if last_update else "never updated"
        )

        detections = self.database.recent_detections(25)
        self.dashboard_detections.set_rows(
            [
                (
                    str(row.id),
                    (
                        self._format_stamp(row.detected_at, short=True),
                        row.path,
                        row.severity,
                        row.action,
                    ),
                )
                for row in detections
            ]
        )

        threats = int(stats["detections"])
        protected = self.realtime.running or self.process_monitor.running
        if threats and not protected:
            title, subtitle, colour = "Threats recorded, protection off", "Turn on real-time monitoring before the next download.", PALETTE["warn"]
        elif threats:
            title, subtitle, colour = "System is protected", f"{threats} detection(s) recorded, nothing left running.", PALETTE["ok"]
        elif protected:
            title, subtitle, colour = "System is protected", "Monitoring is on and no threats were found so far.", PALETTE["ok"]
        else:
            title, subtitle, colour = "Protection is off", "Start real-time monitoring or run a scan to check this machine.", PALETTE["warn"]
        self.banner_title.configure(text=title, text_color=colour)
        self.banner_subtitle.configure(text=subtitle)
        self.banner.configure(border_color=colour)

        self.status_bar.configure(
            text=(
                f"{config.APP_NAME} {config.APP_VERSION} · {self.database.signature_count():,} signatures · "
                f"{'real-time on' if self.realtime.running else 'real-time off'} · "
                f"{'process monitor on' if self.process_monitor.running else 'process monitor off'}"
            )
        )

    def _refresh_protection_state(self) -> None:
        running = self.realtime.running
        if running:
            self.realtime_switch.select()
            status = self.realtime.status
            self.realtime_detail.configure(text=f"Watching {len(status.watched)} location(s) · {status.scanned} file(s) checked")
        else:
            self.realtime_switch.deselect()
            self.realtime_detail.configure(text="Monitoring is off.")
        if self.process_monitor.running:
            self.monitor_switch.select()
        else:
            self.monitor_switch.deselect()
        label = "Protection on" if (running or self.process_monitor.running) else "Protection off"
        colour = PALETTE["ok"] if (running or self.process_monitor.running) else PALETTE["warn"]
        self.sidebar_status.configure(text=label, text_color=colour)

    def _refresh_quarantine(self) -> None:
        entries = self.database.list_quarantine()
        self.quarantine_info.configure(
            text=f"{len(entries)} file(s) · {self._human_size(self.quarantine.disk_usage())} on disk · {self.quarantine.directory}"
        )
        self.quarantine_table.set_rows(
            [
                (
                    str(entry.id),
                    (
                        str(entry.original_path),
                        entry.reason,
                        self._human_size(entry.size),
                        self._format_stamp(entry.quarantined_at, short=True),
                    ),
                )
                for entry in entries
            ]
        )

    def _refresh_whitelist(self) -> None:
        rows = self.database.list_whitelist()
        self.whitelist_table.set_rows(
            [
                (path, (path, kind, self._format_stamp(added, short=True)))
                for path, kind, added in rows
            ]
        )

    def _refresh_history(self) -> None:
        self.scan_history_table.set_rows(
            [
                (
                    str(log.id),
                    (
                        log.mode,
                        log.target,
                        self._format_stamp(log.started_at, short=True),
                        log.files_scanned,
                        log.threats,
                        log.status,
                    ),
                )
                for log in self.database.recent_scans(50)
            ]
        )
        self.detection_table.set_rows(
            [
                (
                    str(row.id),
                    (
                        self._format_stamp(row.detected_at, short=True),
                        row.path,
                        row.severity,
                        row.reason,
                        row.action,
                    ),
                )
                for row in self.database.recent_detections(200)
            ]
        )

    def _refresh_process_alerts(self) -> None:
        self.alert_table.set_rows(
            [
                (str(alert.pid), (alert.pid, alert.name, alert.reason, alert.severity))
                for alert in self.process_alerts
            ]
        )

    def _refresh_processes(self) -> None:
        rows = ProcessMonitor().snapshot(40)
        self.process_info.configure(text=f"{len(rows)} process(es) listed, highest CPU first")
        self.process_table.set_rows(
            [
                (
                    str(row["pid"]),
                    (row["pid"], row["name"], row["cpu"], row["memory"], row["exe"]),
                )
                for row in rows
            ]
        )

    def _refresh_settings(self) -> None:
        last_update = self.database.last_signature_update()
        self.signature_info.configure(
            text=(
                f"{self.database.signature_count():,} signature(s) · last update "
                f"{self._format_stamp(last_update) if last_update else 'never'}"
            )
        )
        caps = capabilities()
        self.layers_label.configure(
            text=(
                f"sha256 signature table · {self.database.signature_count():,} entries\n"
                f"YARA rules · {self.detector.yara_status}\n"
                f"PE analysis · {'pefile available' if caps['pefile'] else 'pefile missing'}\n"
                "static heuristics · always on"
            )
        )
        self.paths_label.configure(
            text=(
                f"Database    {config.DB_PATH}\n"
                f"Quarantine  {self.quarantine.directory}\n"
                f"Key         {self.quarantine.key_path}\n"
                f"Rules       {config.YARA_RULES_PATH}"
            )
        )

    # --------------------------------------------------------------- quarantine ops

    def _restore_selected(self) -> None:
        entry_id = self.quarantine_table.selected_id()
        if not entry_id:
            show_toast(self, "Select a quarantine entry first.", "warning")
            return
        try:
            target = self.quarantine.restore(int(entry_id), overwrite=True)
        except QuarantineError as error:
            show_toast(self, str(error), "danger")
            return
        show_toast(self, f"Restored to {target}", "success")
        self._refresh_all()

    def _delete_selected(self) -> None:
        entry_id = self.quarantine_table.selected_id()
        if not entry_id:
            show_toast(self, "Select a quarantine entry first.", "warning")
            return
        if not messagebox.askyesno("Delete permanently", "This cannot be undone. Delete the file?"):
            return
        try:
            self.quarantine.delete(int(entry_id))
        except QuarantineError as error:
            show_toast(self, str(error), "danger")
            return
        show_toast(self, "Entry deleted.", "success")
        self._refresh_all()

    def _purge_quarantine(self) -> None:
        if self.database.quarantine_count() == 0:
            show_toast(self, "Quarantine is already empty.", "info")
            return
        if not messagebox.askyesno("Empty vault", "Delete every quarantined file permanently?"):
            return
        removed = self.quarantine.purge()
        show_toast(self, f"Removed {removed} entry(ies).", "success")
        self._refresh_all()

    # ---------------------------------------------------------------- whitelist ops

    def _add_whitelist_entry(self) -> None:
        value = self.whitelist_entry.get().strip()
        if not value:
            show_toast(self, "Type a path first.", "warning")
            return
        self._register_whitelist(value)

    def _browse_whitelist(self, kind: str) -> None:
        if kind == "file":
            selection = filedialog.askopenfilename(title="Exclude a file")
        else:
            selection = filedialog.askdirectory(title="Exclude a folder")
        if selection:
            self.whitelist_entry.delete(0, "end")
            self.whitelist_entry.insert(0, selection)
            self._register_whitelist(selection, kind)

    def _register_whitelist(self, value: str, kind: str | None = None) -> None:
        path = Path(value).expanduser()
        if not path.exists():
            show_toast(self, f"Path does not exist: {path}", "danger")
            return
        resolved_kind = kind or ("dir" if path.is_dir() else "file")
        if self.database.add_whitelist(path, resolved_kind):
            show_toast(self, f"Excluded {path}", "success")
        else:
            show_toast(self, "Already excluded.", "info")
        self.whitelist_entry.delete(0, "end")
        self._refresh_whitelist()

    def _remove_whitelist_selected(self) -> None:
        path = self.whitelist_table.selected_id()
        if not path:
            show_toast(self, "Select an exclusion first.", "warning")
            return
        self.database.remove_whitelist(path)
        show_toast(self, f"Removed {path}", "success")
        self._refresh_whitelist()

    # --------------------------------------------------------------- signatures

    def _update_from_file(self) -> None:
        selection = filedialog.askopenfilename(
            title="Signature file",
            filetypes=[("Signature files", "*.json *.csv"), ("All files", "*.*")],
        )
        if not selection:
            return
        try:
            text = Path(selection).read_text(encoding="utf-8")
            count = self._import_signatures(text, Path(selection).name)
        except Exception as error:
            show_toast(self, f"Update failed: {error}", "danger")
            return
        show_toast(self, f"{count} new signature(s) imported.", "success")
        self._refresh_all()

    def _update_from_url(self) -> None:
        dialog = ctk.CTkInputDialog(text="URL of a JSON or CSV signature file", title="Update from URL")
        url = dialog.get_input()
        if not url:
            return
        try:
            with urllib.request.urlopen(url, timeout=20) as response:
                text = response.read().decode("utf-8", "replace")
            count = self._import_signatures(text, url)
        except Exception as error:
            show_toast(self, f"Update failed: {error}", "danger")
            return
        show_toast(self, f"{count} new signature(s) imported from the URL.", "success")
        self._refresh_all()

    def _reload_starter(self) -> None:
        if not config.SIGNATURE_SOURCE.exists():
            show_toast(self, "Starter signature file is missing.", "danger")
            return
        try:
            count = self._import_signatures(config.SIGNATURE_SOURCE.read_text(encoding="utf-8"), "starter")
        except Exception as error:
            show_toast(self, f"Reload failed: {error}", "danger")
            return
        show_toast(self, f"{count} signature(s) added from the starter set.", "success")
        self._refresh_all()

    def _import_signatures(self, text: str, source: str) -> int:
        return self.database.add_signatures(parse_signature_text(text, source))

    # ------------------------------------------------------------------- helpers

    def _open_data_folder(self) -> None:
        folder = str(config.APP_DATA_DIR)
        try:
            if config.SYSTEM == "Windows":
                os.startfile(folder)  # type: ignore[attr-defined]
            elif config.SYSTEM == "Darwin":
                subprocess.Popen(["open", folder], close_fds=True)
            else:
                subprocess.Popen(["xdg-open", folder], close_fds=True)
            show_toast(self, f"Opened {folder}", "info")
        except Exception as error:
            show_toast(self, f"Cannot open the folder: {error}", "danger")

    @staticmethod
    def _format_stamp(value: str | None, short: bool = False) -> str:
        if not value:
            return "never"
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            return value
        if moment.tzinfo is not None:
            moment = moment.astimezone()
        return moment.strftime("%Y-%m-%d %H:%M" if short else "%Y-%m-%d %H:%M:%S")

    @staticmethod
    def _human_size(size: int) -> str:
        units = ["B", "KiB", "MiB", "GiB"]
        value = float(size)
        for unit in units:
            if value < 1024 or unit == units[-1]:
                return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
            value /= 1024
        return f"{size} B"

    def _on_close(self) -> None:
        try:
            if self.engine is not None:
                self.engine.stop()
            self.realtime.stop()
            self.process_monitor.stop()
            self.database.close()
        finally:
            self.destroy()


def run() -> None:
    app = VigilApp()
    app.mainloop()


if __name__ == "__main__":
    run()
