"""Process monitor: look for processes that behave like commodity malware.

There is no kernel telemetry here. The checks are deliberately boring: names of
tools attackers bring along, command lines that decode payloads, executables
running out of download or temporary folders, and runaway CPU or memory use.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import psutil

import config


@dataclass
class ProcessAlert:
    pid: int
    name: str
    executable: str
    reason: str
    severity: str
    cpu: float
    memory: float

    @property
    def summary(self) -> str:
        return f"{self.name} (pid {self.pid}): {self.reason}"


AlertCallback = Callable[[ProcessAlert], None]


def _suspect_directories() -> list[Path]:
    home = Path.home()
    candidates = [
        Path(os.environ.get("TEMP", "/tmp")),
        Path("/tmp"),
        Path("/var/tmp"),
        home / "Downloads",
        home / "AppData" / "Local" / "Temp",
    ]
    return [path.resolve() for path in candidates if path.exists()]


class ProcessMonitor:
    """Polls ``psutil`` on a timer and reports suspicious processes."""

    def __init__(
        self,
        on_alert: AlertCallback | None = None,
        interval: float = config.PROCESS_POLL_SECONDS,
    ) -> None:
        self.on_alert = on_alert
        self.interval = max(0.5, interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._last_cpu: dict[int, float] = {}
        self._reported: set[tuple[int, str]] = set()
        self._suspect_dirs = _suspect_directories()

    # ------------------------------------------------------------------ lifecycle

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="vigil-processes", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            for alert in self.scan_once():
                if self.on_alert:
                    self.on_alert(alert)
            self._stop.wait(self.interval)

    # -------------------------------------------------------------------- checks

    def scan_once(self) -> list[ProcessAlert]:
        alerts: list[ProcessAlert] = []
        for process in psutil.process_iter(["pid", "name", "exe", "cmdline", "cpu_percent", "memory_percent"]):
            try:
                info = process.info
                pid = int(info.get("pid") or 0)
                if pid <= 0:
                    continue
                name = (info.get("name") or "").lower()
                executable = info.get("exe") or ""
                command = " ".join(info.get("cmdline") or []).lower()
                cpu = float(info.get("cpu_percent") or 0.0)
                memory = float(info.get("memory_percent") or 0.0)

                reasons: list[str] = []
                severity = "suspicious"

                if name in config.PROCESS_SUSPECT_NAMES:
                    reasons.append("known attack tool name")
                    severity = "malicious"

                for marker in config.PROCESS_SUSPECT_ARGS:
                    if marker in command:
                        reasons.append(f"command line contains {marker!r}")
                        severity = "malicious"
                        break

                if executable:
                    try:
                        resolved = Path(executable).resolve()
                    except OSError:
                        resolved = Path(executable)
                    for directory in self._suspect_dirs:
                        if directory in resolved.parents:
                            reasons.append(f"runs from {directory}")
                            break
                    if resolved.name.lower() != name and name and resolved.stem.lower() != Path(name).stem.lower():
                        reasons.append("image name differs from executable name")
                        severity = "malicious"

                previous = self._last_cpu.get(pid)
                if previous is not None and cpu >= config.PROCESS_CPU_ALERT and cpu > previous:
                    reasons.append(f"sustained CPU use {cpu:.0f}%")
                self._last_cpu[pid] = cpu

                if memory >= config.PROCESS_MEMORY_ALERT:
                    reasons.append(f"memory use {memory:.0f}%")

                if not reasons:
                    continue
                signature = (pid, reasons[0])
                if signature in self._reported:
                    continue
                self._reported.add(signature)
                alerts.append(
                    ProcessAlert(
                        pid=pid,
                        name=info.get("name") or "?",
                        executable=executable,
                        reason="; ".join(reasons),
                        severity=severity,
                        cpu=cpu,
                        memory=memory,
                    )
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        self._prune()
        return alerts

    def _prune(self) -> None:
        live = {process.pid for process in psutil.process_iter(["pid"])}
        self._last_cpu = {pid: value for pid, value in self._last_cpu.items() if pid in live}
        self._reported = {(pid, reason) for pid, reason in self._reported if pid in live}

    def snapshot(self, limit: int = 60) -> list[dict[str, object]]:
        """Current process table for the dashboard table."""
        rows: list[dict[str, object]] = []
        for process in psutil.process_iter(["pid", "name", "exe", "cpu_percent", "memory_percent"]):
            try:
                info = process.info
                rows.append(
                    {
                        "pid": info.get("pid"),
                        "name": info.get("name") or "?",
                        "exe": info.get("exe") or "",
                        "cpu": round(float(info.get("cpu_percent") or 0.0), 1),
                        "memory": round(float(info.get("memory_percent") or 0.0), 2),
                    }
                )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        rows.sort(key=lambda row: float(row["cpu"] or 0.0), reverse=True)
        return rows[:limit]


def top_processes(limit: int = 15) -> list[tuple[int, str, float, float]]:
    """Convenience helper for the CLI."""
    monitor = ProcessMonitor()
    return [
        (int(row["pid"] or 0), str(row["name"]), float(row["cpu"] or 0.0), float(row["memory"] or 0.0))
        for row in monitor.snapshot(limit)
    ]


def wait(seconds: float) -> None:
    """Small helper kept for scripts that prime CPU counters."""
    time.sleep(seconds)
