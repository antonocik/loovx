"""Real-time protection: watchdog hands us new and changed files, we scan them.

A file is only judged once it has stopped growing, otherwise a download in
progress would be analysed while half written.
"""

from __future__ import annotations

import queue
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer

import config
from core.detector import Detection, Detector
from core.quarantine import QuarantineError, QuarantineManager
from database.db_manager import DatabaseManager

ThreatCallback = Callable[[Detection, str], None]
EventCallback = Callable[[Path, str], None]


@dataclass
class RealtimeStatus:
    running: bool = False
    watched: list[str] = field(default_factory=list)
    scanned: int = 0
    threats: int = 0


class _Handler(FileSystemEventHandler):
    def __init__(self, inbox: queue.Queue[Path], ignore: Iterable[Path]) -> None:
        super().__init__()
        self.inbox = inbox
        self.ignore = {Path(path) for path in ignore}

    def _submit(self, raw_path: str) -> None:
        path = Path(raw_path)
        try:
            if path.suffix.lower() in {".tmp", ".part", ".crdownload"}:
                return
            if any(parent == path or parent in path.parents for parent in self.ignore):
                return
        except OSError:
            return
        self.inbox.put(path)

    def on_created(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._submit(event.src_path)

    def on_modified(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._submit(event.src_path)

    def on_moved(self, event: FileSystemEvent) -> None:
        if not event.is_directory:
            self._submit(getattr(event, "dest_path", event.src_path))


class RealtimeProtection:
    """Background file monitor with quarantine on match."""

    def __init__(
        self,
        database: DatabaseManager,
        detector: Detector,
        quarantine: QuarantineManager,
        paths: Iterable[Path],
        on_threat: ThreatCallback | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        self.database = database
        self.detector = detector
        self.quarantine = quarantine
        self.on_threat = on_threat
        self.on_event = on_event
        self._paths = [Path(path) for path in paths]
        self._observer: Observer | None = None  # type: ignore[valid-type]
        self._inbox: queue.Queue[Path] = queue.Queue()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._status = RealtimeStatus()
        self._seen: dict[Path, float] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ lifecycle

    @property
    def running(self) -> bool:
        return self._observer is not None

    @property
    def status(self) -> RealtimeStatus:
        with self._lock:
            return RealtimeStatus(
                running=self.running,
                watched=[str(path) for path in self._paths],
                scanned=self._status.scanned,
                threats=self._status.threats,
            )

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        ignore = [config.APP_DATA_DIR, self.quarantine.directory]
        observer = Observer()
        for path in self._paths:
            if path.is_dir():
                observer.schedule(_Handler(self._inbox, ignore), str(path), recursive=True)
        observer.daemon = True
        observer.start()
        self._observer = observer
        self._worker = threading.Thread(target=self._loop, name="vigil-realtime", daemon=True)
        self._worker.start()
        for path in self._paths:
            if path.is_dir() and self.on_event:
                self.on_event(path, "watching")

    def stop(self) -> None:
        self._stop.set()
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        if self._worker is not None:
            self._worker.join(timeout=5)
            self._worker = None

    def add_path(self, path: Path | str) -> bool:
        candidate = Path(path)
        if not candidate.is_dir() or candidate in self._paths:
            return False
        self._paths.append(candidate)
        if self.running:
            self.stop()
            self.start()
        return True

    def watched_paths(self) -> list[Path]:
        return list(self._paths)

    # --------------------------------------------------------------------- worker

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                path = self._inbox.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                self._process(path)
            except Exception:  # a single failure must not stop protection
                continue

    def _stable(self, path: Path, first_size: int) -> bool:
        """Wait until the file stops growing (bounded)."""
        deadline = time.monotonic() + 3.0
        last = first_size
        while time.monotonic() < deadline:
            time.sleep(0.15)
            try:
                size = path.stat().st_size
            except OSError:
                return False
            if size == last and size > config.REALTIME_SETTLE_BYTES:
                return True
            last = size
        return False

    def _process(self, path: Path) -> None:
        if not path.is_file():
            return
        if self.database.is_whitelisted(path):
            return
        try:
            stat = path.stat()
        except OSError:
            return
        stamp = stat.st_mtime
        previous = self._seen.get(path)
        if previous is not None and stamp - previous < config.REALTIME_DEBOUNCE:
            return
        self._seen[path] = stamp
        if not self._stable(path, stat.st_size):
            return

        detection = self.detector.analyze(path)
        with self._lock:
            self._status.scanned += 1
        if detection is None:
            if self.on_event:
                self.on_event(path, "clean")
            return

        action = "reported"
        if detection.severity == "malicious":
            try:
                self.quarantine.quarantine(path, detection.summary, detection.sha256)
                action = "quarantined"
            except QuarantineError as error:
                action = f"quarantine failed: {error}"
        self.database.log_detection(
            path=detection.path,
            reason=detection.summary,
            severity=detection.severity,
            action=action,
            sha256=detection.sha256,
        )
        with self._lock:
            self._status.threats += 1
        if self.on_threat:
            self.on_threat(detection, action)
        if self.on_event:
            self.on_event(path, action)
