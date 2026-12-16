"""Scanning engine: walk targets, analyse files on a thread pool, report progress.

The engine is deliberately unaware of the GUI. It exposes callbacks and a small
control surface (pause / resume / stop) that a worker thread can drive while the
interface keeps repainting.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import CancelledError, ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

import config
from core.detector import Detection, Detector
from core.quarantine import QuarantineError, QuarantineManager
from database.db_manager import DatabaseManager

ProgressCallback = Callable[[int, int, str], None]
DetectionCallback = Callable[[Detection, str], None]
FinishedCallback = Callable[["ScanResult"], None]


class ScanState(str, Enum):
    IDLE = "idle"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPING = "stopping"
    FINISHED = "finished"


@dataclass
class ScanResult:
    mode: str
    targets: list[str]
    scanned: int = 0
    detections: list[Detection] = field(default_factory=list)
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    stopped: bool = False
    duration: float = 0.0
    log_id: int | None = None

    @property
    def threats(self) -> int:
        return len(self.detections)

    @property
    def clean(self) -> bool:
        return not self.detections


def iter_files(targets: Sequence[Path], skip: Iterable[Path] = ()) -> Iterable[Path]:
    """Yield files below ``targets`` while skipping excluded directories."""
    skip_resolved = set()
    for path in skip:
        try:
            skip_resolved.add(Path(path).resolve())
        except OSError:
            continue
    for target in targets:
        target = Path(target)
        if target.is_file():
            yield target
            continue
        if not target.is_dir():
            continue
        for root, directories, files in os.walk(target, topdown=True, onerror=lambda _error: None):
            root_path = Path(root)
            directories[:] = [
                name
                for name in directories
                if not (root_path / name).is_symlink()
                and (root_path / name).resolve() not in skip_resolved
            ]
            for name in files:
                candidate = root_path / name
                if candidate.is_symlink():
                    continue
                yield candidate


class ScanEngine:
    """Runs one scan at a time; create a new instance for a new scan."""

    def __init__(
        self,
        database: DatabaseManager,
        detector: Detector,
        quarantine: QuarantineManager | None = None,
        workers: int = config.WORKER_THREADS,
    ) -> None:
        self.database = database
        self.detector = detector
        self.quarantine = quarantine
        self.workers = max(1, workers)
        self.state = ScanState.IDLE
        self._resume = threading.Event()
        self._resume.set()
        self._stop = threading.Event()
        self._progress_lock = threading.Lock()
        self._scanned = 0
        self._last_report = 0.0

    # ------------------------------------------------------------------- controls

    def pause(self) -> None:
        if self.state == ScanState.RUNNING:
            self.state = ScanState.PAUSED
            self._resume.clear()

    def resume(self) -> None:
        if self.state == ScanState.PAUSED:
            self.state = ScanState.RUNNING
            self._resume.set()

    def stop(self) -> None:
        if self.state in (ScanState.RUNNING, ScanState.PAUSED):
            self.state = ScanState.STOPPING
            self._stop.set()
            self._resume.set()

    def toggle_pause(self) -> None:
        if self.state == ScanState.PAUSED:
            self.resume()
        else:
            self.pause()

    # ---------------------------------------------------------------------- run

    def run(
        self,
        mode: str,
        targets: Sequence[Path | str],
        on_progress: ProgressCallback | None = None,
        on_detection: DetectionCallback | None = None,
        on_finished: FinishedCallback | None = None,
        quarantine_threats: bool = True,
    ) -> ScanResult:
        started = time.monotonic()
        target_paths = [Path(target) for target in targets]
        result = ScanResult(mode=mode, targets=[str(path) for path in target_paths])
        self.state = ScanState.RUNNING
        self._stop.clear()
        self._resume.set()
        self._scanned = 0

        log_target = ", ".join(result.targets) if result.targets else "(none)"
        result.log_id = self.database.start_scan_log(mode, log_target)

        skip: list[Path] = []
        if self.quarantine is not None:
            skip.append(self.quarantine.directory)
        skip.append(config.APP_DATA_DIR)

        files = self._collect(target_paths, skip, result)
        total = len(files)
        if on_progress:
            on_progress(0, total, "")

        def worker(path: Path) -> tuple[Path, Detection | None, str | None]:
            while not self._resume.is_set() and not self._stop.is_set():
                self._resume.wait(timeout=0.2)
            if self._stop.is_set():
                return path, None, None
            try:
                detection = self.detector.analyze(path)
                return path, detection, None
            except (PermissionError, OSError) as error:
                return path, None, f"{path}: {error}"
            except Exception as error:  # keep one bad file from killing the scan
                return path, None, f"{path}: unexpected error: {error}"

        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            futures = [pool.submit(worker, path) for path in files]
            for future in as_completed(futures):
                try:
                    path, detection, error = future.result()
                except CancelledError:
                    continue  # cancelled by a stop request
                with self._progress_lock:
                    self._scanned += 1
                    scanned = self._scanned
                if error:
                    result.errors.append(error)
                if detection is not None:
                    action = self._handle_detection(detection, quarantine_threats, result)
                    if on_detection:
                        on_detection(detection, action)
                if on_progress:
                    now = time.monotonic()
                    if now - self._last_report >= config.PROGRESS_INTERVAL or scanned == total:
                        self._last_report = now
                        on_progress(scanned, total, str(path))
                if self._stop.is_set():
                    for pending in futures:
                        pending.cancel()

        result.scanned = self._scanned
        result.stopped = self._stop.is_set()
        result.duration = time.monotonic() - started
        status = "stopped" if result.stopped else "completed"
        self.database.finish_scan_log(result.log_id, result.scanned, result.threats, status)
        self.state = ScanState.FINISHED
        if on_finished:
            on_finished(result)
        return result

    # ------------------------------------------------------------------ internals

    def _collect(self, targets: Sequence[Path], skip: Sequence[Path], result: ScanResult) -> list[Path]:
        files: list[Path] = []
        for path in iter_files(targets, skip):
            if self._stop.is_set():
                break
            if self.database.is_whitelisted(path):
                result.skipped += 1
                continue
            files.append(path)
            if len(files) >= config.MAX_SCAN_FILES:
                result.errors.append(f"stopped collecting at {config.MAX_SCAN_FILES} files")
                break
        return files

    def _handle_detection(self, detection: Detection, quarantine_threats: bool, result: ScanResult) -> str:
        action = "reported"
        if quarantine_threats and self.quarantine is not None and detection.severity == "malicious":
            try:
                self.quarantine.quarantine(detection.path, detection.summary, detection.sha256)
                action = "quarantined"
            except QuarantineError as error:
                result.errors.append(str(error))
                action = f"quarantine failed: {error}"
        self.database.log_detection(
            path=detection.path,
            reason=detection.summary,
            severity=detection.severity,
            action=action,
            sha256=detection.sha256,
            log_id=result.log_id,
        )
        result.detections.append(detection)
        return action

    # ------------------------------------------------------------------ presets

    def quick_scan(self, **callbacks) -> ScanResult:
        return self.run("quick", config.quick_scan_targets(), **callbacks)

    def full_scan(self, **callbacks) -> ScanResult:
        return self.run("full", config.full_scan_roots(), **callbacks)

    def custom_scan(self, paths: Sequence[Path | str], **callbacks) -> ScanResult:
        return self.run("custom", paths, **callbacks)


def summarize(result: ScanResult) -> str:
    """One-line summary used by the CLI and the UI status bar."""
    verdict = "clean" if result.clean else f"{result.threats} threat(s)"
    state = "stopped" if result.stopped else "finished"
    return (
        f"{result.mode} scan {state}: {result.scanned} file(s) in {result.duration:.1f}s, "
        f"{result.skipped} skipped, {verdict}"
    )
