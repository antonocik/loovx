"""SQLite persistence: signatures, scan history, detections, quarantine, whitelist.

One connection is shared behind a lock so the scanner threads and the UI can both
talk to it without handing connections around.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS signatures (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    sha256    TEXT NOT NULL UNIQUE,
    name      TEXT NOT NULL,
    severity  TEXT NOT NULL DEFAULT 'malicious',
    source    TEXT NOT NULL DEFAULT 'manual',
    added_at  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    mode          TEXT NOT NULL,
    target        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    files_scanned INTEGER NOT NULL DEFAULT 0,
    threats       INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'running'
);

CREATE TABLE IF NOT EXISTS detections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    log_id      INTEGER,
    path        TEXT NOT NULL,
    sha256      TEXT,
    reason      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    action      TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    FOREIGN KEY (log_id) REFERENCES scan_logs (id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS quarantine (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    original_path TEXT NOT NULL,
    stored_name   TEXT NOT NULL UNIQUE,
    sha256        TEXT,
    size          INTEGER NOT NULL DEFAULT 0,
    reason        TEXT NOT NULL,
    quarantined_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS whitelist (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    path     TEXT NOT NULL UNIQUE,
    kind     TEXT NOT NULL DEFAULT 'file',
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_detections_path ON detections (path);
CREATE INDEX IF NOT EXISTS idx_detections_time ON detections (detected_at);
"""


def parse_signature_text(text: str, source: str) -> list[Signature]:
    """Read the JSON shape used in ``data/`` or plain ``sha256,name[,severity]`` CSV."""
    rows: list[Signature] = []
    stripped = text.lstrip()
    if stripped.startswith(("{", "[")):
        payload = json.loads(stripped)
        entries = payload.get("entries", payload) if isinstance(payload, dict) else payload
        for entry in entries:
            rows.append(
                Signature(
                    sha256=str(entry["sha256"]).strip().lower(),
                    name=str(entry.get("name", "unnamed")),
                    severity=str(entry.get("severity", "malicious")),
                    source=source,
                )
            )
    else:
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = [part.strip() for part in line.replace(";", ",").split(",")]
            if len(parts) < 2 or parts[0].lower() == "sha256":
                continue
            rows.append(
                Signature(
                    sha256=parts[0].lower(),
                    name=parts[1],
                    severity=parts[2] if len(parts) > 2 and parts[2] else "malicious",
                    source=source,
                )
            )
    return [row for row in rows if len(row.sha256) == 64]


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass(frozen=True)
class Signature:
    sha256: str
    name: str
    severity: str
    source: str


@dataclass(frozen=True)
class QuarantineRecord:
    id: int
    original_path: Path
    stored_name: str
    sha256: str
    size: int
    reason: str
    quarantined_at: str


@dataclass(frozen=True)
class ScanLog:
    id: int
    mode: str
    target: str
    started_at: str
    finished_at: str | None
    files_scanned: int
    threats: int
    status: str


@dataclass(frozen=True)
class DetectionRow:
    id: int
    log_id: int | None
    path: str
    sha256: str
    reason: str
    severity: str
    action: str
    detected_at: str


class DatabaseManager:
    """Small wrapper around sqlite3 with the operations the app needs."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._connection = sqlite3.connect(str(self.path), check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        with self._lock:
            self._connection.execute("PRAGMA journal_mode=WAL")
            self._connection.execute("PRAGMA foreign_keys=ON")
            self._connection.executescript(SCHEMA)
            self._connection.commit()

    def close(self) -> None:
        with self._lock:
            self._connection.close()

    # ---------------------------------------------------------------- signatures

    def add_signature(self, sha256: str, name: str, severity: str = "malicious", source: str = "manual") -> bool:
        digest = sha256.strip().lower()
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError(f"not a sha256 digest: {sha256!r}")
        with self._lock:
            cursor = self._connection.execute(
                "INSERT OR IGNORE INTO signatures (sha256, name, severity, source, added_at) VALUES (?, ?, ?, ?, ?)",
                (digest, name, severity, source, utc_now()),
            )
            self._connection.commit()
            return cursor.rowcount > 0

    def add_signatures(self, rows: Iterable[Signature]) -> int:
        payload = [(row.sha256.strip().lower(), row.name, row.severity, row.source, utc_now()) for row in rows]
        if not payload:
            return 0
        with self._lock:
            before = self._connection.total_changes
            self._connection.executemany(
                "INSERT OR IGNORE INTO signatures (sha256, name, severity, source, added_at) VALUES (?, ?, ?, ?, ?)",
                payload,
            )
            self._connection.commit()
            return self._connection.total_changes - before

    def lookup_signature(self, sha256: str) -> Signature | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT sha256, name, severity, source FROM signatures WHERE sha256 = ?",
                (sha256.strip().lower(),),
            ).fetchone()
        if row is None:
            return None
        return Signature(row["sha256"], row["name"], row["severity"], row["source"])

    def signature_count(self) -> int:
        with self._lock:
            row = self._connection.execute("SELECT COUNT(*) AS total FROM signatures").fetchone()
        return int(row["total"])

    def last_signature_update(self) -> str | None:
        with self._lock:
            row = self._connection.execute("SELECT MAX(added_at) AS stamp FROM signatures").fetchone()
        return row["stamp"] if row and row["stamp"] else None

    def all_signatures(self) -> list[Signature]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT sha256, name, severity, source FROM signatures ORDER BY added_at DESC"
            ).fetchall()
        return [Signature(row["sha256"], row["name"], row["severity"], row["source"]) for row in rows]

    def remove_signature(self, sha256: str) -> bool:
        with self._lock:
            cursor = self._connection.execute("DELETE FROM signatures WHERE sha256 = ?", (sha256.strip().lower(),))
            self._connection.commit()
            return cursor.rowcount > 0

    # ------------------------------------------------------------------ scan logs

    def start_scan_log(self, mode: str, target: str) -> int:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO scan_logs (mode, target, started_at, status) VALUES (?, ?, ?, 'running')",
                (mode, target, utc_now()),
            )
            self._connection.commit()
            return int(cursor.lastrowid)

    def finish_scan_log(self, log_id: int, files_scanned: int, threats: int, status: str = "completed") -> None:
        with self._lock:
            self._connection.execute(
                "UPDATE scan_logs SET finished_at = ?, files_scanned = ?, threats = ?, status = ? WHERE id = ?",
                (utc_now(), files_scanned, threats, status, log_id),
            )
            self._connection.commit()

    def recent_scans(self, limit: int = 50) -> list[ScanLog]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM scan_logs ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            ScanLog(
                id=row["id"],
                mode=row["mode"],
                target=row["target"],
                started_at=row["started_at"],
                finished_at=row["finished_at"],
                files_scanned=row["files_scanned"],
                threats=row["threats"],
                status=row["status"],
            )
            for row in rows
        ]

    # ----------------------------------------------------------------- detections

    def log_detection(
        self,
        path: Path | str,
        reason: str,
        severity: str,
        action: str,
        sha256: str | None = None,
        log_id: int | None = None,
    ) -> int:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO detections (log_id, path, sha256, reason, severity, action, detected_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (log_id, str(path), sha256, reason, severity, action, utc_now()),
            )
            self._connection.commit()
            return int(cursor.lastrowid)

    def recent_detections(self, limit: int = 200) -> list[DetectionRow]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            DetectionRow(
                id=row["id"],
                log_id=row["log_id"],
                path=row["path"],
                sha256=row["sha256"] or "",
                reason=row["reason"],
                severity=row["severity"],
                action=row["action"],
                detected_at=row["detected_at"],
            )
            for row in rows
        ]

    def detection_count(self) -> int:
        with self._lock:
            row = self._connection.execute("SELECT COUNT(*) AS total FROM detections").fetchone()
        return int(row["total"])

    # ------------------------------------------------------------------ quarantine

    def add_quarantine(
        self,
        original_path: Path | str,
        stored_name: str,
        reason: str,
        sha256: str | None,
        size: int,
    ) -> int:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT INTO quarantine (original_path, stored_name, sha256, size, reason, quarantined_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (str(original_path), stored_name, sha256, size, reason, utc_now()),
            )
            self._connection.commit()
            return int(cursor.lastrowid)

    def list_quarantine(self) -> list[QuarantineRecord]:
        with self._lock:
            rows = self._connection.execute("SELECT * FROM quarantine ORDER BY id DESC").fetchall()
        return [
            QuarantineRecord(
                id=row["id"],
                original_path=Path(row["original_path"]),
                stored_name=row["stored_name"],
                sha256=row["sha256"] or "",
                size=row["size"],
                reason=row["reason"],
                quarantined_at=row["quarantined_at"],
            )
            for row in rows
        ]

    def get_quarantine(self, entry_id: int) -> QuarantineRecord | None:
        with self._lock:
            row = self._connection.execute("SELECT * FROM quarantine WHERE id = ?", (entry_id,)).fetchone()
        if row is None:
            return None
        return QuarantineRecord(
            id=row["id"],
            original_path=Path(row["original_path"]),
            stored_name=row["stored_name"],
            sha256=row["sha256"] or "",
            size=row["size"],
            reason=row["reason"],
            quarantined_at=row["quarantined_at"],
        )

    def remove_quarantine(self, entry_id: int) -> None:
        with self._lock:
            self._connection.execute("DELETE FROM quarantine WHERE id = ?", (entry_id,))
            self._connection.commit()

    def quarantine_count(self) -> int:
        with self._lock:
            row = self._connection.execute("SELECT COUNT(*) AS total FROM quarantine").fetchone()
        return int(row["total"])

    # ------------------------------------------------------------------- whitelist

    def add_whitelist(self, path: Path | str, kind: str = "file") -> bool:
        with self._lock:
            cursor = self._connection.execute(
                "INSERT OR IGNORE INTO whitelist (path, kind, added_at) VALUES (?, ?, ?)",
                (str(Path(path).expanduser()), kind, utc_now()),
            )
            self._connection.commit()
            return cursor.rowcount > 0

    def remove_whitelist(self, path: Path | str) -> bool:
        with self._lock:
            cursor = self._connection.execute("DELETE FROM whitelist WHERE path = ?", (str(Path(path).expanduser()),))
            self._connection.commit()
            return cursor.rowcount > 0

    def list_whitelist(self) -> list[tuple[str, str, str]]:
        with self._lock:
            rows = self._connection.execute("SELECT path, kind, added_at FROM whitelist ORDER BY id DESC").fetchall()
        return [(row["path"], row["kind"], row["added_at"]) for row in rows]

    def is_whitelisted(self, path: Path | str) -> bool:
        candidate = str(Path(path).expanduser())
        if Path(candidate).is_dir() and not candidate.endswith(("/", "\\")):
            candidate_variants = [candidate, candidate + "/", candidate + "\\"]
        else:
            candidate_variants = [candidate]
        normalised = [variant.replace("\\", "/").lower() for variant in candidate_variants]
        with self._lock:
            rows = self._connection.execute("SELECT path, kind FROM whitelist").fetchall()
        for row in rows:
            stored = row["path"].replace("\\", "/").lower().rstrip("/")
            for variant in normalised:
                if variant.rstrip("/") == stored:
                    return True
                if row["kind"] == "dir" and (variant + "/").startswith(stored + "/"):
                    return True
        return False

    # -------------------------------------------------------------------- settings

    def set_setting(self, key: str, value: str) -> None:
        with self._lock:
            self._connection.execute(
                "INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._connection.commit()

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._connection.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    # ------------------------------------------------------------------ statistics

    def statistics(self) -> dict[str, object]:
        with self._lock:
            scans = self._connection.execute("SELECT COUNT(*) AS total, COALESCE(SUM(files_scanned), 0) AS files FROM scan_logs").fetchone()
            detections = self._connection.execute("SELECT COUNT(*) AS total FROM detections").fetchone()
            quarantined = self._connection.execute("SELECT COUNT(*) AS total FROM quarantine").fetchone()
        return {
            "scans": int(scans["total"]),
            "files_scanned": int(scans["files"]),
            "detections": int(detections["total"]),
            "quarantined": int(quarantined["total"]),
        }

    def seed_signatures_if_empty(self, rows: Sequence[Signature]) -> int:
        if self.signature_count() > 0:
            return 0
        return self.add_signatures(rows)
