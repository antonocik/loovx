"""Quarantine: move a file out of reach, encrypt it, and bring it back on demand.

Files are XORed with a SHA-256 counter-mode keystream. That is not AES, but it is
enough to stop a quarantined file from being executed by accident, and it keeps
the app free of heavy crypto dependencies. The key lives next to the vault with
owner-only permissions.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import uuid
from pathlib import Path

from config import HASH_CHUNK, KEY_PATH, QUARANTINE_DIR
from database.db_manager import DatabaseManager, QuarantineRecord

KEY_SIZE = 32
STORED_SUFFIX = ".qtn"


class QuarantineError(RuntimeError):
    """Raised when a quarantine operation cannot be completed."""


class QuarantineManager:
    def __init__(
        self,
        database: DatabaseManager,
        directory: Path = QUARANTINE_DIR,
        key_path: Path = KEY_PATH,
    ) -> None:
        self.database = database
        self.directory = Path(directory)
        self.key_path = Path(key_path)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.key = self._load_or_create_key()

    # ------------------------------------------------------------------ key material

    def _load_or_create_key(self) -> bytes:
        if self.key_path.exists():
            data = self.key_path.read_bytes()
            if len(data) == KEY_SIZE:
                return data
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        key = os.urandom(KEY_SIZE)
        self.key_path.write_bytes(key)
        try:
            os.chmod(self.key_path, 0o600)
        except OSError:
            pass
        return key

    def _keystream(self, length: int) -> bytes:
        blocks = bytearray()
        counter = 0
        while len(blocks) < length:
            blocks += hashlib.sha256(self.key + counter.to_bytes(8, "little")).digest()
            counter += 1
        return bytes(blocks[:length])

    def _transform(self, source: Path, destination: Path) -> None:
        """Stream XOR from ``source`` to ``destination``."""
        with open(source, "rb") as reader, open(destination, "wb") as writer:
            counter = 0
            while True:
                chunk = reader.read(HASH_CHUNK)
                if not chunk:
                    break
                stream = hashlib.sha256(self.key + counter.to_bytes(8, "little")).digest()
                while len(stream) < len(chunk):
                    counter += 1
                    stream += hashlib.sha256(self.key + counter.to_bytes(8, "little")).digest()
                writer.write(bytes(byte ^ mask for byte, mask in zip(chunk, stream)))
                counter += 1

    # ------------------------------------------------------------------ operations

    def quarantine(self, path: Path | str, reason: str, sha256: str | None = None) -> QuarantineRecord:
        source = Path(path)
        if not source.is_file():
            raise QuarantineError(f"not a regular file: {source}")
        stored_name = f"{uuid.uuid4().hex}{STORED_SUFFIX}"
        destination = self.directory / stored_name
        size = source.stat().st_size
        try:
            self._transform(source, destination)
        except (OSError, PermissionError) as error:
            destination.unlink(missing_ok=True)
            raise QuarantineError(f"cannot encrypt {source}: {error}") from error

        if sha256 is None:
            digest = hashlib.sha256()
            with open(source, "rb") as handle:
                for chunk in iter(lambda: handle.read(HASH_CHUNK), b""):
                    digest.update(chunk)
            sha256 = digest.hexdigest()

        entry_id = self.database.add_quarantine(source, stored_name, reason, sha256, size)
        try:
            source.unlink()
        except (OSError, PermissionError) as error:
            self.database.remove_quarantine(entry_id)
            destination.unlink(missing_ok=True)
            raise QuarantineError(f"file is locked, cannot remove {source}: {error}") from error

        record = self.database.get_quarantine(entry_id)
        if record is None:  # pragma: no cover - would mean the row vanished
            raise QuarantineError("quarantine row disappeared")
        return record

    def restore(self, entry_id: int, destination: Path | str | None = None, overwrite: bool = False) -> Path:
        record = self.database.get_quarantine(entry_id)
        if record is None:
            raise QuarantineError(f"no quarantine entry {entry_id}")
        stored = self.directory / record.stored_name
        if not stored.exists():
            raise QuarantineError(f"stored file missing: {stored}")
        target = Path(destination) if destination else record.original_path
        if target.exists() and not overwrite:
            raise QuarantineError(f"target already exists: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(target.name + ".vigil-restore")
        try:
            self._transform(stored, temporary)
            temporary.replace(target)
        except (OSError, PermissionError) as error:
            temporary.unlink(missing_ok=True)
            raise QuarantineError(f"cannot restore to {target}: {error}") from error
        stored.unlink(missing_ok=True)
        self.database.remove_quarantine(entry_id)
        return target

    def delete(self, entry_id: int) -> None:
        record = self.database.get_quarantine(entry_id)
        if record is None:
            raise QuarantineError(f"no quarantine entry {entry_id}")
        (self.directory / record.stored_name).unlink(missing_ok=True)
        self.database.remove_quarantine(entry_id)

    def purge(self) -> int:
        """Delete every stored file and row; used by the "empty vault" button."""
        removed = 0
        for record in self.database.list_quarantine():
            (self.directory / record.stored_name).unlink(missing_ok=True)
            self.database.remove_quarantine(record.id)
            removed += 1
        for leftover in self.directory.glob(f"*{STORED_SUFFIX}"):
            leftover.unlink(missing_ok=True)
        return removed

    def stored_path(self, record: QuarantineRecord) -> Path:
        return self.directory / record.stored_name

    def disk_usage(self) -> int:
        total = 0
        for item in self.directory.glob(f"*{STORED_SUFFIX}"):
            try:
                total += item.stat().st_size
            except OSError:
                continue
        return total


def copy_into_place(source: Path, destination: Path) -> None:
    """Utility used by the CLI/self-test helpers."""
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
