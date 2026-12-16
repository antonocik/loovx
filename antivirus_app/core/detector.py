"""Detection: SHA-256 signatures, static heuristics and YARA rules.

Every check returns a human-readable reason. A file is only ever reported once,
carrying all the reasons that fired, so the UI can explain itself.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from config import (
    DECOY_DOCUMENT_EXTENSIONS,
    DOUBLE_EXTENSION_SUFFIXES,
    ENTROPY_MIN_SIZE,
    ENTROPY_THRESHOLD,
    EXECUTABLE_EXTENSIONS,
    HASH_CHUNK,
    MAX_FILE_SIZE,
    RANSOM_NOTE_NAMES,
    SCRIPT_EXTENSIONS,
    SKIP_ENTROPY_EXTENSIONS,
    YARA_RULES_PATH,
)
from database.db_manager import DatabaseManager

try:  # optional dependency, the app degrades to the other layers
    import yara  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    yara = None  # type: ignore[assignment]

try:
    import pefile  # type: ignore
except Exception:  # pragma: no cover - depends on the environment
    pefile = None  # type: ignore[assignment]

MALICIOUS = "malicious"
SUSPICIOUS = "suspicious"


def capabilities() -> dict[str, bool]:
    """Which optional detection layers are usable in this environment."""
    return {"yara": yara is not None, "pefile": pefile is not None}


def sha256_file(path: Path, limit: int = MAX_FILE_SIZE) -> str:
    """Stream a file through SHA-256 without loading it whole."""
    digest = hashlib.sha256()
    read = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(HASH_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
            read += len(chunk)
            if read >= limit:
                break
    return digest.hexdigest()


def entropy(data: bytes) -> float:
    """Shannon entropy of a byte string, 0.0 to 8.0."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    result = 0.0
    for count in counts.values():
        probability = count / total
        result -= probability * math.log2(probability)
    return result


@dataclass
class Detection:
    """A single verdict for a single file."""

    path: Path
    severity: str
    reasons: list[str] = field(default_factory=list)
    sha256: str = ""
    size: int = 0
    methods: set[str] = field(default_factory=set)

    @property
    def summary(self) -> str:
        return " | ".join(self.reasons) if self.reasons else "clean"

    @property
    def primary_method(self) -> str:
        for method in ("signature", "yara", "heuristic"):
            if method in self.methods:
                return method
        return "heuristic"


class Detector:
    """Runs every detection layer over one file."""

    def __init__(self, database: DatabaseManager, use_yara: bool = True) -> None:
        self.database = database
        self.use_yara = use_yara and yara is not None
        self._rules = None
        self._rules_error: str | None = None
        if self.use_yara:
            self._load_yara()

    # ------------------------------------------------------------------ yara glue

    def _load_yara(self) -> None:
        if yara is None:
            return
        if not YARA_RULES_PATH.exists():
            self._rules_error = f"rules file missing: {YARA_RULES_PATH.name}"
            return
        try:
            self._rules = yara.compile(filepath=str(YARA_RULES_PATH))
        except Exception as error:  # invalid rules should not kill the app
            self._rules_error = f"YARA compile failed: {error}"
            self._rules = None

    @property
    def yara_status(self) -> str:
        if yara is None:
            return "unavailable"
        if self._rules is None:
            return self._rules_error or "not loaded"
        return "loaded"

    # -------------------------------------------------------------------- checks

    def analyze(self, path: Path) -> Detection | None:
        """Return a detection when the file is not clean, otherwise ``None``."""
        try:
            stat = path.stat()
        except (OSError, PermissionError):
            return None
        if not path.is_file():
            return None
        if stat.st_size == 0:
            return None

        detection = Detection(path=path, severity=SUSPICIOUS, size=stat.st_size)

        try:
            digest = sha256_file(path)
        except FileNotFoundError:
            return None  # vanished between stat and open; nothing to judge
        detection.sha256 = digest

        signature = self.database.lookup_signature(digest)
        if signature is not None:
            detection.severity = MALICIOUS
            detection.methods.add("signature")
            detection.reasons.append(f"Signature match: {signature.name}")

        self._heuristics(path, stat.st_size, detection)
        if self.use_yara and self._rules is not None:
            self._yara(path, detection)

        if not detection.reasons:
            return None
        if any(method in detection.methods for method in ("signature", "yara")):
            detection.severity = MALICIOUS
        return detection

    def _heuristics(self, path: Path, size: int, detection: Detection) -> None:
        name = path.name.lower()
        suffixes = name.split(".")[1:]
        extensions = ["." + suffix for suffix in suffixes]

        if (
            len(extensions) >= 2
            and extensions[-1] in DOUBLE_EXTENSION_SUFFIXES
            and any(extension in DECOY_DOCUMENT_EXTENSIONS for extension in extensions[:-1])
        ):
            detection.methods.add("heuristic")
            detection.reasons.append(f"Heuristic: double extension ({''.join(extensions[-2:])})")

        if name in RANSOM_NOTE_NAMES:
            detection.severity = MALICIOUS
            detection.methods.add("heuristic")
            detection.reasons.append("Heuristic: known ransom note filename")

        last = extensions[-1] if extensions else ""
        if last not in SKIP_ENTROPY_EXTENSIONS and size >= ENTROPY_MIN_SIZE:
            try:
                with open(path, "rb") as handle:
                    sample = handle.read(512 * 1024)
            except FileNotFoundError:
                sample = b""
            if sample:
                value = entropy(sample)
                if value >= ENTROPY_THRESHOLD:
                    detection.methods.add("heuristic")
                    detection.reasons.append(
                        f"Heuristic: high entropy {value:.2f}/8.00 suggests packed or encrypted content"
                    )

        if last in EXECUTABLE_EXTENSIONS:
            self._pe_checks(path, detection)
        if last in SCRIPT_EXTENSIONS:
            self._script_checks(path, detection)

    def _pe_checks(self, path: Path, detection: Detection) -> None:
        if pefile is None:
            return
        try:
            pe = pefile.PE(str(path), fast_load=True)
        except Exception:
            return
        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            names = {section.Name.rstrip(b"\x00").decode("latin-1", "replace") for section in pe.sections}
            packers = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".packed", "PEBundle"}
            if names & packers:
                detection.methods.add("heuristic")
                found = ", ".join(sorted(names & packers))
                detection.reasons.append(f"Heuristic: packer section names ({found})")

            writable_and_executable = 0
            for section in pe.sections:
                flags = section.Characteristics
                if flags & 0x20000000 and flags & 0x80000000:
                    writable_and_executable += 1
            if writable_and_executable:
                detection.methods.add("heuristic")
                detection.reasons.append(
                    f"Heuristic: {writable_and_executable} section(s) both writable and executable"
                )

            imports = getattr(pe, "DIRECTORY_ENTRY_IMPORT", None)
            if imports is None:
                detection.methods.add("heuristic")
                detection.reasons.append("Heuristic: PE has no import table")
        except Exception:
            return
        finally:
            pe.close()

    def _script_checks(self, path: Path, detection: Detection) -> None:
        try:
            with open(path, "rb") as handle:
                sample = handle.read(256 * 1024)
        except (OSError, PermissionError):
            return
        text = sample.decode("utf-8", "ignore").lower()
        markers = {
            "invoke-expression": "PowerShell download cradle",
            "frombase64string": "base64 payload decoding",
            "downloadstring": "remote payload download",
            "-encodedcommand": "encoded PowerShell command",
            "set-mppreference -disablerealtimemonitoring": "attempts to disable realtime protection",
            "wscript.shell": "COM script execution",
            "certutil -decode": "certutil payload decoding",
        }
        for marker, label in markers.items():
            if marker in text:
                detection.methods.add("heuristic")
                detection.reasons.append(f"Heuristic: script contains {label}")

    def _yara(self, path: Path, detection: Detection) -> None:
        assert self._rules is not None
        try:
            matches = self._rules.match(str(path), timeout=10)
        except Exception:
            return
        for match in matches:
            detection.methods.add("yara")
            description = ""
            try:
                description = str(match.meta.get("description", ""))
            except Exception:
                description = ""
            label = f" ({description})" if description else ""
            detection.reasons.append(f"YARA match: {match.rule}{label}")
