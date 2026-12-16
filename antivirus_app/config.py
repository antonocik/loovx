"""Application-wide settings: paths, limits and the lists the heuristics use.

Everything that a user may reasonably want to change lives here rather than being
scattered through the modules.
"""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path

APP_NAME = "Vigil"
APP_TAGLINE = "Local antivirus console"
APP_VERSION = "1.0.0"

# PyInstaller unpacks bundled data into sys._MEIPASS; source runs use the file's
# own directory. Either way ``data/`` sits next to the code.
FROZEN = bool(getattr(sys, "frozen", False))
BASE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
DATA_DIR = BASE_DIR / "data"
SIGNATURE_SOURCE = DATA_DIR / "signatures.json"
YARA_RULES_PATH = DATA_DIR / "rules.yar"

SYSTEM = platform.system()


def app_data_dir() -> Path:
    """Per-user directory for the database, quarantine and key material."""
    override = os.environ.get("VIGIL_DATA_DIR")
    if override:
        return Path(override).expanduser().resolve()
    if SYSTEM == "Windows":
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
        return root / APP_NAME
    if SYSTEM == "Darwin":
        return Path.home() / "Library" / "Application Support" / APP_NAME
    root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return root / APP_NAME.lower()


APP_DATA_DIR = app_data_dir()
DB_PATH = APP_DATA_DIR / "vigil.db"
LOG_DIR = APP_DATA_DIR / "logs"  # never Program Files: that is read-only
QUARANTINE_DIR = APP_DATA_DIR / "quarantine"
KEY_PATH = APP_DATA_DIR / "quarantine.key"

# Scanning limits.
MAX_FILE_SIZE = 64 * 1024 * 1024          # larger files are hashed only
HASH_CHUNK = 1024 * 1024
MAX_SCAN_FILES = 400_000                   # guard against runaway walks
WORKER_THREADS = min(32, (os.cpu_count() or 4) * 2)
PROGRESS_INTERVAL = 0.08

# Heuristics.
ENTROPY_THRESHOLD = 7.2                    # out of 8.0, typical of packed data
ENTROPY_MIN_SIZE = 4 * 1024                # do not judge tiny files by entropy
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".dll", ".scr", ".pif", ".com", ".bat", ".cmd", ".ps1",
    ".vbs", ".js", ".jse", ".wsf", ".hta", ".msi", ".jar",
}
EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".scr", ".pif", ".com", ".msi"}
SCRIPT_EXTENSIONS = {".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".wsf", ".hta"}
DOUBLE_EXTENSION_SUFFIXES = {
    ".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".js", ".vbs", ".ps1", ".jar", ".msi",
}
DECOY_DOCUMENT_EXTENSIONS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf", ".txt",
    ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar", ".7z",
}
RANSOM_NOTE_NAMES = {
    "readme_decrypt.txt", "how_to_decrypt.txt", "decrypt_instructions.txt",
    "restore_files.txt", "your_files_are_encrypted.txt",
}

# Heuristic weights, surfaced in the UI as "risk score".
SEVERITY_SCORES = {"malicious": 100, "suspicious": 40, "clean": 0}

# Process monitoring.
PROCESS_POLL_SECONDS = 5.0
PROCESS_CPU_ALERT = 85.0
PROCESS_MEMORY_ALERT = 60.0
PROCESS_SUSPECT_NAMES = {
    "mimikatz.exe", "lazagne.exe", "nc.exe", "ncat.exe", "netcat.exe",
    "psexec.exe", "procdump.exe", "vssadmin.exe",
}
PROCESS_SUSPECT_ARGS = (
    "-enc", "-encodedcommand", "downloadstring", "frombase64string",
    "bypass", "invoke-webrequest", "bitsadmin", "certutil -decode",
)

# Realtime protection defaults.
REALTIME_DEBOUNCE = 1.0
REALTIME_SETTLE_BYTES = 2
ARCHIVE_EXTENSIONS = {".zip", ".rar", ".7z", ".tar", ".gz", ".cab", ".iso"}

# Containers that are legitimately high entropy; judging them by entropy only
# produces noise.
SKIP_ENTROPY_EXTENSIONS = ARCHIVE_EXTENSIONS | {
    ".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".ico",
    ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".flac", ".ogg", ".webm",
    ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".woff", ".woff2", ".ttf",
    ".dll", ".so", ".dylib", ".pyd", ".pyc", ".class", ".jar", ".apk",
}


def quick_scan_targets() -> list[Path]:
    """Critical locations that a quick scan visits."""
    home = Path.home()
    candidates: list[Path] = []
    if SYSTEM == "Windows":
        candidates += [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            Path(os.environ.get("TEMP", home / "AppData" / "Local" / "Temp")),
            Path(os.environ.get("APPDATA", home / "AppData" / "Roaming")),
            Path(os.environ.get("LOCALAPPDATA", home / "AppData" / "Local")),
            Path(os.environ.get("PROGRAMDATA", "C:/ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        ]
    elif SYSTEM == "Darwin":
        candidates += [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            Path("/tmp"),
            home / "Library" / "LaunchAgents",
            Path("/Library/LaunchAgents"),
        ]
    else:
        candidates += [
            home / "Downloads",
            home / "Desktop",
            home / "Documents",
            Path("/tmp"),
            Path("/var/tmp"),
            home / ".config" / "autostart",
        ]
    seen: set[Path] = set()
    for path in candidates:
        try:
            resolved = path.resolve()
        except OSError:
            continue
        if resolved.is_dir() and resolved not in seen:
            seen.add(resolved)
    return sorted(seen)


def full_scan_roots() -> list[Path]:
    """Roots used by a full system scan."""
    if SYSTEM == "Windows":
        roots = [Path(f"{letter}:/") for letter in "CDEFGHIJ" if Path(f"{letter}:/").exists()]
    elif SYSTEM == "Darwin":
        roots = [Path("/Users"), Path("/Applications"), Path("/tmp"), Path("/private/var/tmp")]
    else:
        roots = [Path("/home"), Path("/tmp"), Path("/var/tmp"), Path("/opt")]
    home = Path.home()
    if home.exists() and home not in roots:
        roots.insert(0, home)
    return roots


def user_data_dirs() -> list[Path]:
    """Folders the realtime monitor watches from the start."""
    home = Path.home()
    dirs = [home / "Downloads", home / "Desktop"]
    if SYSTEM == "Windows":
        temp = Path(os.environ.get("TEMP", home / "AppData" / "Local" / "Temp"))
        dirs.append(temp)
    else:
        dirs.append(Path("/tmp"))
    return [path for path in dirs if path.is_dir()]


def ensure_directories() -> None:
    """Create the writable directories the app expects."""
    for directory in (APP_DATA_DIR, QUARANTINE_DIR, LOG_DIR):
        directory.mkdir(parents=True, exist_ok=True)


def python_version_ok() -> bool:
    return sys.version_info >= (3, 11)
