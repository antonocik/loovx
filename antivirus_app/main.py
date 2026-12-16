"""Entry point.

Two ways to start: no arguments opens the console, ``--scan PATH`` runs the same
engine headlessly (handy for CI and for servers without a display).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

APP_DIR = Path(__file__).resolve().parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import config


def check_dependencies() -> list[str]:
    """Return the import names that are missing, without raising."""
    missing: list[str] = []
    for module in ("customtkinter", "watchdog", "psutil"):
        try:
            __import__(module)
        except Exception:
            missing.append(module)
    return missing


def seed_signatures(database) -> int:  # type: ignore[no-untyped-def]
    """Load the bundled signatures the first time the database is used."""
    from database.db_manager import parse_signature_text

    if database.signature_count() > 0 or not config.SIGNATURE_SOURCE.exists():
        return 0
    return database.add_signatures(
        parse_signature_text(config.SIGNATURE_SOURCE.read_text(encoding="utf-8"), "starter")
    )


def headless_scan(targets: list[str], quarantine: bool) -> int:
    from core.detector import Detector
    from core.quarantine import QuarantineManager
    from core.scanner import ScanEngine, summarize
    from database.db_manager import DatabaseManager

    config.ensure_directories()
    database = DatabaseManager(config.DB_PATH)
    seed_signatures(database)
    detector = Detector(database)
    manager = QuarantineManager(database)
    engine = ScanEngine(database, detector, manager)

    def on_detection(detection, action) -> None:  # type: ignore[no-untyped-def]
        print(f"{detection.severity.upper():10} {detection.path}")
        print(f"           reason   {detection.summary}")
        print(f"           sha256   {detection.sha256}")
        print(f"           action   {action}")

    result = engine.run(
        "custom",
        [Path(target) for target in targets],
        on_detection=on_detection,
        quarantine_threats=quarantine,
    )
    for error in result.errors:
        print(f"warning: {error}", file=sys.stderr)
    print(summarize(result))
    database.close()
    return 0 if result.clean else 1


def attach_parent_console() -> None:
    """Windowed builds have no console; borrow the caller's when scanning."""
    if sys.platform != "win32" or not config.FROZEN:
        return
    try:
        import ctypes

        ctypes.windll.kernel32.AttachConsole(-1)  # ATTACH_PARENT_PROCESS
        # Stays open for the life of the process, so no context manager.
        sys.stdout = open("CONOUT$", "w", encoding="utf-8", buffering=1)  # noqa: SIM115
        sys.stderr = sys.stdout
    except Exception:  # noqa: S110 - a missing console is not worth failing over
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vigil",
        description=f"{config.APP_NAME} {config.APP_VERSION} - {config.APP_TAGLINE}",
    )
    parser.add_argument("--scan", nargs="+", metavar="PATH", help="scan the given paths without opening the GUI")
    parser.add_argument("--quarantine", action="store_true", help="with --scan, quarantine malicious matches")
    parser.add_argument("--version", action="store_true", help="print the version and exit")
    args = parser.parse_args(argv)

    if args.version:
        print(f"{config.APP_NAME} {config.APP_VERSION}")
        return 0
    if args.scan:
        attach_parent_console()
        return headless_scan(args.scan, args.quarantine)

    missing = check_dependencies()
    if missing:
        print("Missing dependencies: " + ", ".join(missing), file=sys.stderr)
        print("Install them with:  pip install -r requirements.txt", file=sys.stderr)
        return 2

    from ui.app_window import run

    run()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
