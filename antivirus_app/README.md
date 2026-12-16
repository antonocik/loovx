# Vigil — local antivirus console

A desktop antivirus for Windows, Linux and macOS: a scanner with three detection
layers, an encrypted quarantine, real-time file monitoring and a process monitor,
all driven by a dark CustomTkinter interface. Nothing leaves the machine — no
cloud lookups, no telemetry.

![Dashboard](docs/dashboard.png)

![Scan page](docs/scan.png)

## What it really does

| Area | Behaviour |
|---|---|
| Signatures | SHA-256 of every file, matched against a SQLite table you own |
| Static heuristics | double extensions (`.pdf.exe`), high entropy, ransom-note names, PE packer sections, writable+executable sections, missing import tables, PowerShell/script markers |
| YARA | `data/rules.yar`, compiled at start-up, six starter rules |
| Scan modes | quick (critical folders), full (all roots), custom (file or folder) |
| Progress | live percentage, current path, counters, pause/resume, stop |
| Quarantine | file is moved out, XORed with a SHA-256 keystream, metadata kept in SQLite; restore is byte-exact |
| Real-time | watchdog observer on Downloads, Desktop and temp; scans a file once it stops growing |
| Processes | psutil polling for known tool names, encoded-PowerShell command lines, binaries running from temp/download folders, runaway CPU or memory |
| Exclusions | files and folders, honoured by every scan and by real-time monitoring |
| Updates | signature refresh from a local JSON/CSV file or an HTTP(S) URL |
| History | every scan and every detection, with mode, target, duration, reason and action |

## What it does not do

Read this before trusting it with anything important.

- **No kernel filter driver.** Real-time protection is a user-space `watchdog`
  observer. A file is judged *after* it lands and stops growing, so it can already
  have been executed. Protection that intercepts an open before it completes needs
  a signed filesystem minifilter; that is out of scope for a Python app.
- **No signature feed.** The bundled set is the inert EICAR test file plus two
  illustrative `Demo.*` entries. Detection quality is exactly the quality of the
  rules you load.
- **No unpacking.** A payload inside a zip or a packed installer is not emulated,
  so a signature inside an archive will not be seen.
- **Quarantine is obfuscation, not strong crypto.** XOR with a SHA-256 keystream
  stops accidental execution; it is not AES and does not resist a determined
  attacker with access to the key file.
- **No self-protection.** Nothing prevents another process from editing the
  database, the rules or the key.

## Install

Requires Python 3.11 or newer.

```bash
cd antivirus_app
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows (PowerShell)
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Linux also needs the Tk runtime, which is a system package rather than a pip one:

```bash
sudo apt install python3-tk          # Debian/Ubuntu
sudo dnf install python3-tkinter     # Fedora
```

On a headless server the GUI cannot open a window; use `--scan` instead.

## Run

```bash
python main.py                 # open the console
python main.py --version
python main.py --scan ~/Downloads --quarantine
```

`--scan` prints one block per detection and exits `1` when anything was found, so
it drops into scripts and CI. The GUI and the CLI share the same engine, database
and quarantine.

## Windows build without Python

`dist/loovtools-setup-0.3.0.exe` (from the releases page) already contains a frozen
`Vigil.exe` with its interpreter, Tcl/Tk, CustomTkinter and YARA inside. Nothing has
to be installed on the target machine; the setup drops it in
`Program Files\loovtools\vigil`. Uninstalling keeps `%APPDATA%\Vigil` so the
quarantine and the scan history survive.

To rebuild that bundle from Linux:

```bash
sh installer/build-vigil-wine.sh   # WinPython under Wine -> PyInstaller -> bundled tree
sh installer/build.sh              # then the NSIS installer that packs it
```

## Prove that detection works (EICAR)

The EICAR test file is an inert string that every scanner is supposed to detect.
It is safe to create.

Linux / macOS:

```bash
mkdir -p ~/vigil-test
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > ~/vigil-test/eicar.com
python main.py --scan ~/vigil-test
```

Windows (PowerShell):

```powershell
$s = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
New-Item -ItemType Directory -Force "$env:USERPROFILE\vigil-test" | Out-Null
Set-Content -Path "$env:USERPROFILE\vigil-test\eicar.com" -Value $s -NoNewline
python main.py --scan "$env:USERPROFILE\vigil-test"
```

Expected result: one `MALICIOUS` block whose `sha256` starts with
`275a021bbfb6489e...`, reported by both the signature table and the YARA rule.

Then, in the GUI:

1. Dashboard → **Quick scan** (or Scan → **Custom folder…** and pick the folder).
2. The detection appears in the results table and the file lands in **Quarantine**.
3. Quarantine → select the entry → **Restore** puts the file back byte for byte;
   **Delete permanently** shreds it from the vault.

Two more things worth trying:

- `report.pdf.exe` — a double extension is reported as *suspicious* without needing
  any signature.
- Turn on **Real-time file monitoring**, then drop an EICAR file into `~/Downloads`
  and watch the toast appear and the file disappear into quarantine.

## Project layout

```
antivirus_app/
├── main.py                    entry point, GUI or headless scan
├── requirements.txt
├── config.py                  paths, limits, heuristic lists, scan presets
├── core/
│   ├── scanner.py             walk + thread pool + pause/stop + progress
│   ├── detector.py            SHA-256, entropy, PE checks, script checks, YARA
│   ├── realtime.py            watchdog observer, debounce, quarantine on match
│   ├── process_monitor.py     psutil polling and alerts
│   └── quarantine.py          keystream encryption, store, restore, delete
├── database/
│   └── db_manager.py          SQLite schema and every query the app makes
├── ui/
│   ├── app_window.py          window, sidebar, seven pages, event pump
│   └── components.py          stat cards, tables, progress panel, toasts
├── data/
│   ├── signatures.json        starter hashes (EICAR + demo entries)
│   └── rules.yar              six starter YARA rules
└── tests/
    ├── test_core.py           29 engine tests, no display needed
    └── test_gui.py            2 window smoke tests, skipped without a display
```

Threading model: the Tk main loop never touches the disk. Scans run on a
`ThreadPoolExecutor`, the watcher and process monitor own their threads, and every
callback posts to a `queue.Queue` that the UI drains with `after()`. That is why
the window keeps repainting while a full scan runs.

## Where the data lives

| Item | Linux | Windows | macOS |
|---|---|---|---|
| Database, quarantine, key | `~/.local/share/vigil/` | `%APPDATA%\Vigil\` | `~/Library/Application Support/Vigil/` |

Set `VIGIL_DATA_DIR=/some/path` to relocate everything (handy for tests).
The SQLite file holds `signatures`, `scan_logs`, `detections`, `quarantine`,
`whitelist` and `settings`.

## Tests

```bash
python -m unittest discover -s tests -v          # engine only, works headless
xvfb-run -a python -m unittest discover -s tests  # also runs the GUI tests on CI
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: tkinter` | install the system Tk package (see Install) |
| `ImportError: libtk8.6.so` | same cause: a partial Tk install; reinstall `python3-tk` |
| YARA shows "unavailable" | `pip install yara-python` failed to build; the other layers still work |
| "file is locked, cannot remove" | the file is in use by another process; the entry is rolled back, try again later |
| Scan of `/` or `C:\` is slow | expected: full scan walks every readable file up to 64 MiB |
| Permission denied warnings | normal on system directories; they are counted as errors, not crashes |

## Licence

MIT, same as the rest of this repository.
