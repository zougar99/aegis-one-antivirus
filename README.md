<p align="center">
  <img src="assets/brand/aegis-one-logo.png" alt="Aegis One Antivirus" width="720" />
</p>

# Aegis One Antivirus

Aegis One is a Windows desktop antivirus prototype combining signature/heuristic scanning, quarantine, SQLite history, and a modular dashboard. It includes a legacy Tkinter UI and a new PySide6 premium UI (migration in progress). **It is not a production/commercial AV and does not guarantee detection of unknown malware.**

## Current Status (honest)

- **Working baseline:** signature/heuristic scan, SQLite scan history/findings/events, hardened quarantine manager (SHA256, confirm restore/delete), config load/save, legacy Tkinter dashboard.
- **PySide6 frontend (real backend wiring):** Overview, Scan Center (Quick/Full/Custom, QThread worker), Threat Detection, Quarantine, Notifications, Reports/History (JSON/CSV export), Settings (supported keys only). Unsupported pages are clearly marked "Coming Soon".
- **Partially available / missing:** real-time protection is only a basic watchdog stub (not full enforcement), no firewall/WFP, no network blocking, no signed update pipeline, no scheduler backend, no PDF export, no full settings categories.
- **Unavailable due corrupted legacy modules (35 files quarantined in `legacy_corrupted/`):** advanced AI/ML engines, updater, VT integration, USB scan, scheduler, sandbox/license/telegram and other advertised modules. No corrupted code is guessed/restored.

## Run

### PySide6 UI (new, migration in progress)
```powershell
git clone https://github.com/zougar99/aegis-one-antivirus.git
cd aegis-one-antivirus
python -m pip install -r requirements.txt
python run_pyside6_ui.py
```

### Legacy Tkinter UI (baseline)
```powershell
python MASTER_ANTIVIRUS.py
```

Alternative:
```powershell
python main_dashboard.py
```

## Command line

The same backend, without the GUI — for scripts, CI and scheduled tasks:

```bash
python aegis_cli.py scan path/to/folder     # exit 0 clean, 1 threats, 3 error
python aegis_cli.py scan file.bin --json -o report.json
python aegis_cli.py hash suspicious.bin
python aegis_cli.py intel --list
python aegis_cli.py intel --add-filename "invoice_*.pdf" --name "Invoice lure"
python aegis_cli.py quarantine list
python aegis_cli.py config --set scan_archives=false
```

Exit codes are stable: `0` clean, `1` threats found, `2` usage error, `3` scan error.

## Feature notes

- **Archives** — zip/tar (and .jar/.docx style containers) are opened in memory,
  members are scanned with the same heuristics, archives nested two levels deep
  are followed, and expansion is capped to stop zip bombs. Toggle in Settings.
- **Quarantine encryption** — each isolated file is sealed with AES-256-GCM under
  a per-install key (`config/quarantine.key`, mode 0600). Restores verify the
  SHA-256 of the decrypted bytes, so a tampered blob or a lost key is refused
  rather than written out corrupted. Without the `cryptography` package the app
  still quarantines and says so.
- **Verdicts** — a false positive can be trusted by SHA-256 instead of turning
  scanning off; a known-bad file can be blocked even if heuristics miss it.
  Managed in Settings → Allowlist / denylist, or from a finding.
- **Threat intel** — import JSON bundles of hashes/patterns/filename globs. No
  feed is downloaded automatically; `Threat Intel` also re-checks findings
  already in the database.
- **Scheduler** — runs while the app is open, catches up a slot missed while it
  was closed (within 6 h), and never runs two scans at once.
- **Persistence audit** — lists every autorun location on the machine (Windows
  Run keys, Winlogon, IFEO debuggers, startup folders, services, scheduled
  tasks, WMI consumers; Linux XDG autostart, systemd, cron, shell profiles;
  macOS launchd/login items) and scores each one. Read-only: nothing is
  disabled or deleted from this page.
- **Vulnerability scan** — compares installed Python package versions against a
  bundled advisory table and lists the exact fixed version plus the upgrade
  command. Static and offline by design (13 package families, table dated in
  the UI). Packages outside the table are shown as *not covered*, not as safe.
- **File integrity** — SHA-256 baselines per file, verified on demand. Detects
  modified / removed / newly added files, including edits that keep the original
  timestamp (timestomping). Read-only: nothing is repaired or deleted.
- **Code inspector** — opens scripts with syntax highlighting for 17 languages
  (Python, PowerShell, shell, JS/TS, C#, Java, C/C++, Go, Rust, SQL, JSON, YAML,
  and more), line numbers and search. Known-abused API calls (`IEX`,
  `DownloadString`, `os.system`, `Runtime.getRuntime`, …) are highlighted before
  you read the line. Nothing is ever executed.
- **Performance** — pages are built lazily, icons are cached, and polling stops
  when a page is hidden. Startup is ~130 ms and idle CPU is 0.00 % with the
  window open.

## Windows executable

Prebuilt Windows builds are attached to the repository's **Releases**. To build
one locally or trigger a release, see [BUILD_EXE.md](BUILD_EXE.md):

```bash
git tag v2.8.0 && git push origin v2.8.0   # builds + publishes via Actions
```

The build is unsigned, so SmartScreen will warn about an unknown publisher on
first run. That warning is accurate — see BUILD_EXE.md.

## Tests

```powershell
python -m unittest tests.test_smoke -v
```

`tests/test_smoke.py` includes an EICAR detection check (safe test string, not real malware).

Full suite: 123 tests across smoke, CLI, verdicts, threat intel, scheduler,
persistence, vulnerabilities, quarantine hardening and UI contracts.

## Architecture (current)

- `main_dashboard.py` - Tkinter dashboard UI
- `scan_orchestrator.py` - scan orchestration; missing engines are disabled gracefully
- `deep_system_scan.py` - signature/heuristic scanner (rebuilt baseline)
- `quarantine_manager.py` - basic quarantine (rebuilt baseline)
- `database_manager.py` - SQLite persistence (scans/findings/quarantine/events/settings)
- `ui_theme.py` - design tokens/theme
- `config.py` - configuration

## Security & Hygiene Notes

- Do **not** commit secrets. Use `config/.env.example` as template; keep real `config/.env` local.
- If a Telegram bot token or any secret was shared in a zip/archive, **rotate it immediately**.
- Do not claim "100% protection" or guaranteed detection. UI/status should reflect real engine health.
- Corrupted modules must be restored from trusted backup/source before enabling related features.

## Known Limitations

- 35 corrupted modules prevent advanced AI, updater, VT, USB scan, scheduler, hardening, sandbox, and other advertised features.
- Quarantine is basic (no hardened ACL/service isolation/integrity ledger yet).
- Realtime protection is a limited user-mode watchdog, not kernel/EDR/full real-time enforcement.
- PySide6 UI is the current premium desktop UI; the legacy Tkinter dashboard remains available as a baseline.
- Reports export is JSON/CSV only (no PDF); notifications have no persisted read-state; settings cover supported keys only.
