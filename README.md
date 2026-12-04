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
cd "C:\Users\werlist99\Desktop\Antivirus-AI-Scanner(1)"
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

## Tests

```powershell
python -m unittest tests.test_smoke -v
```

`tests/test_smoke.py` includes an EICAR detection check (safe test string, not real malware).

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

- 34 corrupted modules prevent advanced AI, updater, VT, USB scan, scheduler, hardening, sandbox, and other advertised features.
- Quarantine is basic (no hardened ACL/service isolation/integrity ledger yet).
- Realtime protection is not a full watcher/service.
- Tkinter UI is functional; PySide6 may be considered for a future premium desktop UX.
