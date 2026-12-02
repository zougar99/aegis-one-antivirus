# Aegis One Antivirus

Aegis One is a Windows desktop antivirus prototype (Tkinter) combining signature/heuristic scanning, quarantine, SQLite history, and a modular dashboard. **It is not a production/commercial AV and does not guarantee detection of unknown malware.**

## Current Status (honest)

- **Working baseline:** dashboard UI, signature/heuristic scan, quarantine (basic), scan history, events, quarantine manager, cyber/resource views.
- **Partially available:** AI/ML engines and many advanced modules are currently unavailable in this workspace because 34 `.py` files are corrupted (`0xFF`) and no backup/git history was found.
- **Real-time protection:** basic monitor stub only; no full filesystem watcher/enforcement yet.

## Run

```powershell
cd "C:\Users\werlist99\Desktop\Antivirus-AI-Scanner(1)"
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
