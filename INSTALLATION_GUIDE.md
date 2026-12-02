# INSTALLATION GUIDE — Aegis One (Prototype)

## Requirements
- Windows 10/11 (tested on Windows dev environment)
- Python 3.11+ recommended
- pip

## Developer/Local Run
```powershell
cd Antivirus-AI-Scanner(1)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python MASTER_ANTIVIRUS.py
```

## Optional Dependencies
- `watchdog`: realtime filesystem monitoring (already in requirements; recommended)
- `pefile`: PE metadata/static analysis support (present)
- `cryptography`: future signing/integrity features (present)
- PySide6/PyQt6: not required for current Tkinter baseline

## Configuration
- Copy `config/.env.example` to `config/.env` for local secrets (do not commit).
- App config is stored in `config/app_config.json` (local, gitignored).

## Build (Experimental)
- PyInstaller specs exist: `Aegis_One.spec`, `AI_Antivirus_Pro.spec`.
- Before packaging, ensure secrets, `.venv`, `av_data.db`, `quarantine/`, caches, and local config are excluded.
- No signed installer/release pipeline is currently verified.

## Uninstall (Local)
- Stop the app.
- Remove the project folder/venv.
- Optionally remove local `%APPDATA%`/project data if created by future versions. Current baseline stores most data inside project folder.