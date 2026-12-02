# USER GUIDE — Aegis One (Prototype)

## What Aegis One Is
Aegis One is a Windows desktop antivirus prototype. It provides baseline signature/heuristic scanning, quarantine, scan history, and an honest status dashboard. It does **not** guarantee detection or replace Microsoft Defender/commercial AV.

## Getting Started
1. Install Python 3.11+ (3.14 tested in dev).
2. Install dependencies: `pip install -r requirements.txt`
3. Run: `python MASTER_ANTIVIRUS.py`

## Main Pages
- **Overview**: protection score (indicative), engine health, recent activity, scan actions.
- **Protection**: detection engine availability and realtime monitor status.
- **Scanner**: quick/full/folder scan. Results show score, severity, evidence, recommended action.
- **Threats**: detected findings from database.
- **Quarantine**: isolated files. Restore requires confirmation and integrity check; delete requires confirmation.
- **Performance**: local CPU/RAM/process/resource visibility.
- **Reports**: recent scan/threat summary from local DB.
- **Notifications**: event/threat log.
- **Settings**: local config summary and settings panel.

## Scanning
- Use Quick/Full/Folder scan from Overview/Scanner.
- EICAR test string is detected by baseline signature test.
- Default action is report/review; quarantine only through explicit action/policy.

## Quarantine
- Quarantined files are moved to `quarantine/` with metadata and SHA256.
- **Restore** only if you trust the file. App blocks restore on integrity mismatch or existing destination.
- **Delete** permanently removes quarantined file after confirmation.

## Realtime Monitor
- User-mode watchdog baseline. Monitors configured paths only (Downloads/Desktop/Documents by default).
- It detects create/modify/move events and scans files in background.
- Not kernel-level protection. Status is shown honestly.

## Privacy & Safety
- Local-first: scan data stored in local `av_data.db`.
- No file uploads to third parties without explicit opt-in (external integrations not active by default).
- Do not place secrets in repo. Use `config/.env.example` as template.