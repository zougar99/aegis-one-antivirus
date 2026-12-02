# UI Migration Notes — Tkinter Baseline to Qt (PySide6/PyQt6)

## Current State
- Functional Tkinter dashboard with real SQLite-backed data and honest engine status.
- PySide6 not installed in environment; PyQt6 detected. Migration should be planned, not blind.

## Recommendation
1. Keep backend/domain services independent of Tkinter.
2. Introduce service/viewmodel layer: `ScanService`, `QuarantineService`, `SettingsService`, `EventService`.
3. Build Qt UI in parallel (`ui_qt/`) using same contracts.
4. Migrate page by page: Overview -> Scanner -> Threats -> Quarantine -> Settings.

## Target Qt Architecture
- PySide6/PyQt6 frontend
- Signals/slots for scan progress, engine health, notifications
- QThread/QRunnable workers for scans
- Model/View for tables (threats, quarantine, history)
- QSS/theme tokens mapped from `ui_theme.py`
- i18n via Qt Linguist / translation files (FR/EN/AR, RTL)

## Risks
- Big-bang rewrite breaks working baseline.
- Threading bugs if UI updated from worker threads.
- Packaging size increases with Qt.

## Immediate Next Steps
- Extract UI data calls behind service interfaces.
- Add missing empty/loading/error components in Tkinter.
- Add screenshot capture/tests for key flows.
- Prototype one Qt page (Overview) only after service layer is stable.