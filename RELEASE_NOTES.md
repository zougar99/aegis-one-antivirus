# RELEASE NOTES — Aegis One

## 2026-12-02 — Baseline Hardening Update

### Added
- Core domain models: `ScanResult`, `Severity`, `DetectionEvidence`, `EngineHealth`.
- Normalized scan contract in `deep_system_scan` and `ScanOrchestrator`.
- SQLite schema bootstrap: `schema_version`, `foreign_keys=ON`, quarantine metadata columns migration.
- Hardened quarantine baseline: SHA256 before/after, unique item IDs, metadata sidecar, restore integrity check, explicit confirmation for restore/delete, audit events.
- Watchdog-based realtime monitor baseline: debounce/dedupe, bounded queue, background scanning, status/stats.
- Centralized config service in `config.py`: defaults, load/save, validation, env overrides (non-secret).
- Audit/security docs: `SECURITY_AUDIT.md`, `THREAT_MODEL.md`, `SECURITY_TEST_REPORT.md`, `PRIVACY_POLICY_DRAFT.md`, `INCIDENT_RESPONSE_GUIDE.md`.
- Product docs: `FEATURE_STATUS.md`, `KNOWN_LIMITATIONS.md`, `USER_GUIDE.md`, `INSTALLATION_GUIDE.md`, `PERFORMANCE_REPORT.md`.

### Changed
- UI redesign baseline (Tkinter): new navigation, honest engine/realtime status, threats/reports/quarantine/settings views backed by real data.
- Quarantine UI now uses `QuarantineManager` restore/delete with confirmation instead of manual file operations.
- README updated for honest baseline.

### Fixed
- Removed fake static "protection active" claims.
- Added `add_event` compatibility wrapper in DB manager.
- Isolated 35 corrupted modules into `legacy_corrupted/` with manifest.

### Known Gaps
- No AI/YARA/VT/updater/USB/service isolation.
- Realtime is path-limited user-mode baseline, not full endpoint protection.
- No signed installer/update pipeline.