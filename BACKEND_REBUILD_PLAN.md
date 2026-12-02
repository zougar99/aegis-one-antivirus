# BACKEND REBUILD PLAN

Date: 2026-12-02  
Goal: establish a stable, modular, testable backend foundation before frontend redesign.

## Guiding Rules
- Do not claim protection/detection without real engine health and tests.
- Keep existing working baseline functional during migration.
- No silent `except: pass`; log/propagate with context.
- No destructive file action without policy/confirmation.
- No secrets in repo; signed updates only.

## Phase A — Audit & Safety (done / in progress)
- [x] Inventory and classify files.
- [x] Isolate 35 corrupted 0xFF modules in `legacy_corrupted/` with manifest.
- [x] Archive emergency/duplicate scripts in `legacy_scripts/`.
- [x] Add `.gitignore` and `.env.example`; keep secrets untracked.
- [x] Regenerate icons and remove obvious UI overclaims.
- [x] Produce audit reports.
- [ ] Add pre-commit/CI secret scan and forbidden-claims check.

## Phase B — Core Domain Foundation
- [ ] Create `core/` package:
  - `models.py`: `ScanResult`, `Severity`, `DetectionEvidence`, `EngineHealth`, `RecommendedAction`.
  - `errors.py`: typed errors (ScanError, EngineUnavailable, QuarantineError, ConfigError).
  - `events.py`: event types/constants.
  - `interfaces.py`: Protocols for detection engine, scanner, quarantine, repository.
- [ ] Add `scan_result_normalizer.py` integration (or move to core) so all engines emit the same shape.
- [ ] Ensure every scan result includes: file path, sha256, size, detection status, risk score, severity, detection method, evidence, reasons, timestamp, recommended action, engine health.

## Phase C — Engine & Orchestration
- [ ] Refactor `ScanOrchestrator` to use engine adapters and `ScanResult`.
- [ ] Engine availability detection + health model (active/disabled/error).
- [ ] Independent engine execution with timeout, exception isolation.
- [ ] Weighted fusion with explainable evidence; avoid double-counting identical heuristics as independent confirmation.
- [ ] Confidence calculation, false-positive guardrails, scan cancellation.
- [ ] Performance metrics per engine (time, errors, timeouts).

## Phase D — Database & Persistence
- [ ] Add schema versioning/migrations.
- [ ] Repository pattern for scans/findings/quarantine/events/settings.
- [ ] Foreign keys ON, transaction management, integrity checks.
- [ ] Backup/recovery and safe DB init (not on every trivial op).
- [ ] Persist engine health and scan metadata.

## Phase E — Scanning System
- [ ] Unified ScanService: quick/full/custom/folder/file/removable/scheduled.
- [ ] Async jobs, progress callbacks, cancellation token.
- [ ] File size limits, exclusions, duplicate scan prevention, SHA256 cache, incremental scanning.
- [ ] Never execute suspicious files.

## Phase F — Configuration & Security
- [ ] Central config service: defaults, validation, migrations, env vars, import/export.
- [ ] Secure credential storage abstraction (Windows DPAPI/Credential Manager where appropriate).
- [ ] Path validation and safe file ops for quarantine/delete/restore.
- [ ] Structured logging with redaction and rotation.

## Phase G — Testing & Quality Gates
- [ ] pytest + unittest compatibility; `tests/` layout by domain.
- [ ] Required: EICAR, clean file, corrupted file, missing file, permission error, scan cancellation, DB recovery, quarantine ops, engine failure, config migration.
- [ ] Add lint/type/security checks (ruff/mypy/pip-audit) when deps accepted.
- [ ] CI gate: tests green before build/release.

## Phase H — Frontend (after backend stable)
- [ ] UI reads from service/viewmodel contracts only.
- [ ] Pages: Overview, Protection, Scanner, Threats, Quarantine, Performance, Updates, Logs, Settings.
- [ ] Empty/loading/error states, real engine health, honest score explanation.
- [ ] Tray/notifications; PySide6 evaluation after Tkinter baseline stabilizes.

## Immediate Next Implementation (this session if possible)
1. `core/models.py` + `core/__init__.py` with ScanResult/Severity/Evidence.
2. Normalize `deep_system_scan.scan_file` and `ScanOrchestrator.scan_file` to include required fields.
3. Add simple config service wrapper and DB schema_version bootstrap.
4. Add tests for ScanResult normalization and engine health.