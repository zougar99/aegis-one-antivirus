# TECHNICAL ROADMAP — Aegis One Rebuild

## Phase 0 — Audit & Stabilization (Done/In Progress)
- [x] Inventory files, detect corrupted modules, map imports.
- [x] Restore minimal runnable baseline (dashboard + basic scan).
- [x] Rebuild critical stubs: `deep_system_scan`, `quarantine_manager`, `settings_panel`, `realtime_monitor`.
- [x] Create `PROJECT_AUDIT.md`, `ARCHITECTURE.md`, `TECHNICAL_ROADMAP.md`.
- [ ] Move corrupted originals to `legacy_corrupted/` (with manifest) after approval.

## Phase 1 — Core Backend Foundation
- [ ] Create `core/` package: config, models, events, errors, constants.
- [ ] Create `database/` SQLite layer: schema, migrations, repositories.
- [ ] Create structured logging with rotation and redaction.
- [ ] Add settings model with validation and defaults.
- [ ] Wire UI to real DB-backed stats/history.

## Phase 2 — Detection Engine
- [ ] Implement `engine/` pipeline: prefilter -> identify -> analyze -> score -> action.
- [ ] SHA-256 hashing + cache.
- [ ] Signature rules (local JSON/YARA optional) with evidence.
- [ ] PE/static metadata checks (pefile optional).
- [ ] Script/obfuscation heuristics (integrate existing `script_threat_analyzer`).
- [ ] Confidence/severity scoring and false-positive guardrails.
- [ ] EICAR test validation.

## Phase 3 — Scanning & Quarantine
- [ ] Unified scanner service: quick/full/custom/folder/file.
- [ ] Async job queue with progress/cancel.
- [ ] Quarantine with DB metadata, integrity check, restore, secure delete.
- [ ] Exclusions and policy handling.

## Phase 4 — Real-Time Protection & Performance
- [ ] Filesystem watcher (watchdog adapter) with debounce/dedupe.
- [ ] Resource manager: Low/Balanced/Maximum profiles.
- [ ] CPU/RAM/concurrency limits and backpressure.
- [ ] Background service separation (Windows service/scheduled task strategy).

## Phase 5 — UI/UX Professionalization
- [ ] Componentized UI architecture and design tokens.
- [ ] Dashboard pages: Overview, Protection, Scanner, Threats, Quarantine, Performance, Updates, Logs, Settings.
- [ ] Real-time status indicators, empty/loading/error states.
- [ ] Notification center and tray integration.
- [ ] Accessibility: keyboard nav, contrast, focus states.

## Phase 6 — Updates, Packaging, Tests
- [ ] Update manager with signed manifest verification (no unsigned apply).
- [ ] PyInstaller build spec + installer (Inno Setup/MSIX evaluation).
- [ ] pytest suite: unit/integration/smoke/perf baseline.
- [ ] CI quality gate script.

## Phase 7 — Hardening & Future
- [ ] Threat intel integration (optional, API-key managed externally).
- [ ] Windows service/WSC integration evaluation.
- [ ] Linux adapter interfaces (no Linux impl now).
- [ ] Security audit and performance benchmark reports.

## Milestones & Acceptance

| Milestone | Acceptance Criteria |
|---|---|
| M1 Baseline | App launches, scan runs, no fake crash on missing optional modules. |
| M2 Real Data | Dashboard/history/quarantine/settings backed by SQLite. |
| M3 Detection | EICAR detected; scan results include reason/score/action; false-positive guardrails. |
| M4 Protection | Realtime watcher processes file events with bounded resource usage. |
| M5 Release Candidate | Tests pass, packaging builds, docs complete, limitations clearly stated. |

## Risks

- **Corrupted legacy modules** — many features unrecoverable; need rewrite.
- **Tkinter UX ceiling** — modern look possible but limited vs PySide6.
- **AV claims/legal risk** — must avoid overclaiming detection/protection.
- **Windows privileges/services** — proper service isolation requires careful admin/install design.
- **Performance** — Python scanning can be heavy; must use caching/throttling.