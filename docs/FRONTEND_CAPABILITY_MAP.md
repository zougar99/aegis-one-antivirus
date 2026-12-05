# Frontend Capability Map — Aegis One (PySide6 Migration)

Date: 2026-12-02  
Rule: **Only display features that are actually implemented and supported by the backend. Mark unavailable features as Coming Soon.**

## Backend Capability Snapshot (verified)

| Capability | Backend Status | Source | UI Treatment |
|---|---|---|---|
| Signature/heuristic file scan | Implemented (baseline) | `deep_system_scan.py`, `antivirus_engine.py` | Real scan actions + results |
| Scan orchestration + engine health | Partial | `scan_orchestrator.py` | Real engine health badges |
| SQLite scan/threat/quarantine/events history | Partial | `database_manager.py` | Real tables/stats |
| Quarantine move/restore/delete with confirm | Partial (hardened baseline) | `quarantine_manager.py` | Real list/actions with warnings |
| Realtime watchdog monitor (path-limited) | Partial | `realtime_monitor.py` | Real status/stats; clear "limited coverage" |
| Config load/save/validation | Partial | `config.py` | Real settings read/write for supported keys |
| AI/ML detection engines | Planned (corrupted) | `legacy_corrupted/*ai*` | Coming Soon / Unavailable |
| YARA / ClamAV / VirusTotal | Planned | none active | Coming Soon, opt-in only when implemented |
| Firewall / Network blocking | Planned | none | Coming Soon (read-only network info only if available) |
| Browser protection extension integration | Experimental/Planned | `browser_extension/` unvalidated | Coming Soon |
| USB security | Planned | corrupted `usb_scanner.py` | Coming Soon |
| Scheduled scans / automation | Planned | corrupted `scheduled_scanner.py` | Coming Soon |
| Signed updates | Planned | corrupted `update_manager.py` | Coming Soon |
| AI assistant | Planned | none | Coming Soon; local-only mode required |
| Reports export PDF/CSV/JSON | Partial/Planned | DB data exists; export not built | Phase 1: JSON/CSV, later PDF |
| System health (CPU/RAM/disk) | Partial | psutil views in Tkinter | Real read-only metrics |
| Notifications center | Partial | DB events | Real event feed; rules/quiet hours planned |

## Screen Mapping (Requested -> Real Capability)

| Requested Screen | Real Backend Now | Status Label | Notes |
|---|---|---|---|
| Overview | DB stats, engine health, RT status, scan actions | **Partial** | No fake protection %. |
| Protection | Engine health, RT status, config toggles | **Partial** | No claim of full coverage. |
| Scan Center | Quick/full/folder/file scan via existing orchestrator | **Partial** | Async worker + cancel needed. |
| Threat Detection | Findings from DB | **Partial** | Detailed evidence view needed. |
| Quarantine | Quarantine DB + manager restore/delete | **Partial** | Confirmation/integrity already baseline. |
| Firewall | None | **Coming Soon** | No WFP integration. |
| Network Security | Read-only psutil connections possible | **Coming Soon/Partial** | No blocking/reputation. |
| Privacy | Local config flags exist partially | **Partial** | Consent/retention UI needed. |
| System Health | psutil metrics available | **Partial** | Charts/history needed. |
| Scheduled Scans | None | **Coming Soon** | Scheduler missing. |
| Reports & History | DB history exists | **Partial** | Export pipeline needed. |
| Settings | config.py load/save | **Partial** | Validation/sections needed. |
| About Aegis One | Static + real version/engine status | **Implemented (simple)** | Must be honest. |
| AI Assistant | None | **Coming Soon** | No dangerous actions. |

## UI Rules (must enforce)
- No fake "Protected", "100%", or "Active" without real backend state.
- Long-running scans run in QThread/worker; UI thread never blocks.
- Destructive actions require confirmation dialogs.
- Every page has loading/empty/error states.
- Unsupported features visible as **Coming Soon** with explanation.
## Revision — 2026-12-05 (new features)

| Feature | Backend | Where |
|---|---|---|
| Archive inspection (zip/tar, nested, zip-bomb caps) | `archive_inspector.py` + `deep_system_scan.scan_bytes` | Scan results; Settings toggle |
| AES-256-GCM quarantine at rest | `quarantine_crypto.py` | Quarantine header pill, About matrix |
| SHA-256 allowlist / denylist | `verdicts.py` | Threat Detection ("Trust file"), Settings |
| Local threat intel (hash / pattern / filename) | `threat_intel.py` | Threat Intel page |
| Background scheduler | `schedule_runner.py` | Scheduled Scans pill |
| Diagnostics log | `aegis_log.py` | About → Diagnostics |
| CLI (scan/hash/intel/quarantine/config) | `aegis_cli.py` | Terminal / CI |
| Persistence / autoruns audit (read-only) | `persistence_audit.py` | Persistence page |
| Vulnerability scan of installed packages | `vuln_scan.py` | Vulnerabilities page |
| File integrity baselines (SHA-256, timestomp detection) | `file_integrity.py` + `fim_baseline` table | File Integrity page |

All of these are covered by tests: `test_verdicts`, `test_threat_intel`,
`test_scheduler`, `test_cli`, `test_persistence`, `test_vulnerabilities`,
`test_integrity` (79 tests total).

**Honest limits of the vulnerability page:** the advisory table in
`vuln_scan.py` is curated and static (13 package families, dated
`TABLE_VERSION`). It never contacts a network. A package outside the table is
reported as *not covered*, never as safe, and the UI shows that caveat on the
page itself.

**Honest limits of the integrity page:** baselines are only as good as the
moment they were taken. Verification is read-only — nothing is repaired or
deleted, and a changed file is reported, not blocked. Files that were
unreadable at baseline time are listed as errors, not as protected.
