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
| Syntax highlighting (17 languages) + code viewer | `ui/theme/syntax.py`, `ui/widgets/codeview.py` | Code Inspector, code dialog |
| Heuristic code risk scoring (composition-based) | `Code Inspector` page | Code Inspector |

All of these are covered by tests: `test_verdicts`, `test_threat_intel`,
`test_scheduler`, `test_cli`, `test_persistence`, `test_vulnerabilities`,
`test_integrity`, `test_syntax`, `test_performance`, `test_build_config` (123 tests total).

**Honest limits of the vulnerability page:** the advisory table in
`vuln_scan.py` is curated and static (13 package families, dated
`TABLE_VERSION`). It never contacts a network. A package outside the table is
reported as *not covered*, never as safe, and the UI shows that caveat on the
page itself.

**Honest limits of the integrity page:** baselines are only as good as the
moment they were taken. Verification is read-only — nothing is repaired or
deleted, and a changed file is reported, not blocked. Files that were
unreadable at baseline time are listed as errors, not as protected.

## Revision — 2026-12-05 (UI/UX, performance, code surfaces)

| Change | Where | Measured |
|---|---|---|
| Lazy page construction (only the visible page is built) | `main_window._ensure_page` | startup 483 → 133 ms, widgets 2462 → 240 |
| Bounded icon pixmap cache | `theme/icons._PIXMAP_CACHE` | 1250× faster on repeat requests |
| Visibility-gated polling (`VisiblePoller`) | `ui/components/lifecycle.py` | hidden pages stop timers, idle CPU 0.00 % |
| Duotone vector icon set (42 glyphs, 2× HiDPI) | `theme/icons.py` | crisp 16–32 px, tintable |
| Multi-resolution app icon (16 px → 1024 px + .ico) | `render_aegis_app_icon.py` | 12 sizes, real PNG-compressed .ico |
| Syntax engine + CodeView | `theme/syntax.py`, `widgets/codeview.py` | 5000 lines highlighted in ~217 ms |
| Code Inspector page (viewer + honest scoring) | `pages/code_inspector.py` | malware sample 100, deploy script 0 |

**Honest limits of the code surfaces:** the highlighter is a line-local lexer,
not a parser — multi-line strings and nested template literals are not tracked.
Risk scoring is composition-based heuristics: it flags *combinations*
(download→execute, encoded blobs, hidden launches, persistence writes) and
returns 0 for ordinary code, but it is not a verdict engine and the page says so
in its footer.

## Packaging

| Artifact | How | Notes |
|---|---|---|
| Windows x64 build | `.github/workflows/build-release.yml` + `aegis_one.spec` | Tests must pass on Windows first; tag push publishes a Release |
| Version resource | `build/version_info.txt` | Properties → Details fields; assert-matched to the app version by `test_build_config` |
| One-file build | `AEGIS_ONEFILE=1` | Opt-in: re-extracts ~90 MB per launch, slower start |

UPX is disabled on purpose — a compressed executable is a classic antivirus
false-positive trigger, and shipping an AV that looks packed would defeat itself.
The build is unsigned, so SmartScreen warns about an unknown publisher; that is
documented in BUILD_EXE.md rather than hidden.
