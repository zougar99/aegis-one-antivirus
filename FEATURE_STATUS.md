# FEATURE STATUS — Aegis One

Date: 2026-12-02  
Baseline: Python 3 / Tkinter, Windows user-mode prototype.

## Status Legend
- **Implemented**: present, wired, covered by basic tests or verified manually.
- **Partial**: present but limited/incomplete.
- **Experimental**: prototype quality, not reliable for production.
- **Planned**: not implemented.

## Feature Matrix

| Area | Feature | Status | Notes |
|---|---|---|---|
| Core | ScanResult model & normalization | Implemented | `core/models.py`, orchestrator/deep_scan emit normalized fields. |
| Core | SQLite persistence | Partial | scans/findings/quarantine/events/settings; basic schema_version; no full migration/repository layer. |
| Detection | Signature/heuristic scan | Implemented | Baseline `deep_system_scan` + `antivirus_engine`; EICAR detected. |
| Detection | AI/Deep/Advanced engines | Planned | Original modules corrupted; orchestrator reports unavailable honestly. |
| Detection | YARA/PE static/entropy/threat intel | Planned | pefile/cryptography installed, not integrated into pipeline. |
| Scanning | Quick/Full/Folder/File scan UI | Partial | UI actions exist; async jobs/cancel/pause/resource budgets incomplete. |
| Scanning | Hash cache/incremental/dedupe | Planned | Not implemented. |
| Realtime | Watchdog filesystem monitor | Partial | `realtime_monitor.py` uses watchdog when available, debounce/dedupe/bounded queue, background scan; monitors configured paths only; no enforcement/service. |
| Quarantine | Hardened quarantine baseline | Partial | SHA256 before/after, unique ID, metadata sidecar, restore/delete confirmation, audit events; no ACL/DPAPI/HMAC, no secure delete overwrite, no service isolation. |
| Process/Network monitoring | Read-only visibility | Partial | psutil-based views exist; no persistence diffing/tamper response. |
| USB security | Device/autorun/removable scan | Planned | `usb_scanner.py` corrupted. |
| Updates | Signed manifests/rollback | Planned | `update_manager.py` corrupted; no secure update flow. |
| Config | Centralized config defaults/load/save | Partial | `config.py` load/save/validate/env overrides; no schema migrations/DPAPI secrets. |
| UI | Tkinter dashboard redesign | Partial | New nav/pages, real DB data, honest engine status; not full component system/accessibility/i18n/Qt. |
| Notifications | Local events/notification center | Partial | DB events shown; Windows toast/tray optional; no rules/quiet hours/Telegram. |
| Browser extension | Manifest/assets | Experimental | Present but not validated end-to-end. |
| AI assistant | Explain threats/reports | Planned | No model/provider integration; must not take dangerous actions. |
| Privacy | Local-first defaults | Partial | No cloud upload in baseline; privacy center/consent UI not implemented. |
| Testing | Smoke/contract/quarantine/config tests | Implemented | 16 tests passing; no fuzzing/perf/CI gate. |
| Packaging | PyInstaller specs exist | Partial | Specs present; no signed installer/release pipeline/rollback verified. |

## Explicit Non-Claims
- No 100% detection or guaranteed protection.
- Not a replacement for Microsoft Defender or mature commercial AV.
- Realtime monitoring is path-limited user-mode baseline, not kernel/EDR coverage.
