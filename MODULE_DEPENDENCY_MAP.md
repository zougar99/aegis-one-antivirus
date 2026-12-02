# MODULE DEPENDENCY MAP

Date: 2026-12-02  
Scope: active first-party Python modules (excluding `legacy_corrupted/`, `legacy_scripts/` archives except manifests).  
Method: AST import scan + manual review of key modules.

## 1. High-Level Graph

```text
MASTER_ANTIVIRUS.py
  -> main_dashboard.py
  -> realtime_monitor.py (stub)
  -> notification_system.py
  -> tray_icon.py
  -> database_manager.py

main_dashboard.py (UI hub, high coupling)
  -> scan_orchestrator.py -> antivirus_engine.py -> deep_system_scan.py -> database_manager.py
                             antivirus_engine.py -> quarantine_manager.py -> database_manager.py
  -> database_manager.py
  -> settings_panel.py -> config/ui_theme/brand
  -> cyber_defense_audit.py -> deep_system_scan.SUSPICIOUS_PORTS/EXFIL_INDICATORS, psutil
  -> surveillance_radar.py -> psutil, winreg
  -> sandboxie_launcher.py
  -> ui_theme.py, brand.py

scan_orchestrator.py
  -> antivirus_engine.py (required)
  -> ai_risk_engine.py (optional, missing/corrupted)
  -> deep_learning_engine.py (optional, missing/corrupted)
  -> advanced_ai_detection.py (optional, missing/corrupted)

tests/test_smoke.py
  -> main_dashboard, scan_orchestrator, database_manager, deep_system_scan, quarantine_manager
```

## 2. Module Inventory (active)

| Module | Role | Key deps | Risk |
|---|---|---|---|
| `MASTER_ANTIVIRUS.py` | Desktop entrypoint | dashboard, realtime, tray, notifications | Low |
| `main_dashboard.py` | Tkinter UI monolith | many modules | **High coupling** |
| `scan_orchestrator.py` | Multi-engine fusion | antivirus_engine, optional AI engines | Medium |
| `antivirus_engine.py` | Signature/heuristic engine | deep_system_scan, quarantine_manager | Medium |
| `deep_system_scan.py` | Baseline scan implementation | database_manager | Medium |
| `quarantine_manager.py` | Basic quarantine | database_manager, shutil | Medium/High (file ops) |
| `database_manager.py` | SQLite persistence | sqlite3 | Medium |
| `config.py` | Static config constants | none | Low but limited |
| `settings_panel.py` | Settings/About windows | config, ui_theme | Low |
| `realtime_monitor.py` | Realtime stub | threading | **Incomplete** |
| `notification_system.py` | Notifications | optional win10toast/plyer | Low |
| `tray_icon.py` | Tray icon | pystray/PIL optional | Low |
| `cyber_defense_audit.py` | Audit checks | psutil, deep_system_scan indicators | Medium |
| `surveillance_radar.py` | Process/network/startup radar | psutil, winreg | Medium |
| `script_threat_analyzer.py` | Script analysis heuristics | stdlib | Low |
| `scan_result_normalizer.py` | Result normalization helper | stdlib | Low |
| `ai_security_module.py` | AI module glue (needs validation) | config, orchestrator | Medium |
| `validation_suite.py` | Validation checks | deep_system_scan, realtime_monitor | Medium |
| `ui_theme.py`, `brand.py` | Theme/branding | tkinter/PIL | Low |
| `render_aegis_icons.py` | Icon generation | PIL | Low |

## 3. Corrupted / Missing Dependencies
| Expected module | Status | Impact |
|---|---|---|
| `ai_risk_engine.py` | corrupted 0xFF (legacy) | AI risk signal unavailable |
| `deep_learning_engine.py` | corrupted 0xFF | Deep learning signal unavailable |
| `advanced_ai_detection.py` | corrupted 0xFF | Advanced AI signal unavailable |
| `update_manager.py` | corrupted 0xFF | No secure update flow |
| `virustotal_scanner.py` | corrupted 0xFF | No VT integration |
| `usb_scanner.py` | corrupted 0xFF | No USB scan |
| `scheduled_scanner.py` | corrupted 0xFF | No scheduler |
| `background_service.py` | corrupted 0xFF | No real service isolation |
| `anti_tamper_guard.py` | corrupted 0xFF | No tamper protection |
| `license_*.py` | corrupted 0xFF | No license system; do not claim licensing |

## 4. Coupling Hotspots
1. **`main_dashboard.py`** — imports/controls too much; should depend on service interfaces/viewmodels.
2. **`deep_system_scan.py` -> `database_manager.py`** — scan engine should emit results; persistence via service/repository.
3. **Global config constants** — no validation/migration/env layering.
4. **Optional engine imports** handled in orchestrator (good), but no formal `Engine` protocol/health contract.

## 5. Recommended Target Boundaries
```text
core/        models, config, events, errors, logging, interfaces
engine/      signature, static, heuristics, scoring, fusion, normalizer
scanner/     job orchestration, progress, cancellation, exclusions
quarantine/  policy, integrity, restore/delete
database/    migrations, repositories, backup/integrity
services/    scan_service, quarantine_service, settings_service
protection/  watcher, scheduler, resource manager
ui/          views/components bound to service contracts only
```

Migration rule: keep old modules working behind adapters until replaced by tested equivalents.