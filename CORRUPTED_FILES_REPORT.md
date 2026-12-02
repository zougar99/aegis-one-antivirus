# CORRUPTED FILES REPORT

Date: 2026-12-02  
Detection rule: Python file whose first 256 bytes are all `0xFF` => classified corrupted/unrecoverable.

## Summary
- **Corrupted files detected:** 35
- **Action taken:** moved to `legacy_corrupted/` (no deletion)
- **Manifest:** `legacy_corrupted/manifest.json` (sha256, size, original path, moved_to, timestamp)
- **Restore status:** **not restored** (no git history, no backup, no usable pycache for these originals)

## Corrupted Files
| Original | Size (bytes) | Notes |
|---|---:|---|
| `advanced_ai_detection.py` | 25203 | Advanced AI detector; orchestrator now falls back |
| `advanced_security_tools.py` | 37647 | UI tools module unavailable |
| `advanced_threat_protection.py` | 34728 | Advanced protection unavailable |
| `ai_risk_engine.py` | 16367 | AI risk engine unavailable |
| `anti_tamper_guard.py` | 6215 | Anti-tamper unavailable |
| `background_service.py` | 33110 | Background/service logic unavailable |
| `boot_guard.py` | 5601 | Boot guard unavailable |
| `build.py` | 6609 | Build script unavailable |
| `complete_security_suite.py` | 56283 | Suite module unavailable |
| `custom_notification.py` | 25141 | Notification variant unavailable |
| `deep_learning_engine.py` | 36931 | Deep learning engine unavailable |
| `emergency_malware_cleanup.py` | 7572 | Emergency cleanup unavailable |
| `encrypted_script_detector.py` | 29613 | Script detector module unavailable |
| `enhanced_feature_extractor.py` | 34024 | ML feature extractor unavailable |
| `exclusions_manager.py` | 24308 | Exclusions manager unavailable |
| `extra_security_tools.py` | 34472 | Tools module unavailable |
| `feature_extractor.py` | 21168 | Feature extractor unavailable |
| `force_delete.py` | 39677 | Force delete unavailable (dangerous if restored; needs review) |
| `incident_response_tools.py` | 4778 | IR tools unavailable |
| `install.py` | 26711 | Installer logic unavailable |
| `license_admin.py` | 2205 | License admin unavailable |
| `license_manager.py` | 23916 | License manager unavailable |
| `maximum_protection.py` | 42599 | Protection bundle unavailable |
| `mega_security_tools.py` | 47144 | Tools bundle unavailable |
| `pro_security_tools.py` | 33447 | Tools bundle unavailable |
| `sandbox_analyzer.py` | 33973 | Sandbox unavailable |
| `scan_performance_optimizer.py` | 25193 | Perf optimizer unavailable |
| `scheduled_scanner.py` | 22065 | Scheduler unavailable |
| `security_hardening_tools.py` | 17708 | Hardening tools unavailable |
| `telegram_bot_integration.py` | 7093 | Telegram integration unavailable |
| `tools/render_brand_icons.py` | 3330 | Legacy icon tool corrupted; replaced by active `render_aegis_icons.py` |
| `ultimate_security.py` | 51874 | Protection bundle unavailable |
| `update_manager.py` | 20437 | Updater unavailable |
| `usb_scanner.py` | 18785 | USB scan unavailable |
| `virustotal_scanner.py` | 28197 | VT integration unavailable |

## Impact
- **Detection capability degraded**: orchestrator runs with signature/heuristic baseline only.
- **Product claims must be downgraded**: no “AI fusion active” unless engines are actually loaded.
- **Operational features missing**: update, VT, USB, scheduler, sandbox, anti-tamper, boot guard, service hardening.
- **UI tool launchers** referencing corrupted modules will fail or should be hidden/disabled.

## Safe Recovery Policy
1. Do **not** guess original code.
2. Restore only from trusted backup/git/source.
3. If unavailable, rewrite module from contract/spec with tests.
4. Any restored security-sensitive module (license, updater, force delete, anti-tamper) requires code review and threat model before enabling.