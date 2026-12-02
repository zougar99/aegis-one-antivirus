# SECURITY FINDINGS

Date: 2026-12-02  
Scope: active codebase after Phase 0 cleanup.  
Severity scale: Critical / High / Medium / Low / Info.

## Findings

| ID | Severity | Finding | Evidence | Impact | Recommendation |
|---:|---|---|---|---|---|
| SF-001 | Critical | **Sensitive files present locally** | `config/.env`, `config/anti_tamper_secret.key`, `config/license_secret.key`, `config/license_token.dat`, `config/telegram_bot.json` exist by name (contents not inspected) | Secret exposure if zipped/shared/committed | Rotate exposed secrets, keep local only, ensure `.gitignore`, add pre-commit secret scan; never package secrets |
| SF-002 | Critical | **Corrupted security modules unavailable** | 35 0xFF files moved to `legacy_corrupted/` incl. anti_tamper, update, license, boot guard, sandbox | Advertised protections may be absent | Do not claim features; restore/rewrite from spec with tests and review |
| SF-003 | High | **Realtime protection is stub** | `realtime_monitor.py` heartbeat only; UI previously implied active protection | False sense of security | Show real status (`inactive/stub`), implement watchdog watcher + service boundary |
| SF-004 | High | **No signed update mechanism** | `update_manager.py` corrupted; no signature verification flow in active code | Supply-chain/update tampering risk | Implement Ed25519-signed manifest, verify before apply, rollback, no unsigned updates |
| SF-005 | High | **Quarantine not hardened** | `quarantine_manager.py` basic move + `.meta`; no ACL/DPAPI/HMAC ledger | Restore/delete abuse, tampering | Add path validation, ACLs, integrity metadata, confirmation, audit log, secure delete policy |
| SF-006 | Medium | **Silent exception handling** | 29 `except Exception: pass` in active modules | Errors hidden, degraded detection/ops | Log structured errors with context; narrow exceptions; surface engine health |
| SF-007 | Medium | **Dangerous file deletion paths** | `os.remove` used in `deep_system_scan.py`, `main_dashboard.py`, `validation_suite.py`, tests | Accidental/data-destructive behavior | Require explicit policy/confirmation; allowlist temp/test paths; never auto-delete user data by default |
| SF-008 | Medium | **No privilege separation / IPC** | UI and scanning in same user process | UI compromise can affect scan actions | Target service/UI split; named pipe IPC with auth; least privilege |
| SF-009 | Medium | **Config integrity/validation limited** | `config.py` constants; no schema validation/migrations/signing | Misconfig or tampering may affect behavior | Central config service, schema validation, safe defaults, migrations, integrity checks |
| SF-010 | Medium | **Logging/redaction policy missing** | Logs/events may include paths | Sensitive info disclosure in logs/support bundles | Structured logging, redaction, rotation, access controls |
| SF-011 | Low | **Overclaim/documentation drift** | Older docs contain strong claims; README improved but audit needed across all surfaces | User trust/compliance risk | CI/doc lint for forbidden claims; “indicatif, no 100% guarantee” |
| SF-012 | Low | **Dependency/supply-chain hygiene incomplete** | No lockfile/pip-audit/CI gate in active baseline | Vulnerable deps may enter | Pin deps, add pip-audit/ruff/mypy/pytest in CI |

## Immediate Mitigations Applied During Current Session
- Regenerated icons; fixed static “Protection active” to engine-health-based limited status.
- Added `.gitignore` patterns for env/keys/token/db/cache; created `config/.env.example`.
- README rewritten with honest limitations.
- Corrupted modules isolated into `legacy_corrupted/` with manifest.
- Smoke tests pass (5/5), including EICAR.

## Not Assessed / Requires Dedicated Test
- Kernel/driver claims (none should exist).
- Windows service hardening, PPL, ETW/WFP, minifilter — not implemented.
- Malware detection efficacy beyond smoke/EICAR. No real malware executed.