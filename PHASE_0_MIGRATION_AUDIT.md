# PHASE 0 — MIGRATION AUDIT & CLEANUP (Aegis One)

Date: 2026-12-02  
Branch: `migration/aegis-one-rebuild`  
Baseline backup: `C:\Users\werlist99\Desktop\Antivirus-AI-Scanner(1)_backup_20261202_193411.zip`  
Git baseline: `1760c8d` (Phase 0 cleanup) + `4e1754a` (baseline hardening)

## Locked Decisions (acknowledged)
- Product: **Aegis One Antivirus**
- Frontend target: **PySide6** (not yet installed; PyQt6 present in env)
- Backend: **Python**
- Architecture: modular, layered, cross-platform
- Initial target: **Windows 10/11**, future: **Linux**
- Database: **SQLite**
- Design: Premium Dark Cybersecurity, Teal `#2DD4BF`, Cyan `#38BDF8`

## 1. Existing Project Analysis (verified)

### Working baseline (verified)
- App launches: `python MASTER_ANTIVIRUS.py` (Tkinter baseline).
- Tests: **16/16 PASS** (`python -m unittest discover -s tests -p "test*.py"`).
- Signature/heuristic scan + EICAR detection working.
- SQLite persistence working (`scans/findings/quarantine/events/settings`, `schema_version`, WAL, FK ON).
- Quarantine baseline hardened (SHA256 before/after, metadata, confirm restore/delete, audit events).
- Realtime monitor baseline implemented with watchdog (path-limited user-mode; not full protection).
- UI redesigned baseline with honest engine/realtime status.

### Corrupted / missing (verified)
- **35 Python modules** were 0xFF-corrupted; isolated in `legacy_corrupted/` with `manifest.json`. Not restored (no trusted backup/source).
- Missing/unavailable capabilities due to corruption: AI engines, update manager, VT, USB scanner, scheduler, sandbox, anti-tamper, boot guard, license/admin, advanced tools, background service.
- No PySide6 UI. Current UI is Tkinter monolith (`main_dashboard.py`).
- No service/UI privilege separation, no authenticated IPC.
- No signed update pipeline. No YARA/ClamAV/threat intel integrations active.
- No cross-platform adapters; Windows assumptions in parts of code.

### Security weaknesses (verified)
- Secrets/sensitive files may exist locally by name (`config/.env`, key/token files) — gitignored, but rotation required if exposed.
- No DPAPI/credential vault, no ACL hardening for quarantine/config, no log redaction/rotation policy enforcement.
- No dependency lock/SBOM/pip-audit CI gate.
- 29+ silent `except Exception: pass` patterns previously observed; some remain in legacy/non-critical paths.

### Documentation vs reality
- Old docs had overclaims; README and audit docs updated to be honest.
- Feature status tracked in `FEATURE_STATUS.md`; limitations in `KNOWN_LIMITATIONS.md`.

## 2. Migration Strategy (applied)

- **Backup**: full zip created before Phase 0 destructive moves.
- **Git**: repo initialized; baseline commits created.
- **Migration branch**: `migration/aegis-one-rebuild` created from hardened baseline.
- **Legacy isolation**: corrupted modules in `legacy_corrupted/`, emergency scripts in `legacy_scripts/` with manifests.
- **No blind overwrite**: existing Tkinter app remains functional; new architecture scaffold created under `src/aegis_one/`.
- **Business logic separation**: planned; current logic still coupled in legacy modules. New `src/aegis_one/` layers created as target.

## 3. Target Architecture Scaffold (created)

```text
src/aegis_one/
  core/                 # domain models, config, events, interfaces, exceptions
  application/          # scan/protection/quarantine/update/reporting use cases
  engine/               # signature/yara/heuristic/pe/script/scoring/orchestration
  infrastructure/       # sqlite, repositories, logging, cache, credential storage
  platform/
    common/             # capability detection, interfaces
    windows/            # windows adapters
    linux/              # linux adapters (future)
  ui/                   # PySide6 viewmodels/widgets/pages/themes/navigation
  integrations/         # VT, ClamAV, Telegram, local/external AI
tests/
  unit/
  integration/
```

## 4. Phase 0 Quality Gate

| Check | Result |
|---|---|
| Unit/smoke tests | PASS (16/16) |
| Compile key modules | PASS |
| No tracked secrets | PASS (`git ls-files` check) |
| Corrupted modules isolated | PASS (35, manifest) |
| Backup exists | PASS |
| Migration branch | PASS |

## 5. Next Step — Phase 1 (Core Architecture)

Do **not** jump ahead to UI/integrations before core contracts are stable.

Phase 1 deliverables:
1. `core/models` (ScanResult, Threat, QuarantineItem, EngineHealth, ScanJob).
2. `core/interfaces` (DetectionEngine, ScanService, QuarantineService, EventBus, ConfigProvider).
3. `core/errors`, `core/events`, `core/config`.
4. Adapter layer to wrap existing legacy scanner/quarantine/DB so old app keeps working.
5. Unit tests for core contracts and adapters.

Blocked/risky items requiring decision:
- **PySide6 install**: locked decision is PySide6; env currently has PyQt6. Install PySide6 in venv? (recommended)
- **Secrets rotation**: local `.env`/keys/tokens must be rotated if ever exposed; I cannot read or rotate them automatically.
- **Corrupted module restoration**: only from trusted backup/source; otherwise rewrite by contract.