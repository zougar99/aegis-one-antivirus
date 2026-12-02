# ARCHITECTURE — Aegis One (Windows Antivirus Rebuild)

## 1. Goals

- Modular, testable, maintainable Windows desktop security app.
- Real backend data drives UI; no fake status.
- Safe defaults: no destructive actions without policy/confirmation.
- Performance-aware: bounded CPU/RAM, caching, incremental scanning.
- Future Linux portability by isolating platform-specific adapters.

## 2. High-Level Architecture

```text
+---------------------------+        IPC/Events        +-----------------------------+
|     Desktop UI (Tk/Py)    | <---------------------> |  Application Service Layer  |
|  Dashboard/Scan/Threats   |                         |  Scan/Protection/Update/DB  |
+---------------------------+                         +-----------------------------+
              |                                                     |
              |                                                     v
              |                                        +-----------------------------+
              |                                        |     Detection Engine         |
              |                                        | Signatures/YARA/Heuristic   |
              |                                        | PE/Script/Metadata/Scoring  |
              |                                        +-----------------------------+
              |                                                     |
              v                                                     v
+---------------------------+                         +-----------------------------+
|  Notification/Tray        |                         |  Data & Security Stores     |
|  User actions/status      |                         | SQLite, Quarantine, Logs    |
+---------------------------+                         +-----------------------------+
```

## 3. Proposed Module Layout

```text
Antivirus-AI-Scanner/
  core/                 # config, events, models, errors, utils
  engine/               # detection pipeline, scoring, rules, analyzers
  scanner/              # file/folder/system scan orchestration
  protection/           # realtime watcher, startup/process monitors (future)
  quarantine/           # isolate/restore/delete, integrity metadata
  database/             # sqlite schema, migrations, repositories
  services/             # scheduler, updater, notifications, performance
  ipc/                  # UI<->service contracts (future local socket/named pipe)
  performance/          # resource manager, throttling, profiles
  logging/              # structured logging, redaction
  ui/                   # components, pages, theme, viewmodels
  tests/                # unit/integration/smoke
  docs/                 # audit, roadmap, reports
  legacy_corrupted/     # quarantined corrupted originals (optional)
```

## 4. Core Contracts

### ScanResult
```json
{
  "file": "path",
  "sha256": "hex",
  "size": 123,
  "is_threat": false,
  "score": 0,
  "severity": "clean|low|medium|high|critical",
  "threat_name": "optional",
  "category": "optional",
  "reasons": [],
  "evidence": [],
  "engine": "signature|heuristic|yara|ai",
  "recommended_action": "ignore|quarantine|delete|review",
  "timestamp": "ISO-8601"
}
```

### Detection Pipeline
1. **Pre-filter**: size, extension, allowlist, cache hit.
2. **Identification**: SHA-256, file type/magic/PE metadata.
3. **Static analyzers**: signatures, YARA (optional), script heuristics, PE indicators.
4. **Scoring**: weighted evidence; threshold mapping; false-positive guardrails.
5. **Action**: report only by default; quarantine/delete only by policy + confirmation.
6. **Persist**: scan history, threat record, event log.

## 5. Data Model (SQLite)

Tables (initial):
- `scans` — id, started_at, finished_at, type, target, status, totals, profile.
- `scan_findings` — scan_id, path, sha256, score, severity, verdict, details_json.
- `threats` — id, first_seen, last_seen, name, category, severity, status.
- `quarantine` — id, original_path, quarantine_path, sha256, size, reason, created_at, restored_at.
- `events` — id, ts, level, source, message, details_json.
- `settings` — key, value_json, updated_at.
- `signature_meta` — id, version, source, sha256, signed, installed_at.

Migration strategy: `schema_version` table + ordered migrations.

## 6. Real-Time Protection Design

- **Primary:** filesystem events (watchdog/ReadDirectoryChangesW adapter) for create/modify/rename.
- **Queue:** bounded async queue, dedupe by path+mtime+size.
- **Scan:** targeted file scan only; no full-disk periodic rescans every 30s.
- **Reconciliation:** optional low-priority periodic scan for missed events.
- **Resilience:** service/watchdog auto-restart; UI can disconnect without stopping protection (target state).

## 7. Performance & Resource Manager

Profiles:
- **Low/Battery:** low concurrency, longer debounce, pause background scans.
- **Balanced:** default limits.
- **Maximum:** higher concurrency within safe caps.

Controls: max CPU target, max RAM budget, max concurrent scans, cache size, scan exclusions, IO throttling.

## 8. Security Boundaries

- Never disable Windows Defender or bypass OS protections.
- No unsigned kernel drivers.
- Update packages must be signed and verified before apply.
- Quarantine files stored with restricted permissions and integrity metadata.
- Least-privilege: UI runs as user; privileged operations isolated (future service).
- No secrets in repo; API keys via OS credential store/env/config outside VCS.

## 9. UI Architecture

- **Tkinter now** (works in current env) with componentized views/styles.
- **PySide6 target** for premium UX; migration path by keeping viewmodels/contracts separate.
- All UI data from backend repositories/services; no hardcoded fake counters.
- States: loading, empty, error, disabled, scanning, threat-found.

## 10. Testing Strategy

- Unit: engine scoring, signature match, quarantine DB, config migration.
- Integration: scan -> finding -> quarantine -> restore.
- Smoke: app launch, scan flow, settings persistence.
- Safety: EICAR test file only; never execute real malware.
- Performance: measure idle/scan CPU-RAM with psutil.

## 11. Limitations (Explicit)

- Not a replacement for Microsoft Defender or commercial EDR.
- No kernel-mode interception in this rebuild.
- No guarantee of detecting unknown/zero-day malware.
- AI detection is optional/plugin and disabled unless models/rules are present and verified.
