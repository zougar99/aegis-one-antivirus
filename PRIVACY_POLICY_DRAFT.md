# PRIVACY POLICY DRAFT — Aegis One (Prototype)

**Status:** Draft for development/review. Not legal advice.  
**Effective date:** TBD

## 1. Overview
Aegis One is a desktop security prototype. This draft describes intended privacy behavior. Actual behavior must match implemented controls before release.

## 2. Data Processing Principles
- **Local-first by default.** Scans, findings, quarantine metadata, and events are stored locally in SQLite.
- **No silent uploads.** Files, hashes, or samples must not be uploaded to third-party services without explicit user opt-in.
- **Minimum necessary.** Collect only data needed for security features selected by the user.
- **Transparency.** Show what is collected, why, where stored, and retention period.

## 3. Data Categories
| Category | Examples | Default | User Control |
|---|---|---|---|
| Scan data | file paths, hashes, scan results | Local | Retention/clear logs |
| Threat data | detections, evidence, timestamps | Local | Export/delete |
| Quarantine data | original path, quarantine path, hash, reason | Local | Restore/delete |
| Diagnostics | app errors, performance metrics | Local | Opt-in share |
| External reputation | hash/URL/domain query | Off | Explicit opt-in per service |
| Telemetry | usage/health metrics | Off (proposed) | Explicit opt-in |

## 4. Third-Party Services
Before enabling VirusTotal/threat intel/update telemetry:
- show vendor name, data sent, purpose, retention;
- obtain explicit consent;
- allow revocation;
- provide local-only mode.

## 5. Retention & Deletion
- Provide settings for log retention and one-click cleanup.
- Quarantine deletion must be explicit and auditable.
- Export/report features must redact secrets.

## 6. Security
- Secrets stored via secure OS mechanism (planned: DPAPI/Credential Manager), never plain JSON/source.
- Logs redacted for tokens/keys/sensitive personal data where possible.
- Access controls for quarantine and config directories (planned hardening).

## 7. Children / Sensitive Use
Not intended for unmanaged collection of personal data. Avoid scanning/uploading personal files to external services without informed consent.

## 8. Changes
Policy changes must be versioned and shown to users before enabling new data flows.