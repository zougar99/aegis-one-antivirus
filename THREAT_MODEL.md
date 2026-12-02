# THREAT MODEL — Aegis One

Date: 2026-12-02  
Product: Aegis One (Windows desktop antivirus prototype)

## 1. Assets
- User files scanned/quarantined
- Scan/threat/quarantine/event database (`av_data.db`)
- Configuration and policy files (`config/*.json`, env)
- Secrets/credentials (Telegram token, API keys, license/update keys) — should never be in repo
- Application binaries/scripts and update packages
- Logs and reports (may contain sensitive paths)

## 2. Trust Boundaries
- **User space UI** (Tkinter) ↔ **local scan engine** (same process today)
- **App** ↔ **filesystem** (read scan, move quarantine, delete only with policy)
- **App** ↔ **SQLite DB** (local)
- **App** ↔ **external services** (future: VT/threat intel/update server) — currently mostly inactive
- **Future**: UI process ↔ privileged service via authenticated named pipe

## 3. Threat Actors
- Opportunistic malware (ransomware, trojans, scripts)
- Local attacker with user-level access
- Malicious update/supply-chain attacker
- Insider/misconfigured user causing data loss
- Attacker exploiting parsing bugs (PE/PDF/archive/script)

## 4. STRIDE Analysis (selected)

| Threat | Example | Current Mitigation | Gap | Priority |
|---|---|---|---|---|
| Spoofing | Fake engine status / fake update | Engine health surfaced; honest UI | No signed updates, no service identity | High |
| Tampering | DB/config/quarantine tampering | FK/schema_version, gitignore secrets | No HMAC/ACL/DPAPI, no tamper guard | High |
| Repudiation | No audit for destructive actions | Events table exists | Incomplete audit trail, no immutable logs | Medium |
| Information disclosure | Secrets in zip/repo, path leakage in logs | .env.example, gitignore, no secret commit | Local secrets may exist; log redaction missing | Critical |
| Denial of service | Scan resource exhaustion, malformed file parser crash | Basic limits/try-except | No strict timeouts/resource budgets/fuzzing | High |
| Elevation of privilege | UI-triggered dangerous ops, service misconfig future | Minimal privileges today | No service boundary/IPC auth; subprocess allowlist weak | High |

## 5. Abuse Cases
- **False sense of security:** UI says protected when RT/AI inactive. *Mitigation:* honest status; no overclaims.
- **Malicious file disguised as benign:** scanner misses it. *Mitigation:* no 100% claim; layered detection; evidence; user review.
- **Quarantine restore of malware:** user restores without warning. *Mitigation:* confirmation + warning + re-scan before restore (planned).
- **Update hijack:** unsigned update installed. *Mitigation:* signed manifest + hash + rollback (planned, required).
- **Secret exfiltration via logs/support bundle:** tokens/paths logged. *Mitigation:* redaction, no secrets in config.

## 6. Security Requirements
- All detections explainable with evidence and confidence.
- Default action quarantine/review, not silent delete.
- No unsigned/unverified updates.
- No third-party file upload without explicit consent.
- Least privilege; service/UI split for privileged operations.
- Audit log for scan, quarantine, restore, delete, update, config changes.

## 7. Residual Risk
High. Baseline protects against simple known indicators/EICAR in controlled scope only. It does not provide comprehensive endpoint protection.