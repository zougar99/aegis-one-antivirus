# INCIDENT RESPONSE GUIDE — Aegis One (Prototype)

## Purpose
Provide a basic, safe response process for suspected malware detection or app security incident. This is an operational draft, not legal/compliance advice.

## Severity Levels
- **SEV-1 Critical:** active compromise/ransomware/data exfil suspected, system integrity at risk
- **SEV-2 High:** confirmed malware detected, containment needed
- **SEV-3 Medium:** suspicious file/behavior, needs review
- **SEV-4 Low:** false positive/benign anomaly

## Detection Sources
- Scan findings (EICAR/signature/heuristic)
- Quarantine events
- Realtime watcher alerts (when implemented)
- User report
- Update/integrity alerts

## Response Workflow
1. **Triage**
   - Confirm alert source and engine health.
   - Capture file path, SHA256, score, severity, evidence, timestamp.
   - Do not execute suspected file.

2. **Contain**
   - Default action: quarantine/review per policy.
   - Disconnect network only if user/admin decides and SEV-1/2 warrants it.
   - Preserve evidence (hash, logs, DB records).

3. **Eradicate**
   - Remove/quarantine confirmed malicious artifact after confirmation.
   - Check startup, scheduled tasks, suspicious processes (read-only checks first).
   - Re-scan affected locations.

4. **Recover**
   - Restore only verified clean backups/files.
   - Rebuild/rotate secrets if compromise suspected.
   - Validate system and app integrity.

5. **Post-Incident**
   - Record timeline, root cause, actions, outcome.
   - Add detection rule/test case for regression (safe fixtures only).
   - Update audit/risk docs.

## Evidence to Collect
- `av_data.db` records (scans/findings/quarantine/events)
- Application logs (redacted)
- File hash (SHA256), size, path, detection evidence
- Engine status and app version

## Safety Rules
- Never upload user files to third parties without explicit consent.
- Never claim full remediation/clean state without verification.
- Use isolated VM for any malware analysis; never run real malware on host.