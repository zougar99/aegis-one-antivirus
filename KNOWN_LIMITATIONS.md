# KNOWN LIMITATIONS — Aegis One

- **Prototype only**: not production/commercial endpoint protection. No 100% detection guarantee.
- **Corrupted legacy modules**: 35 original Python modules were 0xFF-corrupted and moved to `legacy_corrupted/`; features depending on them are unavailable until restored/rebuilt from trusted source.
- **Detection coverage**: baseline signature/heuristic only. No YARA, no ML models loaded, no sandbox, no cloud reputation by default.
- **Realtime protection**: watchdog user-mode monitor on configured paths only; debounce/dedupe/bounded queue; no kernel driver, no WFP/minifilter, no tamper-proof service.
- **Quarantine**: hardened baseline (hash/metadata/confirmation/audit) but not OS-grade isolation. No DPAPI/HMAC key management, no ACL hardening, no secure overwrite deletion.
- **Updates**: no signed update mechanism. Do not install unsigned updates.
- **Secrets**: `.env`/key/token files may exist locally; they must not be committed/packaged. Rotate any exposed secrets.
- **Privileges**: UI and scans run in same user process. No service/UI privilege separation.
- **Testing**: 16 unit/smoke tests pass; no fuzzing, no adversarial malware corpus, no performance/load certification.
- **UI**: Tkinter baseline; partial accessibility/i18n/RTL; not all requested pages backed by real backends.
- **External integrations**: VirusTotal/Telegram/AI providers are not active safe defaults; external submission requires explicit user consent and secure credential storage.