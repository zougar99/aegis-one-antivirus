# PERFORMANCE REPORT — Aegis One (Baseline)

Date: 2026-12-02  
Environment: local dev workspace, Python 3.14, Windows user-mode.

## Measurements (Smoke/Dev)
- Test suite: `16 tests, 0.617s, OK` (`unittest discover`).
- Scan scope: small local files and EICAR string tests; not representative of full-disk scan.
- Realtime monitor: watchdog observer + bounded queue (500) + debounce (3s/path) + 50MB realtime file size cap.

## Current Controls
- Bounded realtime queue (`maxsize=500`) with drop counter.
- Debounce/dedupe by path.
- Realtime skips quarantine/.git/__pycache__ and files > 50MB.
- SQLite WAL mode and synchronous=NORMAL.

## Not Measured / Missing
- Full system scan throughput and memory profile.
- CPU/RAM budgets under sustained load.
- Disk I/O throttling.
- Large file/archive/PDF/script parser performance.
- False-positive rate on clean corpus.
- Startup/idle resource baseline on clean Windows install.

## Recommendation
Before production claims, add profiling harness, benchmark corpus, resource budgets, and CI performance regression checks.