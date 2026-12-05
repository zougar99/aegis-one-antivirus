"""File integrity monitoring (FIM) — detect silent tampering with watched files.

Malware that survives often does so quietly: it rewrites a startup script, drops
a library next to a binary, or flips a bit in a config. A hash baseline turns
that into a finding.

The design constraint is that baselines must stay trustworthy, because a monitor
you can fool is worse than none:

* Baselines live in SQLite and store SHA-256, size and mtime. A file that
  changed but kept the same mtime (timestomping) still shows up because the hash
  is compared, not the clock.
* Verification is read-only. Nothing is restored or deleted — the result tells
  you *what* changed and leaves the decision alone, matching the read-only
  posture of the persistence audit.
* Hash failures (permission denied, file vanished, locked) are reported as
  errors per file, never silently counted as "clean".

Typical use: baseline `~/.ssh`, `~/.bashrc`, the app's own `config/` directory,
and the startup folders. Re-baseline deliberately after an intentional edit.
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Any, Callable, Dict, Iterable, List, Optional

DEFAULT_CHUNK = 1 << 20  # 1 MiB
MAX_FILE_BYTES = 200 * 1024 * 1024  # refuse to hash pathological files
DEFAULT_WATCH = [
    "~/.bashrc",
    "~/.bash_profile",
    "~/.profile",
    "~/.ssh",
    "~/.config/autostart",
]
SKIP_NAMES = {".git", "node_modules", "__pycache__", ".venv", "venv", ".cache"}


# ------------------------------------------------------------------ hashing ---
def sha256_file(path: str, *, chunk: int = DEFAULT_CHUNK) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def _expand(path: str) -> str:
    return os.path.abspath(os.path.expanduser(str(path)))


def iter_files(targets: Iterable[str], *, max_files: int = 5000) -> List[str]:
    """Expand files/directories into a flat, deduplicated file list."""
    seen: Dict[str, None] = {}
    for target in targets:
        root = _expand(target)
        if os.path.isfile(root):
            seen[root] = None
        elif os.path.isdir(root):
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_NAMES]
                for name in filenames:
                    seen[os.path.join(dirpath, name)] = None
                    if len(seen) >= max_files:
                        return sorted(seen)
        # a missing target is not an error here: verify() reports it as removed
    return sorted(seen)


def file_stamp(path: str) -> Dict[str, Any]:
    """Current signature of one file. Raises OSError when unreadable."""
    st = os.stat(path)
    if st.st_size > MAX_FILE_BYTES:
        raise OSError(f"file too large to hash ({st.st_size} bytes)")
    return {
        "path": path,
        "sha256": sha256_file(path),
        "size": int(st.st_size),
        "mtime": float(st.st_mtime),
    }


# ----------------------------------------------------------------- baseline ---
def create_baseline(db, targets: Optional[List[str]] = None, *,
                    name: str = "default",
                    progress: Optional[Callable[[int, int, str], None]] = None) -> Dict[str, Any]:
    """Hash `targets` and store the result under `name`, replacing any previous one."""
    targets = targets or DEFAULT_WATCH
    files = iter_files(targets)
    started = time.time()
    rows: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    for i, path in enumerate(files, 1):
        try:
            rows.append(file_stamp(path))
        except OSError as exc:
            errors.append({"path": path, "error": str(exc)})
        if progress:
            progress(i, len(files), path)
    with db._conn() as conn:
        conn.execute("DELETE FROM fim_baseline WHERE baseline = ?", (name,))
        conn.executemany(
            "INSERT INTO fim_baseline (baseline, path, sha256, size, mtime, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            [(name, r["path"], r["sha256"], r["size"], r["mtime"], started) for r in rows],
        )
        conn.commit()
    return {
        "baseline": name,
        "files": len(rows),
        "errors": errors,
        "targets": [_expand(t) for t in targets],
        "created_at": started,
        "duration": round(time.time() - started, 3),
    }


def baseline_summary(db, name: str = "default") -> Dict[str, Any]:
    with db._conn() as conn:
        row = conn.execute(
            "SELECT COUNT(*) AS n, MIN(created_at) AS created FROM fim_baseline WHERE baseline = ?",
            (name,),
        ).fetchone()
    return {
        "baseline": name,
        "files": int(row["n"] or 0) if row else 0,
        "created_at": (row["created"] if row else None),
    }


def list_baselines(db) -> List[Dict[str, Any]]:
    with db._conn() as conn:
        rows = conn.execute(
            "SELECT baseline, COUNT(*) AS n, MIN(created_at) AS created "
            "FROM fim_baseline GROUP BY baseline ORDER BY baseline"
        ).fetchall()
    return [
        {"baseline": r["baseline"], "files": int(r["n"] or 0), "created_at": r["created"]}
        for r in rows
    ]


# ------------------------------------------------------------------- verify ---
def verify(db, name: str = "default", *,
           progress: Optional[Callable[[int, int, str], None]] = None) -> Dict[str, Any]:
    """Compare the filesystem to the stored baseline.

    Returns changes grouped by kind: modified / added / removed / errors.
    """
    with db._conn() as conn:
        rows = conn.execute(
            "SELECT path, sha256, size, mtime FROM fim_baseline WHERE baseline = ?",
            (name,),
        ).fetchall()
    known = {r["path"]: dict(r) for r in rows}
    if not known:
        return {
            "baseline": name,
            "exists": False,
            "modified": [], "added": [], "removed": [], "errors": [],
            "checked": 0,
            "message": "No baseline yet — create one first.",
        }

    modified: List[Dict[str, Any]] = []
    removed: List[str] = []
    errors: List[Dict[str, str]] = []
    total = len(known)
    for i, (path, rec) in enumerate(sorted(known.items()), 1):
        if progress:
            progress(i, total, path)
        if not os.path.exists(path):
            removed.append(path)
            continue
        try:
            st = os.stat(path)
            current = sha256_file(path)
        except OSError as exc:
            errors.append({"path": path, "error": str(exc)})
            continue
        if current != rec["sha256"]:
            modified.append({
                "path": path,
                "old_sha256": rec["sha256"],
                "new_sha256": current,
                "old_size": rec["size"],
                "new_size": int(st.st_size),
                "old_mtime": rec["mtime"],
                "new_mtime": float(st.st_mtime),
                # clock unchanged but bytes changed => deliberate timestamp edit
                "timestomp": abs(float(st.st_mtime) - float(rec["mtime"])) < 0.001,
            })

    return {
        "baseline": name,
        "exists": True,
        "modified": modified,
        "added": added_files(db, name),
        "removed": removed,
        "errors": errors,
        "checked": total,
        "changed": len(modified) + len(removed),
        "summary": {
            "modified": len(modified),
            "removed": len(removed),
            "errors": len(errors),
        },
    }


def added_files(db, name: str = "default") -> List[str]:
    """New files inside the watched directories that were not in the baseline."""
    with db._conn() as conn:
        rows = conn.execute(
            "SELECT path FROM fim_baseline WHERE baseline = ?", (name,)
        ).fetchall()
    known = {r["path"] for r in rows}
    if not known:
        return []
    # derive the watched roots from the baseline itself
    roots = sorted({os.path.dirname(p) for p in known})
    extra: List[str] = []
    for root in roots:
        if not os.path.isdir(root):
            continue
        # only probe directories we actually recursed into (skip huge roots)
        try:
            if len(os.listdir(root)) > 2000:
                continue
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_NAMES]
            for fname in filenames:
                p = os.path.join(dirpath, fname)
                if p not in known:
                    extra.append(p)
    return sorted(extra)


def format_change(change: Dict[str, Any]) -> str:
    """One-line human description of a modified entry."""
    if change.get("timestomp"):
        return f"modified with unchanged timestamp — possible timestomp ({change['path']})"
    return f"modified ({change['path']})"


def score_changes(result: Dict[str, Any]) -> int:
    """0–100 risk estimate for a verify() result. Cheap, explainable."""
    score = 0
    if result.get("removed"):
        score += 35
    timestomps = [c for c in result.get("modified") or [] if c.get("timestomp")]
    if timestomps:
        score += 40
    score += min(30, 6 * max(0, len(result.get("modified") or []) - len(timestomps)))
    if result.get("added"):
        score += min(20, 3 * len(result["added"]))
    if result.get("errors"):
        score += 5
    return max(0, min(100, score))
