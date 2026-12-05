"""Per-file verdicts: a SHA-256 allowlist and denylist.

Antivirus heuristics produce false positives, and the honest answer is not "turn
the scanner off" — it is "this exact file, identified by content hash, is
trusted" or "is blocked". Verdicts are keyed by SHA-256 so renaming or moving
the file does not evade (or inherit) them.

Storage lives in config (`file_verdicts`), so it survives restarts and is
inspectable/exportable as plain JSON.
"""

from __future__ import annotations

import hashlib
import os
from typing import Dict, List, Optional, Tuple

VALID = {"trusted", "blocked"}


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _load() -> Dict[str, str]:
    try:
        import config

        data = config.load_config().get("file_verdicts") or {}
        return {k: v for k, v in data.items() if v in VALID}
    except Exception:
        return {}


def _save(verdicts: Dict[str, str]) -> bool:
    try:
        import config

        cfg = config.load_config()
        cfg["file_verdicts"] = verdicts
        return config.save_config(cfg)
    except Exception:
        return False


def get(sha256: str) -> Optional[str]:
    return _load().get((sha256 or "").lower())


def set_verdict(sha256: str, verdict: str) -> Tuple[bool, str]:
    sha = (sha256 or "").lower().strip()
    if not sha or len(sha) != 64:
        return False, "not a SHA-256"
    if verdict not in VALID:
        return False, f"verdict must be one of {sorted(VALID)}"
    data = _load()
    data[sha] = verdict
    ok = _save(data)
    return ok, "saved" if ok else "could not write config"


def clear(sha256: str) -> Tuple[bool, str]:
    sha = (sha256 or "").lower().strip()
    data = _load()
    if sha not in data:
        return False, "no verdict for that hash"
    del data[sha]
    ok = _save(data)
    return ok, "cleared" if ok else "could not write config"


def set_for_path(path: str, verdict: str) -> Tuple[bool, str, str]:
    """Trust or block a file by path; returns (ok, message, sha256)."""
    try:
        sha = file_sha256(path)
    except Exception as exc:  # noqa: BLE001
        return False, f"cannot hash file: {exc}", ""
    ok, msg = set_verdict(sha, verdict)
    return ok, msg, sha


def all_verdicts() -> List[Dict[str, str]]:
    return [{"sha256": k, "verdict": v} for k, v in sorted(_load().items())]


def export(path: str) -> int:
    import json

    items = all_verdicts()
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"format": "aegis-verdicts-v1", "items": items}, fh, indent=2)
    return len(items)


def import_file(path: str, merge: bool = True) -> Tuple[int, int]:
    """Import verdicts; returns (imported, skipped)."""
    import json

    try:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception:
        return 0, 0
    items = payload.get("items") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return 0, 0
    data = _load() if merge else {}
    imported = skipped = 0
    for it in items:
        if not isinstance(it, dict):
            skipped += 1
            continue
        sha = str(it.get("sha256", "")).lower()
        verdict = it.get("verdict")
        if len(sha) != 64 or verdict not in VALID:
            skipped += 1
            continue
        data[sha] = verdict
        imported += 1
    _save(data)
    return imported, skipped
