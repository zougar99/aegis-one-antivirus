"""Local threat-intelligence indicators.

A scanner that only knows a dozen hard-coded byte patterns ages badly. This
module lets an operator load indicators — extra hash signatures, filename
patterns and text patterns — from a local JSON bundle, and matches them against
the database and against files during a scan.

The format is deliberately simple and inspectable:

.. code-block:: json

    {
      "format": "aegis-threat-intel-v1",
      "version": 3,
      "indicators": [
        {"type": "sha256", "value": "d41d8...", "name": "Known dropper", "severity": "critical"},
        {"type": "pattern", "value": "MZ8Ev32", "name": "Emotet loader stub"},
        {"type": "filename", "value": "invoice_*.pdf.exe", "name": "Invoice lure"}
      ]
    }

Nothing is downloaded automatically — Aegis One has no update channel, and
silently fetching intel would contradict the "local only" promise. Bundles are
imported explicitly by the user and can be exported for sharing/backup.

Matching rules:
  * ``sha256``  — exact file hash, the most reliable indicator
  * ``pattern`` — case-sensitive byte/text substring searched in the first 2 MB
  * ``filename``— fnmatch glob on the basename (``*`` and ``?``)

Every indicator carries a name and severity so a hit produces a readable
finding instead of "something matched".
"""

from __future__ import annotations

import fnmatch
import json
import os
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

FORMAT = "aegis-threat-intel-v1"
VALID_TYPES = {"sha256", "pattern", "filename"}
VALID_SEVERITIES = {"critical", "high", "medium", "low"}
_STORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config", "threat_intel.json")


# --------------------------------------------------------------------- store ---
def _empty() -> Dict[str, Any]:
    return {"format": FORMAT, "version": 0, "updated_at": None, "indicators": []}


def load_bundle(path: Optional[str] = None) -> Dict[str, Any]:
    target = path or _STORE
    try:
        with open(target, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("indicators"), list):
            data.setdefault("format", FORMAT)
            data.setdefault("version", 0)
            return data
    except Exception:
        pass
    return _empty()


def save_bundle(bundle: Dict[str, Any], path: Optional[str] = None) -> bool:
    target = path or _STORE
    try:
        os.makedirs(os.path.dirname(target), exist_ok=True)
        out = {
            "format": FORMAT,
            "version": int(bundle.get("version") or 1),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "indicators": list(bundle.get("indicators") or []),
        }
        with open(target, "w", encoding="utf-8") as fh:
            json.dump(out, fh, indent=2, ensure_ascii=False)
        return True
    except Exception:
        return False


def _clean(indicator: Dict[str, Any]) -> Optional[Dict[str, str]]:
    if not isinstance(indicator, dict):
        return None
    itype = str(indicator.get("type", "")).lower().strip()
    value = str(indicator.get("value", "")).strip()
    if itype not in VALID_TYPES or not value:
        return None
    if itype == "sha256":
        value = value.lower()
        if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            return None
    severity = str(indicator.get("severity", "high")).lower()
    if severity not in VALID_SEVERITIES:
        severity = "high"
    return {
        "type": itype,
        "value": value,
        "name": str(indicator.get("name") or value[:40]),
        "severity": severity,
    }


# ------------------------------------------------------------------ importing ---
def import_indicators(items: Iterable[Dict[str, Any]], merge: bool = True) -> Tuple[int, int]:
    """Add indicators to the local bundle. Returns (imported, rejected)."""
    bundle = load_bundle() if merge else _empty()
    existing = {(i.get("type"), i.get("value")) for i in bundle["indicators"]}
    imported = rejected = 0
    for raw in items:
        item = _clean(raw)
        if item is None:
            rejected += 1
            continue
        key = (item["type"], item["value"])
        if key in existing:
            continue
        bundle["indicators"].append(item)
        existing.add(key)
        imported += 1
    if imported:
        bundle["version"] = int(bundle.get("version") or 0) + 1
        save_bundle(bundle)
    return imported, rejected


def import_file(path: str, merge: bool = True) -> Tuple[int, int, str]:
    """Import a JSON bundle (or a plain list of indicators)."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except Exception as exc:  # noqa: BLE001
        return 0, 0, f"cannot read file: {exc}"
    items = payload.get("indicators") if isinstance(payload, dict) else payload
    if not isinstance(items, list):
        return 0, 0, "expected a list of indicators"
    imported, rejected = import_indicators(items, merge=merge)
    return imported, rejected, "ok"


def export_bundle(path: str) -> int:
    bundle = load_bundle()
    ok = save_bundle(bundle, path)
    return len(bundle["indicators"]) if ok else 0


def clear() -> bool:
    return save_bundle(_empty())


# ------------------------------------------------------------------- matching ---
class Matcher:
    """Compiled indicator set; cheap to reuse across many files."""

    def __init__(self, bundle: Optional[Dict[str, Any]] = None):
        data = bundle if bundle is not None else load_bundle()
        self.version = int(data.get("version") or 0)
        self.by_hash: Dict[str, Dict[str, str]] = {}
        self.by_name: List[Dict[str, str]] = []
        self.by_pattern: List[Dict[str, str]] = []
        for raw in data.get("indicators") or []:
            item = _clean(raw)
            if not item:
                continue
            if item["type"] == "sha256":
                self.by_hash[item["value"]] = item
            elif item["type"] == "filename":
                self.by_name.append(item)
            else:
                self.by_pattern.append(item)

    def __len__(self) -> int:
        return len(self.by_hash) + len(self.by_name) + len(self.by_pattern)

    def match_hash(self, sha256: str) -> Optional[Dict[str, str]]:
        return self.by_hash.get((sha256 or "").lower())

    def match_name(self, path: str) -> List[Dict[str, str]]:
        """Glob on the basename, also against the stem for double extensions.

        A pattern like ``invoice_*.pdf`` should catch the lure ``invoice_x.pdf.exe``
        — matching only the full basename misses it because ``*`` is greedy and
        the real extension is ``.exe``. We therefore also test the name with its
        final extension removed.
        """
        base = os.path.basename(path or "")
        low = base.lower()
        stem, _ext = os.path.splitext(base)
        candidates = {base, low, stem, stem.lower()}
        hits = []
        for item in self.by_name:
            pattern = item["value"]
            patterns = {pattern, pattern.lower()}
            if any(fnmatch.fnmatch(c, p) for c in candidates for p in patterns):
                hits.append(item)
        return hits

    def match_bytes(self, data: bytes) -> List[Dict[str, str]]:
        if not data or not self.by_pattern:
            return []
        hits = []
        for item in self.by_pattern:
            needle = item["value"].encode("utf-8", errors="ignore")
            if needle and needle in data[: 2 * 1024 * 1024]:
                hits.append(item)
        return hits

    def match_file(self, path: str) -> Dict[str, Any]:
        """Return {'hit': bool, 'indicators': [...], 'score': int}."""
        import hashlib

        hits: List[Dict[str, str]] = []
        hits.extend(self.match_name(path))
        score = 0
        try:
            h = hashlib.sha256()
            head = b""
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    if len(head) < 2 * 1024 * 1024:
                        head += chunk[: 2 * 1024 * 1024 - len(head)]
                    h.update(chunk)
            hash_hit = self.by_hash.get(h.hexdigest())
            if hash_hit:
                hits.append(hash_hit)
            hits.extend(self.match_bytes(head))
        except Exception:
            pass
        seen = set()
        uniq = []
        for h in hits:
            key = (h["type"], h["value"])
            if key in seen:
                continue
            seen.add(key)
            uniq.append(h)
            score = max(score, {"critical": 100, "high": 85, "medium": 60, "low": 35}[h["severity"]])
        return {"hit": bool(uniq), "indicators": uniq, "score": score}

    def match_database(self, limit: int = 5000) -> List[Tuple[str, str, str, List[Dict[str, str]]]]:
        """Match hash/filename indicators against files already in the DB.

        Returns [(path, sha256, level, indicators)] for historical findings that
        now match the current intel — useful immediately after an import.
        """
        out: List[Tuple[str, str, str, List[Dict[str, str]]]] = []
        try:
            import database_manager as db

            rows = db.get_recent_findings(limit)
        except Exception:
            return out
        for row in rows:
            path = str(row.get("path") or "")
            sha = str(row.get("sha256") or "")
            hits = []
            h = self.by_hash.get(sha.lower()) if sha else None
            if h:
                hits.append(h)
            hits.extend(self.match_name(path))
            if hits:
                level = max(hits, key=lambda i: {"critical": 3, "high": 2, "medium": 1, "low": 0}[i["severity"]])
                out.append((path, sha, level["severity"], hits))
        return out


def stats(bundle: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    data = bundle if bundle is not None else load_bundle()
    counts = {"sha256": 0, "pattern": 0, "filename": 0}
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for raw in data.get("indicators") or []:
        item = _clean(raw)
        if not item:
            continue
        counts[item["type"]] += 1
        sev[item["severity"]] += 1
    return {
        "version": int(data.get("version") or 0),
        "updated_at": data.get("updated_at"),
        "total": sum(counts.values()),
        "counts": counts,
        "severities": sev,
        "path": _STORE,
    }
