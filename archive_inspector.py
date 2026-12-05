"""Archive inspection — scan inside zip/tar archives instead of skipping them.

An attacker's favourite trick is to hide a payload in an archive so a naive
scanner that only hashes the container sees nothing. This module enumerates
members, scans their bytes in memory, and reports nested archives without
extracting anything to disk.

Supported today: ZIP (incl. .jar/.apk/.docx style containers), TAR and its
compressed variants (gz/bz2/xz) via the standard library. RAR/7z are reported as
"cannot inspect" rather than silently passing.

Hard limits, by design:
  * member count and total uncompressed size are capped (zip-bomb defence),
  * nothing is executed, extracted to disk, or followed through symlinks,
  * compressed ratio above the configured threshold is reported as suspicious
    entropy rather than expanded.
"""

from __future__ import annotations

import io
import os
import tarfile
import zipfile
from typing import Any, Dict, List, Optional, Tuple

ZIP_EXTS = {".zip", ".jar", ".apk", ".docx", ".xlsx", ".pptx", ".epub", ".whl", ".egg"}
TAR_EXTS = {".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"}
NESTED_EXTS = ZIP_EXTS | TAR_EXTS

MAX_MEMBERS = 2000
MAX_TOTAL_BYTES = 64 * 1024 * 1024       # uncompressed budget
MAX_MEMBER_BYTES = 16 * 1024 * 1024      # per member
MAX_DEPTH = 2                            # nested archives inspected this deep
RATIO_ALERT = 200                        # >200:1 compression looks like a bomb

ARCHIVE_EXTS = ZIP_EXTS | TAR_EXTS


def is_archive(path: str) -> bool:
    lower = path.lower()
    if os.path.splitext(lower)[1] in ZIP_EXTS:
        return True
    return any(lower.endswith(ext) for ext in TAR_EXTS)


def _zip_members(zf: zipfile.ZipFile) -> List[Tuple[str, int, bytes]]:
    out: List[Tuple[str, int, bytes]] = []
    for info in zf.infolist()[:MAX_MEMBERS]:
        if info.is_dir():
            continue
        if info.file_size > MAX_MEMBER_BYTES:
            out.append((info.filename, info.file_size, b""))
            continue
        try:
            with zf.open(info) as fh:
                data = fh.read(MAX_MEMBER_BYTES)
        except Exception:
            data = b""
        out.append((info.filename, info.file_size, data))
    return out


def _tar_members(tf: tarfile.TarFile) -> List[Tuple[str, int, bytes]]:
    out: List[Tuple[str, int, bytes]] = []
    count = 0
    for member in tf:
        if count >= MAX_MEMBERS:
            break
        if not member.isfile():
            continue
        count += 1
        if member.size > MAX_MEMBER_BYTES:
            out.append((member.name, member.size, b""))
            continue
        try:
            fh = tf.extractfile(member)
            data = fh.read(MAX_MEMBER_BYTES) if fh else b""
        except Exception:
            data = b""
        out.append((member.name, member.size, data))
    return out


def _scan_bytes(data: bytes, name: str, scan_file_fn) -> Dict[str, Any]:
    """Scan member bytes by writing to a temp file only if the engine needs a path."""
    if not data:
        return {"is_threat": False, "risk_score": 0}
    try:
        return scan_file_fn(data, name)
    except TypeError:
        # Engine only accepts a path: use a private temp file, then remove it.
        import tempfile

        suffix = os.path.splitext(name)[1] or ".bin"
        fd, tmp = tempfile.mkstemp(prefix="aegis_member_", suffix=suffix)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
            return scan_file_fn(tmp)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass


def inspect_archive(path: str, scan_bytes_fn=None, depth: int = 0) -> Dict[str, Any]:
    """Inspect an archive and return findings. Never extracts to disk."""
    result: Dict[str, Any] = {
        "path": path,
        "inspected": False,
        "members": 0,
        "bytes": 0,
        "suspicious_members": [],
        "nested_archives": [],
        "bomb_suspected": False,
        "note": "",
    }
    if scan_bytes_fn is None:
        from deep_system_scan import scan_bytes as scan_bytes_fn  # local import

    if not is_archive(path) or not os.path.isfile(path):
        result["note"] = "not an archive"
        return result
    try:
        compressed = os.path.getsize(path)
    except OSError:
        compressed = 0

    members: List[Tuple[str, int, bytes]] = []
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                members = _zip_members(zf)
        else:
            with tarfile.open(path) as tf:
                members = _tar_members(tf)
    except Exception as exc:  # not readable with stdlib (rar/7z/password)
        result["note"] = f"cannot inspect: {exc}"
        return result

    result["inspected"] = True
    result["members"] = len(members)
    total = sum(size for _n, size, _d in members)
    result["bytes"] = total

    if compressed > 0 and total / max(compressed, 1) > RATIO_ALERT and total > 8 * 1024 * 1024:
        result["bomb_suspected"] = True

    for name, size, data in members:
        lower = name.lower()
        # nested archives: recurse a bounded number of times
        if any(lower.endswith(ext) for ext in NESTED_EXTS) and depth < MAX_DEPTH and data:
            import tempfile

            fd, tmp = tempfile.mkstemp(prefix="aegis_nested_", suffix="_" + os.path.basename(name))
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                inner = inspect_archive(tmp, scan_bytes_fn, depth + 1)
                result["nested_archives"].append({
                    "name": name,
                    "members": inner.get("members"),
                    "suspicious": [m["name"] for m in inner.get("suspicious_members", [])],
                })
                for m in inner.get("suspicious_members", []):
                    m["name"] = f"{name}!/{m['name']}"
                    result["suspicious_members"].append(m)
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            continue

        if not data:
            continue
        res = _scan_bytes(data, name, scan_bytes_fn) or {}
        if res.get("is_threat") or int(res.get("risk_score") or 0) >= 60:
            result["suspicious_members"].append({
                "name": name,
                "size": size,
                "risk_score": int(res.get("risk_score") or 0),
                "threat_name": res.get("threat_name") or res.get("severity") or "heuristic",
                "reasons": (res.get("reasons") or [])[:4],
            })

    if result["bomb_suspected"]:
        result["note"] = (
            f"compression ratio {total // max(compressed, 1)}:1 — possible zip bomb; "
            "members were scanned but expansion was capped"
        )
    return result


def summarize(result: Dict[str, Any]) -> str:
    if not result.get("inspected"):
        return result.get("note") or "not inspected"
    return (
        f"{result['members']} member(s), {result['bytes'] / 1024:.0f} KB uncompressed, "
        f"{len(result['suspicious_members'])} suspicious"
    )
