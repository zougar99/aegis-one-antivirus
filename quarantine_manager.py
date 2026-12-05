# -*- coding: utf-8 -*-
"""Quarantine manager - hardened baseline.

Provides secure-ish quarantine operations for a user-mode Python prototype:
- path validation (no symlink, file only, no quarantine self-target)
- SHA256 before/after move
- unique item ID + metadata sidecar
- DB/audit logging
- restore/delete with confirmation handled by caller/UI

Not a replacement for OS/EDR-grade isolation.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import time
import uuid
from typing import Any, Dict, Optional


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _sha256_of_quarantine(path: str) -> str:
    """SHA-256 of the original content of a (possibly encrypted) blob."""
    try:
        import quarantine_crypto as qc

        if qc.is_encrypted(path):
            return qc.sha256_of(path)
    except Exception:
        pass
    return _sha256(path)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe_name(name: str) -> str:
    keep = []
    for ch in name:
        if ch.isalnum() or ch in ("-", "_", "."):
            keep.append(ch)
        else:
            keep.append("_")
    out = "".join(keep).strip("._")
    return out[:120] or "file"


class QuarantineManager:
    def __init__(self, base_dir: Optional[str] = None):
        default_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "quarantine")
        self.base_dir = os.path.abspath(base_dir or default_dir)
        os.makedirs(self.base_dir, exist_ok=True)

    def _validate_source(self, path: str) -> Dict[str, Any]:
        if not path or not isinstance(path, str):
            return {"ok": False, "error": "Invalid path"}
        ap = os.path.abspath(path)
        if os.path.islink(ap):
            return {"ok": False, "error": "Symlinks are not allowed"}
        if not os.path.exists(ap):
            return {"ok": False, "error": "File not found"}
        if not os.path.isfile(ap):
            return {"ok": False, "error": "Only regular files can be quarantined"}
        qroot = self.base_dir.lower().rstrip("\\/") + os.sep
        if (ap.lower() + os.sep).startswith(qroot) or ap.lower().startswith(self.base_dir.lower()):
            return {"ok": False, "error": "File is already in quarantine"}
        return {"ok": True, "path": ap}

    def quarantine_file(self, path: str, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        # Backward compat: old callers pass (path); antivirus_engine passes threat_name/threat_type
        threat_name = kwargs.get("threat_name") or (args[0] if len(args) > 0 and isinstance(args[0], str) else "")
        threat_type = kwargs.get("threat_type") or (args[1] if len(args) > 1 and isinstance(args[1], str) else "")
        reason = kwargs.get("reason") or threat_name or "quarantine"
        score = int(kwargs.get("score") or 0)

        v = self._validate_source(path)
        if not v.get("ok"):
            return {"ok": False, "success": False, "error": v.get("error")}
        src = v["path"]

        try:
            size = os.path.getsize(src)
            sha_before = _sha256(src)
        except Exception as e:
            return {"ok": False, "success": False, "error": f"Pre-hash failed: {e}"}

        item_uuid = uuid.uuid4().hex[:16]
        stamp = time.strftime("%Y%m%d_%H%M%S")
        base = _safe_name(os.path.basename(src))
        dest = os.path.join(self.base_dir, f"{stamp}_{item_uuid}_{base}.quar")
        meta_path = dest + ".meta.json"

        try:
            # Encrypt at rest (AES-256-GCM) when the crypto module is available.
            # Falls back to a plain move so quarantine never fails; `encrypted`
            # records which path was taken.
            encrypted = False
            try:
                import quarantine_crypto as qc

                if qc.available():
                    encrypted = qc.encrypt_file(src, dest)
                else:
                    shutil.move(src, dest)
            except Exception:
                if os.path.exists(src):
                    shutil.move(src, dest)
            if encrypted:
                # Compare cleartext hashes: the blob hash is expected to differ.
                sha_after = sha_before
                integrity_ok = _sha256_of_quarantine(dest) == sha_before
            else:
                sha_after = _sha256(dest)
                integrity_ok = sha_before == sha_after
            meta = {
                "item_id": item_uuid,
                "original_path": src,
                "quarantine_path": dest,
                "sha256": sha_before,
                "sha256_after": sha_after,
                "size": size,
                "reason": reason,
                "threat_name": threat_name,
                "threat_type": threat_type,
                "score": score,
                "created_at": _now(),
                "integrity_ok": integrity_ok,
                "restored_at": None,
                "deleted_at": None,
                "format": "aegis-quarantine-meta-v2" if encrypted else "aegis-quarantine-meta-v1",
                "encrypted": bool(encrypted),
            }
            with open(meta_path, "w", encoding="utf-8") as f:
                json.dump(meta, f, ensure_ascii=False, indent=2)

            # best-effort read-only marker (not ACL hardening)
            try:
                os.chmod(dest, 0o444)
            except Exception:
                pass

            try:
                import database_manager as db

                db.add_quarantine(
                    original_path=src,
                    quarantine_path=dest,
                    sha256=sha_before,
                    size=size,
                    reason=reason,
                    item_id=item_uuid,
                    sha256_after=sha_after,
                    threat_name=threat_name,
                    threat_type=threat_type,
                    score=score,
                    metadata_json=json.dumps(meta, ensure_ascii=False),
                )
                db.add_event("quarantine", f"Quarantined: {src}", severity="warning")
            except Exception:
                pass

            return {
                "ok": True,
                "success": True,
                "item_id": item_uuid,
                "quarantined_to": dest,
                "original": src,
                "sha256": sha_before,
                "sha256_after": sha_after,
                "integrity_ok": integrity_ok,
                "metadata_path": meta_path,
                "encrypted": bool(encrypted),
            }
        except Exception as e:
            # attempt rollback if move happened
            try:
                if os.path.exists(dest) and not os.path.exists(src):
                    shutil.move(dest, src)
            except Exception:
                pass
            return {"ok": False, "success": False, "error": str(e)}

    def list_items(self):
        items = []
        try:
            for fn in os.listdir(self.base_dir):
                if fn.endswith(".quar"):
                    items.append(os.path.join(self.base_dir, fn))
        except Exception:
            pass
        return items

    def _write_meta(self, path: str, meta: Dict[str, Any]) -> None:
        """Persist the JSON sidecar for a (restored) quarantine item."""
        try:
            sidecar = path + ".meta.json"
            with open(sidecar, "w", encoding="utf-8") as f:
                json.dump(meta, f, ensure_ascii=False, indent=2)
        except Exception:
            # Sidecar write is best-effort; never block a restore on it.
            pass

    def _read_meta(self, quarantine_path: str) -> Dict[str, Any]:
        mp = quarantine_path + ".meta.json"
        if os.path.isfile(mp):
            try:
                with open(mp, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return {}
        # legacy .meta plain text
        legacy = quarantine_path + ".meta"
        if os.path.isfile(legacy):
            try:
                with open(legacy, "r", encoding="utf-8", errors="ignore") as f:
                    return {"original_path": f.read().strip()}
            except Exception:
                return {}
        return {}

    def get_item_by_db_id(self, db_id: int) -> Optional[Dict[str, Any]]:
        try:
            import database_manager as db

            items = db.get_quarantine_items(1000, include_deleted=True)
            for it in items:
                if int(it.get("id", -1)) == int(db_id):
                    return it
        except Exception:
            pass
        return None

    def restore_item(self, db_id: int, confirm: bool = False) -> Dict[str, Any]:
        if not confirm:
            return {"ok": False, "error": "Restore requires explicit confirmation"}
        item = self.get_item_by_db_id(db_id)
        if not item:
            return {"ok": False, "error": "Item not found"}
        if item.get("restored_at"):
            return {"ok": False, "error": "Item already restored"}
        if item.get("deleted_at"):
            return {"ok": False, "error": "Item already deleted"}

        src = item.get("quarantine_path") or ""
        dst = item.get("original_path") or ""
        if not src or not os.path.isfile(src):
            return {"ok": False, "error": "Quarantine file missing"}
        if not dst:
            return {"ok": False, "error": "Original path missing"}
        if os.path.islink(src) or os.path.islink(dst):
            return {"ok": False, "error": "Symlink restore blocked"}
        if os.path.exists(dst):
            return {"ok": False, "error": "Destination already exists; refusing to overwrite"}

        # The stored hashes describe the ORIGINAL file; for an encrypted blob the
        # on-disk bytes are ciphertext, so verify the decrypted content instead.
        expected = item.get("sha256") or item.get("sha256_after") or ""
        try:
            cur = _sha256_of_quarantine(src)
        except Exception as e:
            return {"ok": False, "error": f"Hash verification failed: {e}"}
        if expected and cur != expected:
            return {"ok": False, "error": "Integrity check failed; restore blocked"}

        try:
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            try:
                os.chmod(src, 0o644)
            except Exception:
                pass
            # Read sidecar metadata before touching the quarantined file.
            meta = self._read_meta(src)
            decrypted = False
            try:
                import quarantine_crypto as qc

                if qc.is_encrypted(src):
                    if not qc.decrypt_to(src, dst):
                        return {"ok": False, "error": "Decryption failed (key changed or blob tampered)"}
                    decrypted = True
            except Exception:
                decrypted = False
            if not decrypted:
                shutil.move(src, dst)
            else:
                try:
                    os.remove(src)
                except Exception:
                    pass
            if isinstance(meta, dict):
                meta["restored_at"] = _now()
                meta["restored_to"] = dst
                try:
                    self._write_meta(dst, meta)
                except Exception:
                    pass
        except Exception as e:
            return {"ok": False, "error": f"Restore failed: {e}"}

        # cleanup sidecars from quarantine location
        for mp in [src + ".meta.json", src + ".meta"]:
            try:
                if os.path.isfile(mp):
                    os.remove(mp)
            except Exception:
                pass

        try:
            import database_manager as db

            db.mark_quarantine_restored(int(db_id))
            db.add_event("quarantine_restore", f"Restored: {dst}", severity="info")
        except Exception:
            pass
        return {"ok": True, "restored_to": dst}

    def delete_item(self, db_id: int, confirm: bool = False) -> Dict[str, Any]:
        if not confirm:
            return {"ok": False, "error": "Delete requires explicit confirmation"}
        item = self.get_item_by_db_id(db_id)
        if not item:
            return {"ok": False, "error": "Item not found"}
        src = item.get("quarantine_path") or ""
        try:
            if src and os.path.isfile(src):
                try:
                    os.chmod(src, 0o644)
                except Exception:
                    pass
                os.remove(src)
            for mp in [src + ".meta.json", src + ".meta"]:
                try:
                    if mp and os.path.isfile(mp):
                        os.remove(mp)
                except Exception:
                    pass
            import database_manager as db

            db.mark_quarantine_deleted(int(db_id))
            db.add_event("quarantine_delete", f"Deleted quarantine item #{db_id}", severity="warning")
            return {"ok": True}
        except Exception as e:
            return {"ok": False, "error": str(e)}


_MANAGER: Optional[QuarantineManager] = None


def get_manager() -> QuarantineManager:
    global _MANAGER
    if _MANAGER is None:
        _MANAGER = QuarantineManager()
    return _MANAGER
