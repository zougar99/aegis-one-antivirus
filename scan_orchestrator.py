# -*- coding: utf-8 -*-
"""
Unified scan orchestrator (Aegis One).

Fusion v2 : moyenne pondérée renormalisée, terme « max » (pic moteur),
pénalité de désaccord, plancher multi-moteurs, consensus signature+IA.
"""

from __future__ import annotations

import hashlib
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from antivirus_engine import AntivirusEngine

try:
    from ai_risk_engine import AIRiskEngine
except Exception:
    AIRiskEngine = None

try:
    from deep_learning_engine import AdvancedThreatDetector
except Exception:
    AdvancedThreatDetector = None

try:
    from advanced_ai_detection import AdvancedAIDetector
except Exception:
    AdvancedAIDetector = None


class ScanOrchestrator:
    """Single entry-point scanner with weighted verdict fusion."""

    def __init__(self, profile: str = "balanced"):
        self.profile = str(profile or "balanced").lower()
        if self.profile not in ("balanced", "aggressive"):
            self.profile = "balanced"

        self.av = AntivirusEngine()
        self.ai_risk = AIRiskEngine() if AIRiskEngine else None
        self.deep = AdvancedThreatDetector() if AdvancedThreatDetector else None
        self.adv = AdvancedAIDetector() if AdvancedAIDetector else None

        # Thresholds come from config.py so tuning one file changes the verdicts.
        try:
            import config as _cfg
            base = dict(getattr(_cfg, "TIER_THRESHOLDS", {}) or {})
        except Exception:
            base = {}
        balanced = {
            "critical": int(base.get("critical", 82)),
            "high": int(base.get("high", 65)),
            "medium": int(base.get("medium", 45)),
        }
        if self.profile == "aggressive":
            self.thresholds = {
                "critical": max(1, balanced["critical"] - 12),
                "high": max(1, balanced["high"] - 13),
                "medium": max(1, balanced["medium"] - 10),
            }
            self.av.configure_scan_profile({"heuristic_level": "maximum"})
        else:
            self.thresholds = balanced
            self.av.configure_scan_profile({"heuristic_level": "high"})
        # Cancel flag shared with the UI worker (cooperative cancellation).
        self._cancel_requested = False

    def get_engine_health(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "engines": {
                "signature": self.av is not None,
                "ai_risk": self.ai_risk is not None,
                "deep_learning": self.deep is not None,
                "advanced_ai": self.adv is not None,
            },
        }

    def _normalize_signal(self, engine: str, result: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        if not result or not isinstance(result, dict):
            return None

        if engine == "signature":
            score = int(result.get("risk_score", 0) or 0)
            if result.get("is_threat"):
                score = max(score, 70)
            return {
                "engine": engine,
                "score": max(0, min(score, 100)),
                "is_threat": bool(result.get("is_threat")),
                "method": str(result.get("detection_method") or "signature"),
                "reasons": list(result.get("reasons") or []),
                "evidence": list(result.get("evidence") or []),
                "threat_name": result.get("threat_name"),
            }

        if engine == "ai_risk":
            score = int(result.get("risk_score", 0) or 0)
            return {
                "engine": engine,
                "score": max(0, min(score, 100)),
                "is_threat": bool(result.get("is_threat") or score >= 45),
                "method": "ai_risk",
                "reasons": list(result.get("reasons") or []),
                "threat_name": result.get("classification"),
            }

        if engine == "deep_learning":
            score = int(result.get("risk_score", 0) or 0)
            return {
                "engine": engine,
                "score": max(0, min(score, 100)),
                "is_threat": bool(result.get("is_threat") or score >= 55),
                "method": "deep_learning",
                "reasons": list(result.get("reasons") or []),
                "threat_name": result.get("classification") or result.get("threat_level"),
            }

        if engine == "advanced_ai":
            score = int(result.get("risk_score", 0) or 0)
            return {
                "engine": engine,
                "score": max(0, min(score, 100)),
                "is_threat": bool(result.get("is_threat") or score >= 55),
                "method": "advanced_ai",
                "reasons": list(result.get("details") or result.get("reasons") or []),
                "threat_name": result.get("threat_type"),
            }
        return None

    def _fuse(self, signals: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not signals:
            return {
                "risk_score": 0,
                "is_threat": False,
                "verdict_tier": "low",
                "recommended_action": "allow",
                "confidence": "LOW",
                "reasons": [],
                "detections": [],
                "detection_method": "none",
                "threat_name": None,
            }

        try:
            import config as _cfg
            weights = dict(getattr(_cfg, "FUSION_WEIGHTS", {}) or {})
        except Exception:
            weights = {}
        if not weights:
            weights = {"signature": 0.38, "ai_risk": 0.24, "deep_learning": 0.22, "advanced_ai": 0.16}
        weights = {str(k): float(v) for k, v in weights.items()}
        weighted = 0.0
        active_weight = 0.0
        threat_votes = 0
        strong_votes = 0
        reasons: List[str] = []
        detections: List[str] = []
        top_signal = max(signals, key=lambda x: x.get("score", 0))

        for s in signals:
            w = weights.get(s["engine"], 0.15)
            active_weight += w
            weighted += float(s.get("score", 0)) * w
            if s.get("is_threat"):
                threat_votes += 1
            if int(s.get("score", 0)) >= 70:
                strong_votes += 1
            for r in (s.get("reasons") or [])[:3]:
                rr = str(r).strip()
                if rr and rr not in reasons:
                    reasons.append(rr)
            detections.append(f"{s['engine']}:{int(s.get('score', 0))}")

        raw_scores = [int(s.get("score", 0)) for s in signals]
        mx = max(raw_scores) if raw_scores else 0
        mn = min(raw_scores) if raw_scores else 0
        spread = mx - mn

        # Poids renormalisés sur les moteurs réellement présents (évite dilution).
        weighted_mean = int(weighted / active_weight + 0.5) if active_weight > 0 else mx

        # Fusion moyenne + pic : un moteur très alarmiste remonte le score global.
        alpha_mean = 0.68
        risk_score = int(alpha_mean * weighted_mean + (1.0 - alpha_mean) * mx + 0.5)

        # Consensus bonus to prioritize multi-engine agreement.
        if threat_votes >= 3:
            risk_score = min(100, risk_score + 12)
        elif threat_votes >= 2:
            risk_score = min(100, risk_score + 7)
        elif strong_votes >= 1 and risk_score >= 50:
            risk_score = min(100, risk_score + 4)

        # Plusieurs moteurs « moyennement » inquiets (40–72) : plancher doux.
        mid_alerts = sum(1 for v in raw_scores if 40 <= v < 72)
        if mid_alerts >= 3:
            risk_score = max(risk_score, min(76, int(sum(raw_scores) / len(raw_scores)) + 8))
        elif mid_alerts >= 2 and mx >= 55:
            risk_score = max(risk_score, min(68, mx - 4))

        # Signature + heuristique IA d’accord → renforcer le verdict (faux négatifs réduits).
        sig_s = next((x for x in signals if x.get("engine") == "signature"), None)
        air_s = next((x for x in signals if x.get("engine") == "ai_risk"), None)
        if (
            sig_s
            and air_s
            and sig_s.get("is_threat")
            and air_s.get("is_threat")
            and int(sig_s.get("score", 0)) >= 52
            and int(air_s.get("score", 0)) >= 48
        ):
            risk_score = min(100, risk_score + 7)

        # Deep + advanced AI d’accord à score élevé
        dl_s = next((x for x in signals if x.get("engine") == "deep_learning"), None)
        adv_s = next((x for x in signals if x.get("engine") == "advanced_ai"), None)
        if (
            dl_s
            and adv_s
            and int(dl_s.get("score", 0)) >= 58
            and int(adv_s.get("score", 0)) >= 58
        ):
            risk_score = min(100, risk_score + 5)

        # Fort désaccord sans vote « menace » clair : atténuer (évite sur-réaction sur un seul outlier).
        if spread > 52 and threat_votes <= 1 and mx < 88:
            risk_score = max(0, risk_score - 7)
        elif spread > 40 and threat_votes == 0 and mx < 72:
            risk_score = max(0, risk_score - 4)

        # Un seul moteur très bruyant : léger amortissement pour limiter les faux positifs.
        if len(signals) == 1 and int(top_signal.get("score", 0)) < 78:
            risk_score = int(risk_score * 0.94 + 0.5)

        if risk_score >= self.thresholds["critical"]:
            tier = "critical"
            action = "auto_block"
            confidence = "HIGH"
        elif risk_score >= self.thresholds["high"]:
            tier = "high"
            action = "auto_quarantine"
            confidence = "HIGH"
        elif risk_score >= self.thresholds["medium"]:
            tier = "medium"
            action = "review"
            confidence = "MEDIUM"
        else:
            tier = "low"
            action = "allow"
            confidence = "LOW"

        threat_name = top_signal.get("threat_name")
        method = top_signal.get("method")
        is_threat = tier in ("critical", "high", "medium")

        # Hard override for confirmed signature-level detections.
        for s in signals:
            if s.get("engine") == "signature" and s.get("is_threat") and int(s.get("score", 0)) >= 95:
                tier = "critical"
                action = "auto_block"
                confidence = "HIGH"
                is_threat = True
                risk_score = max(risk_score, 92)
                threat_name = s.get("threat_name") or threat_name
                method = s.get("method") or method
                break

        return {
            "risk_score": max(0, min(risk_score, 100)),
            "is_threat": is_threat,
            "verdict_tier": tier,
            "recommended_action": action,
            "confidence": confidence,
            "reasons": reasons[:8],
            "detections": detections,
            "detection_method": method,
            "threat_name": threat_name or f"Suspicious.{tier.capitalize()}",
        }

    def request_cancel(self) -> None:
        """Ask a running folder scan to stop at the next file boundary."""
        self._cancel_requested = True

    def _is_cancelled(self) -> bool:
        return bool(self._cancel_requested)

    def scan_folder(
        self,
        folder_path: str,
        recursive: bool = True,
        max_files: int = 5000,
        progress_cb=None,
        should_cancel=None,
    ) -> Dict[str, Any]:
        """Scan a folder using per-file orchestrator analysis.

        ``progress_cb`` receives ``(scanned, total_estimate, current_path, threats)``
        roughly every 10 files. ``should_cancel`` is polled per file so the UI can
        stop a long scan without killing the thread.
        """
        started = datetime.now()
        folder_path = os.path.abspath(folder_path)
        out: Dict[str, Any] = {
            "target": folder_path,
            "folder_path": folder_path,
            "scan_time": started.isoformat(),
            "scan_status": "ok",
            "status": "completed",
            "cancelled": False,
            "is_threat": False,
            "risk_score": 0,
            "scanned": 0,
            "files_scanned": 0,
            "threats": 0,
            "threats_detected": 0,
            "suspicious": 0,
            "clean": 0,
            "skipped": 0,
            "errors": 0,
            "findings": [],
            "engine_health": [
                {"name": k, "available": bool(v), "status": "active" if v else "unavailable"}
                for k, v in self.get_engine_health().get("engines", {}).items()
            ],
        }
        if not os.path.exists(folder_path) or not os.path.isdir(folder_path):
            out["scan_status"] = "missing"
            out["status"] = "error"
            out["message"] = "Folder not found"
            return out

        def _cancelled() -> bool:
            if self._cancel_requested:
                return True
            if should_cancel is not None:
                try:
                    return bool(should_cancel())
                except Exception:
                    return False
            return False

        scan_id = None
        db = None
        try:
            import database_manager as db_mod
            db = db_mod
            scan_id = db.create_scan("folder", target=folder_path, profile=self.profile)
        except Exception:
            db = None
            scan_id = None

        skip_dirs = {
            "$recycle.bin", "system volume information", ".git", "__pycache__",
            "quarantine", "node_modules", ".venv", "venv", "site-packages",
            ".mypy_cache", ".pytest_cache", ".ruff_cache", "legacy_corrupted",
        }
        try:
            import config as _cfg
            cfg = _cfg.load_config()
            suspicious_exts = set(cfg.get("suspicious_extensions") or cfg.get("scan_extensions") or [])
            max_size_mb = int(cfg.get("max_file_size_mb") or 50)
        except Exception:
            suspicious_exts = {
                ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jar",
                ".scr", ".com", ".msi", ".lnk",
            }
            max_size_mb = 50
        big_file_limit = max(1, max_size_mb) * 1024 * 1024

        # Exclusions (paths the user explicitly trusts) — loaded defensively so a
        # malformed exclusions.json never breaks scanning.
        excluded_paths = set()
        try:
            import json as _json
            _ex = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config", "exclusions.json")
            if os.path.isfile(_ex):
                with open(_ex, "r", encoding="utf-8") as f:
                    ex = _json.load(f)
                for entry in ex.get("files", []) or []:
                    pth = entry.get("path") if isinstance(entry, dict) else entry
                    if pth:
                        excluded_paths.add(os.path.normcase(os.path.abspath(str(pth))))
        except Exception:
            excluded_paths = set()

        def _walk():
            if recursive:
                yield from os.walk(folder_path)
            else:
                try:
                    names = [n for n in os.listdir(folder_path) if os.path.isfile(os.path.join(folder_path, n))]
                except OSError:
                    names = []
                yield folder_path, [], names

        try:
            # Build a lightweight file list first so the UI can show real progress.
            candidates: List[str] = []
            for root, dirs, files in _walk():
                dirs[:] = [d for d in dirs if d.lower() not in skip_dirs]
                for name in files:
                    candidates.append(os.path.join(root, name))
                if len(candidates) >= max_files:
                    break
            total = len(candidates)
            out["total_files"] = total

            for idx, fp in enumerate(candidates, start=1):
                if _cancelled():
                    out["cancelled"] = True
                    out["status"] = "cancelled"
                    out["scan_status"] = "cancelled"
                    out["message"] = f"Cancelled after {out['scanned']} files"
                    break

                if total and progress_cb:
                    try:
                        progress_cb(idx - 1, total, fp, out["threats"])
                    except Exception:
                        pass

                if os.path.normcase(os.path.abspath(fp)) in excluded_paths:
                    out["skipped"] += 1
                    continue
                ext = os.path.splitext(fp)[1].lower()
                try:
                    size = os.path.getsize(fp)
                except OSError:
                    size = 0
                if suspicious_exts and ext not in suspicious_exts and size > big_file_limit:
                    out["skipped"] += 1
                    continue

                res = self.scan_file(fp)
                out["scanned"] += 1
                out["files_scanned"] = out["scanned"]
                if res.get("scan_status") in ("error", "missing"):
                    out["errors"] += 1
                    continue
                if res.get("is_threat"):
                    out["threats"] += 1
                    out["threats_detected"] = out["threats"]
                    out["findings"].append({
                        "file": fp,
                        "risk_score": res.get("risk_score", 0),
                        "threat_name": res.get("threat_name"),
                        "severity": res.get("severity"),
                        "recommended_action": res.get("recommended_action"),
                    })
                    if scan_id is not None:
                        try:
                            db.add_finding(int(scan_id), res)
                        except Exception:
                            pass
                elif int(res.get("risk_score", 0) or 0) >= self.thresholds["medium"]:
                    out["suspicious"] += 1
                else:
                    out["clean"] += 1

            if total and progress_cb and not out["cancelled"]:
                try:
                    progress_cb(total, total, "", out["threats"])
                except Exception:
                    pass
            if total >= max_files and not out["cancelled"]:
                out["status"] = "partial"
                out["scan_status"] = "partial"
                out["message"] = f"Stopped after {max_files} files (safety limit)"
        except Exception as e:
            out["scan_status"] = "error"
            out["status"] = "error"
            out["message"] = str(e)
            out["errors"] += 1

        # One verdict, computed once: a folder is a threat if any file is a threat.
        out["is_threat"] = out["threats"] > 0
        if out["is_threat"]:
            out["risk_score"] = max((int(f.get("risk_score") or 0) for f in out["findings"]), default=0) or 100
            out["verdict"] = "THREAT"
            out["recommended_action"] = "review"
        elif out["suspicious"] > 0:
            out["risk_score"] = min(60, 35 + out["suspicious"])
            out["verdict"] = "SUSPICIOUS"
            out["recommended_action"] = "review"
        else:
            out["risk_score"] = 0
            out["verdict"] = "CLEAN"
            out["recommended_action"] = "none"
        out["duration_seconds"] = max(0.0, (datetime.now() - started).total_seconds())
        if scan_id is not None:
            try:
                final_status = "cancelled" if out["cancelled"] else str(out.get("status") or "completed")
                db.finish_scan(int(scan_id), final_status, int(out["scanned"]), int(out["threats"]), int(out["errors"]))
            except Exception:
                pass
        self._cancel_requested = False
        return out

    def scan_file(self, file_path: str, *args) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "file": file_path,
            "file_path": file_path,
            "scan_time": datetime.now().isoformat(),
            "scan_status": "ok",
            "is_threat": False,
            "risk_score": 0,
            "threat_name": None,
            "threat_type": None,
            "detection_method": None,
            "reasons": [],
            "detections": [],
            "verdict_tier": "low",
            "recommended_action": "allow",
            "confidence": "LOW",
            "signals": [],
        }

        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            out["scan_status"] = "missing"
            out["reasons"] = ["File no longer exists or is inaccessible"]
            return out

        signals: List[Dict[str, Any]] = []
        errors: List[str] = []

        # Signature/heuristic baseline engine (always present).
        try:
            base = self.av.scan_file(file_path, *args)
            sig = self._normalize_signal("signature", base)
            if sig:
                signals.append(sig)
        except Exception as exc:
            errors.append(f"signature:{exc}")

        # AI risk
        if self.ai_risk is not None:
            try:
                ai = self.ai_risk.predict(file_path)
                sig = self._normalize_signal("ai_risk", ai)
                if sig:
                    signals.append(sig)
            except Exception as exc:
                errors.append(f"ai_risk:{exc}")

        # Deep-learning detector
        if self.deep is not None:
            try:
                dl = self.deep.scan(file_path)
                sig = self._normalize_signal("deep_learning", dl or {})
                if sig:
                    signals.append(sig)
            except Exception as exc:
                errors.append(f"deep_learning:{exc}")

        # Advanced AI detector
        if self.adv is not None:
            try:
                adv = self.adv.detect_threat(file_path) or {}
                sig = self._normalize_signal("advanced_ai", adv)
                if sig:
                    signals.append(sig)
            except Exception as exc:
                errors.append(f"advanced_ai:{exc}")

        fused = self._fuse(signals)
        out.update(fused)
        out["signals"] = signals
        if errors:
            out["engine_errors"] = errors[:6]
            out["scan_status"] = "degraded" if signals else "error"
        # Normalized contract fields
        try:
            out["file_size"] = os.path.getsize(file_path)
        except Exception:
            out["file_size"] = 0
        try:
            h=hashlib.sha256()
            with open(file_path,'rb') as f:
                for ch in iter(lambda: f.read(65536), b''):
                    h.update(ch)
            out["sha256"]=h.hexdigest()
        except Exception:
            out["sha256"]=""
        sev = out.get("verdict_tier", "low")
        sev_map = {"low":"clean" if not out.get("is_threat") else "low","medium":"medium","high":"high","critical":"critical"}
        out["severity"] = sev_map.get(sev, "low")
        out["detection_status"] = "threat" if out.get("is_threat") else "clean"
        ra = out.get("recommended_action","allow")
        out["recommended_action"] = {"auto_quarantine":"quarantine","auto_block":"block"}.get(ra, ra)
        out["evidence"] = [{"engine": s.get("engine"), "signal": s.get("method"), "score": s.get("score",0), "detail": "; ".join((s.get("reasons") or [])[:2])} for s in signals]
        out["engine_health"] = [{"name":k, "available":bool(v), "status":"active" if v else "unavailable"} for k,v in self.get_engine_health().get("engines",{}).items()]
        out["timestamp"] = out.get("scan_time") or datetime.now().isoformat()
        out["file_path"] = file_path
        out["file"] = file_path
        return out


def get_scan_orchestrator(profile: str = "balanced") -> ScanOrchestrator:
    return ScanOrchestrator(profile=profile)

