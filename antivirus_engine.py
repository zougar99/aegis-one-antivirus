# -*- coding: utf-8 -*-
"""
Moteur signatures / heuristiques - facade sur deep_system_scan pour ScanOrchestrator.
"""

from __future__ import annotations

from typing import Any, Dict


class AntivirusEngine:
    """Analyse fichier unique; sortie compatible scan_orchestrator (signature)."""

    def __init__(self) -> None:
        self._heuristic_level = "high"

    def configure_scan_profile(self, profile: Dict[str, Any]) -> None:
        level = str((profile or {}).get("heuristic_level") or "high").lower()
        if level in ("maximum", "max", "aggressive"):
            self._heuristic_level = "maximum"
        elif level in ("high", "medium", "low"):
            self._heuristic_level = level
        else:
            self._heuristic_level = "high"

    def _threat_threshold(self) -> int:
        return {"maximum": 50, "high": 60, "medium": 65, "low": 70}.get(self._heuristic_level, 60)

    def scan_file(self, file_path: str, *args: Any) -> Dict[str, Any]:
        from deep_system_scan import scan_file as deep_scan_file

        raw = deep_scan_file(file_path, auto_delete=False)
        score = int(raw.get("risk_score") or 0)
        thr = self._threat_threshold()
        is_threat = bool(raw.get("is_threat")) or score >= thr
        # deep_system_scan returns "reasons" (and "threats" as an alias).
        # Older code looked for "details"/"threat" and silently dropped all
        # detection evidence from the UI and the fusion layer.
        details = list(raw.get("reasons") or raw.get("details") or raw.get("threats") or [])
        threat = raw.get("threat_name") or raw.get("threat")
        evidence = list(raw.get("evidence") or [])

        eff = max(score, thr) if is_threat and score < thr else score
        return {
            "risk_score": min(100, eff),
            "is_threat": is_threat,
            "detection_method": "signature_heuristic",
            "reasons": details[:24],
            "evidence": evidence[:16],
            "threat_name": threat or (f"Suspicious.Heuristic.{score}" if is_threat else None),
        }

    def block_file(self, file_path: str, threat_name: str = "Threat.Block") -> bool:
        """Met le fichier en quarantaine (protection temps reel)."""
        try:
            from quarantine_manager import get_manager

            r = get_manager().quarantine_file(
                file_path, threat_name=threat_name, threat_type="Malware"
            )
            return bool(r.get("success"))
        except Exception:
            return False
