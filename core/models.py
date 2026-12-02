# -*- coding: utf-8 -*-
"""Core domain models.

These models provide a stable contract for scan results and engine health.
They are intentionally lightweight (dataclasses + dict serialization) so legacy
code can adopt them incrementally.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional


class Severity(str, Enum):
    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RecommendedAction(str, Enum):
    ALLOW = "allow"
    REVIEW = "review"
    QUARANTINE = "quarantine"
    DELETE = "delete"
    BLOCK = "block"


@dataclass
class DetectionEvidence:
    engine: str
    signal: str
    score: int = 0
    detail: str = ""
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EngineHealth:
    name: str
    available: bool
    status: str = "unknown"  # active/disabled/error/unavailable
    version: str = ""
    detail: str = ""
    last_error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    file_path: str
    sha256: str = ""
    file_size: int = 0
    detection_status: str = "clean"  # clean/suspicious/threat/error/missing
    risk_score: int = 0
    severity: Severity = Severity.CLEAN
    detection_method: str = "none"
    evidence: List[DetectionEvidence] = field(default_factory=list)
    reasons: List[str] = field(default_factory=list)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    recommended_action: RecommendedAction = RecommendedAction.ALLOW
    engine_health: List[EngineHealth] = field(default_factory=list)
    threat_name: Optional[str] = None
    threat_type: Optional[str] = None
    scan_status: str = "ok"
    extra: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["recommended_action"] = self.recommended_action.value
        # Backward-compatible aliases used by existing code
        d["file"] = self.file_path
        d["is_threat"] = self.detection_status in {"suspicious", "threat"}
        d["threat_level"] = self.severity.value
        d["message"] = "; ".join(self.reasons[:2]) if self.reasons else self.detection_status
        d["detections"] = [e.signal for e in self.evidence]
        return d


def severity_from_score(score: int) -> Severity:
    s = max(0, min(100, int(score)))
    if s >= 90:
        return Severity.CRITICAL
    if s >= 70:
        return Severity.HIGH
    if s >= 45:
        return Severity.MEDIUM
    if s >= 20:
        return Severity.LOW
    return Severity.CLEAN


def action_from_severity(severity: Severity) -> RecommendedAction:
    return {
        Severity.CLEAN: RecommendedAction.ALLOW,
        Severity.LOW: RecommendedAction.ALLOW,
        Severity.MEDIUM: RecommendedAction.REVIEW,
        Severity.HIGH: RecommendedAction.QUARANTINE,
        Severity.CRITICAL: RecommendedAction.BLOCK,
    }[severity]
