"""Sample: real project code, should score zero.

This is the kind of file the inspector is meant to open all day without noise.
"""
from dataclasses import dataclass


@dataclass
class Verdict:
    score: int
    reasons: list[str]

    @property
    def is_threat(self) -> bool:
        return self.score >= 60


def evaluate(score: int, reasons: list[str]) -> Verdict:
    return Verdict(score=score, reasons=reasons)
