"""The structured verdict every model must return, and the suppression policy."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class Verdict(BaseModel):
    verdict: Literal["true_positive", "benign", "needs_review"]
    confidence: Literal["low", "medium", "high"]
    reasoning: str = Field(description="Two to five sentences an analyst can check")
    key_evidence: list[str] = Field(description="Specific field values that drove the verdict")
    attack_technique: str = Field(description="Best-matching MITRE ATT&CK ID, or 'none'")
    recommended_action: str


VERDICT_SCHEMA = {
    "type": "object",
    "properties": {
        "verdict": {"type": "string", "enum": ["true_positive", "benign", "needs_review"]},
        "confidence": {"type": "string", "enum": ["low", "medium", "high"]},
        "reasoning": {"type": "string"},
        "key_evidence": {"type": "array", "items": {"type": "string"}},
        "attack_technique": {"type": "string"},
        "recommended_action": {"type": "string"},
    },
    "required": ["verdict", "confidence", "reasoning", "key_evidence", "attack_technique",
                 "recommended_action"],
    "additionalProperties": False,
}


def suppressed(v: Verdict) -> bool:
    """Only a high-confidence benign verdict closes an alert. Everything else,
    including errors and refusals, stays in the analyst queue."""
    return v.verdict == "benign" and v.confidence == "high"


def fail_open(reason: str) -> Verdict:
    return Verdict(verdict="needs_review", confidence="low", reasoning=reason, key_evidence=[],
                   attack_technique="none", recommended_action="Manual triage")
