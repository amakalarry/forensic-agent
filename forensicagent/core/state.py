"""Investigation state management with persistence.

Tracks hypotheses, MITRE mappings, affected assets, IOCs, and the
investigation timeline. State can be saved/restored so investigations
survive agent restarts.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class Hypothesis:
    """A working theory about the incident."""

    id: str
    description: str
    confidence: float  # 0.0 to 1.0
    supporting_evidence: list[str] = field(default_factory=list)  # evidence IDs
    contradicting_evidence: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    status: str = "active"  # active | confirmed | rejected

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "description": self.description,
            "confidence": self.confidence,
            "supporting_evidence": self.supporting_evidence,
            "contradicting_evidence": self.contradicting_evidence,
            "mitre_techniques": self.mitre_techniques,
            "status": self.status,
        }


@dataclass
class TimelineEvent:
    """A single event in the investigation timeline."""

    timestamp: str
    description: str
    source_tool: str
    evidence_id: str
    mitre_technique: str | None = None

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "description": self.description,
            "source_tool": self.source_tool,
            "evidence_id": self.evidence_id,
            "mitre_technique": self.mitre_technique,
        }


class InvestigationState:
    """Mutable state of an ongoing investigation.

    This is the agent's "working memory" - what it knows so far,
    what it suspects, and what it plans to do next.
    """

    def __init__(self, alert: dict[str, Any]) -> None:
        self.alert = alert
        self.investigation_id = f"INV-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.status = "in_progress"  # in_progress | complete | escalated

        self.hypotheses: list[Hypothesis] = []
        self.timeline: list[TimelineEvent] = []
        self.iocs: dict[str, dict[str, Any]] = {}  # indicator -> metadata
        self.affected_hosts: set[str] = set()
        self.mitre_techniques: set[str] = set()
        self.severity: str | None = None
        self.classification: str | None = None

        # Token / cost tracking
        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        self.tool_call_count: int = 0
        self.iteration_count: int = 0

    def add_hypothesis(self, description: str, confidence: float = 0.5) -> str:
        """Add a new working hypothesis. Returns the hypothesis ID."""
        hyp_id = f"HYP-{len(self.hypotheses):03d}"
        self.hypotheses.append(Hypothesis(id=hyp_id, description=description, confidence=confidence))
        return hyp_id

    def update_hypothesis(
        self,
        hyp_id: str,
        confidence: float | None = None,
        evidence_id: str | None = None,
        contradicts: bool = False,
        status: str | None = None,
    ) -> None:
        """Update a hypothesis with new evidence or confidence."""
        for hyp in self.hypotheses:
            if hyp.id == hyp_id:
                if confidence is not None:
                    hyp.confidence = confidence
                if evidence_id:
                    if contradicts:
                        hyp.contradicting_evidence.append(evidence_id)
                    else:
                        hyp.supporting_evidence.append(evidence_id)
                if status:
                    hyp.status = status
                return
        raise ValueError(f"Hypothesis {hyp_id} not found")

    def add_timeline_event(
        self,
        timestamp: str,
        description: str,
        source_tool: str,
        evidence_id: str,
        mitre_technique: str | None = None,
    ) -> None:
        """Add an event to the investigation timeline."""
        self.timeline.append(
            TimelineEvent(
                timestamp=timestamp,
                description=description,
                source_tool=source_tool,
                evidence_id=evidence_id,
                mitre_technique=mitre_technique,
            )
        )
        self.timeline.sort(key=lambda e: e.timestamp)

    def add_ioc(
        self,
        indicator: str,
        indicator_type: str,
        evidence_id: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Register an indicator of compromise."""
        self.iocs[indicator] = {
            "type": indicator_type,
            "evidence_id": evidence_id,
            "first_seen": datetime.now(timezone.utc).isoformat(),
            **(metadata or {}),
        }

    def track_tokens(self, input_tokens: int, output_tokens: int) -> None:
        """Track LLM token usage for cost monitoring."""
        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens

    def to_dict(self) -> dict:
        return {
            "investigation_id": self.investigation_id,
            "alert": self.alert,
            "started_at": self.started_at,
            "status": self.status,
            "severity": self.severity,
            "classification": self.classification,
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "timeline": [t.to_dict() for t in self.timeline],
            "iocs": self.iocs,
            "affected_hosts": sorted(self.affected_hosts),
            "mitre_techniques": sorted(self.mitre_techniques),
            "token_usage": {
                "input_tokens": self.total_input_tokens,
                "output_tokens": self.total_output_tokens,
                "tool_calls": self.tool_call_count,
                "iterations": self.iteration_count,
            },
        }

    def save(self, path: Path) -> None:
        """Persist investigation state to disk."""
        path.write_text(json.dumps(self.to_dict(), indent=2, default=str))

    @classmethod
    def load(cls, path: Path) -> "InvestigationState":
        """Restore investigation state from disk."""
        data = json.loads(path.read_text())
        state = cls(alert=data["alert"])
        state.investigation_id = data["investigation_id"]
        state.started_at = data["started_at"]
        state.status = data["status"]
        state.severity = data.get("severity")
        state.classification = data.get("classification")
        state.affected_hosts = set(data.get("affected_hosts", []))
        state.mitre_techniques = set(data.get("mitre_techniques", []))
        state.iocs = data.get("iocs", {})
        for h in data.get("hypotheses", []):
            state.hypotheses.append(Hypothesis(**h))
        for t in data.get("timeline", []):
            state.timeline.append(TimelineEvent(**t))
        usage = data.get("token_usage", {})
        state.total_input_tokens = usage.get("input_tokens", 0)
        state.total_output_tokens = usage.get("output_tokens", 0)
        state.tool_call_count = usage.get("tool_calls", 0)
        state.iteration_count = usage.get("iterations", 0)
        return state
