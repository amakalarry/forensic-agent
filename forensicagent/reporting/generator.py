"""Generate human-readable investigation reports from agent findings.

Produces both Markdown and structured JSON reports suitable for
inclusion in incident tickets, executive briefings, or case files.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from forensicagent.core.evidence import EvidenceLedger
from forensicagent.guardrails.validator import FindingValidator, ValidationIssue


class ReportGenerator:
    """Generate investigation reports from agent output."""

    def __init__(self, ledger: EvidenceLedger) -> None:
        self.ledger = ledger
        self.validator = FindingValidator(ledger)

    def generate_markdown(
        self,
        finding: dict[str, Any],
        investigation_state: dict[str, Any] | None = None,
    ) -> str:
        """Generate a full Markdown investigation report.

        Args:
            finding: The agent's structured finding.
            investigation_state: Optional investigation state dict.

        Returns:
            Complete Markdown report string.
        """
        # Validate first
        issues = self.validator.validate(finding)
        errors = [i for i in issues if i.severity == "error"]
        warnings = [i for i in issues if i.severity == "warning"]

        inv_id = "N/A"
        if investigation_state:
            inv_id = investigation_state.get("investigation_id", "N/A")

        lines: list[str] = []

        # Header
        lines.append(f"# Incident Investigation Report")
        lines.append("")
        lines.append(f"**Investigation ID:** {inv_id}")
        lines.append(f"**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")
        lines.append(f"**Severity:** {finding.get('severity', 'UNKNOWN')}")
        lines.append(f"**Classification:** {finding.get('classification', 'Unknown')}")
        lines.append(f"**Confidence:** {finding.get('confidence', 'N/A')}")
        lines.append("")

        # Validation warnings
        if errors:
            lines.append("## Validation Errors")
            lines.append("")
            lines.append("> **WARNING**: This finding has validation errors. ")
            lines.append("> Claims marked below could not be verified against ")
            lines.append("> collected evidence and may be inaccurate.")
            lines.append("")
            for issue in errors:
                lines.append(f"- **{issue.category}**: {issue.message}")
            lines.append("")

        # Executive Summary
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(finding.get("summary", "No summary provided."))
        lines.append("")

        # Kill Chain / ATT&CK Mapping
        techniques = finding.get("mitre_techniques", [])
        if techniques:
            lines.append("## MITRE ATT&CK Mapping")
            lines.append("")
            lines.append("| Technique ID | Link |")
            lines.append("|---|---|")
            for tech in techniques:
                url = f"https://attack.mitre.org/techniques/{tech.replace('.', '/')}/"
                verified = not any(
                    i.category == "mitre_unverified"
                    and i.details
                    and i.details.get("technique") == tech
                    for i in warnings
                )
                status = "" if verified else " (unverified)"
                lines.append(f"| {tech}{status} | [{url}]({url}) |")
            lines.append("")

        # Affected Assets
        affected = finding.get("affected_hosts", [])
        if affected:
            lines.append("## Affected Assets")
            lines.append("")
            for host in affected:
                unverified = any(
                    i.category == "unsupported_claim"
                    and i.details
                    and i.details.get("host") == host
                    for i in errors
                )
                flag = " (UNVERIFIED - not found in evidence)" if unverified else ""
                lines.append(f"- `{host}`{flag}")
            lines.append("")

        # Indicators of Compromise
        iocs = finding.get("iocs", {})
        if iocs:
            lines.append("## Indicators of Compromise")
            lines.append("")
            lines.append("| Type | Value |")
            lines.append("|---|---|")
            for ioc_type, value in iocs.items():
                if isinstance(value, list):
                    for v in value:
                        lines.append(f"| {ioc_type} | `{v}` |")
                else:
                    lines.append(f"| {ioc_type} | `{value}` |")
            lines.append("")

        # Recommended Actions
        actions = finding.get("recommended_actions", [])
        if actions:
            lines.append("## Recommended Actions")
            lines.append("")
            for i, action in enumerate(actions, 1):
                if isinstance(action, dict):
                    act_name = action.get("action", "Unknown")
                    target = action.get("target", "N/A")
                    priority = action.get("priority", "normal")
                    lines.append(f"{i}. **{act_name}** - Target: `{target}` (Priority: {priority})")
                else:
                    lines.append(f"{i}. {action}")
            lines.append("")

        # Evidence Summary
        if finding.get("evidence_summary"):
            lines.append("## Evidence Summary")
            lines.append("")
            lines.append(finding["evidence_summary"])
            lines.append("")

        # Gaps / Open Questions
        gaps = finding.get("gaps", [])
        if gaps:
            lines.append("## Open Questions / Investigation Gaps")
            lines.append("")
            for gap in gaps:
                lines.append(f"- {gap}")
            lines.append("")

        # Investigation Metadata
        if investigation_state:
            lines.append("## Investigation Metadata")
            lines.append("")
            usage = investigation_state.get("token_usage", {})
            lines.append(f"- **Started:** {investigation_state.get('started_at', 'N/A')}")
            lines.append(f"- **Iterations:** {usage.get('iterations', 'N/A')}")
            lines.append(f"- **Tool Calls:** {usage.get('tool_calls', 'N/A')}")
            lines.append(f"- **Evidence Entries:** {len(self.ledger)}")
            lines.append(f"- **Input Tokens:** {usage.get('input_tokens', 0):,}")
            lines.append(f"- **Output Tokens:** {usage.get('output_tokens', 0):,}")
            lines.append("")

        # Evidence chain of custody
        lines.append("## Evidence Ledger")
        lines.append("")
        lines.append("| ID | Timestamp | Tool | Input Summary |")
        lines.append("|---|---|---|---|")
        for entry in self.ledger.entries[:50]:  # Cap at 50 for readability
            input_summary = json.dumps(entry.tool_input, default=str)
            if len(input_summary) > 60:
                input_summary = input_summary[:60] + "..."
            lines.append(
                f"| {entry.id} | {entry.timestamp[:19]} | {entry.tool_name} | {input_summary} |"
            )
        if len(self.ledger) > 50:
            lines.append(f"| ... | ... | ... | ({len(self.ledger) - 50} more entries) |")
        lines.append("")

        # Footer
        lines.append("---")
        lines.append(f"*Report generated by ForensicAgent v0.1.0*")

        return "\n".join(lines)

    def generate_json(
        self,
        finding: dict[str, Any],
        investigation_state: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate a structured JSON report."""
        issues = self.validator.validate(finding)

        return {
            "report_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "investigation_id": (
                investigation_state.get("investigation_id")
                if investigation_state
                else None
            ),
            "finding": finding,
            "validation": {
                "errors": [i.to_dict() for i in issues if i.severity == "error"],
                "warnings": [i.to_dict() for i in issues if i.severity == "warning"],
                "info": [i.to_dict() for i in issues if i.severity == "info"],
                "passed": not any(i.severity == "error" for i in issues),
            },
            "evidence_count": len(self.ledger),
            "evidence_hashes": [e.output_hash for e in self.ledger.entries],
            "investigation_state": investigation_state,
        }
