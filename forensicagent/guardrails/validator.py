"""Anti-hallucination validator for agent findings.

Cross-references every claim in the agent's finding against the evidence
ledger to ensure nothing is fabricated. This is critical for DFIR because:
  1. A hallucinated IOC could send responders chasing phantoms
  2. A fabricated process tree could lead to wrong containment
  3. Legally, evidence must trace back to its source
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from typing import Any

from forensicagent.core.evidence import EvidenceLedger

logger = logging.getLogger("forensicagent.guardrails")


@dataclass
class ValidationIssue:
    """A single validation issue found in the agent's output."""

    severity: str  # "error" | "warning" | "info"
    category: str  # "unsupported_claim" | "missing_evidence" | "mitre_unverified"
    message: str
    details: dict[str, Any] | None = None

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "details": self.details,
        }


class FindingValidator:
    """Validates agent findings against the evidence ledger.

    Usage:
        validator = FindingValidator(ledger)
        issues = validator.validate(finding)
        if any(i.severity == "error" for i in issues):
            # Finding has critical issues - flag for human review
    """

    def __init__(self, ledger: EvidenceLedger) -> None:
        self.ledger = ledger

    def validate(self, finding: dict[str, Any]) -> list[ValidationIssue]:
        """Run all validation checks on a finding.

        Returns a list of issues sorted by severity (errors first).
        """
        issues: list[ValidationIssue] = []
        issues.extend(self._check_affected_hosts(finding))
        issues.extend(self._check_iocs(finding))
        issues.extend(self._check_mitre_techniques(finding))
        issues.extend(self._check_severity(finding))
        issues.extend(self._check_completeness(finding))

        # Sort: errors first, then warnings, then info
        severity_order = {"error": 0, "warning": 1, "info": 2}
        issues.sort(key=lambda i: severity_order.get(i.severity, 99))

        return issues

    def _check_affected_hosts(self, finding: dict) -> list[ValidationIssue]:
        """Verify that every listed affected host was actually observed."""
        issues = []
        affected = finding.get("affected_hosts", [])
        if not affected:
            return issues

        # Collect all hostnames observed in evidence
        observed_hosts: set[str] = set()
        for entry in self.ledger.entries:
            # Check tool inputs
            inp = entry.tool_input
            if "hostname" in inp:
                observed_hosts.add(inp["hostname"].lower())
            if "host" in inp:
                observed_hosts.add(inp["host"].lower())

            # Check tool outputs
            out_str = json.dumps(entry.output, default=str).lower()
            for host in affected:
                if host.lower() in out_str:
                    observed_hosts.add(host.lower())

        for host in affected:
            if host.lower() not in observed_hosts:
                issues.append(ValidationIssue(
                    severity="error",
                    category="unsupported_claim",
                    message=(
                        f"Host '{host}' listed as affected but never observed "
                        f"in any evidence. This may be a hallucination."
                    ),
                    details={"host": host, "observed_hosts": sorted(observed_hosts)},
                ))

        return issues

    def _check_iocs(self, finding: dict) -> list[ValidationIssue]:
        """Verify that IOCs were actually looked up, not fabricated."""
        issues = []
        iocs = finding.get("iocs", {})

        # Flatten IOCs to a list of values
        ioc_values: set[str] = set()
        for key, value in iocs.items():
            if isinstance(value, str):
                ioc_values.add(value)
            elif isinstance(value, list):
                ioc_values.update(str(v) for v in value)

        if not ioc_values:
            return issues

        # Collect all IOCs that appear in evidence
        evidence_text = json.dumps(
            [e.to_dict() for e in self.ledger.entries], default=str
        )

        for ioc in ioc_values:
            if ioc and len(ioc) > 3 and ioc not in evidence_text:
                issues.append(ValidationIssue(
                    severity="warning",
                    category="missing_evidence",
                    message=(
                        f"IOC '{ioc}' appears in finding but was not found "
                        f"in any evidence entry. Verify this is not fabricated."
                    ),
                    details={"ioc": ioc},
                ))

        return issues

    def _check_mitre_techniques(self, finding: dict) -> list[ValidationIssue]:
        """Verify that MITRE technique IDs are properly formatted."""
        issues = []
        techniques = finding.get("mitre_techniques", [])

        technique_pattern = re.compile(r"^T\d{4}(\.\d{3})?$")

        for tech in techniques:
            if not technique_pattern.match(tech):
                issues.append(ValidationIssue(
                    severity="error",
                    category="mitre_unverified",
                    message=(
                        f"'{tech}' is not a valid MITRE ATT&CK technique ID "
                        f"format. Expected Txxxx or Txxxx.xxx."
                    ),
                    details={"technique": tech},
                ))

            # Check if the technique was actually looked up via the tool
            was_verified = any(
                entry.tool_name == "mitre_attack_lookup"
                and (
                    tech in json.dumps(entry.output, default=str)
                    or tech.lower() in json.dumps(entry.tool_input).lower()
                )
                for entry in self.ledger.entries
            )
            if not was_verified:
                issues.append(ValidationIssue(
                    severity="warning",
                    category="mitre_unverified",
                    message=(
                        f"Technique {tech} was cited but never verified via "
                        f"mitre_attack_lookup. The ID may be incorrect."
                    ),
                    details={"technique": tech},
                ))

        return issues

    def _check_severity(self, finding: dict) -> list[ValidationIssue]:
        """Verify that severity is a valid value."""
        issues = []
        severity = finding.get("severity")
        valid_severities = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

        if severity and severity.upper() not in valid_severities:
            issues.append(ValidationIssue(
                severity="warning",
                category="invalid_field",
                message=f"Severity '{severity}' is not standard. Expected one of: {', '.join(valid_severities)}",
            ))

        return issues

    def _check_completeness(self, finding: dict) -> list[ValidationIssue]:
        """Check that the finding has all required fields."""
        issues = []
        required_fields = [
            "severity", "classification", "summary",
            "mitre_techniques", "affected_hosts", "recommended_actions",
        ]

        for field_name in required_fields:
            if field_name not in finding or not finding[field_name]:
                issues.append(ValidationIssue(
                    severity="info",
                    category="incomplete",
                    message=f"Finding is missing or has empty '{field_name}' field.",
                ))

        return issues
