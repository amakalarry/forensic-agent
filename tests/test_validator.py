"""Tests for the anti-hallucination validator."""

from forensicagent.core.evidence import EvidenceLedger
from forensicagent.guardrails.validator import FindingValidator


def _make_ledger_with_host(hostname: str) -> EvidenceLedger:
    """Create a ledger with one entry referencing the given hostname."""
    ledger = EvidenceLedger()
    ledger.record(
        "edr_process_tree",
        {"hostname": hostname},
        {"status": "success", "data": {"processes": []}},
    )
    return ledger


def test_valid_finding_passes():
    ledger = _make_ledger_with_host("WS-01")
    ledger.record(
        "mitre_attack_lookup",
        {"query": "T1566.001"},
        {"results": [{"technique_id": "T1566.001"}]},
    )

    finding = {
        "severity": "HIGH",
        "classification": "Phishing",
        "summary": "Test finding",
        "mitre_techniques": ["T1566.001"],
        "affected_hosts": ["WS-01"],
        "recommended_actions": [{"action": "isolate"}],
    }

    validator = FindingValidator(ledger)
    issues = validator.validate(finding)

    errors = [i for i in issues if i.severity == "error"]
    assert len(errors) == 0


def test_hallucinated_host_flagged():
    ledger = _make_ledger_with_host("WS-01")

    finding = {
        "severity": "HIGH",
        "classification": "Test",
        "summary": "Test",
        "affected_hosts": ["WS-01", "WS-PHANTOM"],
        "mitre_techniques": [],
        "recommended_actions": [],
    }

    validator = FindingValidator(ledger)
    issues = validator.validate(finding)

    errors = [i for i in issues if i.severity == "error"]
    assert len(errors) == 1
    assert "WS-PHANTOM" in errors[0].message


def test_invalid_mitre_format_flagged():
    ledger = EvidenceLedger()
    finding = {
        "severity": "HIGH",
        "classification": "Test",
        "summary": "Test",
        "mitre_techniques": ["T1566.001", "INVALID", "T9999"],
        "affected_hosts": [],
        "recommended_actions": [],
    }

    validator = FindingValidator(ledger)
    issues = validator.validate(finding)

    format_errors = [
        i for i in issues
        if i.category == "mitre_unverified" and i.severity == "error"
    ]
    # "INVALID" doesn't match Txxxx pattern
    assert any("INVALID" in e.message for e in format_errors)


def test_unverified_mitre_warned():
    ledger = EvidenceLedger()
    # No mitre_attack_lookup calls in ledger

    finding = {
        "severity": "HIGH",
        "classification": "Test",
        "summary": "Test",
        "mitre_techniques": ["T1566.001"],
        "affected_hosts": [],
        "recommended_actions": [],
    }

    validator = FindingValidator(ledger)
    issues = validator.validate(finding)

    warnings = [
        i for i in issues
        if i.severity == "warning" and i.category == "mitre_unverified"
    ]
    assert len(warnings) == 1


def test_missing_fields_flagged():
    finding = {}  # Empty finding

    validator = FindingValidator(EvidenceLedger())
    issues = validator.validate(finding)

    info_issues = [i for i in issues if i.severity == "info"]
    assert len(info_issues) >= 3  # severity, classification, summary at minimum


def test_invalid_severity_warned():
    finding = {
        "severity": "SUPER_BAD",
        "classification": "Test",
        "summary": "Test",
        "mitre_techniques": [],
        "affected_hosts": [],
        "recommended_actions": [],
    }

    validator = FindingValidator(EvidenceLedger())
    issues = validator.validate(finding)

    severity_warnings = [i for i in issues if "severity" in i.message.lower()]
    assert len(severity_warnings) == 1
