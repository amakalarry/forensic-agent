"""Command-line interface for ForensicAgent.

Usage:
    # Investigate an alert from a JSON file
    forensic-agent investigate alert.json

    # Investigate with specific output directory
    forensic-agent investigate alert.json --output-dir ./reports

    # Run with verbose logging
    forensic-agent investigate alert.json -v

    # Validate an existing finding against evidence
    forensic-agent validate finding.json evidence.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from forensicagent.factory import create_agent
from forensicagent.core.evidence import EvidenceLedger
from forensicagent.guardrails.validator import FindingValidator
from forensicagent.reporting.generator import ReportGenerator


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="forensic-agent",
        description="ForensicAgent - Agentic AI for DFIR",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Enable verbose logging",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # --- investigate ---
    inv_parser = subparsers.add_parser(
        "investigate",
        help="Investigate a security alert",
    )
    inv_parser.add_argument(
        "alert_file",
        type=Path,
        help="Path to alert JSON file",
    )
    inv_parser.add_argument(
        "--output-dir", "-o",
        type=Path,
        default=Path("./output"),
        help="Directory for reports and evidence (default: ./output)",
    )
    inv_parser.add_argument(
        "--model",
        default="claude-sonnet-4-20250514",
        help="LLM model to use (default: claude-sonnet-4-20250514)",
    )
    inv_parser.add_argument(
        "--max-iterations",
        type=int,
        default=25,
        help="Maximum reasoning iterations (default: 25)",
    )
    inv_parser.add_argument(
        "--format",
        choices=["markdown", "json", "both"],
        default="both",
        help="Report output format (default: both)",
    )

    # --- validate ---
    val_parser = subparsers.add_parser(
        "validate",
        help="Validate a finding against evidence",
    )
    val_parser.add_argument("finding_file", type=Path)
    val_parser.add_argument("evidence_file", type=Path)

    args = parser.parse_args()

    # Logging
    level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.command == "investigate":
        asyncio.run(_run_investigation(args))
    elif args.command == "validate":
        _run_validation(args)


async def _run_investigation(args: argparse.Namespace) -> None:
    """Run a full investigation."""
    # Load alert
    alert_text = args.alert_file.read_text()
    alert = json.loads(alert_text)

    print(f"\n{'='*60}")
    print(f"  ForensicAgent - Starting Investigation")
    print(f"{'='*60}")
    print(f"  Alert file: {args.alert_file}")
    print(f"  Model:      {args.model}")
    print(f"  Max iter:   {args.max_iterations}")
    print(f"{'='*60}\n")

    # Create agent
    agent = create_agent(
        model=args.model,
        max_iterations=args.max_iterations,
        checkpoint_dir=args.output_dir / "checkpoints",
    )

    # Run investigation
    result = await agent.investigate(alert)

    # Output
    args.output_dir.mkdir(parents=True, exist_ok=True)

    # Save raw result
    result_path = args.output_dir / "investigation_result.json"
    result_path.write_text(json.dumps(result, indent=2, default=str))
    print(f"Raw result saved to: {result_path}")

    # Generate reports
    finding = result.get("finding", {})
    state = result.get("state")

    # Reconstruct ledger from result
    ledger = EvidenceLedger()
    for entry_data in result.get("evidence", []):
        ledger.record(
            entry_data["tool"],
            entry_data["input"],
            entry_data["output"],
            tags=tuple(entry_data.get("tags", [])),
        )

    reporter = ReportGenerator(ledger)

    if args.format in ("markdown", "both"):
        md_report = reporter.generate_markdown(finding, state)
        md_path = args.output_dir / "investigation_report.md"
        md_path.write_text(md_report)
        print(f"Markdown report saved to: {md_path}")

    if args.format in ("json", "both"):
        json_report = reporter.generate_json(finding, state)
        json_path = args.output_dir / "investigation_report.json"
        json_path.write_text(json.dumps(json_report, indent=2, default=str))
        print(f"JSON report saved to: {json_path}")

    # Print summary
    print(f"\n{'='*60}")
    print(f"  Investigation Complete")
    print(f"{'='*60}")
    print(f"  Status:     {result['status']}")
    print(f"  Severity:   {finding.get('severity', 'N/A')}")
    print(f"  Class:      {finding.get('classification', 'N/A')}")
    if state:
        usage = state.get("token_usage", {})
        print(f"  Iterations: {usage.get('iterations', 'N/A')}")
        print(f"  Tool calls: {usage.get('tool_calls', 'N/A')}")
    print(f"  Evidence:   {len(result.get('evidence', []))} entries")

    # Validation summary
    validator = FindingValidator(ledger)
    issues = validator.validate(finding)
    errors = [i for i in issues if i.severity == "error"]
    warnings = [i for i in issues if i.severity == "warning"]
    if errors:
        print(f"\n  VALIDATION ERRORS: {len(errors)}")
        for issue in errors:
            print(f"    - {issue.message}")
    if warnings:
        print(f"  Validation warnings: {len(warnings)}")

    print(f"{'='*60}\n")

    # Exit with error code if validation failed
    if errors:
        sys.exit(1)


def _run_validation(args: argparse.Namespace) -> None:
    """Validate a finding against an evidence file."""
    finding = json.loads(args.finding_file.read_text())
    ledger = EvidenceLedger.load(args.evidence_file)

    validator = FindingValidator(ledger)
    issues = validator.validate(finding)

    if not issues:
        print("All checks passed. Finding is consistent with evidence.")
        return

    for issue in issues:
        icon = {"error": "X", "warning": "!", "info": "i"}[issue.severity]
        print(f"  [{icon}] {issue.severity.upper()}: {issue.message}")

    errors = [i for i in issues if i.severity == "error"]
    if errors:
        print(f"\n{len(errors)} error(s) found. Finding may contain hallucinated claims.")
        sys.exit(1)
    else:
        print(f"\nNo errors, {len(issues)} warning(s)/info(s).")


if __name__ == "__main__":
    main()
