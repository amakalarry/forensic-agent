"""Agent factory - wires up all components with sensible defaults.

This is the main entry point for creating a configured ForensicAgent.
It registers all available tool backends (real integrations where API
keys are set, mock backends otherwise) and returns a ready-to-use agent.
"""

from __future__ import annotations

import os
import logging
from pathlib import Path

from forensicagent.core.agent import ForensicAgent
from forensicagent.core.evidence import EvidenceLedger
from forensicagent.tools.executor import ToolExecutor
from forensicagent.tools.schemas import ALL_SCHEMAS

# Real integrations
from forensicagent.integrations.virustotal import virustotal_lookup
from forensicagent.integrations.abuseipdb import abuseipdb_check
from forensicagent.integrations.mitre_attack import mitre_attack_lookup
from forensicagent.integrations.dns_whois import dns_lookup, whois_lookup

# Mock backends (for EDR/SIEM that require org-specific setup)
from forensicagent.integrations.mock_edr import (
    mock_siem_query,
    mock_edr_process_tree,
    mock_edr_query_registry,
    mock_edr_query_scheduled_tasks,
    mock_email_gateway_search,
)

logger = logging.getLogger("forensicagent.factory")


def create_agent(
    model: str = "claude-sonnet-4-20250514",
    max_iterations: int = 25,
    checkpoint_dir: Path | None = None,
) -> ForensicAgent:
    """Create a fully configured ForensicAgent.

    Registers all tools with their backends. For threat-intel tools
    (VirusTotal, AbuseIPDB), uses live APIs if keys are set, otherwise
    logs a warning. For EDR/SIEM tools, uses mock backends by default;
    replace these with real integrations for production use.

    Args:
        model: LLM model identifier.
        max_iterations: Maximum ReAct loop iterations.
        checkpoint_dir: Directory for investigation checkpoints.

    Returns:
        A configured ForensicAgent ready to investigate.
    """
    ledger = EvidenceLedger()
    executor = ToolExecutor(ledger=ledger)

    # --- Threat Intelligence (live APIs) ---

    # VirusTotal
    if os.environ.get("VIRUSTOTAL_API_KEY"):
        logger.info("VirusTotal: live API (key detected)")
    else:
        logger.warning(
            "VirusTotal: no API key set (VIRUSTOTAL_API_KEY). "
            "Hash/IP/domain lookups will return errors. "
            "Get a free key at https://www.virustotal.com/gui/join-us"
        )
    executor.register("virustotal_lookup", virustotal_lookup, ALL_SCHEMAS["virustotal_lookup"])

    # AbuseIPDB
    if os.environ.get("ABUSEIPDB_API_KEY"):
        logger.info("AbuseIPDB: live API (key detected)")
    else:
        logger.warning(
            "AbuseIPDB: no API key set (ABUSEIPDB_API_KEY). "
            "IP reputation checks will return errors. "
            "Get a free key at https://www.abuseipdb.com/register"
        )
    executor.register("abuseipdb_check", abuseipdb_check, ALL_SCHEMAS["abuseipdb_check"])

    # MITRE ATT&CK (no key needed - uses public STIX data)
    logger.info("MITRE ATT&CK: using public STIX data (no key required)")
    executor.register("mitre_attack_lookup", mitre_attack_lookup, ALL_SCHEMAS["mitre_attack_lookup"])

    # DNS and WHOIS (no key needed)
    executor.register("dns_lookup", dns_lookup, ALL_SCHEMAS["dns_lookup"])
    executor.register("whois_lookup", whois_lookup, ALL_SCHEMAS["whois_lookup"])

    # --- EDR / SIEM (mock backends - replace for production) ---

    logger.info(
        "EDR/SIEM tools using mock backends. See docs/integrations.md "
        "to connect real infrastructure."
    )
    executor.register("siem_query", mock_siem_query, ALL_SCHEMAS["siem_query"])
    executor.register("edr_process_tree", mock_edr_process_tree, ALL_SCHEMAS["edr_process_tree"])
    executor.register("edr_query_registry", mock_edr_query_registry, ALL_SCHEMAS["edr_query_registry"])
    executor.register("edr_query_scheduled_tasks", mock_edr_query_scheduled_tasks, ALL_SCHEMAS["edr_query_scheduled_tasks"])
    executor.register("email_gateway_search", mock_email_gateway_search, ALL_SCHEMAS["email_gateway_search"])

    # --- Containment Actions (no backend - RED tier, approval only) ---
    # These are registered with schemas but no backend. The executor
    # will queue them for human approval rather than trying to execute.
    executor.register(
        "isolate_host",
        _not_implemented("isolate_host"),
        ALL_SCHEMAS["isolate_host"],
    )
    executor.register(
        "block_ioc",
        _not_implemented("block_ioc"),
        ALL_SCHEMAS["block_ioc"],
    )

    return ForensicAgent(
        tool_executor=executor,
        model=model,
        max_iterations=max_iterations,
        checkpoint_dir=checkpoint_dir,
    )


def _not_implemented(name: str):
    """Return a backend that raises NotImplementedError."""
    async def _backend(**kwargs):
        raise NotImplementedError(
            f"Tool '{name}' is a containment action and should be "
            f"handled by the approval flow, not executed directly."
        )
    return _backend
