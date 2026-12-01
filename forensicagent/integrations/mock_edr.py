"""Mock EDR and SIEM backends for testing and demonstration.

These provide realistic-looking responses so the agent can be tested
without connecting to production infrastructure. Replace these with
real API integrations for your EDR (CrowdStrike, SentinelOne, Velociraptor)
and SIEM (Splunk, Sentinel, Chronicle).

To implement a real backend, write an async function with the same
signature and register it with the ToolExecutor.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger("forensicagent.integrations.mock_edr")


async def mock_siem_query(
    query: str, timerange: str = "last_24h", max_results: int = 50
) -> dict[str, Any]:
    """Mock SIEM query that returns plausible log data.

    Replace this with a real Splunk/Sentinel/Chronicle integration:
        - Splunk: Use splunklib.client
        - Sentinel: Use Azure Monitor Query SDK
        - Chronicle: Use Chronicle API
    """
    logger.info("MOCK SIEM query: %s (timerange=%s)", query, timerange)

    # Return empty results - the agent should handle this gracefully
    return {
        "query": query,
        "timerange": timerange,
        "result_count": 0,
        "events": [],
        "_note": (
            "This is a mock backend. Connect a real SIEM to get actual "
            "log data. See docs/integrations.md for setup instructions."
        ),
    }


async def mock_edr_process_tree(
    hostname: str,
    pid: int | None = None,
    process_name: str | None = None,
    timerange: str = "last_24h",
) -> dict[str, Any]:
    """Mock EDR process tree query.

    Replace with real EDR integration:
        - CrowdStrike: Use FalconPy SDK
        - SentinelOne: Use Management API
        - Velociraptor: Use gRPC API
    """
    logger.info("MOCK EDR process tree: %s (pid=%s)", hostname, pid)

    return {
        "hostname": hostname,
        "pid": pid,
        "process_tree": [],
        "result_count": 0,
        "_note": (
            "This is a mock backend. Connect a real EDR platform to get "
            "actual process trees. See docs/integrations.md for setup."
        ),
    }


async def mock_edr_query_registry(
    hostname: str, registry_path: str
) -> dict[str, Any]:
    """Mock EDR registry query."""
    logger.info("MOCK EDR registry: %s key=%s", hostname, registry_path)

    return {
        "hostname": hostname,
        "registry_path": registry_path,
        "values": [],
        "result_count": 0,
        "_note": "This is a mock backend. Connect a real EDR to query registry.",
    }


async def mock_edr_query_scheduled_tasks(
    hostname: str, filter_recent_hours: int | None = None
) -> dict[str, Any]:
    """Mock EDR scheduled tasks query."""
    logger.info("MOCK EDR scheduled tasks: %s", hostname)

    return {
        "hostname": hostname,
        "tasks": [],
        "result_count": 0,
        "_note": "This is a mock backend. Connect a real EDR to query tasks.",
    }


async def mock_email_gateway_search(
    recipient: str | None = None,
    sender: str | None = None,
    subject: str | None = None,
    has_attachment: bool | None = None,
    timerange: str = "last_24h",
) -> dict[str, Any]:
    """Mock email gateway search."""
    logger.info(
        "MOCK email gateway: recipient=%s sender=%s subject=%s",
        recipient, sender, subject,
    )

    return {
        "recipient": recipient,
        "sender": sender,
        "messages": [],
        "result_count": 0,
        "_note": (
            "This is a mock backend. Connect your email gateway (Proofpoint, "
            "Mimecast, Microsoft Defender for Office 365) for real data."
        ),
    }
