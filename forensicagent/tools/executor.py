"""Tool executor with autonomy tiers, audit logging, and rate limiting.

Each DFIR tool is classified into one of three autonomy tiers:
  - GREEN: Read-only operations, executed automatically
  - YELLOW: Enrichment operations, executed and analyst is notified
  - RED: Containment/response actions, queued for human approval
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Awaitable

from forensicagent.core.evidence import EvidenceLedger

logger = logging.getLogger("forensicagent.tools")


class AutonomyTier(Enum):
    GREEN = "auto"
    YELLOW = "notify"
    RED = "approval_required"


# Default tier assignments
DEFAULT_TIERS: dict[str, AutonomyTier] = {
    # Green - read-only, safe to auto-execute
    "virustotal_lookup": AutonomyTier.GREEN,
    "abuseipdb_check": AutonomyTier.GREEN,
    "mitre_attack_lookup": AutonomyTier.GREEN,
    "siem_query": AutonomyTier.GREEN,
    "edr_process_tree": AutonomyTier.GREEN,
    "edr_query_registry": AutonomyTier.GREEN,
    "edr_query_scheduled_tasks": AutonomyTier.GREEN,
    "edr_query_services": AutonomyTier.GREEN,
    "email_gateway_search": AutonomyTier.GREEN,
    "memory_forensics": AutonomyTier.GREEN,
    "dns_lookup": AutonomyTier.GREEN,
    "whois_lookup": AutonomyTier.GREEN,
    # Yellow - enrichment, notify analyst
    "sandbox_submit": AutonomyTier.YELLOW,
    "user_profile_lookup": AutonomyTier.YELLOW,
    # Red - containment, requires approval
    "isolate_host": AutonomyTier.RED,
    "block_ioc": AutonomyTier.RED,
    "revoke_credentials": AutonomyTier.RED,
    "disable_account": AutonomyTier.RED,
}

# Type for async tool backend functions
ToolBackend = Callable[..., Awaitable[dict[str, Any]]]


class ToolExecutor:
    """Executes DFIR tools with safety controls and evidence tracking.

    Usage:
        executor = ToolExecutor()
        executor.register("virustotal_lookup", vt_backend, vt_schema)
        result = await executor.execute("virustotal_lookup", {"hash": "abc..."})
    """

    def __init__(
        self,
        tier_overrides: dict[str, AutonomyTier] | None = None,
        ledger: EvidenceLedger | None = None,
    ) -> None:
        self._backends: dict[str, ToolBackend] = {}
        self._schemas: dict[str, dict] = {}
        self._tiers: dict[str, AutonomyTier] = {**DEFAULT_TIERS, **(tier_overrides or {})}
        self.ledger: EvidenceLedger = ledger or EvidenceLedger()
        self.pending_approvals: list[dict[str, Any]] = []
        self._audit_log: list[dict[str, Any]] = []

    def register(
        self,
        name: str,
        backend: ToolBackend,
        schema: dict[str, Any],
        tier: AutonomyTier | None = None,
    ) -> None:
        """Register a tool with its backend function and schema."""
        self._backends[name] = backend
        self._schemas[name] = schema
        if tier:
            self._tiers[name] = tier

    def get_tool_definitions(self) -> list[dict[str, Any]]:
        """Return tool definitions in the format expected by the LLM API."""
        return [
            {
                "name": name,
                "description": schema.get("description", ""),
                "input_schema": schema.get("input_schema", {"type": "object", "properties": {}}),
            }
            for name, schema in self._schemas.items()
        ]

    async def execute(self, tool_name: str, tool_input: dict[str, Any]) -> dict[str, Any]:
        """Execute a tool with safety controls.

        Returns the tool output dict, which always includes a "status" field.
        """
        tier = self._tiers.get(tool_name, AutonomyTier.RED)

        # Audit every invocation
        audit_entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tool": tool_name,
            "tier": tier.value,
            "input": tool_input,
            "outcome": None,
        }

        # Check that a backend exists (before tier check, so unknown tools
        # don't silently get queued for approval)
        if tool_name not in self._backends:
            audit_entry["outcome"] = "no_backend"
            self._audit_log.append(audit_entry)
            return {
                "status": "error",
                "error": f"No backend registered for tool '{tool_name}'",
            }

        # RED tier: queue for approval, don't execute
        if tier == AutonomyTier.RED:
            approval_id = f"APR-{len(self.pending_approvals):04d}"
            self.pending_approvals.append({
                "id": approval_id,
                "tool": tool_name,
                "input": tool_input,
                "requested_at": datetime.now(timezone.utc).isoformat(),
                "status": "pending",
            })
            audit_entry["outcome"] = "queued_for_approval"
            self._audit_log.append(audit_entry)

            logger.warning(
                "RED tier action queued for approval: %s (approval_id=%s)",
                tool_name, approval_id,
            )
            return {
                "status": "pending_approval",
                "approval_id": approval_id,
                "message": (
                    f"This action ({tool_name}) requires human approval before "
                    f"execution. It has been queued as {approval_id}. Include "
                    f"this in your recommended_actions in the final finding."
                ),
            }

        # Execute the tool
        try:
            backend = self._backends[tool_name]
            raw_output = await backend(**tool_input)
            output = self._normalize(raw_output)

            # Record in evidence ledger
            evidence_id = self.ledger.record(tool_name, tool_input, output)
            output["_evidence_id"] = evidence_id

            audit_entry["outcome"] = "success"
            audit_entry["evidence_id"] = evidence_id
            self._audit_log.append(audit_entry)

            if tier == AutonomyTier.YELLOW:
                logger.info("YELLOW tier action executed (notify): %s", tool_name)

            return output

        except Exception as e:
            logger.error("Tool execution failed: %s - %s", tool_name, e, exc_info=True)
            audit_entry["outcome"] = "error"
            audit_entry["error"] = str(e)
            self._audit_log.append(audit_entry)
            return {"status": "error", "error": str(e)}

    @staticmethod
    def _normalize(raw: Any) -> dict[str, Any]:
        """Normalize heterogeneous tool outputs to a standard schema."""
        if isinstance(raw, dict):
            return {"status": "success", "data": raw}
        if isinstance(raw, str):
            return {"status": "success", "data": {"raw_text": raw}}
        if isinstance(raw, list):
            return {"status": "success", "data": {"results": raw}}
        return {"status": "success", "data": {"raw": str(raw)}}

    @property
    def audit_log(self) -> list[dict[str, Any]]:
        return list(self._audit_log)

    def save_audit_log(self, path: str) -> None:
        """Write the audit log to a JSON file."""
        from pathlib import Path
        Path(path).write_text(json.dumps(self._audit_log, indent=2, default=str))
