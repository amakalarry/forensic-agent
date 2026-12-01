"""The core forensic investigation agent.

Implements a ReAct (Reason-Act-Observe) loop with:
  - Hypothesis-driven investigation
  - Automatic MITRE ATT&CK mapping
  - Evidence chain-of-custody tracking
  - Tiered autonomy (read-only auto, containment requires approval)
  - Token/cost tracking
  - Investigation state persistence
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import anthropic

from forensicagent.core.evidence import EvidenceLedger
from forensicagent.core.state import InvestigationState
from forensicagent.tools.executor import ToolExecutor

logger = logging.getLogger("forensicagent.core")

SYSTEM_PROMPT = """\
You are ForensicAgent, an autonomous digital forensics and incident response \
investigator. Your task is to investigate security alerts by systematically \
collecting and analyzing evidence.

## Investigation Methodology

1. **Assess**: Read the alert, identify initial red flags, form hypotheses.
2. **Collect**: Use tools to gather evidence - enrich IOCs, examine process \
   trees, check for persistence, lateral movement, and exfiltration.
3. **Correlate**: After each tool result, update your hypotheses. Increase \
   or decrease confidence based on evidence. If a lead is dead, backtrack.
4. **Map**: Map every observed behavior to MITRE ATT&CK techniques using \
   the mitre_attack_lookup tool.
5. **Conclude**: When you have sufficient evidence, produce a structured \
   finding in JSON using the submit_finding tool.

## Rules

- NEVER fabricate evidence. If a tool returns no results, say so explicitly.
- ALWAYS use the mitre_attack_lookup tool to verify technique IDs before \
  citing them. Do not guess technique IDs from memory.
- Containment actions (isolate_host, block_ioc, revoke_credentials) require \
  human approval. Recommend them in your finding but do not assume execution.
- If uncertain, state what additional evidence would resolve the uncertainty.
- Think step by step. After each tool result, reason about what it means \
  for your hypotheses before choosing the next action.
- When you have enough evidence to characterize the incident, call \
  submit_finding with a complete JSON finding.

## Finding Schema

When calling submit_finding, provide JSON with these fields:
{
  "severity": "CRITICAL|HIGH|MEDIUM|LOW|INFO",
  "classification": "Brief incident classification string",
  "summary": "2-3 sentence executive summary",
  "kill_chain_stage": "Current stage in the kill chain",
  "mitre_techniques": ["T1566.001", ...],
  "affected_hosts": ["hostname1", ...],
  "iocs": {"sha256": "...", "ip_addresses": [...], "domains": [...]},
  "recommended_actions": [
    {"action": "isolate_host", "target": "...", "priority": "immediate"},
    ...
  ],
  "evidence_summary": "Key evidence supporting this finding",
  "confidence": 0.0-1.0,
  "gaps": ["What is still unknown or needs further investigation"]
}
"""


class ForensicAgent:
    """Agentic DFIR investigator powered by an LLM reasoning loop.

    Usage:
        agent = ForensicAgent(tool_executor=executor)
        result = await agent.investigate(alert_data)
    """

    def __init__(
        self,
        tool_executor: ToolExecutor,
        model: str = "claude-sonnet-4-20250514",
        max_iterations: int = 25,
        checkpoint_dir: Path | None = None,
    ) -> None:
        self.executor = tool_executor
        self.model = model
        self.max_iterations = max_iterations
        self.checkpoint_dir = checkpoint_dir
        self.client = anthropic.AsyncAnthropic()

    async def investigate(self, alert: dict[str, Any]) -> dict[str, Any]:
        """Run a full investigation on an alert.

        Returns a dict with:
          - status: "complete" | "max_iterations" | "error"
          - finding: the structured finding (if complete)
          - state: full investigation state
          - evidence: the evidence ledger
        """
        state = InvestigationState(alert)
        ledger = EvidenceLedger()
        self.executor.ledger = ledger

        logger.info(
            "Starting investigation %s for alert: %s",
            state.investigation_id,
            json.dumps(alert, default=str),
        )

        # Build tool definitions including the internal submit_finding tool
        tools = self.executor.get_tool_definitions() + [self._submit_finding_tool()]

        messages: list[dict[str, Any]] = [
            {
                "role": "user",
                "content": (
                    f"Investigate this security alert:\n\n"
                    f"```json\n{json.dumps(alert, indent=2, default=str)}\n```\n\n"
                    f"Conduct a thorough investigation. Collect evidence, test "
                    f"hypotheses, map to MITRE ATT&CK, and produce a structured "
                    f"finding when you have sufficient evidence."
                ),
            }
        ]

        finding: dict[str, Any] | None = None

        for iteration in range(self.max_iterations):
            state.iteration_count = iteration + 1
            logger.info("Iteration %d / %d", iteration + 1, self.max_iterations)

            try:
                response = await self.client.messages.create(
                    model=self.model,
                    max_tokens=4096,
                    system=SYSTEM_PROMPT,
                    tools=tools,
                    messages=messages,
                )
            except anthropic.APIError as e:
                logger.error("API error on iteration %d: %s", iteration + 1, e)
                return {
                    "status": "error",
                    "error": str(e),
                    "state": state.to_dict(),
                    "evidence": [entry.to_dict() for entry in ledger.entries],
                }

            # Track token usage
            if hasattr(response, "usage") and response.usage:
                state.track_tokens(
                    response.usage.input_tokens,
                    response.usage.output_tokens,
                )

            # Check for end of investigation (no tool calls)
            if response.stop_reason == "end_turn":
                final_text = "".join(
                    block.text for block in response.content if hasattr(block, "text")
                )
                logger.info("Agent finished without submitting a finding")
                return {
                    "status": "complete",
                    "finding": finding or {"raw_conclusion": final_text},
                    "state": state.to_dict(),
                    "evidence": [entry.to_dict() for entry in ledger.entries],
                }

            # Process tool calls
            tool_results = []
            for block in response.content:
                if block.type != "tool_use":
                    continue

                state.tool_call_count += 1

                # Handle the internal submit_finding tool
                if block.name == "submit_finding":
                    finding = block.input.get("finding", block.input)
                    logger.info("Finding submitted: %s", json.dumps(finding, default=str)[:200])
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": block.id,
                        "content": json.dumps({
                            "status": "finding_recorded",
                            "message": "Your finding has been recorded. You may now conclude.",
                        }),
                    })
                    continue

                # Execute DFIR tool
                logger.info("Calling tool: %s(%s)", block.name, json.dumps(block.input, default=str)[:200])
                result = await self.executor.execute(block.name, block.input)
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": block.id,
                    "content": json.dumps(result, default=str),
                })

            # Feed results back for next iteration
            messages.append({"role": "assistant", "content": response.content})
            messages.append({"role": "user", "content": tool_results})

            # Checkpoint if configured
            if self.checkpoint_dir:
                self._checkpoint(state, ledger)

        # Exhausted iterations
        logger.warning("Max iterations (%d) reached", self.max_iterations)
        return {
            "status": "max_iterations",
            "finding": finding,
            "state": state.to_dict(),
            "evidence": [entry.to_dict() for entry in ledger.entries],
        }

    def _checkpoint(self, state: InvestigationState, ledger: EvidenceLedger) -> None:
        """Save investigation state and evidence to disk."""
        if not self.checkpoint_dir:
            return
        self.checkpoint_dir.mkdir(parents=True, exist_ok=True)
        inv_dir = self.checkpoint_dir / state.investigation_id
        inv_dir.mkdir(exist_ok=True)
        state.save(inv_dir / "state.json")
        ledger.save(inv_dir / "evidence.json")

    @staticmethod
    def _submit_finding_tool() -> dict:
        """Internal tool definition for the agent to submit its finding."""
        return {
            "name": "submit_finding",
            "description": (
                "Submit your final structured finding for this investigation. "
                "Call this when you have gathered sufficient evidence to "
                "characterize the incident. Provide a JSON object with: "
                "severity, classification, summary, kill_chain_stage, "
                "mitre_techniques, affected_hosts, iocs, recommended_actions, "
                "evidence_summary, confidence (0-1), and gaps."
            ),
            "input_schema": {
                "type": "object",
                "properties": {
                    "finding": {
                        "type": "object",
                        "description": "The structured finding JSON",
                    }
                },
                "required": ["finding"],
            },
        }
