"""Tests for the tool executor with autonomy tiers."""

import pytest
from forensicagent.core.evidence import EvidenceLedger
from forensicagent.tools.executor import ToolExecutor, AutonomyTier


@pytest.fixture
def executor():
    ledger = EvidenceLedger()
    ex = ToolExecutor(ledger=ledger)

    # Register a simple green-tier tool
    async def echo_tool(**kwargs):
        return {"echoed": kwargs}

    ex.register(
        "test_green",
        echo_tool,
        {
            "description": "Test tool",
            "input_schema": {"type": "object", "properties": {}},
        },
        tier=AutonomyTier.GREEN,
    )

    # Register a red-tier tool
    async def dangerous_tool(**kwargs):
        return {"done": True}

    ex.register(
        "test_red",
        dangerous_tool,
        {
            "description": "Dangerous test tool",
            "input_schema": {"type": "object", "properties": {}},
        },
        tier=AutonomyTier.RED,
    )

    return ex


@pytest.mark.asyncio
async def test_green_tier_executes(executor):
    result = await executor.execute("test_green", {"key": "value"})
    assert result["status"] == "success"
    assert result["data"]["echoed"]["key"] == "value"
    assert "_evidence_id" in result


@pytest.mark.asyncio
async def test_red_tier_queued(executor):
    result = await executor.execute("test_red", {"target": "host1"})
    assert result["status"] == "pending_approval"
    assert "approval_id" in result
    assert len(executor.pending_approvals) == 1


@pytest.mark.asyncio
async def test_unknown_tool_errors(executor):
    result = await executor.execute("nonexistent_tool", {})
    assert result["status"] == "error"
    assert "No backend" in result["error"]


@pytest.mark.asyncio
async def test_evidence_recorded(executor):
    await executor.execute("test_green", {"data": "test"})
    assert len(executor.ledger) == 1

    entry = executor.ledger.entries[0]
    assert entry.tool_name == "test_green"


@pytest.mark.asyncio
async def test_audit_log(executor):
    await executor.execute("test_green", {"a": 1})
    await executor.execute("test_red", {"b": 2})

    assert len(executor.audit_log) == 2
    assert executor.audit_log[0]["outcome"] == "success"
    assert executor.audit_log[1]["outcome"] == "queued_for_approval"


@pytest.mark.asyncio
async def test_tool_error_handled(executor):
    async def failing_tool(**kwargs):
        raise ValueError("Something went wrong")

    executor.register(
        "test_fail",
        failing_tool,
        {"description": "Fails", "input_schema": {"type": "object", "properties": {}}},
        tier=AutonomyTier.GREEN,
    )

    result = await executor.execute("test_fail", {})
    assert result["status"] == "error"
    assert "Something went wrong" in result["error"]


def test_get_tool_definitions(executor):
    definitions = executor.get_tool_definitions()
    assert len(definitions) == 2
    assert all("name" in d for d in definitions)
    assert all("description" in d for d in definitions)
    assert all("input_schema" in d for d in definitions)
