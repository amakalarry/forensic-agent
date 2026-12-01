"""Tests for the evidence ledger."""

import json
import tempfile
from pathlib import Path

from forensicagent.core.evidence import EvidenceLedger


def test_record_and_retrieve():
    ledger = EvidenceLedger()
    entry_id = ledger.record(
        tool_name="virustotal_lookup",
        tool_input={"indicator": "abc123", "indicator_type": "hash"},
        output={"status": "success", "data": {"malicious_count": 42}},
    )

    assert entry_id.startswith("EVD-")
    assert len(ledger) == 1

    entry = ledger.get(entry_id)
    assert entry is not None
    assert entry.tool_name == "virustotal_lookup"
    assert entry.output["data"]["malicious_count"] == 42


def test_search_by_tool():
    ledger = EvidenceLedger()
    ledger.record("virustotal_lookup", {"hash": "a"}, {"status": "success"})
    ledger.record("abuseipdb_check", {"ip": "1.2.3.4"}, {"status": "success"})
    ledger.record("virustotal_lookup", {"hash": "b"}, {"status": "success"})

    vt_results = ledger.search(tool_name="virustotal_lookup")
    assert len(vt_results) == 2

    abuse_results = ledger.search(tool_name="abuseipdb_check")
    assert len(abuse_results) == 1


def test_search_by_tag():
    ledger = EvidenceLedger()
    ledger.record("vt", {}, {}, tags=("malware", "trojan"))
    ledger.record("vt", {}, {}, tags=("clean",))

    malware = ledger.search(tag="malware")
    assert len(malware) == 1


def test_immutability():
    ledger = EvidenceLedger()
    entry_id = ledger.record("tool", {}, {"data": "original"})
    entry = ledger.get(entry_id)

    # EvidenceEntry is frozen - attributes can't be changed
    try:
        entry.tool_name = "modified"
        assert False, "Should have raised"
    except AttributeError:
        pass


def test_save_and_load():
    ledger = EvidenceLedger()
    ledger.record("tool_a", {"key": "val"}, {"result": 1}, tags=("tag1",))
    ledger.record("tool_b", {"key": "val2"}, {"result": 2})

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        path = Path(f.name)

    try:
        ledger.save(path)
        loaded = EvidenceLedger.load(path)

        assert len(loaded) == 2
        assert loaded.entries[0].tool_name == "tool_a"
        assert loaded.entries[0].tags == ("tag1",)
        assert loaded.entries[1].output["result"] == 2
    finally:
        path.unlink()


def test_all_observed_values():
    ledger = EvidenceLedger()
    ledger.record("edr", {"hostname": "WS-01"}, {})
    ledger.record("edr", {"hostname": "WS-02"}, {})
    ledger.record("vt", {"hash": "abc"}, {})

    hosts = ledger.all_observed_values("input.hostname")
    assert hosts == {"WS-01", "WS-02"}


def test_output_hash_consistency():
    ledger = EvidenceLedger()
    output = {"data": {"key": "value", "number": 42}}

    id1 = ledger.record("tool", {}, output)
    id2 = ledger.record("tool", {}, output)

    # Same output should produce same hash
    assert ledger.get(id1).output_hash == ledger.get(id2).output_hash
    # But different IDs
    assert id1 != id2
