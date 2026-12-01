"""Immutable, append-only evidence ledger with chain-of-custody tracking.

Every artifact the agent collects is recorded here with a cryptographic hash,
timestamp, source tool, and the raw data. This serves two purposes:
  1. Chain of custody for legal defensibility
  2. Ground truth for the anti-hallucination validator
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class EvidenceEntry:
    """A single piece of evidence collected during an investigation."""

    id: str
    timestamp: str
    tool_name: str
    tool_input: dict[str, Any]
    output_hash: str
    output: dict[str, Any]
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "timestamp": self.timestamp,
            "tool": self.tool_name,
            "input": self.tool_input,
            "output_hash": self.output_hash,
            "output": self.output,
            "tags": list(self.tags),
        }


class EvidenceLedger:
    """Append-only evidence store with integrity verification.

    Entries are immutable once recorded. The ledger can be persisted to disk
    for investigation continuity and legal review.
    """

    def __init__(self) -> None:
        self._entries: list[EvidenceEntry] = []
        self._hash_index: dict[str, str] = {}  # output_hash -> entry_id

    def record(
        self,
        tool_name: str,
        tool_input: dict[str, Any],
        output: dict[str, Any],
        tags: tuple[str, ...] = (),
    ) -> str:
        """Record a new evidence entry. Returns the entry ID."""
        output_bytes = json.dumps(output, sort_keys=True, default=str).encode()
        output_hash = hashlib.sha256(output_bytes).hexdigest()

        entry = EvidenceEntry(
            id=f"EVD-{len(self._entries):04d}-{uuid.uuid4().hex[:8]}",
            timestamp=datetime.now(timezone.utc).isoformat(),
            tool_name=tool_name,
            tool_input=tool_input,
            output_hash=output_hash,
            output=output,
            tags=tags,
        )
        self._entries.append(entry)
        self._hash_index[output_hash] = entry.id
        return entry.id

    def get(self, entry_id: str) -> EvidenceEntry | None:
        """Retrieve an entry by ID."""
        for entry in self._entries:
            if entry.id == entry_id:
                return entry
        return None

    def search(
        self,
        tool_name: str | None = None,
        tag: str | None = None,
    ) -> list[EvidenceEntry]:
        """Search entries by tool name or tag."""
        results = self._entries
        if tool_name:
            results = [e for e in results if e.tool_name == tool_name]
        if tag:
            results = [e for e in results if tag in e.tags]
        return results

    @property
    def entries(self) -> list[EvidenceEntry]:
        return list(self._entries)

    @property
    def entry_ids(self) -> set[str]:
        return {e.id for e in self._entries}

    def all_observed_values(self, field_path: str) -> set[str]:
        """Extract all unique values for a dotted field path across all entries.

        For example, all_observed_values("tool_input.hostname") returns every
        hostname that appeared in any tool call's input.
        """
        values: set[str] = set()
        for entry in self._entries:
            val = self._extract_field(entry.to_dict(), field_path)
            if val is not None:
                values.add(str(val))
        return values

    @staticmethod
    def _extract_field(data: dict, path: str) -> Any:
        """Walk a dotted path into a nested dict."""
        parts = path.split(".")
        current: Any = data
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return current

    def save(self, path: Path) -> None:
        """Persist the ledger to a JSON file."""
        data = {
            "version": "1.0",
            "entry_count": len(self._entries),
            "entries": [e.to_dict() for e in self._entries],
        }
        path.write_text(json.dumps(data, indent=2, default=str))

    @classmethod
    def load(cls, path: Path) -> "EvidenceLedger":
        """Load a ledger from a JSON file."""
        data = json.loads(path.read_text())
        ledger = cls()
        for entry_data in data["entries"]:
            entry = EvidenceEntry(
                id=entry_data["id"],
                timestamp=entry_data["timestamp"],
                tool_name=entry_data["tool"],
                tool_input=entry_data["input"],
                output_hash=entry_data["output_hash"],
                output=entry_data["output"],
                tags=tuple(entry_data.get("tags", [])),
            )
            ledger._entries.append(entry)
            ledger._hash_index[entry.output_hash] = entry.id
        return ledger

    def __len__(self) -> int:
        return len(self._entries)
