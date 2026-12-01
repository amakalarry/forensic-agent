"""MITRE ATT&CK lookup using the official STIX data.

Downloads the ATT&CK Enterprise matrix STIX bundle on first use and
caches it locally. No API key required.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("forensicagent.integrations.mitre_attack")

ATTACK_STIX_URL = (
    "https://raw.githubusercontent.com/mitre/cti/master/"
    "enterprise-attack/enterprise-attack.json"
)
CACHE_DIR = Path.home() / ".forensicagent" / "cache"
CACHE_FILE = CACHE_DIR / "enterprise-attack.json"

# In-memory index (populated on first query)
_technique_index: dict[str, dict] | None = None
_keyword_index: list[dict] | None = None


def _ensure_cache() -> dict:
    """Download and cache the ATT&CK STIX bundle if not present."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)

    if CACHE_FILE.exists():
        return json.loads(CACHE_FILE.read_text())

    logger.info("Downloading MITRE ATT&CK STIX data (one-time)...")
    response = httpx.get(ATTACK_STIX_URL, timeout=60.0, follow_redirects=True)
    response.raise_for_status()
    data = response.json()
    CACHE_FILE.write_text(json.dumps(data))
    logger.info("ATT&CK data cached at %s", CACHE_FILE)
    return data


def _build_index() -> None:
    """Build lookup indices from the STIX bundle."""
    global _technique_index, _keyword_index

    data = _ensure_cache()
    objects = data.get("objects", [])

    _technique_index = {}
    _keyword_index = []

    # Build a tactic ID -> name map
    tactic_map: dict[str, str] = {}
    for obj in objects:
        if obj.get("type") == "x-mitre-tactic":
            short_name = obj.get("x_mitre_shortname", "")
            tactic_map[short_name] = obj.get("name", short_name)

    for obj in objects:
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        # Extract technique ID from external references
        tech_id = None
        url = None
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                tech_id = ref.get("external_id")
                url = ref.get("url")
                break

        if not tech_id:
            continue

        # Extract tactics
        tactics = []
        for phase in obj.get("kill_chain_phases", []):
            if phase.get("kill_chain_name") == "mitre-attack":
                tactic_name = tactic_map.get(phase["phase_name"], phase["phase_name"])
                tactics.append(tactic_name)

        # Extract platforms and data sources
        platforms = obj.get("x_mitre_platforms", [])
        data_sources = obj.get("x_mitre_data_sources", [])
        detection = obj.get("x_mitre_detection", "")

        entry = {
            "technique_id": tech_id,
            "name": obj.get("name", ""),
            "description": obj.get("description", ""),
            "tactics": tactics,
            "platforms": platforms,
            "data_sources": data_sources,
            "detection": detection,
            "url": url,
            "is_subtechnique": "." in tech_id,
        }

        _technique_index[tech_id] = entry
        _technique_index[tech_id.lower()] = entry
        _keyword_index.append(entry)

    logger.info("ATT&CK index built: %d techniques", len(_technique_index) // 2)


async def mitre_attack_lookup(query: str) -> dict[str, Any]:
    """Look up MITRE ATT&CK techniques by ID or keyword.

    Args:
        query: A technique ID (such as T1566.001) or search keyword
               (such as 'spearphishing' or 'registry run key').

    Returns:
        Matching techniques with their details.
    """
    if _technique_index is None:
        _build_index()

    assert _technique_index is not None
    assert _keyword_index is not None

    # Direct technique ID lookup
    technique_id_pattern = re.compile(r"^T\d{4}(\.\d{3})?$", re.IGNORECASE)
    if technique_id_pattern.match(query.strip()):
        tid = query.strip().upper()
        entry = _technique_index.get(tid)
        if entry:
            return {
                "match_type": "exact",
                "results": [_format_result(entry)],
            }
        return {
            "match_type": "not_found",
            "query": query,
            "message": f"No technique found with ID '{tid}'",
        }

    # Keyword search
    query_lower = query.lower()
    scored: list[tuple[int, dict]] = []

    for entry in _keyword_index:
        score = 0
        name_lower = entry["name"].lower()
        desc_lower = entry["description"].lower()

        # Exact name match scores highest
        if query_lower == name_lower:
            score = 100
        elif query_lower in name_lower:
            score = 50
        elif query_lower in desc_lower:
            score = 10

        # Boost for word-boundary matches
        for word in query_lower.split():
            if word in name_lower:
                score += 5
            if word in desc_lower:
                score += 1

        if score > 0:
            scored.append((score, entry))

    scored.sort(key=lambda x: x[0], reverse=True)
    top_results = scored[:10]

    if not top_results:
        return {
            "match_type": "not_found",
            "query": query,
            "message": f"No techniques found matching '{query}'",
        }

    return {
        "match_type": "keyword",
        "query": query,
        "result_count": len(top_results),
        "results": [_format_result(entry) for _, entry in top_results],
    }


def _format_result(entry: dict) -> dict:
    """Format a technique entry for LLM consumption."""
    # Truncate long descriptions
    desc = entry["description"]
    if len(desc) > 500:
        desc = desc[:500] + "..."

    return {
        "technique_id": entry["technique_id"],
        "name": entry["name"],
        "description": desc,
        "tactics": entry["tactics"],
        "platforms": entry["platforms"],
        "data_sources": entry["data_sources"][:5],
        "detection_guidance": entry["detection"][:300] if entry["detection"] else None,
        "url": entry["url"],
        "is_subtechnique": entry["is_subtechnique"],
    }
