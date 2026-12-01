"""VirusTotal API v3 integration.

Requires a free or premium API key set as VIRUSTOTAL_API_KEY.
Free tier: 4 requests/minute, 500 requests/day.
"""

from __future__ import annotations

import os
import logging
from typing import Any

import httpx

logger = logging.getLogger("forensicagent.integrations.virustotal")

VT_BASE = "https://www.virustotal.com/api/v3"


async def virustotal_lookup(indicator: str, indicator_type: str) -> dict[str, Any]:
    """Look up an IOC on VirusTotal.

    Args:
        indicator: Hash, IP, domain, or URL to look up.
        indicator_type: One of "hash", "ip", "domain", "url".

    Returns:
        Structured dict with detection info, tags, and reputation.
    """
    api_key = os.environ.get("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {
            "error": "VIRUSTOTAL_API_KEY not set",
            "indicator": indicator,
            "indicator_type": indicator_type,
        }

    headers = {"x-apikey": api_key}
    endpoint_map = {
        "hash": f"{VT_BASE}/files/{indicator}",
        "ip": f"{VT_BASE}/ip_addresses/{indicator}",
        "domain": f"{VT_BASE}/domains/{indicator}",
        "url": f"{VT_BASE}/urls/{indicator}",
    }

    url = endpoint_map.get(indicator_type)
    if not url:
        return {"error": f"Unknown indicator_type: {indicator_type}"}

    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            response = await client.get(url, headers=headers)
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPStatusError as e:
            logger.error("VT API error: %s %s", e.response.status_code, e.response.text[:200])
            return {
                "error": f"VirusTotal API returned {e.response.status_code}",
                "indicator": indicator,
            }
        except httpx.RequestError as e:
            logger.error("VT request failed: %s", e)
            return {"error": str(e), "indicator": indicator}

    attributes = data.get("data", {}).get("attributes", {})

    if indicator_type == "hash":
        stats = attributes.get("last_analysis_stats", {})
        return {
            "indicator": indicator,
            "indicator_type": "hash",
            "detection_ratio": f"{stats.get('malicious', 0)}/{sum(stats.values())}",
            "malicious_count": stats.get("malicious", 0),
            "undetected_count": stats.get("undetected", 0),
            "file_type": attributes.get("type_description", "unknown"),
            "file_size": attributes.get("size"),
            "sha256": attributes.get("sha256"),
            "sha1": attributes.get("sha1"),
            "md5": attributes.get("md5"),
            "names": attributes.get("names", [])[:5],
            "tags": attributes.get("tags", []),
            "popular_threat_names": [
                result.get("result")
                for result in (attributes.get("last_analysis_results") or {}).values()
                if result.get("category") == "malicious" and result.get("result")
            ][:10],
            "first_submission": attributes.get("first_submission_date"),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "reputation": attributes.get("reputation"),
        }

    elif indicator_type == "ip":
        stats = attributes.get("last_analysis_stats", {})
        return {
            "indicator": indicator,
            "indicator_type": "ip",
            "malicious_count": stats.get("malicious", 0),
            "country": attributes.get("country"),
            "as_owner": attributes.get("as_owner"),
            "asn": attributes.get("asn"),
            "reputation": attributes.get("reputation"),
            "tags": attributes.get("tags", []),
            "last_analysis_date": attributes.get("last_analysis_date"),
        }

    elif indicator_type == "domain":
        stats = attributes.get("last_analysis_stats", {})
        return {
            "indicator": indicator,
            "indicator_type": "domain",
            "malicious_count": stats.get("malicious", 0),
            "registrar": attributes.get("registrar"),
            "creation_date": attributes.get("creation_date"),
            "reputation": attributes.get("reputation"),
            "tags": attributes.get("tags", []),
            "categories": attributes.get("categories", {}),
            "last_analysis_date": attributes.get("last_analysis_date"),
        }

    return {"indicator": indicator, "raw": attributes}
