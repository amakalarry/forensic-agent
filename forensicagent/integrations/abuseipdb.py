"""AbuseIPDB API v2 integration.

Requires an API key set as ABUSEIPDB_API_KEY.
Free tier: 1000 checks/day.
"""

from __future__ import annotations

import os
import logging
from typing import Any

import httpx

logger = logging.getLogger("forensicagent.integrations.abuseipdb")

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


async def abuseipdb_check(ip_address: str, max_age_days: int = 90) -> dict[str, Any]:
    """Check an IP address against the AbuseIPDB database.

    Args:
        ip_address: IPv4 or IPv6 address to check.
        max_age_days: Only consider reports within this many days.

    Returns:
        Structured dict with abuse confidence, report count, and categories.
    """
    api_key = os.environ.get("ABUSEIPDB_API_KEY")
    if not api_key:
        return {
            "error": "ABUSEIPDB_API_KEY not set",
            "ip_address": ip_address,
        }

    headers = {"Key": api_key, "Accept": "application/json"}
    params = {
        "ipAddress": ip_address,
        "maxAgeInDays": str(max_age_days),
        "verbose": "",
    }

    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            response = await client.get(
                f"{ABUSEIPDB_BASE}/check",
                headers=headers,
                params=params,
            )
            response.raise_for_status()
            data = response.json()
        except httpx.HTTPStatusError as e:
            logger.error("AbuseIPDB error: %s", e.response.status_code)
            return {
                "error": f"AbuseIPDB returned {e.response.status_code}",
                "ip_address": ip_address,
            }
        except httpx.RequestError as e:
            logger.error("AbuseIPDB request failed: %s", e)
            return {"error": str(e), "ip_address": ip_address}

    result = data.get("data", {})

    # Map numeric category IDs to human-readable names
    category_names = {
        1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders",
        4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
        7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy",
        10: "Web Spam", 11: "Email Spam", 12: "Blog Spam",
        13: "VPN IP", 14: "Port Scan", 15: "Hacking",
        16: "SQL Injection", 17: "Email Spoofing", 18: "Brute-Force",
        19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack",
        22: "SSH", 23: "IoT Targeted",
    }

    # Collect unique categories from recent reports
    categories_seen: set[int] = set()
    recent_reports = result.get("reports", [])[:10]
    for report in recent_reports:
        for cat_id in report.get("categories", []):
            categories_seen.add(cat_id)

    return {
        "ip_address": ip_address,
        "abuse_confidence_score": result.get("abuseConfidenceScore", 0),
        "total_reports": result.get("totalReports", 0),
        "distinct_reporters": result.get("numDistinctUsers", 0),
        "country_code": result.get("countryCode"),
        "isp": result.get("isp"),
        "domain": result.get("domain"),
        "usage_type": result.get("usageType"),
        "is_tor": result.get("isTor", False),
        "is_public": result.get("isPublic", True),
        "categories": [
            category_names.get(c, f"Unknown({c})") for c in sorted(categories_seen)
        ],
        "last_reported_at": result.get("lastReportedAt"),
    }
