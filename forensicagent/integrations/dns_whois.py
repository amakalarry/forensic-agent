"""DNS and WHOIS lookup integrations.

Uses system DNS resolver and python-whois. No API keys required.
"""

from __future__ import annotations

import asyncio
import logging
import socket
from typing import Any

logger = logging.getLogger("forensicagent.integrations.dns_whois")


async def dns_lookup(domain: str, record_type: str = "ALL") -> dict[str, Any]:
    """Perform DNS lookups for a domain.

    Args:
        domain: Domain name to resolve.
        record_type: DNS record type (A, AAAA, MX, NS, TXT, CNAME, ALL).

    Returns:
        Dict with resolved records by type.
    """
    try:
        import dns.resolver
    except ImportError:
        return {
            "error": "dnspython not installed. Run: pip install dnspython",
            "domain": domain,
        }

    results: dict[str, list[str]] = {}
    types_to_query = (
        ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
        if record_type == "ALL"
        else [record_type]
    )

    resolver = dns.resolver.Resolver()
    resolver.timeout = 10
    resolver.lifetime = 10

    for rtype in types_to_query:
        try:
            answers = await asyncio.get_event_loop().run_in_executor(
                None, lambda rt=rtype: resolver.resolve(domain, rt)
            )
            results[rtype] = [str(rdata) for rdata in answers]
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            pass
        except Exception as e:
            logger.debug("DNS %s query for %s failed: %s", rtype, domain, e)

    return {
        "domain": domain,
        "records": results,
        "has_records": bool(results),
    }


async def whois_lookup(domain: str) -> dict[str, Any]:
    """Look up WHOIS registration data for a domain.

    Args:
        domain: Domain name to look up.

    Returns:
        Dict with registrar, dates, and name servers.
    """
    try:
        import whois
    except ImportError:
        return {
            "error": "python-whois not installed. Run: pip install python-whois",
            "domain": domain,
        }

    try:
        result = await asyncio.get_event_loop().run_in_executor(
            None, whois.whois, domain
        )
    except Exception as e:
        return {"error": str(e), "domain": domain}

    # Normalize dates
    def _format_date(d: Any) -> str | None:
        if d is None:
            return None
        if isinstance(d, list):
            d = d[0] if d else None
        if d is None:
            return None
        return str(d)

    return {
        "domain": domain,
        "registrar": result.registrar,
        "creation_date": _format_date(result.creation_date),
        "expiration_date": _format_date(result.expiration_date),
        "updated_date": _format_date(result.updated_date),
        "name_servers": result.name_servers or [],
        "status": result.status if isinstance(result.status, list) else [result.status] if result.status else [],
        "registrant_country": getattr(result, "country", None),
        "domain_age_indicator": (
            "recently_created" if result.creation_date else "unknown"
        ),
    }
