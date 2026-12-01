"""Tool schema definitions for all DFIR tools.

Each schema follows the Anthropic tool-use format and includes detailed
descriptions that guide the LLM's investigation reasoning.
"""

VIRUSTOTAL_LOOKUP = {
    "description": (
        "Look up a file hash (SHA256, SHA1, MD5), IP address, domain, or URL "
        "on VirusTotal. Returns detection ratio, malware family tags, sandbox "
        "behavioral indicators, and community reputation. Use this early in "
        "an investigation to determine if an IOC is known-malicious."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "indicator": {
                "type": "string",
                "description": "The IOC to look up: a file hash, IP address, domain name, or URL",
            },
            "indicator_type": {
                "type": "string",
                "enum": ["hash", "ip", "domain", "url"],
                "description": "The type of indicator being looked up",
            },
        },
        "required": ["indicator", "indicator_type"],
    },
}

ABUSEIPDB_CHECK = {
    "description": (
        "Check an IP address against the AbuseIPDB database. Returns abuse "
        "confidence score (0-100), total reports, categories of abuse, country "
        "of origin, ISP, and usage type. Use this to assess whether an IP "
        "address is associated with malicious activity."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "ip_address": {
                "type": "string",
                "description": "The IP address to check (IPv4 or IPv6)",
            },
            "max_age_days": {
                "type": "integer",
                "description": "Only consider reports within this many days (default: 90)",
                "default": 90,
            },
        },
        "required": ["ip_address"],
    },
}

MITRE_ATTACK_LOOKUP = {
    "description": (
        "Look up MITRE ATT&CK techniques by keyword or technique ID. Returns "
        "the technique name, description, tactic, platform, data sources, and "
        "detection guidance. Use this to map observed behaviors to standardized "
        "technique IDs and to understand detection strategies. You MUST use "
        "this tool to verify technique IDs before citing them in your finding."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": (
                    "A MITRE technique ID (such as T1566.001) or a keyword to "
                    "search for (such as 'spearphishing', 'registry run key', "
                    "'process injection')"
                ),
            },
        },
        "required": ["query"],
    },
}

SIEM_QUERY = {
    "description": (
        "Run a structured log query against the SIEM. Use Splunk SPL syntax. "
        "Returns matching events with their fields. Use this for log "
        "correlation: hunting lateral movement (SMB, RDP, WinRM), checking "
        "authentication anomalies, DNS queries, process execution logs, and "
        "any cross-source search."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": "The SIEM query in SPL syntax",
            },
            "timerange": {
                "type": "string",
                "description": "Time window, such as 'last_1h', 'last_24h', 'last_7d'",
            },
            "max_results": {
                "type": "integer",
                "description": "Maximum number of results to return (default: 50)",
                "default": 50,
            },
        },
        "required": ["query", "timerange"],
    },
}

EDR_PROCESS_TREE = {
    "description": (
        "Retrieve the full process execution tree for a host, optionally "
        "filtered by PID or process name. Returns parent-child relationships, "
        "full command lines, timestamps, user context, integrity level, and "
        "file hashes. Use this to understand execution chains and identify "
        "suspicious process spawning patterns."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "hostname": {
                "type": "string",
                "description": "The target hostname to query",
            },
            "pid": {
                "type": "integer",
                "description": "Optional: root the tree at this PID",
            },
            "process_name": {
                "type": "string",
                "description": "Optional: filter by process name",
            },
            "timerange": {
                "type": "string",
                "description": "Time window (default: last_24h)",
                "default": "last_24h",
            },
        },
        "required": ["hostname"],
    },
}

EDR_QUERY_REGISTRY = {
    "description": (
        "Query Windows registry keys and values on a remote host via EDR. "
        "Use this to check for persistence mechanisms (Run keys, services, "
        "scheduled tasks), configuration changes, and evidence of tampering."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "hostname": {
                "type": "string",
                "description": "The target hostname",
            },
            "registry_path": {
                "type": "string",
                "description": (
                    "Full registry path, such as "
                    "'HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run'"
                ),
            },
        },
        "required": ["hostname", "registry_path"],
    },
}

EDR_QUERY_SCHEDULED_TASKS = {
    "description": (
        "List scheduled tasks on a remote host via EDR. Returns task name, "
        "trigger schedule, action (executable path and arguments), and "
        "creation date. Use this to check for persistence via scheduled tasks."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "hostname": {
                "type": "string",
                "description": "The target hostname",
            },
            "filter_recent_hours": {
                "type": "integer",
                "description": "Only show tasks created within this many hours (default: all)",
            },
        },
        "required": ["hostname"],
    },
}

EMAIL_GATEWAY_SEARCH = {
    "description": (
        "Search the email security gateway for messages matching criteria. "
        "Returns sender, recipient, subject, attachment info, URLs, and "
        "delivery verdict. Use this to trace phishing emails and identify "
        "other recipients of a malicious campaign."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "recipient": {
                "type": "string",
                "description": "Recipient email address to search",
            },
            "sender": {
                "type": "string",
                "description": "Sender email address to filter by",
            },
            "subject": {
                "type": "string",
                "description": "Subject line keyword search",
            },
            "has_attachment": {
                "type": "boolean",
                "description": "Filter for messages with attachments",
            },
            "timerange": {
                "type": "string",
                "description": "Time window (default: last_24h)",
                "default": "last_24h",
            },
        },
        "required": [],
    },
}

DNS_LOOKUP = {
    "description": (
        "Perform DNS lookups for a domain. Returns A, AAAA, MX, NS, TXT, "
        "and CNAME records. Use this to investigate suspicious domains, "
        "check for domain-generation algorithms, or verify infrastructure."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "domain": {
                "type": "string",
                "description": "The domain name to look up",
            },
            "record_type": {
                "type": "string",
                "enum": ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "ALL"],
                "description": "DNS record type (default: ALL)",
                "default": "ALL",
            },
        },
        "required": ["domain"],
    },
}

WHOIS_LOOKUP = {
    "description": (
        "Look up WHOIS registration data for a domain. Returns registrar, "
        "creation/expiration dates, registrant info (if available), and "
        "name servers. Use this to assess domain age and legitimacy."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "domain": {
                "type": "string",
                "description": "The domain name to look up",
            },
        },
        "required": ["domain"],
    },
}


# Red-tier tools (containment actions)
ISOLATE_HOST = {
    "description": (
        "CONTAINMENT ACTION - Requires human approval. Network-isolate a "
        "host via the EDR platform. The host will lose all network "
        "connectivity except to the EDR management plane. Only recommend "
        "this for confirmed compromised hosts."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "hostname": {"type": "string", "description": "Host to isolate"},
            "reason": {"type": "string", "description": "Justification for isolation"},
            "evidence_ids": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Evidence ledger IDs supporting this action",
            },
        },
        "required": ["hostname", "reason"],
    },
}

BLOCK_IOC = {
    "description": (
        "CONTAINMENT ACTION - Requires human approval. Block an IOC "
        "(IP address or domain) at the network perimeter firewall. "
        "Only recommend for confirmed malicious indicators."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "indicator": {"type": "string", "description": "IP or domain to block"},
            "indicator_type": {"type": "string", "enum": ["ip", "domain"]},
            "reason": {"type": "string", "description": "Justification"},
        },
        "required": ["indicator", "indicator_type", "reason"],
    },
}


# Collect all schemas for easy registration
ALL_SCHEMAS: dict[str, dict] = {
    "virustotal_lookup": VIRUSTOTAL_LOOKUP,
    "abuseipdb_check": ABUSEIPDB_CHECK,
    "mitre_attack_lookup": MITRE_ATTACK_LOOKUP,
    "siem_query": SIEM_QUERY,
    "edr_process_tree": EDR_PROCESS_TREE,
    "edr_query_registry": EDR_QUERY_REGISTRY,
    "edr_query_scheduled_tasks": EDR_QUERY_SCHEDULED_TASKS,
    "email_gateway_search": EMAIL_GATEWAY_SEARCH,
    "dns_lookup": DNS_LOOKUP,
    "whois_lookup": WHOIS_LOOKUP,
    "isolate_host": ISOLATE_HOST,
    "block_ioc": BLOCK_IOC,
}
