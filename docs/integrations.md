# Integration Guide

ForensicAgent is designed to be pluggable. Each DFIR tool is an async Python function registered with the `ToolExecutor`. This guide shows how to connect real infrastructure.

## Threat Intelligence (included)

These work out of the box with an API key.

### VirusTotal

- **What it does:** Hash, IP, domain, and URL reputation lookups
- **API key:** Free at https://www.virustotal.com/gui/join-us
- **Rate limits:** Free tier is 4 requests/minute, 500/day
- **Set up:** `export VIRUSTOTAL_API_KEY="your-key"`

### AbuseIPDB

- **What it does:** IP address abuse reputation scoring
- **API key:** Free at https://www.abuseipdb.com/register
- **Rate limits:** Free tier is 1000 checks/day
- **Set up:** `export ABUSEIPDB_API_KEY="your-key"`

### MITRE ATT&CK

- **What it does:** Technique ID and keyword lookup against the ATT&CK Enterprise matrix
- **API key:** None required (uses public STIX data from GitHub)
- **Cache:** Downloads once to `~/.forensicagent/cache/`

### DNS / WHOIS

- **What it does:** DNS record resolution and domain registration lookups
- **API key:** None required
- **Dependencies:** `pip install dnspython python-whois`

## EDR Integration (bring your own)

The mock backends in `forensicagent/integrations/mock_edr.py` show the expected function signatures. Replace them with real implementations.

### CrowdStrike Falcon

```python
# pip install crowdstrike-falconpy

from falconpy import Hosts, Detects, RealTimeResponse

async def crowdstrike_process_tree(hostname: str, pid: int = None, **kwargs):
    hosts = Hosts(client_id=CS_CLIENT_ID, client_secret=CS_CLIENT_SECRET)
    # Look up host AID
    response = hosts.query_devices_by_filter(filter=f"hostname:'{hostname}'")
    aid = response["body"]["resources"][0]
    
    # Get detections for this host
    detects = Detects(client_id=CS_CLIENT_ID, client_secret=CS_CLIENT_SECRET)
    # ... query and format process tree ...
    return {"hostname": hostname, "process_tree": [...]}
```

Register in `factory.py`:
```python
executor.register("edr_process_tree", crowdstrike_process_tree, ALL_SCHEMAS["edr_process_tree"])
```

### Velociraptor

```python
# pip install pyvelociraptor

import pyvelociraptor

async def velociraptor_process_tree(hostname: str, pid: int = None, **kwargs):
    config = pyvelociraptor.LoadConfigFile("api_client.yaml")
    # Run VQL query
    query = f"SELECT * FROM clients() WHERE os_info.hostname = '{hostname}'"
    # ... execute and format ...
    return {"hostname": hostname, "process_tree": [...]}
```

### SentinelOne

```python
import httpx

async def s1_process_tree(hostname: str, pid: int = None, **kwargs):
    async with httpx.AsyncClient() as client:
        # Get agent ID
        resp = await client.get(
            f"{S1_BASE}/web/api/v2.1/agents",
            headers={"Authorization": f"APIToken {S1_TOKEN}"},
            params={"computerName": hostname},
        )
        # ... query Deep Visibility for process data ...
        return {"hostname": hostname, "process_tree": [...]}
```

## SIEM Integration (bring your own)

### Splunk

```python
# pip install splunklib

import splunklib.client as client
import splunklib.results as results

async def splunk_query(query: str, timerange: str = "last_24h", max_results: int = 50):
    service = client.connect(host=SPLUNK_HOST, port=8089, token=SPLUNK_TOKEN)
    
    # Map timerange to Splunk format
    earliest = {
        "last_1h": "-1h", "last_24h": "-24h", "last_7d": "-7d"
    }.get(timerange, "-24h")
    
    job = service.jobs.create(query, earliest_time=earliest, max_count=max_results)
    # ... wait for results and format ...
    return {"query": query, "events": [...], "result_count": len(events)}
```

### Microsoft Sentinel

```python
# pip install azure-monitor-query azure-identity

from azure.monitor.query import LogsQueryClient
from azure.identity import DefaultAzureCredential

async def sentinel_query(query: str, timerange: str = "last_24h", **kwargs):
    credential = DefaultAzureCredential()
    client = LogsQueryClient(credential)
    
    duration = {"last_1h": "PT1H", "last_24h": "P1D", "last_7d": "P7D"}.get(timerange)
    response = client.query_workspace(WORKSPACE_ID, query, timespan=duration)
    # ... format results ...
    return {"query": query, "events": [...]}
```

## Adding a New Integration

1. Write an async function in `forensicagent/integrations/`
2. Add the tool schema in `forensicagent/tools/schemas.py`
3. Register it in `forensicagent/factory.py` with the correct autonomy tier
4. Add tests
5. Submit a PR
