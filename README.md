# ForensicAgent

An agentic AI framework for Digital Forensics and Incident Response (DFIR).

ForensicAgent uses a large language model in a ReAct (Reason-Act-Observe) loop to autonomously investigate security alerts. It collects evidence from threat intelligence feeds and forensic tools, maps behaviors to MITRE ATT&CK, and produces structured investigation findings with full chain-of-custody tracking.

## Why This Exists

SOC analysts spend 30-60 minutes triaging each alert manually: pulling logs, enriching IOCs, checking process trees, looking for persistence. Most of this is systematic, hypothesis-driven work that follows repeatable patterns. ForensicAgent automates this investigative workflow while keeping humans in the loop for containment decisions.

The framework is designed for:

- **Researchers** studying agentic AI applied to cybersecurity
- **SOC teams** looking to accelerate alert triage
- **Students** learning DFIR methodology through an AI lens

## Architecture

```
Alert  -->  Evidence Ingestion  -->  Tool Abstraction  -->  Reasoning Core  -->  Guardrails  -->  Analyst
              (SIEM, EDR,            (function registry,     (ReAct loop,        (validation,
               threat intel)          param validation)       MITRE mapping,      autonomy tiers,
                                                              hypotheses)         audit trail)
```

The agent operates in a tiered autonomy model:

- **Green (auto):** Read-only operations like hash lookups, log queries, DNS resolution
- **Yellow (notify):** Enrichment actions like sandbox submission - executed, analyst notified
- **Red (approval required):** Containment actions like host isolation - queued for human approval

## Quick Start

### Prerequisites

- Python 3.11+
- An Anthropic API key (`ANTHROPIC_API_KEY`)

### Installation

```bash
# Clone the repo
git clone https://github.com/cfemiadeyinka/forensic-agent.git
cd forensic-agent

# Install with pip
pip install -e ".[all,dev]"
```

### Set API Keys

```bash
# Required
export ANTHROPIC_API_KEY="your-anthropic-key"

# Optional (threat intelligence enrichment)
export VIRUSTOTAL_API_KEY="your-vt-key"        # Free: https://www.virustotal.com/gui/join-us
export ABUSEIPDB_API_KEY="your-abuseipdb-key"  # Free: https://www.abuseipdb.com/register
```

### Run an Investigation

```bash
# Investigate a sample alert
forensic-agent investigate examples/alert_suspicious_process.json

# With verbose logging
forensic-agent investigate examples/alert_suspicious_process.json -v

# Output to a specific directory
forensic-agent investigate examples/alert_suspicious_process.json -o ./my-reports
```

### What Happens

1. The agent reads the alert and forms initial hypotheses
2. It calls DFIR tools to collect evidence (VirusTotal, MITRE ATT&CK, etc.)
3. After each tool result, it updates its hypotheses and decides the next step
4. When it has sufficient evidence, it produces a structured finding
5. The finding is validated against the evidence ledger (anti-hallucination check)
6. Reports are generated in Markdown and JSON format

### Validate a Finding

```bash
forensic-agent validate finding.json evidence.json
```

## Project Structure

```
forensic-agent/
  forensicagent/
    core/
      agent.py          # ReAct investigation loop
      evidence.py       # Immutable evidence ledger
      state.py          # Investigation state management
    tools/
      executor.py       # Tool execution with autonomy tiers
      schemas.py        # Tool definitions (LLM function schemas)
    integrations/
      virustotal.py     # VirusTotal API v3
      abuseipdb.py      # AbuseIPDB API v2
      mitre_attack.py   # MITRE ATT&CK STIX data
      dns_whois.py      # DNS and WHOIS lookups
      mock_edr.py       # Mock EDR/SIEM for testing
    guardrails/
      validator.py      # Anti-hallucination finding validator
    reporting/
      generator.py      # Markdown and JSON report generation
    factory.py          # Agent factory (wires everything together)
    cli.py              # Command-line interface
  tests/                # Test suite
  examples/             # Sample alert files
  docs/                 # Documentation
```

## Connecting Real Infrastructure

Out of the box, ForensicAgent connects to:

- **VirusTotal** (live, with API key)
- **AbuseIPDB** (live, with API key)
- **MITRE ATT&CK** (live, uses public STIX data, no key needed)
- **DNS / WHOIS** (live, no key needed)

EDR and SIEM tools use mock backends by default. To connect real infrastructure, implement an async function matching the tool's signature and register it with the `ToolExecutor`. See `docs/integrations.md` for detailed setup guides for CrowdStrike, Splunk, Velociraptor, and others.

## Running Tests

```bash
pytest tests/ -v
```

## Limitations

This is an alpha research tool, not production security infrastructure.

- **LLM hallucination:** The agent can fabricate evidence. The validator catches some of this, but human review of findings is essential.
- **Mock backends:** EDR and SIEM integrations are mocked. The agent reasons about what tools *would* return but cannot query real endpoints without integration work.
- **No real-time streaming:** The current architecture processes one alert at a time synchronously.
- **Cost:** Each investigation uses thousands of LLM tokens. Monitor your API usage.
- **Legal considerations:** AI-generated forensic findings should be reviewed by qualified analysts before being used in legal proceedings.

## Roadmap

- [ ] Streaming investigation updates (SSE/WebSocket)
- [ ] Real CrowdStrike/SentinelOne EDR integration
- [ ] Real Splunk/Sentinel SIEM integration
- [ ] Web UI for investigation monitoring and approval workflows
- [ ] Multi-agent architecture (triage agent hands off to specialist agents)
- [ ] Evaluation framework with ground-truth incident datasets
- [ ] RAG over past investigations for organizational learning

## Citation

If you use ForensicAgent in academic work, please cite:

```bibtex
@software{forensicagent2026,
  author = {Femi-Adeyinka, Chiamaka},
  title = {ForensicAgent: An Agentic AI Framework for Digital Forensics and Incident Response},
  year = {2026},
  url = {https://github.com/cfemiadeyinka/forensic-agent}
}
```

## License

MIT License. See [LICENSE](LICENSE) for details.
