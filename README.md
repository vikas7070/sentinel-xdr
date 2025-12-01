# SENTINEL-XDR

**SENTINEL-XDR** is an enterprise-style log forensics and threat detection platform that simulates
the workflows of a modern SOC / DFIR / Detection Engineering team.

It ingests authentication logs, normalizes security events, applies rule-based detection across a
catalog of 15 threat types, correlates alerts into incidents, and generates analyst-grade reports.

> ⚠️ For defensive security, training, and portfolio use only.  
> Do not use on systems you do not own or administer.

## Core Capabilities

- Log ingestion & normalization (Linux auth / SSH / sudo)
- Rule-driven detection engine
- Threat catalog (15 mapped threat types)
- Alert → Incident correlation
- Risk-based incident severity
- Incident response recommendations
- JSON output for dashboards / SIEM integration

## Threat Coverage (v1)

- T01 – Brute force  
- T02 – Credential stuffing  
- T03 – Account takeover  
- T04 – Lateral movement  
- T05 – Privilege escalation  
- T06 – Data exfiltration (simulated via mass file access)  
- T07 – Insider threat (aggregated anomaly view)  
- T08 – Malware-like activity (suspicious commands)  
- T09 – Persistence mechanisms (cron / autoruns)  
- T10 – Suspicious API abuse  
- T11 – Command injection markers  
- T12 – Abnormal user behavior  
- T13 – Mass file access  
- T14 – Proxy abuse  
- T15 – VPN misuse patterns

> Some threat types require additional log sources (web, proxy, VPN, EDR) to fully activate.
> The detection engine and rule model are designed to support them as those sources are added.

## Quick Start

```bash
pip install -r requirements.txt

python -m cli.launch --log /var/log/auth.log
python -m cli.launch --log data/sample_auth.log --output-json reports/sentinel-report.json
