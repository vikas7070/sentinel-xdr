# path: sentinel-xdr/core/correlation.py
from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from .models import Alert, Incident
from .ir_playbook import build_recommendations
from .risk_engine import compute_incident_severity


def correlate_alerts(alerts: List[Alert]) -> List[Incident]:
    """Simple correlation: group by (primary_user, primary_ip) over 24h."""
    buckets: Dict[str, List[Alert]] = defaultdict(list)

    for a in alerts:
        key = f"{a.primary_user}|{a.primary_ip}" or a.asset
        buckets[key].append(a)

    incidents: List[Incident] = []
    counter = 1

    for key, alist in buckets.items():
        alist.sort(key=lambda a: a.ts_first)
        threat_ids = sorted({a.threat_id for a in alist})
        severity = compute_incident_severity(alist)

        entities = {
            "user": alist[0].primary_user,
            "ip": alist[0].primary_ip,
            "assets": sorted({a.asset for a in alist if a.asset}),
        }

        recs = build_recommendations(threat_ids)

        incidents.append(
            Incident(
                id=f"INC_{counter:04d}",
                title=f"Suspicious activity involving {entities['user'] or entities['ip'] or 'unknown entity'}",
                severity=severity,
                threat_ids=threat_ids,
                alerts=alist,
                entities=entities,
                recommendations=recs,
            )
        )
        counter += 1

    return incidents
