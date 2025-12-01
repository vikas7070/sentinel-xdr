# path: sentinel-xdr/core/correlation.py
from __future__ import annotations

from collections import defaultdict
from typing import Dict, List

from .models import Alert, Incident
from .ir_playbook import build_recommendations
from .risk_engine import compute_incident_severity, compute_incident_risk_score


def correlate_alerts(alerts: List[Alert]) -> List[Incident]:
    """
    Simple correlation: group by (primary_user, primary_ip) or asset.

    v2:
    - Computes incident risk score
    - Aggregates kill chain phases
    - Aggregates tags from alerts
    """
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
        risk_score = compute_incident_risk_score(alist)

        entities = {
            "user": alist[0].primary_user,
            "ip": alist[0].primary_ip,
            "assets": sorted({a.asset for a in alist if a.asset}),
        }

        recs = build_recommendations(threat_ids)

        # collect phases + tags
        phases = sorted(
            {
                (a.kill_chain_phase or "unknown")
                for a in alist
                if a.kill_chain_phase
            }
        )
        tags_set = set()
        for a in alist:
            for t in a.tags:
                tags_set.add(t)
        tags = sorted(tags_set)

        incidents.append(
            Incident(
                id=f"INC_{counter:04d}",
                title=(
                    f"Suspicious activity involving "
                    f"{entities['user'] or entities['ip'] or 'unknown entity'}"
                ),
                severity=severity,
                threat_ids=threat_ids,
                alerts=alist,
                entities=entities,
                recommendations=recs,
                risk_score=risk_score,
                kill_chain_phases=phases,
                tags=tags,
            )
        )
        counter += 1

    return incidents
