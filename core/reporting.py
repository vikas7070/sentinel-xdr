# path: sentinel-xdr/core/reporting.py
from __future__ import annotations

import json
from typing import Any, Dict, List

from .models import Alert, Incident


def print_summary(events_count: int, alerts: List[Alert], incidents: List[Incident]) -> None:
    print("=== SENTINEL-XDR SUMMARY (v2) ===")
    print(f"Events ingested : {events_count}")
    print(f"Alerts raised   : {len(alerts)}")
    print(f"Incidents built : {len(incidents)}")

    if incidents:
        top = sorted(incidents, key=lambda i: i.risk_score, reverse=True)[:3]
        print("Top risk incidents:")
        for inc in top:
            print(
                f"  - {inc.id}: {inc.title} "
                f"(severity={inc.severity}, risk={inc.risk_score})"
            )
    print()


def print_incidents(incidents: List[Incident]) -> None:
    if not incidents:
        print("No significant incidents detected based on current rules.")
        return

    for inc in incidents:
        print(f"[{inc.id}] {inc.title}")
        print(f"  Severity   : {inc.severity}")
        print(f"  Risk score : {inc.risk_score}")
        print(f"  Threats    : {', '.join(inc.threat_ids)}")
        if inc.kill_chain_phases:
            print(f"  Phases     : {', '.join(inc.kill_chain_phases)}")
        if inc.tags:
            print(f"  Tags       : {', '.join(inc.tags)}")
        print(f"  User       : {inc.entities.get('user')}")
        print(f"  IP         : {inc.entities.get('ip')}")
        print(f"  Assets     : {', '.join(inc.entities.get('assets') or [])}")
        print(f"  Alerts     : {len(inc.alerts)}")

        print("  Recommendations:")
        for r in inc.recommendations:
            print(f"    - {r}")

        print("  Sample evidence:")
        for a in inc.alerts[:3]:
            if not a.events:
                continue
            e = a.events[0]
            print(f"    [{e.ts}] {e.raw}")
        print("-" * 70)


def build_json_output(
    events_count: int,
    alerts: List[Alert],
    incidents: List[Incident],
) -> Dict[str, Any]:
    return {
        "events_count": events_count,
        "alerts": [
            {
                "id": a.id,
                "rule_id": a.rule_id,
                "threat_id": a.threat_id,
                "severity": a.severity,
                "ts_first": a.ts_first.isoformat(),
                "ts_last": a.ts_last.isoformat(),
                "asset": a.asset,
                "user": a.primary_user,
                "ip": a.primary_ip,
                "context": a.context,
                "confidence": a.confidence,
                "kill_chain_phase": a.kill_chain_phase,
                "tags": a.tags,
                "event_samples": [e.raw for e in a.events[:5]],
            }
            for a in alerts
        ],
        "incidents": [
            {
                "id": inc.id,
                "title": inc.title,
                "severity": inc.severity,
                "risk_score": inc.risk_score,
                "threat_ids": inc.threat_ids,
                "entities": inc.entities,
                "recommendations": inc.recommendations,
                "kill_chain_phases": inc.kill_chain_phases,
                "tags": inc.tags,
                "alerts": [a.id for a in inc.alerts],
            }
            for inc in incidents
        ],
    }


def save_json_report(data: Dict[str, Any], path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
