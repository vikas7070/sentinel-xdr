# path: sentinel-xdr/core/models.py
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Any, Dict, List


@dataclass
class Event:
    """Normalized log event."""
    ts: dt.datetime
    source: str          # file or system source
    asset: str           # hostname / service
    user: str
    src_ip: str
    dst_ip: str
    event_type: str      # e.g. AUTH_FAIL, AUTH_SUCCESS, SUDO_CMD
    severity: str        # INFO / LOW / MEDIUM / HIGH
    metadata: Dict[str, Any] = field(default_factory=dict)
    raw: str = ""


@dataclass
class Alert:
    """
    Single detection output from rule engine.

    v2 fields added:
    - confidence: float (0–1)
    - kill_chain_phase: str
    - tags: list of labels useful for hunting / triage
    """
    id: str
    rule_id: str
    threat_id: str
    name: str
    severity: str
    ts_first: dt.datetime
    ts_last: dt.datetime
    asset: str
    primary_user: str
    primary_ip: str
    events: List[Event]
    context: Dict[str, Any]

    # v2
    confidence: float = 0.7
    kill_chain_phase: str = "unknown"
    tags: List[str] = field(default_factory=list)


@dataclass
class Incident:
    """
    Correlated group of alerts representing one attack/story.

    v2 fields added:
    - risk_score: 0–100 combined risk
    - kill_chain_phases: distinct phases involved
    - tags: merged tags from alerts
    """
    id: str
    title: str
    severity: str
    threat_ids: List[str]
    alerts: List[Alert]
    entities: Dict[str, Any]
    recommendations: List[str]

    # v2
    risk_score: int = 0
    kill_chain_phases: List[str] = field(default_factory=list)
    tags: List[str] = field(default_factory=list)
