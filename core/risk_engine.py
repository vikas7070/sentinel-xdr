# path: sentinel-xdr/core/risk_engine.py
from __future__ import annotations

from typing import List

from .models import Alert


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def compute_incident_severity(alerts: List[Alert]) -> str:
    """Combine alert severities into one incident severity."""
    if not alerts:
        return "LOW"

    max_idx = 0
    for a in alerts:
        try:
            idx = SEVERITY_ORDER.index(a.severity.upper())
        except ValueError:
            idx = 1
        if idx > max_idx:
            max_idx = idx

    # Optional: adjust severity based on alert count
    if len(alerts) >= 4 and max_idx < len(SEVERITY_ORDER) - 1:
        max_idx += 1

    return SEVERITY_ORDER[max_idx]


def compute_incident_risk_score(alerts: List[Alert]) -> int:
    """
    Compute a 0–100 risk score based on:
    - alert severity
    - alert confidence
    - number of alerts

    Simple model:
      severity_weight: LOW=10, MED=25, HIGH=40, CRIT=50
      risk = sum(severity_weight * confidence) clipped to 100
    """
    if not alerts:
        return 0

    sev_weight = {
        "LOW": 10,
        "MEDIUM": 25,
        "HIGH": 40,
        "CRITICAL": 50,
    }

    score = 0.0
    for a in alerts:
        sev = a.severity.upper()
        w = sev_weight.get(sev, 20)
        conf = float(a.confidence or 0.7)
        score += w * conf

    # light bonus if many alerts
    if len(alerts) >= 5:
        score *= 1.2

    return int(min(score, 100))
