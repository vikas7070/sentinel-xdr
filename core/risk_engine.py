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
