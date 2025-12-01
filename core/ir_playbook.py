# path: sentinel-xdr/core/ir_playbook.py
from __future__ import annotations

from typing import Dict, List


PLAYBOOK: Dict[str, List[str]] = {
    "T01": [
        "Block or rate-limit offending IPs at firewall/WAF.",
        "Enforce strong password policy and MFA.",
        "Review user accounts targeted by brute-force."
    ],
    "T03": [
        "Force password reset and invalidate active sessions.",
        "Verify recent activity with the account owner.",
        "Check for lateral movement from compromised account."
    ],
    "T05": [
        "Review sudoers configuration and restrict unnecessary access.",
        "Audit executed privileged commands.",
    ],
    "T06": [
        "Inspect data transfer logs for large outbound flows.",
        "Temporarily restrict suspicious accounts or endpoints.",
    ],
    "T07": [
        "Engage insider threat process and HR if necessary.",
        "Review access rights and recent resource usage.",
    ],
    # You can expand for all Txx codes
}


def build_recommendations(threat_ids: List[str]) -> List[str]:
    recs: List[str] = []
    for tid in threat_ids:
        recs.extend(PLAYBOOK.get(tid, []))
    # unique while preserving order
    seen = set()
    uniq = []
    for r in recs:
        if r not in seen:
            seen.add(r)
            uniq.append(r)
    return uniq
