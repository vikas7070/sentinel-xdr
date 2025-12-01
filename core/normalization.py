# path: sentinel-xdr/core/normalization.py
from __future__ import annotations

import datetime as dt
import re
from typing import Iterable, List

from .models import Event


SSH_FAIL_RE = re.compile(
    r"^(?P<mon>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Failed password for (?:invalid user )?"
    r"(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SSH_OK_RE = re.compile(
    r"^(?P<mon>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+"
    r"(?P<host>\S+)\s+sshd\[\d+\]:\s+Accepted \S+ for (?P<user>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

SUDO_CMD_RE = re.compile(
    r"^(?P<mon>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+"
    r"(?P<host>\S+)\s+sudo:\s+(?P<user>\S+)\s*:"
    r".*COMMAND=(?P<cmd>.+)$"
)


MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4,
    "May": 5, "Jun": 6, "Jul": 7, "Aug": 8,
    "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}


def _build_ts(mon: str, day: str, time_str: str) -> dt.datetime:
    year = dt.datetime.now().year
    month = MONTHS.get(mon, 1)
    day_i = int(day)
    h, m, s = map(int, time_str.split(":"))
    return dt.datetime(year, month, day_i, h, m, s)


def normalize_syslog_auth(lines: Iterable[str]) -> List[Event]:
    """Parse basic SSH and sudo activity from auth.log-style logs."""
    events: List[Event] = []

    for line in lines:
        m = SSH_FAIL_RE.match(line)
        if m:
            ts = _build_ts(m["mon"], m["day"], m["time"])
            events.append(
                Event(
                    ts=ts,
                    source="auth.log",
                    asset=m["host"],
                    user=m["user"],
                    src_ip=m["ip"],
                    dst_ip="",
                    event_type="AUTH_FAIL",
                    severity="LOW",
                    metadata={"auth_mech": "ssh"},
                    raw=line,
                )
            )
            continue

        m = SSH_OK_RE.match(line)
        if m:
            ts = _build_ts(m["mon"], m["day"], m["time"])
            events.append(
                Event(
                    ts=ts,
                    source="auth.log",
                    asset=m["host"],
                    user=m["user"],
                    src_ip=m["ip"],
                    dst_ip="",
                    event_type="AUTH_SUCCESS",
                    severity="INFO",
                    metadata={"auth_mech": "ssh"},
                    raw=line,
                )
            )
            continue

        m = SUDO_CMD_RE.match(line)
        if m:
            ts = _build_ts(m["mon"], m["day"], m["time"])
            events.append(
                Event(
                    ts=ts,
                    source="auth.log",
                    asset=m["host"],
                    user=m["user"],
                    src_ip="",
                    dst_ip="",
                    event_type="PRIV_ESC",
                    severity="MEDIUM",
                    metadata={"command": m["cmd"].strip()},
                    raw=line,
                )
            )
            continue

        # You can add more patterns here (VPN_LOGIN, FILE_ACCESS, API_CALL, etc.)

    events.sort(key=lambda e: e.ts)
    return events
