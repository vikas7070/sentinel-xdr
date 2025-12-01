# path: sentinel-xdr/core/detection_engine.py
from __future__ import annotations

import datetime as dt
import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

import yaml  # type: ignore

from .models import Alert, Event


class DetectionEngine:
    def __init__(self, rules_path: str | Path, threats_path: str | Path):
        self.rules = self._load_yaml(rules_path).get("rules", [])
        self.threat_meta = self._load_yaml(threats_path).get("threats", {})

    @staticmethod
    def _load_yaml(path: str | Path) -> Dict[str, Any]:
        with Path(path).open("r", encoding="utf-8") as f:
            return yaml.safe_load(f) or {}

    # ---------- PUBLIC ----------
    def run(self, events: List[Event]) -> List[Alert]:
        alerts: List[Alert] = []
        alerts.extend(self._run_simple_rules(events))
        alerts.extend(self._run_sequence_rules(events))
        alerts.extend(self._run_keyword_rules(events))
        # multi-alert (like insider) will be handled during correlation / risk
        return alerts

    # ---------- SIMPLE WINDOW RULES ----------
    def _run_simple_rules(self, events: List[Event]) -> List[Alert]:
        alerts: List[Alert] = []

        for rule in self.rules:
            if "match" not in rule or "group_by" not in rule:
                continue
            match = rule["match"]
            event_type = match.get("event_type")
            group_by = rule["group_by"]
            window = dt.timedelta(minutes=rule.get("window_minutes", 10))
            threshold = rule.get("threshold", None)

            if not threshold or not event_type:
                continue

            # Filter events by type
            filtered = [e for e in events if e.event_type == event_type]

            # Group
            buckets: Dict[str, List[Event]] = defaultdict(list)
            for e in filtered:
                key = getattr(e, group_by, "")
                buckets[key].append(e)

            for key, evs in buckets.items():
                evs.sort(key=lambda e: e.ts)
                start = 0
                for end in range(len(evs)):
                    while evs[end].ts - evs[start].ts > window:
                        start += 1
                    size = end - start + 1
                    if size >= threshold:
                        window_events = evs[start : end + 1]

                        # Optional: min_unique_users / assets
                        min_users = rule.get("min_unique_users")
                        if min_users is not None:
                            if len({e.user for e in window_events}) < min_users:
                                continue

                        min_assets = rule.get("min_unique_assets")
                        if min_assets is not None:
                            if len({e.asset for e in window_events}) < min_assets:
                                continue

                        alerts.append(
                            self._build_alert_from_window(
                                rule=rule,
                                events=window_events,
                                entity_key=key,
                            )
                        )
                        start = end + 1

        return alerts

    # ---------- SEQUENCE RULES (pre-event → post-event) ----------
    def _run_sequence_rules(self, events: List[Event]) -> List[Alert]:
        alerts: List[Alert] = []

        for rule in self.rules:
            seq = rule.get("sequence")
            if not seq:
                continue

            pre_type = seq["pre_event"]
            post_type = seq["post_event"]
            window = dt.timedelta(minutes=seq.get("window_minutes", 10))
            min_pre = seq.get("min_pre_count", 5)
            correlate_by = seq.get("correlate_by", ["user", "src_ip"])

            # Build buckets by correlation key
            buckets: Dict[str, List[Event]] = defaultdict(list)
            for e in events:
                key_parts = []
                for field in correlate_by:
                    key_parts.append(getattr(e, field, ""))
                key = "|".join(key_parts)
                buckets[key].append(e)

            for key, evs in buckets.items():
                evs.sort(key=lambda e: e.ts)
                pre_events = [e for e in evs if e.event_type == pre_type]
                post_events = [e for e in evs if e.event_type == post_type]

                for post in post_events:
                    window_start = post.ts - window
                    candidates = [
                        e
                        for e in pre_events
                        if window_start <= e.ts <= post.ts
                    ]
                    if len(candidates) >= min_pre:
                        all_events = candidates + [post]
                        all_events.sort(key=lambda e: e.ts)
                        alerts.append(
                            self._build_alert_from_window(
                                rule=rule,
                                events=all_events,
                                entity_key=key,
                            )
                        )

        return alerts

    # ---------- KEYWORD / PAYLOAD RULES ----------
    def _run_keyword_rules(self, events: List[Event]) -> List[Alert]:
        alerts: List[Alert] = []

        for rule in self.rules:
            match = rule.get("match", {})
            event_type = match.get("event_type")
            keywords = rule.get("command_keywords") or rule.get("payload_markers")
            if not keywords or not event_type:
                continue

            # Filter events
            filtered = [e for e in events if e.event_type == event_type]
            hits: List[Event] = []
            for e in filtered:
                text = json.dumps(e.metadata) + " " + e.raw
                if any(k in text for k in keywords):
                    hits.append(e)

            if hits:
                alerts.append(
                    self._build_alert_from_window(
                        rule=rule,
                        events=hits,
                        entity_key="keyword-match",
                    )
                )

        return alerts

    # ---------- HELPERS ----------
    def _build_alert_from_window(
        self, rule: Dict[str, Any], events: List[Event], entity_key: str
    ) -> Alert:
        threat_id = rule["threat_id"]
        threat_info = self.threat_meta.get(threat_id, {})
        name = rule["name"]
        severity = rule.get("severity", "MEDIUM")
        rule_conf = float(rule.get("confidence", 0.7))

        phase = threat_info.get("phase", "unknown")
        category = threat_info.get("category")
        priority = threat_info.get("priority")

        first = events[0]
        last = events[-1]
        users = {e.user for e in events if e.user}
        ips = {e.src_ip for e in events if e.src_ip}
        assets = {e.asset for e in events if e.asset}

        context = {
            "entity_key": entity_key,
            "user_count": len(users),
            "ip_count": len(ips),
            "asset_count": len(assets),
            "event_count": len(events),
            "threat_name": threat_info.get("name"),
            "threat_category": category,
            "threat_phase": phase,
            "threat_priority": priority,
        }

        tags: List[str] = []
        if category:
            tags.append(f"category:{category}")
        if phase:
            tags.append(f"phase:{phase}")
        if priority:
            tags.append(f"priority:{priority}")
        tags.append(f"rule:{rule['id']}")

        return Alert(
            id=f"ALERT_{rule['id']}_{int(first.ts.timestamp())}",
            rule_id=rule["id"],
            threat_id=threat_id,
            name=name,
            severity=severity,
            ts_first=first.ts,
            ts_last=last.ts,
            asset=next(iter(assets)) if assets else "",
            primary_user=next(iter(users)) if users else "",
            primary_ip=next(iter(ips)) if ips else "",
            events=events,
            context=context,
            confidence=rule_conf,
            kill_chain_phase=phase,
            tags=tags,
        )
