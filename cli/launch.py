# path: sentinel-xdr/cli/launch.py
import argparse
from pathlib import Path

from core.ingestion import read_log_file
from core.normalization import normalize_syslog_auth
from core.detection_engine import DetectionEngine
from core.correlation import correlate_alerts
from core.reporting import (
    build_json_output,
    print_incidents,
    print_summary,
    save_json_report,
)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="SENTINEL-XDR — Log Forensics & Threat Detection Platform"
    )
    p.add_argument(
        "-l", "--log", required=True, help="Path to log file (e.g. /var/log/auth.log)"
    )
    p.add_argument(
        "-o",
        "--output-json",
        help="Optional JSON report path (e.g. reports/sentinel-report.json)",
    )
    p.add_argument(
        "--rules",
        default="config/rules.yaml",
        help="Rules config path (default: config/rules.yaml)",
    )
    p.add_argument(
        "--threats",
        default="config/threats.yaml",
        help="Threat catalog path (default: config/threats.yaml)",
    )
    return p.parse_args()


def main() -> None:
    args = parse_args()

    lines = list(read_log_file(args.log))
    events = normalize_syslog_auth(lines)

    engine = DetectionEngine(rules_path=args.rules, threats_path=args.threats)
    alerts = engine.run(events)
    incidents = correlate_alerts(alerts)

    print_summary(len(events), alerts, incidents)
    print_incidents(incidents)

    if args.output_json:
        data = build_json_output(len(events), alerts, incidents)
        out_path = Path(args.output_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        save_json_report(data, str(out_path))
        print(f"[+] JSON report saved to {out_path.resolve()}")


if __name__ == "__main__":
    main()
