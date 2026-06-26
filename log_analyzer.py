"""
log_analyzer.py

A lightweight SSH auth-log analyzer. Parses standard auth.log-style entries
and flags suspicious activity:

  - Brute-force attempts      (many failed logins from one IP in a short window)
  - Possible account compromise (a successful login from an IP just flagged for brute-forcing)
  - Off-hours logins          (successful logins outside normal business hours)
  - Recon / username scans    (one IP trying many different usernames)

Usage:
    python log_analyzer.py sample_auth.log
    python log_analyzer.py sample_auth.log -o report.txt
"""

import re
import argparse
from datetime import datetime, timedelta
from collections import defaultdict

LOG_PATTERN = re.compile(
    r'^(?P<timestamp>\w{3}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+'
    r'(?P<host>\S+)\s+'
    r'sshd\[\d+\]:\s+'
    r'(?P<status>Accepted|Failed)\spassword\sfor\s'
    r'(?:invalid user\s)?(?P<user>\S+)\sfrom\s(?P<ip>[\d.]+)\sport\s(?P<port>\d+)'
)

BRUTE_FORCE_THRESHOLD = 5       # failed attempts...
BRUTE_FORCE_WINDOW_MIN = 5      # ...within this many minutes, from the same IP
OFF_HOURS_START = 22            # 10pm
OFF_HOURS_END = 6               # 6am
LOG_YEAR = 2026                 # auth.log lines omit the year; assumed from context

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def parse_line(line):
    m = LOG_PATTERN.match(line)
    if not m:
        return None
    d = m.groupdict()
    ts = datetime.strptime(f"{LOG_YEAR} {d['timestamp']}", "%Y %b %d %H:%M:%S")
    return {"timestamp": ts, "host": d["host"], "status": d["status"], "user": d["user"], "ip": d["ip"]}


def load_events(path):
    events = []
    with open(path) as f:
        for line in f:
            parsed = parse_line(line.strip())
            if parsed:
                events.append(parsed)
    events.sort(key=lambda e: e["timestamp"])
    return events


def detect_brute_force(events):
    """Flag IPs with >= BRUTE_FORCE_THRESHOLD failed attempts inside a rolling window."""
    failures_by_ip = defaultdict(list)
    alerts = []
    flagged_ips = set()

    for e in events:
        if e["status"] != "Failed":
            continue
        ip = e["ip"]
        failures_by_ip[ip].append(e["timestamp"])
        window_start = e["timestamp"] - timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)
        recent = [t for t in failures_by_ip[ip] if t >= window_start]
        failures_by_ip[ip] = recent

        if len(recent) >= BRUTE_FORCE_THRESHOLD and ip not in flagged_ips:
            flagged_ips.add(ip)
            alerts.append({
                "severity": "HIGH",
                "type": "Brute-force attempt",
                "detail": (f"{len(recent)} failed logins from {ip} within {BRUTE_FORCE_WINDOW_MIN} min "
                           f"(first {recent[0]}, latest {recent[-1]})"),
            })
    return alerts, flagged_ips


def detect_post_brute_force_success(events, flagged_ips):
    """Flag successful logins from an IP previously flagged for brute-forcing."""
    alerts = []
    for e in events:
        if e["status"] == "Accepted" and e["ip"] in flagged_ips:
            alerts.append({
                "severity": "CRITICAL",
                "type": "Possible account compromise",
                "detail": (f"Successful login for user '{e['user']}' from previously flagged "
                           f"brute-force IP {e['ip']} at {e['timestamp']}"),
            })
    return alerts


def detect_off_hours(events):
    """Flag successful logins outside normal business hours."""
    alerts = []
    for e in events:
        if e["status"] != "Accepted":
            continue
        hour = e["timestamp"].hour
        if hour >= OFF_HOURS_START or hour < OFF_HOURS_END:
            alerts.append({
                "severity": "MEDIUM",
                "type": "Off-hours login",
                "detail": f"User '{e['user']}' logged in from {e['ip']} at {e['timestamp']} (outside 06:00-22:00)",
            })
    return alerts


def detect_invalid_user_recon(events):
    """Flag IPs probing multiple non-existent usernames (recon/scanning behavior)."""
    attempts_by_ip = defaultdict(set)
    for e in events:
        if e["status"] == "Failed":
            attempts_by_ip[e["ip"]].add(e["user"])

    alerts = []
    for ip, users in attempts_by_ip.items():
        if len(users) >= 4:
            alerts.append({
                "severity": "LOW",
                "type": "Username enumeration / recon scan",
                "detail": f"{ip} attempted {len(users)} distinct usernames ({', '.join(sorted(users))})",
            })
    return alerts


def build_report(events, log_path):
    bf_alerts, flagged_ips = detect_brute_force(events)
    compromise_alerts = detect_post_brute_force_success(events, flagged_ips)
    offhours_alerts = detect_off_hours(events)
    recon_alerts = detect_invalid_user_recon(events)

    all_alerts = compromise_alerts + bf_alerts + offhours_alerts + recon_alerts
    all_alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 99))

    accepted = sum(1 for e in events if e["status"] == "Accepted")
    failed = sum(1 for e in events if e["status"] == "Failed")

    lines = []
    lines.append("=" * 70)
    lines.append("LOG ANALYSIS REPORT")
    lines.append(f"Source file : {log_path}")
    lines.append(f"Total events: {len(events)} ({accepted} accepted, {failed} failed)")
    lines.append(f"Alerts found: {len(all_alerts)}")
    lines.append("=" * 70)

    if not all_alerts:
        lines.append("\nNo suspicious activity detected.")
    else:
        for a in all_alerts:
            lines.append(f"\n[{a['severity']}] {a['type']}")
            lines.append(f"  {a['detail']}")

    lines.append("\n" + "=" * 70)
    lines.append("Severity summary:")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = sum(1 for a in all_alerts if a["severity"] == sev)
        if count:
            lines.append(f"  {sev:<9}: {count}")
    lines.append("=" * 70)

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description="Analyze SSH auth logs for suspicious activity.")
    parser.add_argument("logfile", help="Path to auth log file")
    parser.add_argument("-o", "--output", help="Write report to this file instead of stdout")
    args = parser.parse_args()

    events = load_events(args.logfile)
    report = build_report(events, args.logfile)

    if args.output:
        with open(args.output, "w") as f:
            f.write(report)
        print(f"Report written to {args.output}")
    else:
        print(report)


if __name__ == "__main__":
    main()
