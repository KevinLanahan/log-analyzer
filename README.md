# SSH Auth Log Analyzer

A lightweight Python tool that parses SSH authentication logs and flags
suspicious activity — built to mirror the kind of log/access-report review
a SOC or security analyst does day-to-day.

## What it detects

| Alert | Severity | Logic |
|---|---|---|
| **Possible account compromise** | CRITICAL | A successful login from an IP that was just flagged for brute-forcing |
| **Brute-force attempt** | HIGH | 5+ failed logins from the same IP within a 5-minute window |
| **Off-hours login** | MEDIUM | Successful login outside 06:00–22:00 |
| **Username enumeration / recon scan** | LOW | One IP trying 4+ different usernames (a classic recon pattern before an attack) |

Each rule is intentionally simple and tunable (thresholds are constants at
the top of `log_analyzer.py`) — this mirrors how real detection rules start
as basic heuristics before being refined with more data.

## Files

- `log_analyzer.py` — the analyzer. Parses standard `auth.log`-style SSH entries and outputs a severity-ranked report.
- `generate_sample_logs.py` — generates `sample_auth.log`, a synthetic log file with normal daily activity plus an embedded brute-force attack, a successful compromise, an off-hours login, and a recon scan — so the tool can be demoed without needing real production logs.
- `sample_auth.log` — the generated sample data.

## Usage

```bash
# 1. Generate sample log data (or point at a real auth.log)
python generate_sample_logs.py

# 2. Run the analyzer
python log_analyzer.py sample_auth.log

# Optional: write the report to a file instead of printing it
python log_analyzer.py sample_auth.log -o report.txt
```

## Sample output

```
======================================================================
LOG ANALYSIS REPORT
Source file : sample_auth.log
Total events: 232 (202 accepted, 30 failed)
Alerts found: 5
======================================================================

[CRITICAL] Possible account compromise
  Successful login for user 'admin' from previously flagged brute-force IP 203.0.113.77 at 2026-01-15 02:12:11

[HIGH] Brute-force attempt
  5 failed logins from 203.0.113.77 within 5 min (first 2026-01-15 02:10:00, latest 2026-01-15 02:10:28)

[MEDIUM] Off-hours login
  User 'dthompson' logged in from 10.0.0.9 at 2026-01-14 23:47:12 (outside 06:00-22:00)
  ...
```

## Why this project

This was built to demonstrate the kind of log/access review work described
in SOC and security-analyst-adjacent roles: evaluating logins, spotting
brute-force patterns, and flagging anomalies for human review — the same
category of work an analyst (or an intern supporting one) does when going
through dashboards and security failure reports.

## Possible extensions

- Export alerts to CSV/JSON for ingestion into a dashboard
- Add geo-IP lookups to flag logins from unexpected countries
- Support parsing real syslog/auth.log files directly (currently expects the standard format `Mon DD HH:MM:SS host sshd[pid]: ...`)
- Add a rolling baseline per user (flag logins from IPs/times a user has never used before) instead of fixed thresholds
# log-analyzer
