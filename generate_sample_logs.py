"""
generate_sample_logs.py

Generates a synthetic SSH auth.log file with realistic-looking activity:
normal daytime logins, a recon/username-enumeration scan, a brute-force
attack that ends in a successful (compromised) login, and one legitimate
off-hours login. Used to test/demo log_analyzer.py without needing access
to real production logs.
"""

import random
from datetime import datetime, timedelta

random.seed(42)

HOST = "webserver01"
NORMAL_USERS = ["jsmith", "agarcia", "mwong", "klee", "dthompson"]
NORMAL_IPS = [f"10.0.0.{i}" for i in range(5, 15)]
ATTACKER_IP = "203.0.113.77"
RECON_IP = "198.51.100.42"
INVALID_USERS = ["admin", "root", "test", "oracle", "postgres", "ftpuser"]


def fmt(ts):
    return ts.strftime("%b %d %H:%M:%S")


def main():
    start = datetime(2026, 1, 12, 0, 0, 0)
    events = []

    # --- Normal daytime activity across 5 days ---
    for day in range(5):
        day_start = start + timedelta(days=day)
        for _ in range(40):
            ts = day_start.replace(
                hour=random.randint(8, 18),
                minute=random.randint(0, 59),
                second=random.randint(0, 59),
            )
            user = random.choice(NORMAL_USERS)
            ip = random.choice(NORMAL_IPS)
            pid = random.randint(1000, 9999)
            port = random.randint(40000, 60000)
            events.append((ts, f"sshd[{pid}]: Accepted password for {user} from {ip} port {port} ssh2"))

    # --- Recon scan: invalid-user probes spread out at low rate ---
    recon_day = start + timedelta(days=1)
    for i in range(12):
        ts = recon_day.replace(hour=3, minute=(i * 4) % 60, second=random.randint(0, 59))
        user = random.choice(INVALID_USERS)
        pid = random.randint(1000, 9999)
        port = random.randint(40000, 60000)
        events.append((ts, f"sshd[{pid}]: Failed password for invalid user {user} from {RECON_IP} port {port} ssh2"))

    # --- Brute-force attack against 'admin' from ATTACKER_IP, ending in a successful login ---
    attack_start = (start + timedelta(days=3)).replace(hour=2, minute=10, second=0)
    for i in range(18):
        ts = attack_start + timedelta(seconds=i * 7)
        pid = random.randint(1000, 9999)
        port = random.randint(40000, 60000)
        events.append((ts, f"sshd[{pid}]: Failed password for admin from {ATTACKER_IP} port {port} ssh2"))
    success_ts = attack_start + timedelta(seconds=18 * 7 + 5)
    events.append((success_ts, f"sshd[{random.randint(1000,9999)}]: Accepted password for admin from {ATTACKER_IP} port {random.randint(40000,60000)} ssh2"))

    # --- Legitimate off-hours login (remote employee working late) ---
    offhours_ts = (start + timedelta(days=2)).replace(hour=23, minute=47, second=12)
    events.append((offhours_ts, f"sshd[{random.randint(1000,9999)}]: Accepted password for dthompson from 10.0.0.9 port {random.randint(40000,60000)} ssh2"))

    events.sort(key=lambda e: e[0])

    with open("sample_auth.log", "w") as f:
        for ts, msg in events:
            f.write(f"{fmt(ts)} {HOST} {msg}\n")

    print(f"Generated {len(events)} log lines -> sample_auth.log")


if __name__ == "__main__":
    main()
