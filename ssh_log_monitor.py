"""
SSH Log Monitoring and Alerting System

Reads an OpenSSH authentication log (for example, auth.log or the Loghub
OpenSSH sample), detects common attack patterns, and writes a summary report.

Detections:
    1. Failed login tracking      - failed attempts counted per source IP
    2. Brute-force detection      - an IP with failures >= a threshold
    3. Suspicious usernames       - attempts on "root" or on invalid usernames
    4. Success after failures     - an IP that logs in after several failures
    5. Summary report             - printed and saved to a text file

Usage:
    python ssh_log_monitor.py sample_logs/test_auth.log
    python ssh_log_monitor.py OpenSSH_2k.log --threshold 10 --output report.txt
"""

import argparse
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

# ---------------------------------------------------------------------------
# Regular expressions for the sshd messages this tool understands.
# Only "Failed password" lines are counted as failures, so one attempt is not
# counted twice by the extra PAM lines sshd also writes for the same attempt.
# ---------------------------------------------------------------------------

# Example: Failed password for invalid user admin from 203.0.113.5 port 4242 ssh2
# Example: Failed password for root from 203.0.113.5 port 4242 ssh2
FAILED_RE = re.compile(
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

# Example: Accepted password for alice from 198.51.100.7 port 5555 ssh2
ACCEPTED_RE = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) "
    r"from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)

# Syslog timestamp at the start of each line, e.g. "Dec 10 06:55:46"
TIMESTAMP_RE = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")


def parse_log(path):
    """Read the log file and return a list of event dictionaries.

    Each event has: type ("failed" or "accepted"), user, ip, invalid_user,
    timestamp, and the original line. Lines that are not login events are
    skipped.
    """
    events = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                line = line.strip()
                ts_match = TIMESTAMP_RE.match(line)
                timestamp = ts_match.group("ts") if ts_match else "unknown"

                failed = FAILED_RE.search(line)
                if failed:
                    events.append({
                        "type": "failed",
                        "user": failed.group("user"),
                        "ip": failed.group("ip"),
                        "invalid_user": failed.group("invalid") is not None,
                        "timestamp": timestamp,
                        "line": line,
                    })
                    continue

                accepted = ACCEPTED_RE.search(line)
                if accepted:
                    events.append({
                        "type": "accepted",
                        "user": accepted.group("user"),
                        "ip": accepted.group("ip"),
                        "invalid_user": False,
                        "timestamp": timestamp,
                        "line": line,
                    })
    except FileNotFoundError:
        sys.exit(f"Error: log file not found: {path}")
    except PermissionError:
        sys.exit(f"Error: no permission to read: {path}")

    return events


def count_failures(events):
    """Feature 1: count failed login attempts per source IP."""
    return Counter(e["ip"] for e in events if e["type"] == "failed")


def detect_brute_force(failures_by_ip, threshold):
    """Feature 2: return IPs whose failure count is at or above the threshold."""
    alerts = []
    for ip, count in failures_by_ip.most_common():
        if count >= threshold:
            alerts.append({"ip": ip, "failures": count})
    return alerts


def detect_suspicious_usernames(events):
    """Feature 3: flag failed attempts on root or on usernames that don't exist.

    sshd itself reports non-existent accounts as "invalid user", so the tool
    relies on that message instead of checking the server's user list.
    """
    alerts = []
    for e in events:
        if e["type"] != "failed":
            continue
        if e["user"] == "root":
            alerts.append({**e, "reason": "root login attempt"})
        elif e["invalid_user"]:
            alerts.append({**e, "reason": "invalid username"})
    return alerts


def detect_success_after_failures(events, min_failures):
    """Feature 4: flag an IP that logs in successfully after earlier failures.

    Events are processed in file order. When an "accepted" event arrives, the
    number of failures already seen from that IP is checked.
    """
    failures_so_far = defaultdict(int)
    alerts = []
    for e in events:
        if e["type"] == "failed":
            failures_so_far[e["ip"]] += 1
        elif e["type"] == "accepted" and failures_so_far[e["ip"]] >= min_failures:
            alerts.append({
                "ip": e["ip"],
                "user": e["user"],
                "prior_failures": failures_so_far[e["ip"]],
                "timestamp": e["timestamp"],
            })
    return alerts


def build_report(log_path, events, failures_by_ip, brute_force,
                 suspicious, success_after, args):
    """Feature 5: build the summary report as a single string."""
    lines = []
    lines.append("=" * 60)
    lines.append("SSH LOG MONITOR - SUMMARY REPORT")
    lines.append("=" * 60)
    lines.append(f"Log file:      {log_path}")
    lines.append(f"Generated:     {datetime.now():%Y-%m-%d %H:%M:%S}")
    lines.append(f"Login events:  {len(events)}")
    lines.append(f"Thresholds:    brute force >= {args.threshold} failures, "
                 f"success after >= {args.success_after} failures")
    lines.append("")

    # Count of each event type
    root_count = sum(1 for a in suspicious if a["reason"] == "root login attempt")
    invalid_count = sum(1 for a in suspicious if a["reason"] == "invalid username")
    lines.append("EVENT COUNTS")
    lines.append(f"  Failed logins:                {sum(failures_by_ip.values())}")
    lines.append(f"  Successful logins:            "
                 f"{sum(1 for e in events if e['type'] == 'accepted')}")
    lines.append(f"  Brute-force alerts (IPs):     {len(brute_force)}")
    lines.append(f"  Root login attempts:          {root_count}")
    lines.append(f"  Invalid username attempts:    {invalid_count}")
    lines.append(f"  Success-after-failure alerts: {len(success_after)}")
    lines.append("")

    # Top offending IPs
    lines.append(f"TOP {args.top} OFFENDING IPs (by failed logins)")
    if failures_by_ip:
        for ip, count in failures_by_ip.most_common(args.top):
            lines.append(f"  {ip:<18} {count} failures")
    else:
        lines.append("  None")
    lines.append("")

    # Alert details
    lines.append("[ALERT] BRUTE-FORCE DETECTED")
    for a in brute_force:
        lines.append(f"  {a['ip']} - {a['failures']} failed logins")
    if not brute_force:
        lines.append("  None")
    lines.append("")

    lines.append("[ALERT] POSSIBLE COMPROMISE (success after failures)")
    for a in success_after:
        lines.append(f"  {a['timestamp']}  {a['ip']} logged in as '{a['user']}' "
                     f"after {a['prior_failures']} failures")
    if not success_after:
        lines.append("  None")
    lines.append("")

    # Suspicious usernames are grouped so a big log doesn't print thousands of lines
    lines.append("[ALERT] SUSPICIOUS USERNAMES (top 10)")
    user_counts = Counter((a["user"], a["reason"]) for a in suspicious)
    for (user, reason), count in user_counts.most_common(10):
        lines.append(f"  {user:<18} {count} attempts ({reason})")
    if not user_counts:
        lines.append("  None")
    lines.append("=" * 60)

    return "\n".join(lines)


def parse_args():
    """Read command-line options."""
    parser = argparse.ArgumentParser(
        description="Detect SSH attacks in an OpenSSH authentication log.")
    parser.add_argument("logfile", help="path to the SSH log file")
    parser.add_argument("--threshold", type=int, default=5,
                        help="failures from one IP that trigger a brute-force alert (default 5)")
    parser.add_argument("--success-after", type=int, default=3,
                        help="failures before a success that trigger a compromise alert (default 3)")
    parser.add_argument("--top", type=int, default=5,
                        help="how many top offending IPs to list (default 5)")
    parser.add_argument("--output", default="report.txt",
                        help="file to save the report to (default report.txt)")
    return parser.parse_args()


def main():
    args = parse_args()

    events = parse_log(args.logfile)
    failures_by_ip = count_failures(events)
    brute_force = detect_brute_force(failures_by_ip, args.threshold)
    suspicious = detect_suspicious_usernames(events)
    success_after = detect_success_after_failures(events, args.success_after)

    report = build_report(args.logfile, events, failures_by_ip, brute_force,
                          suspicious, success_after, args)
    print(report)

    with open(args.output, "w", encoding="utf-8") as out_file:
        out_file.write(report + "\n")
    print(f"\nReport saved to {args.output}")


if __name__ == "__main__":
    main()
