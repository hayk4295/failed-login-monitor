#!/usr/bin/env python3
"""Analyze exported SSH authentication logs locally, without network calls."""
import argparse
from collections import defaultdict, deque
from datetime import datetime, timezone
from ipaddress import ip_address
import json
from pathlib import Path
import re
import sys

FAILURE = re.compile(
    r"^(?:sshd\[\d+\]:\s*)?Failed (?:password|publickey|keyboard-interactive/pam) "
    r"for (?:invalid user )?(?P<user>[^\s]{1,256}) from (?P<address>\S{1,64}) "
    r"port [0-9]+(?:\s|$)"
)
SUCCESS = re.compile(
    r"^(?:sshd\[\d+\]:\s*)?Accepted (?:password|publickey|keyboard-interactive/pam) "
    r"for (?P<user>[^\s]{1,256}) from (?P<address>\S{1,64}) "
    r"port [0-9]+(?:\s|$)"
)
MAX_LINE = 65_536
MAX_EVENTS = 250_000


def parse_event(line, normalized):
    row = json.loads(line)
    if not isinstance(row, dict):
        raise ValueError("expected object")
    if normalized:
        if row.get("outcome") not in ("failed", "accepted"):
            raise ValueError("unsupported outcome")
        val = row["timestamp"]
        if not isinstance(val, str) or len(val) > 64:
            raise ValueError("unsupported timestamp")
        stamp = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("timestamp must include offset")
        user = row["user"]
        if not isinstance(user, str) or len(user) > 256 or not user.strip():
            raise ValueError("unsupported user")
        address = str(ip_address(row["source_ip"]))
        return stamp.timestamp(), address, user, row["outcome"]
    if row.get("SYSLOG_IDENTIFIER") not in (None, "sshd", "sshd-session", "sshd-auth"):
        return None
    message = row.get("MESSAGE", "")
    if not isinstance(message, str):
        raise ValueError("unsupported MESSAGE")
    match = FAILURE.match(message)
    outcome = "failed"
    if not match:
        match = SUCCESS.match(message)
        outcome = "accepted"
    if not match:
        return None
    if isinstance(row["__REALTIME_TIMESTAMP"], bool):
        raise ValueError("unsupported timestamp")
    micros = int(row["__REALTIME_TIMESTAMP"])
    if not 0 <= micros < 4_102_444_800_000_000:
        raise ValueError("timestamp out of supported range")
    return micros / 1_000_000, str(ip_address(match["address"])), match["user"], outcome


def collect(stream, normalized):
    events = []
    stats = {"ignored": 0, "invalid": 0}
    while True:
        line = stream.readline(MAX_LINE + 1)
        if not line:
            break
        if len(line) > MAX_LINE:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_LINE + 1)
            stats["invalid"] += 1
            continue
        if not line.strip():
            continue
        try:
            event = parse_event(line, normalized)
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError):
            stats["invalid"] += 1
            continue
        if event is None:
            stats["ignored"] += 1
        else:
            events.append(event)
            if len(events) > MAX_EVENTS:
                raise ValueError(f"more than {MAX_EVENTS:,} auth events; split the export")
    return events, stats


def iso(at):
    return datetime.fromtimestamp(at, timezone.utc).isoformat().replace("+00:00", "Z")


def detect(events, threshold, window_seconds, group_by):
    history = defaultdict(deque)
    groups = {}
    first_at = {}
    for at, address, user, outcome in sorted(events, key=lambda event: event[0]):
        key = (address,) if group_by == "ip" else (address, user)
        if outcome == "accepted":
            # Count successes strictly after the threshold and near a failure.
            if key in groups and first_at[key] < at <= history[key][-1] + window_seconds:
                groups[key]["accepted_after_threshold"] += 1
            continue
        queue = history[key]
        while queue and at - queue[0] > window_seconds:
            queue.popleft()
        queue.append(at)
        if len(queue) < threshold:
            continue
        if key not in groups:
            first_at[key] = at
            groups[key] = {
                "source_ip": address, "first_threshold_utc": iso(at),
                "peak_failures": 0, "accepted_after_threshold": 0
            }
            if group_by == "ip-user":
                groups[key]["user"] = user
        groups[key]["peak_failures"] = max(groups[key]["peak_failures"], len(queue))
        groups[key]["last_threshold_utc"] = iso(at)
    return sorted(groups.values(), key=lambda x: (-x["peak_failures"], x["source_ip"], x.get("user", "")))


def positive(value):
    n = int(value)
    if not 1 <= n <= 86_400:
        raise argparse.ArgumentTypeError("expected an integer between 1 and 86400")
    return n


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, help="UTF-8 JSON Lines export")
    parser.add_argument("--format", choices=("journal", "normalized"), default="journal")
    parser.add_argument("--threshold", type=positive, default=5)
    parser.add_argument("--window-seconds", type=positive, default=300)
    parser.add_argument("--group-by", choices=("ip", "ip-user"), default="ip")
    args = parser.parse_args(argv)
    try:
        with args.file.open("rb") as stream:
            events, stats = collect(stream, args.format == "normalized")
        alerts = detect(events, args.threshold, args.window_seconds, args.group_by)
    except (OSError, ValueError, OverflowError) as exc:
        print(f"Cannot analyze export: {exc}", file=sys.stderr)
        return 2
    report = {
        "events": len(events), **stats, "threshold": args.threshold,
        "window_seconds": args.window_seconds, "group_by": args.group_by, "alerts": alerts
    }
    print(json.dumps(report, indent=2))
    return 1 if stats["invalid"] else 0


if __name__ == "__main__":
    sys.exit(main())
