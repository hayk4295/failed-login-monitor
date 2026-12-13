from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import unittest

from failed_login_monitor import collect, detect, parse_event, MAX_LINE

ROOT = Path(__file__).resolve().parent


class MonitorTest(unittest.TestCase):
    def test_parses_openssh_failure_and_success(self):
        line = dict(SYSLOG_IDENTIFIER="sshd", __REALTIME_TIMESTAMP="1767225600000000")
        failure = dict(line, MESSAGE="Failed password for invalid user demo from 2001:db8:0::1 port 20 ssh2")
        success = dict(line, MESSAGE="Accepted publickey for demo from 192.0.2.1 port 21 ssh2")
        self.assertEqual(parse_event(json.dumps(failure), False)[1:], ("2001:db8::1", "demo", "failed"))
        self.assertEqual(parse_event(json.dumps(success), False)[3], "accepted")

    def test_sliding_window_boundary_and_out_of_order(self):
        events = [(20,"192.0.2.1","a","failed"), (0,"192.0.2.1","a","failed"),
                  (10,"192.0.2.1","b","failed"), (11,"192.0.2.1","a","accepted")]
        self.assertEqual(detect(events, 2, 10, "ip")[0]["accepted_after_threshold"], 1)
        self.assertEqual(detect(events, 2, 10, "ip-user"), [])

    def test_late_and_simultaneous_success_not_counted(self):
        events = [(1, "192.0.2.1", "a", "failed"), (2, "192.0.2.1", "a", "failed"),
                  (2, "192.0.2.1", "a", "accepted"), (40, "192.0.2.1", "a", "accepted")]
        self.assertEqual(detect(events, 2, 10, "ip")[0]["accepted_after_threshold"], 0)

    def test_invalid_rows_and_oversize_recovery(self):
        raw = BytesIO(b'x' * (MAX_LINE + 10) + b'\n{}\n' +
                      b'{"SYSLOG_IDENTIFIER":"cron","MESSAGE":"not ssh"}\n')
        events, stats = collect(raw, False)
        self.assertFalse(events)
        self.assertEqual(stats, {"ignored": 2, "invalid": 1})

    def test_cli_sample(self):
        run = subprocess.run(
            [sys.executable, str(ROOT/"failed_login_monitor.py"), str(ROOT/"auth.jsonl"),
             "--format", "normalized", "--threshold", "3", "--window-seconds", "180"],
            capture_output=True, text=True, check=True,
        )
        report = json.loads(run.stdout)
        self.assertEqual(report["events"], 5)
        self.assertEqual(len(report["alerts"]), 1)
        self.assertEqual(report["alerts"][0]["accepted_after_threshold"], 1)
        self.assertEqual(report["alerts"][0]["peak_failures"], 3)
