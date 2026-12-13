# Failed Login Monitor

A Python 3.10+ command-line analyzer for local, exported OpenSSH authentication logs. It reports clusters of failed login attempts in a sliding window. No network calls, remote scanning, password attempts, SSH configuration changes, or third-party dependencies.

    python failed_login_monitor.py auth.jsonl --format normalized --threshold 3 --window-seconds 180

The default reads JSON Lines from a systemd journal export:

    journalctl -t sshd -t sshd-session -t sshd-auth --since today -o json --no-pager > ssh.jsonl
    python failed_login_monitor.py ssh.jsonl --threshold 5 --window-seconds 300

Export only logs from a system you administer. Without journal access, try the included synthetic sample. The normalized format uses one object per line with `timestamp` (ISO 8601 including zone), `source_ip`, `user`, and `outcome` (`failed` or `accepted`). The journal parser supports the common OpenSSH failure and success messages for password, public key and PAM keyboard-interactive; unsupported messages are counted as ignored.

Use `--group-by ip-user` to split attempts by source and account. Events are sorted by timestamp before analysis; the measurement window includes both endpoints. The report gives the highest number counted in any window per flagged group and counts accepted events strictly after the first threshold and within a window of a preceding failure. It does not conclude a compromise: NAT, recovery scripts, or human errors can generate bursts. A later valid login may be unrelated.

Exit 0 means no malformed input, 1 means some records were skipped as malformed, and 2 means invalid arguments or an unusable export. The analyzer caps a run at 250,000 authentication events. Output can contain IP addresses or account names; sanitize real reports before sharing.

    python -m unittest discover -v
