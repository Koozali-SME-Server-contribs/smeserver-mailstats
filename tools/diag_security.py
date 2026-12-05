#!/usr/bin/env python3
"""Diagnostic for Fail2ban/Crowdsec security-event parsing.

Run on the SME server (where mailstats runs), as root:

    sudo python3 tools/diag_security.py

It checks that the log files exist, and reports how many lines match the exact
regexes that mailstats.py uses for Ban/decision events. For a log with zero
matches it prints a few non-matching lines so the real format can be reviewed.
"""

import os
import re
import datetime

FAIL2BAN_PATHS = [
    '/var/log/fail2ban/daemon.log',
    '/var/log/fail2ban.log',
]
CROWDSEC_PATHS = [
    '/var/log/crowdsec.log',
    '/var/log/crowdsec/crowdsec.log',
]

# --- The exact regexes from root/usr/bin/mailstats.py ---

# fail2ban.log/daemon.log line:
#   2026-12-04 03:00:01,123 fail2ban.actions [12345]: NOTICE [sshd] Ban 1.2.3.4
#   2026-12-04 03:00:01,123 fail2ban.actions  [12345]: NOTICE [sshd] Ban 1.2.3.4
FAIL2BAN_LINE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ "
    r"fail2ban\.\w+\s+\[\d+\]: \S+\s+\[(?P<jail>[^\]]+)\] "
    r"(?P<action>Ban|Unban|Found|Restore|Start|Stop|Banned)\s+"
    r"(?P<ip>[0-9a-fA-F.:]+)"
)

# crowdsec.log ban/decision line:
#   time="2026-12-03T17:02:46Z" level=info msg="(a02...Q/crowdsec)
#     crowdsecurity/dovecot-spam by ip 74.91.162.166 (US/0) : 4h ban on Ip ..."
CROWDSEC_BAN_LINE = re.compile(
    r'^time="(?P<ts>[^"]+)" level=\w+ msg="\([^)]*\) '
    r"(?P<scenario>\S+) by ip (?P<ip>[0-9a-fA-F.:]+) \([^)]*\) : "
    r".* ban on Ip [0-9a-fA-F.:]+\""
)


def _variant_paths(base):
    """Return existing variants of a base path (current, .1, .gz, .1.gz)."""
    return [p for p in (base, base + ".1", base + ".gz", base + ".1.gz")
            if os.path.isfile(p)]


def _scan(label, base_paths, regex):
    print("\n=== %s ===" % label)
    for base in base_paths:
        variants = _variant_paths(base)
        if not variants:
            print("  MISSING: %s (and no .1/.gz variants)" % base)
            continue
        for p in variants:
            size = os.path.getsize(p)
            mt = datetime.datetime.fromtimestamp(
                os.path.getmtime(p)).strftime("%Y-%m-%d %H:%M")
            print("  OK: %s  size=%d  mtime=%s" % (p, size, mt))
            if size == 0:
                print("     (empty file)")
                continue
            total = 0
            match = 0
            nonmatch = []
            with open(p, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    total += 1
                    if regex.search(line):
                        match += 1
                    elif len(nonmatch) < 6:
                        nonmatch.append(line.rstrip()[:160])
            print("     total lines=%d  matching=%d" % (total, match))
            if match == 0 and nonmatch:
                print("     first non-matching lines (for format review):")
                for line in nonmatch:
                    print("       | %s" % line)


def main():
    _scan("Fail2ban", FAIL2BAN_PATHS, FAIL2BAN_LINE)
    _scan("Crowdsec", CROWDSEC_PATHS, CROWDSEC_BAN_LINE)
    print("\nIf Crowdsec logs show zero entries, it may be logging to the journal")
    print("instead of the file. Check with:  journalctl -u crowdsec | head")


if __name__ == "__main__":
    main()
