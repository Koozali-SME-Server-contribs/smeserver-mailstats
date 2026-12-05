"""Tests for the Fail2ban / Crowdsec security-event log parsers in mailstats.py.

These parsers read the dedicated log files (not the journal) and return the
ban/decision events that feed the security columns and league tables. They are
loaded via `ast` from mailstats.py to avoid importing its heavy dependencies.

Run directly:  python3 tests/test_security_events.py
or via pytest:  pytest tests/test_security_events.py
"""

import ast
import datetime
import os
import re
import tempfile

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAILSTATS_PY = os.path.join(_REPO_ROOT, "root", "usr", "bin", "mailstats.py")

_FN = {
    "read_fail2ban_log", "read_crowdsec_log", "_iso_to_local",
    "_expand_log_paths",
}
_REGEX = {"_FAIL2BAN_LINE", "_CROWDSEC_BAN_LINE"}

_FAIL2BAN_BAN = (
    "2026-12-04 03:00:01,123 fail2ban.actions [12345]: "
    "NOTICE [sshd] Ban 1.2.3.4\n"
)
_FAIL2BAN_UNBAN = (
    "2026-12-04 03:05:00,45 fail2ban.actions [12345]: "
    "NOTICE [sshd] Unban 1.2.3.4\n"
)
# daemon.log component names are space-padded to a fixed width before the [PID].
_FAIL2BAN_BAN_PADDED = (
    "2026-12-04 03:01:00,123 fail2ban.actions  [12345]: "
    "NOTICE [sshd] Ban 5.6.7.8\n"
)

_CROWDSEC_BAN = (
    'time="2026-12-03T17:02:46Z" level=info msg="(a02ffbec36f64bba98004834'
    'b31beccejqyIljf7ETcxaukQ/crowdsec) crowdsecurity/dovecot-spam by ip '
    '74.91.162.166 (US/0) : 4h ban on Ip 74.91.162.166" module=db\n'
)
_CROWDSEC_ALERT = (
    'time="2026-12-03T17:35:15Z" level=info msg="(a02ffbec36f64bba98004834'
    'b31beccejqyIljf7ETcxaukQ) alert : crowdsecurity/http-technology-probing '
    'by ip 149.56.7.190 (CA/16276)" module=db\n'
)


def _load_namespace():
    with open(_MAILSTATS_PY, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())

    def _exec_node(node):
        mod = ast.Module()
        mod.body = [node]
        ast.fix_missing_locations(mod)
        exec(compile(mod, "<mailstats>", "exec"), ns)

    ns = {"os": os, "re": re, "datetime": datetime.datetime}
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in _REGEX for t in node.targets
        ):
            _exec_node(node)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FN:
            _exec_node(node)
    return ns


_NS = _load_namespace()

_read_f2b = _NS["read_fail2ban_log"]
_read_cs = _NS["read_crowdsec_log"]
_DATE4 = datetime.datetime(2026, 12, 4)
_DATE3 = datetime.datetime(2026, 12, 3)


def test_fail2ban_counts_only_ban_events():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "fail2ban.log")
        with open(p, "w") as fh:
            fh.write(_FAIL2BAN_BAN)
            fh.write(_FAIL2BAN_UNBAN)
            fh.write(_FAIL2BAN_BAN_PADDED)
        events = _read_f2b(p, _DATE4)
        assert len(events) == 2
        assert events[0]["source"] == "fail2ban"
        assert events[0]["attack_type"] == "sshd"
        assert events[0]["ip"] == "1.2.3.4"
        assert events[0]["ts"].hour == 3
        # padded daemon.log form also recognised
        assert events[1]["ip"] == "5.6.7.8"


def test_fail2ban_ignores_other_days():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "fail2ban.log")
        with open(p, "w") as fh:
            fh.write(_FAIL2BAN_BAN)
        assert _read_f2b(p, datetime.datetime(2026, 12, 5)) == []


def test_crowdsec_counts_ban_lines_not_alerts():
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "crowdsec.log")
        with open(p, "w") as fh:
            fh.write(_CROWDSEC_BAN)
            fh.write(_CROWDSEC_ALERT)
        events = _read_cs(p, _DATE3)
        assert len(events) == 1, events
        assert events[0]["source"] == "crowdsec"
        assert events[0]["attack_type"] == "crowdsecurity/dovecot-spam"
        assert events[0]["ip"] == "74.91.162.166"
        assert events[0]["ts"].hour == 17


def test_crowdsec_parses_all_real_samples():
    # Sample lines straight from a production crowdsec.log (2026-12-04).
    lines = [
        'time="2026-12-04T06:17:57Z" level=info msg="(a02ffbec36f64bba98004834'
        'b31beccejqyIljf7ETcxaukQ/crowdsec) crowdsecurity/http-probing by ip '
        '137.23.55.207 (US/0) : 4h ban on Ip 137.23.55.207" module=db\n',
        'time="2026-12-04T07:03:37Z" level=info msg="(a02ffbec36f64bba98004834'
        'b31beccejqyIljf7ETcxaukQ/crowdsec) crowdsecurity/http-cve-probing by ip '
        '20.12.243.195 (US/8075) : 4h ban on Ip 20.12.243.195" module=db\n',
        'time="2026-12-04T09:15:27Z" level=info msg="(a02ffbec36f64bba98004834'
        'b31beccejqyIljf7ETcxaukQ/crowdsec) crowdsecurity/http-sensitive-files by '
        'ip 167.99.63.19 (US/14061) : 4h ban on Ip 167.99.63.19" module=db\n',
        # an alert-only line must be ignored
        'time="2026-12-04T09:15:31Z" level=info msg="(a02ffbec36f64bba98004834'
        'b31beccejqyIljf7ETcxaukQ) alert : crowdsecurity/http-technology-probing '
        'by ip 167.99.63.19 (US/14061)" module=db\n',
    ]
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "crowdsec.log")
        with open(p, "w") as fh:
            fh.writelines(lines)
        events = _read_cs(p, datetime.datetime(2026, 12, 4))
        assert len(events) == 3, events
        assert {e["attack_type"] for e in events} == {
            "crowdsecurity/http-probing",
            "crowdsecurity/http-cve-probing",
            "crowdsecurity/http-sensitive-files",
        }


def _run_all():
    failures = []
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                print(f"PASS {name}")
            except Exception as exc:  # noqa: BLE001
                failures.append((name, exc))
                print(f"FAIL {name}: {exc!r}")
    if failures:
        raise SystemExit(f"{len(failures)} test(s) failed")


if __name__ == "__main__":
    _run_all()
