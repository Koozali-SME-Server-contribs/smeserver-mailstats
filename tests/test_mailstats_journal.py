"""Unit tests for mailstats' journal-rotation helpers.

The helpers under test live in root/usr/bin/mailstats.py, which has heavy and
optional runtime imports (chameleon, pymysql, systemd.journal, ...) and writes to
/var/log at import time. To keep this suite dependency-light and runnable in a
plain Python environment, we load only the specific top-level function
definitions via `ast` and execute them in a controlled namespace instead of
importing the whole module.

Run directly:  python3 tests/test_mailstats_journal.py
or via pytest:  pytest tests/test_mailstats_journal.py
"""

import ast
import codecs
import gzip
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAILSTATS_PY = os.path.join(_REPO_ROOT, "root", "usr", "bin", "mailstats.py")

# Functions we extract (and the order doesn't matter: they share one namespace
# and resolve each other at call time).
_FUNCTIONS = [
    "split_timestamp_and_data",
    "_infer_year",
    "_strip_syslog_prefix",
    "read_in_relevant_log_file",
    "get_logs_from_files",
    "_dedup_key",
    "missing_file_entries",
    "hourly_coverage_counts",
    "journal_coverage_is_complete",
]

_NS = {
    "defaultdict": defaultdict,
    "datetime": datetime,
    "timedelta": timedelta,
    "timezone": timezone,
    "re": re,
    "os": os,
    "codecs": codecs,
    "logging": __import__("logging"),
    "ROTATION_EARLIEST_HOUR": 3,
    "ROTATION_LATEST_HOUR": 21,
}

with open(_MAILSTATS_PY, "r", encoding="utf-8") as fh:
    _TREE = ast.parse(fh.read())

for _node in ast.walk(_TREE):
    if isinstance(_node, ast.FunctionDef) and _node.name in _FUNCTIONS:
        _mod = ast.Module(body=[_node], type_ignores=[])
        exec(compile(_mod, "<mailstats:%s>" % _node.name, "exec"), _NS)


def _fn(name):
    return _NS[name]


journal_coverage_is_complete = _fn("journal_coverage_is_complete")
hourly_coverage_counts = _fn("hourly_coverage_counts")
missing_file_entries = _fn("missing_file_entries")
read_in_relevant_log_file = _fn("read_in_relevant_log_file")
get_logs_from_files = _fn("get_logs_from_files")


def _t(hour, minute=0):
    """A naive LOCAL timestamp on a fixed day."""
    return datetime(2026, 1, 5, hour, minute, 0)


# A day comfortably inside the 183-day inference window from "today" (Dec 2026)
# so _infer_year() unambiguously picks 2026 for the log-file tests.
_LOG_DATE = datetime(2026, 11, 20)


def _log_line(hour, minute, second, msg, day=20, month=11):
    m = "Nov" if month == 11 else "Dec"
    return f"{m} {day:2d} {hour:02d}:{minute:02d}:{second:02d} sme11 " \
           f"qpsmtpd-forkserver[942177]:{msg}\n"


# --- journal_coverage_is_complete ----------------------------------------


def test_coverage_empty_is_incomplete():
    assert journal_coverage_is_complete({}) is False


def test_coverage_full_day_is_complete():
    counts = {h: 1 for h in range(24)}
    assert journal_coverage_is_complete(counts) is True


def test_coverage_full_day_with_quiet_gap_is_complete():
    # idle single hours in the middle of the day are allowed
    counts = {h: 1 for h in range(24) if h not in (7, 12, 18)}
    assert journal_coverage_is_complete(counts) is True


def test_coverage_missing_morning_is_incomplete():
    # rotation evicts oldest entries -> early hours empty
    counts = {h: 1 for h in range(4, 24)}
    assert journal_coverage_is_complete(counts) is False


def test_coverage_missing_evening_is_incomplete():
    counts = {h: 1 for h in range(0, 20)}
    assert journal_coverage_is_complete(counts) is False


def test_coverage_only_middle_of_day_is_incomplete():
    counts = {h: 1 for h in range(6, 19)}
    assert journal_coverage_is_complete(counts) is False


def test_coverage_boundary_earliest_hour_ok():
    # earliest exactly at the 03:00 threshold -> complete (if latest also ok)
    counts = {h: 1 for h in range(3, 24)}
    assert journal_coverage_is_complete(counts) is True


# --- hourly_coverage_counts ----------------------------------------------


def test_hourly_counts_use_local_hour_directly():
    # A local 11:00 event must land in bucket 11. If the count round-tripped
    # through to_us() (which assumes UTC), on a UTC+1 host this would become 12.
    entries = [
        {"__REALTIME_TIMESTAMP": _t(11)},
        {"__REALTIME_TIMESTAMP": _t(23, 59)},
        {"__REALTIME_TIMESTAMP": _t(0)},
    ]
    assert hourly_coverage_counts(entries) == {0: 1, 11: 1, 23: 1}


def test_hourly_counts_ignore_non_datetime_timestamps():
    entries = [
        {"__REALTIME_TIMESTAMP": _t(5)},
        {"__REALTIME_TIMESTAMP": "not-a-datetime"},
        {"__REALTIME_TIMESTAMP": None},
        {},
    ]
    assert hourly_coverage_counts(entries) == {5: 1}


def test_hourly_counts_none_group():
    assert hourly_coverage_counts(None) == {}


# --- missing_file_entries -------------------------------------------------


def _j(hour, minute=0, msg="journal"):
    return {"MESSAGE": msg, "__REALTIME_TIMESTAMP": _t(hour, minute)}


def _fe(hour, minute=0, msg="DENY spam 1.2.3.4"):
    return {"MESSAGE": msg, "__REALTIME_TIMESTAMP": _t(hour, minute)}


def test_missing_when_files_precede_journal():
    # journal starts at 06:30; only file entries before that are missing
    journal = [_j(6, 30)]
    files = [_fe(0), _fe(5), _fe(7)]
    got = [e["__REALTIME_TIMESTAMP"] for e in missing_file_entries(journal, files)]
    assert got == [_t(0), _t(5)]


def test_missing_all_when_journal_empty():
    files = [_fe(3), _fe(9)]
    assert len(missing_file_entries([], files)) == 2


def test_missing_none_when_journal_covers_everything():
    journal = [_j(0), _j(12)]
    files = [_fe(0), _fe(12)]
    assert missing_file_entries(journal, files) == []


def test_missing_respects_minute_precision():
    # journal's first entry is 06:45; a file entry at 06:10 is also missing
    journal = [_j(6, 45)]
    files = [_fe(6, 10), _fe(6, 50)]
    got = [e["__REALTIME_TIMESTAMP"] for e in missing_file_entries(journal, files)]
    assert got == [_t(6, 10)]


def test_missing_none_when_files_start_later():
    journal = [_j(3)]
    files = [_fe(6)]
    assert missing_file_entries(journal, files) == []


def test_missing_empty_files():
    assert missing_file_entries([_j(5)], []) == []


# --- read_in_relevant_log_file -------------------------------------------


def test_read_plain_log_parses_and_strips_prefix(tmpdir=None):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "qpsmtpd.log")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(_log_line(0, 1, 2, "DENY spam 1.2.3.4"))
            fh.write(_log_line(7, 42, 0, "REJECT loadcheck"))
            # line without a parseable prefix stays as-is
            fh.write(_log_line(9, 0, 0, "plain raw message"))
            # a line from a different day is ignored
            fh.write(_log_line(3, 0, 0, "other day", day=19))
        entries, skip, ignored = read_in_relevant_log_file(path, _LOG_DATE)
        assert len(entries) == 3
        assert entries[0]["MESSAGE"] == "DENY spam 1.2.3.4"
        assert entries[1]["MESSAGE"] == "REJECT loadcheck"
        assert entries[2]["MESSAGE"] == "plain raw message"
        # timestamps parsed as local datetimes on the analysis day
        assert entries[0]["__REALTIME_TIMESTAMP"] == datetime(2026, 11, 20, 0, 1, 2)
        assert entries[2]["__REALTIME_TIMESTAMP"] == datetime(2026, 11, 20, 9, 0, 0)
        assert ignored == 1
        assert skip == 0


def test_read_gzip_log_parses(tmpdir=None):
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "qpsmtpd.log.gz")
        with gzip.open(path, "wt", encoding="utf-8") as fh:
            fh.write(_log_line(1, 2, 3, "DENY spam 9.9.9.9"))
            fh.write(_log_line(2, 0, 0, "REJECT dnsbl"))
        entries, skip, ignored = read_in_relevant_log_file(path, _LOG_DATE)
        assert len(entries) == 2
        assert entries[0]["MESSAGE"] == "DENY spam 9.9.9.9"
        assert entries[1]["MESSAGE"] == "REJECT dnsbl"


# --- get_logs_from_files --------------------------------------------------


def _write_log(tmp, name, lines):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.writelines(lines)
    return path


def test_get_files_dedups_across_archives():
    with tempfile.TemporaryDirectory() as d:
        current = [
            _log_line(0, 10, 0, "DENY spam 1.1.1.1"),
            _log_line(12, 0, 0, "REJECT loadcheck"),
        ]
        archive1 = [
            # overlaps the current file -> must be deduplicated
            _log_line(0, 10, 0, "DENY spam 1.1.1.1"),
            # earlier than anything in the current file -> recovered
            _log_line(0, 0, 0, "REJECT dnsbl"),
        ]
        _write_log(d, "qpsmtpd.log", current)
        _write_log(d, "qpsmtpd.log.1", archive1)
        _NS["QPSMTPD_LOG_FILES"] = [os.path.join(d, "qpsmtpd.log")]
        entries, _, _ = get_logs_from_files(_LOG_DATE)
        keys = [(e["__REALTIME_TIMESTAMP"], e["MESSAGE"]) for e in entries]
        assert keys == [
            (datetime(2026, 11, 20, 0, 0, 0), "REJECT dnsbl"),
            (datetime(2026, 11, 20, 0, 10, 0), "DENY spam 1.1.1.1"),
            (datetime(2026, 11, 20, 12, 0, 0), "REJECT loadcheck"),
        ]


def test_get_files_reads_gzip_variants():
    with tempfile.TemporaryDirectory() as d:
        current_lines = [_log_line(1, 0, 0, "DENY spam 2.2.2.2")]
        gz_lines = [
            # duplicate of the current file -> deduplicated
            _log_line(1, 0, 0, "DENY spam 2.2.2.2"),
            _log_line(0, 30, 0, "REJECT dnsbl"),
        ]
        gz1_lines = [_log_line(12, 0, 0, "REJECT loadcheck")]
        _write_log(d, "qpsmtpd.log", current_lines)
        with gzip.open(os.path.join(d, "qpsmtpd.log.gz"), "wt", encoding="utf-8") as fh:
            fh.writelines(gz_lines)
        with gzip.open(os.path.join(d, "qpsmtpd.log.1.gz"), "wt", encoding="utf-8") as fh:
            fh.writelines(gz1_lines)
        _NS["QPSMTPD_LOG_FILES"] = [os.path.join(d, "qpsmtpd.log")]
        entries, _, _ = get_logs_from_files(_LOG_DATE)
        keys = [(e["__REALTIME_TIMESTAMP"], e["MESSAGE"]) for e in entries]
        assert keys == [
            (datetime(2026, 11, 20, 0, 30, 0), "REJECT dnsbl"),
            (datetime(2026, 11, 20, 1, 0, 0), "DENY spam 2.2.2.2"),
            (datetime(2026, 11, 20, 12, 0, 0), "REJECT loadcheck"),
        ]


def test_get_files_empty_when_no_logs_exist():
    with tempfile.TemporaryDirectory() as d:
        _NS["QPSMTPD_LOG_FILES"] = [os.path.join(d, "missing.log")]
        assert get_logs_from_files(_LOG_DATE) == ([], 0, 0)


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
