"""Tests for journalwrap's qpsmtpd log-file fallback (--logs mode).

Compiles the committed C test harness (tests/journalwrap_log_harness.c) against
journalwrap.c with a temporary log directory baked in, writes sample qpsmtpd
syslog files (plain and gzip), and checks that `--logs <pid> <date>` returns
the right transaction lines in chronological order.

Requires a C toolchain (cc/gcc); if none is available these tests are skipped.
Run directly:  python3 tests/test_journalwrap_logs.py
or via pytest:  pytest tests/test_journalwrap_logs.py
"""

import datetime
import gzip
import os
import shutil
import subprocess
import tempfile

_TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_TESTS_DIR)
_HARNESS_C = os.path.join(_TESTS_DIR, "journalwrap_log_harness.c")

_MONTHS = ["", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
            "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]

# Use today's LOCAL date so the wrapper's year inference (closest year to now)
# unambiguously maps the generated syslog lines (month/day, no year) to the
# year we query, regardless of when the tests run.
_TODAY = datetime.date.today()
_YEAR, _MONTH, _DAY = _TODAY.year, _TODAY.month, _TODAY.day


def _compiler():
    for name in ("cc", "gcc"):
        path = shutil.which(name)
        if path:
            return path
    return None


def _date_str():
    return f"{_YEAR:04d}-{_MONTH:02d}-{_DAY:02d}"


def _log_line(hour, minute, second, msg, pid=1234):
    """A qpsmtpd syslog line for the analysis date."""
    return (f"{_MONTHS[_MONTH]} {_DAY:2d} "
            f"{hour:02d}:{minute:02d}:{second:02d} "
            f"sme11 qpsmtpd-forkserver[{pid}]:{msg}\n")


def _expected(hour, minute, second, msg, pid=1234):
    """The line the wrapper should emit for a matching entry."""
    return (f"[{_YEAR:04d}-{_MONTH:02d}-{_DAY:02d} "
            f"{hour:02d}:{minute:02d}:{second:02d}] "
            f"qpsmtpd-forkserver: {msg}\n")


def _build(base_dir):
    """Compile the harness against base_dir (used for both logs and the binary).

    Returns (binary_path, have_gzip). Returns (None, False) when no compiler is
    available or the harness won't compile. Tries a gzip-capable build first and
    falls back to a plain build if zlib linking fails.
    """
    cc = _compiler()
    if not cc:
        return None, False
    out = os.path.join(base_dir, "journalwrap_test")
    define = '-DTEST_LOG_BASE="%s"' % base_dir

    gz_build = [
        cc, "-O2", "-Wall", "-lsystemd", define,
        "-DMAILSTATS_WITH_GZIP", "-Wl,-l:libz.so.1", "-o", out, _HARNESS_C,
    ]
    if subprocess.run(gz_build, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE).returncode == 0:
        return out, True

    plain_build = [cc, "-O2", "-Wall", "-lsystemd", define, "-o", out, _HARNESS_C]
    if subprocess.run(plain_build, stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE).returncode == 0:
        return out, False

    return None, False


def test_log_mode_matches_by_pid_and_date():
    with tempfile.TemporaryDirectory() as base:
        binpath, _ = _build(base)
        if not binpath:
            import pytest
            pytest.skip("no C compiler / harness build failed")

        qdir = os.path.join(base, "qpsmtpd")
        os.makedirs(qdir)
        other = _TODAY - datetime.timedelta(days=1)
        lines = [
            _log_line(2, 5, 1, "CONN 1.2.3.4"),
            _log_line(2, 5, 20, "AUTH 1.2.3.4"),
            _log_line(3, 0, 0, "DENY 5.6.7.8", pid=9999),  # wrong pid
            f"{_MONTHS[other.month]} {other.day:2d} 01:00:00 "
            f"sme11 qpsmtpd-forkserver[1234]:OTHERDAY\n",            # wrong day
        ]
        with open(os.path.join(qdir, "qpsmtpd.log"), "w", encoding="utf-8") as fh:
            fh.writelines(lines)

        out = subprocess.check_output([binpath, "1234", _date_str()]).decode("utf-8")
        assert out == _expected(2, 5, 1, "CONN 1.2.3.4") + \
                       _expected(2, 5, 20, "AUTH 1.2.3.4")


def test_log_mode_gzip_archive_and_cross_file_order():
    with tempfile.TemporaryDirectory() as base:
        binpath, have_gzip = _build(base)
        if not binpath:
            import pytest
            pytest.skip("no C compiler / harness build failed")
        if not have_gzip:
            import pytest
            pytest.skip("gzip support not available in harness build")

        qdir = os.path.join(base, "qpsmtpd")
        os.makedirs(qdir)
        with open(os.path.join(qdir, "qpsmtpd.log"), "w", encoding="utf-8") as fh:
            fh.write(_log_line(2, 5, 1, "CONN 1.2.3.4"))
            fh.write(_log_line(2, 5, 20, "AUTH 1.2.3.4"))
        # The compressed archive holds an EARLIER timestamp, so it must sort
        # before the plain-file lines in the output.
        with gzip.open(os.path.join(qdir, "qpsmtpd.log.gz"), "wt", encoding="utf-8") as fh:
            fh.write(_log_line(1, 40, 0, "EARLY 0.0.0.0"))

        out = subprocess.check_output([binpath, "1234", _date_str()]).decode("utf-8")
        assert out == _expected(1, 40, 0, "EARLY 0.0.0.0") + \
                       _expected(2, 5, 1, "CONN 1.2.3.4") + \
                       _expected(2, 5, 20, "AUTH 1.2.3.4")


def test_log_mode_no_match_returns_empty():
    with tempfile.TemporaryDirectory() as base:
        binpath, _ = _build(base)
        if not binpath:
            import pytest
            pytest.skip("no C compiler / harness build failed")

        qdir = os.path.join(base, "qpsmtpd")
        os.makedirs(qdir)
        with open(os.path.join(qdir, "qpsmtpd.log"), "w", encoding="utf-8") as fh:
            fh.write(_log_line(2, 5, 1, "CONN 1.2.3.4", pid=1234))

        out = subprocess.check_output([binpath, "7777", _date_str()]).decode("utf-8")
        assert out == ""


def test_log_mode_invalid_input_rejected():
    with tempfile.TemporaryDirectory() as base:
        binpath, _ = _build(base)
        if not binpath:
            import pytest
            pytest.skip("no C compiler / harness build failed")

        # stderr may carry the diagnostic; only the exit code matters here.
        bad_date = subprocess.run([binpath, "1234", "not-a-date"],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE).returncode
        bad_pid = subprocess.run([binpath, "abc", _date_str()],
                                 stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE).returncode
        assert bad_date == 2
        assert bad_pid == 2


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
