"""Tests for mailstats' main pure-logic functions.

Loads functions from root/usr/bin/mailstats.py via `ast` (the module has heavy
optional imports and writes to /var/log at import time). This suite focuses on
the parsing, transformation, and classification routines that don't need a DB,
systemd journal, or matplotlib.

Run directly:  python3 tests/test_mailstats_functions.py
or via pytest:  pytest tests/test_mailstats_functions.py
"""

import ast
import codecs
import ipaddress
import os
import re
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta, timezone

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAILSTATS_PY = os.path.join(_REPO_ROOT, "root", "usr", "bin", "mailstats.py")

_FUNCTIONS = [
    "extract_version",
    "strip_ansi_codes",
    "truncate_microseconds",
    "split_timestamp_and_data",
    "parse_entity_line",
    "parse_config",
    "get_value",
    "is_private_ip",
    "parse_data",
    "create_empty_return",
    "safe_strip",
    "filter_summary_records",
    "sort_log_entries",
    "transform_to_dict",
    "select_rows_just_below",
    "insert_string_after",
    "format_duration",
    "extract_blacklist_domain",
    "get_first_email_with_domain",
    "parse_php_config",
    "get_first_word",
    "get_character_in_reject_list",
    "read_text_from_file",
]

# Module-level names the extracted functions rely on. Constants used as default
# argument values must exist before the function defs are exec'd.
_NS = {
    "defaultdict": defaultdict,
    "datetime": datetime,
    "timedelta": timedelta,
    "timezone": timezone,
    "re": re,
    "os": os,
    "codecs": codecs,
    "ipaddress": ipaddress,
    "logging": __import__("logging"),
    # select_rows_just_below defaults
    "MIN_COUNT": 3,
    "MAX_TOTAL_ROWS": 10,
    "OTHER_TARGET_FRAC": 0.01,
    "OTHER_LABEL": "Other",
    "SHOW_ALL": True,
    # globals read at call time
    "RBLList": "zen.spamhaus.org",
    "SBLList": "dnsbl.sorbs.net",
    "UBLList": "black.uribl.com",
    "BadCountries": "CN,NZ",
}

with open(_MAILSTATS_PY, "r", encoding="utf-8") as fh:
    _TREE = ast.parse(fh.read())

for _node in ast.walk(_TREE):
    if isinstance(_node, ast.FunctionDef) and _node.name in _FUNCTIONS:
        _mod = ast.Module(body=[_node], type_ignores=[])
        exec(compile(_mod, "<mailstats:%s>" % _node.name, "exec"), _NS)


def _fn(name):
    return _NS[name]


extract_version = _fn("extract_version")
strip_ansi_codes = _fn("strip_ansi_codes")
truncate_microseconds = _fn("truncate_microseconds")
split_timestamp_and_data = _fn("split_timestamp_and_data")
parse_entity_line = _fn("parse_entity_line")
parse_config = _fn("parse_config")
get_value = _fn("get_value")
is_private_ip = _fn("is_private_ip")
parse_data = _fn("parse_data")
create_empty_return = _fn("create_empty_return")
safe_strip = _fn("safe_strip")
filter_summary_records = _fn("filter_summary_records")
sort_log_entries = _fn("sort_log_entries")
transform_to_dict = _fn("transform_to_dict")
select_rows_just_below = _fn("select_rows_just_below")
insert_string_after = _fn("insert_string_after")
format_duration = _fn("format_duration")
extract_blacklist_domain = _fn("extract_blacklist_domain")
get_first_email_with_domain = _fn("get_first_email_with_domain")
parse_php_config = _fn("parse_php_config")
get_first_word = _fn("get_first_word")
get_character_in_reject_list = _fn("get_character_in_reject_list")
read_text_from_file = _fn("read_text_from_file")


# --- extract_version -------------------------------------------------------


def test_extract_version_finds_three_part_version():
    assert extract_version("11.1.10.el8.sme)") == "11.1.10"
    assert extract_version("some text 2.3.4") == "2.3.4"


def test_extract_version_none_when_absent():
    assert extract_version("no version here") is None


# --- strip_ansi_codes -----------------------------------------------------


def test_strip_ansi_codes_removes_escapes():
    assert strip_ansi_codes("\x1b[31mred\x1b[0m") == "red"
    assert strip_ansi_codes("\x1b[1;32mOK\x1b[0m") == "OK"


def test_strip_ansi_codes_noop_without_escapes():
    assert strip_ansi_codes("plain text") == "plain text"


# --- truncate_microseconds ------------------------------------------------


def test_truncate_microseconds_strips_fraction():
    assert truncate_microseconds("2026-11-20 00:01:02.123456") == "2026-11-20 00:01:02"


def test_truncate_microseconds_raises_without_dot():
    try:
        truncate_microseconds("2026-11-20 00:01:02")
    except ValueError:
        return
    raise AssertionError("expected ValueError")


# --- split_timestamp_and_data ---------------------------------------------


def test_split_timestamp_and_data_parses_syslog():
    ts, rest = split_timestamp_and_data(
        "Dec 29 07:42:00 sme11 qpsmtpd-forkserver[942177]:DENY spam")
    assert ts == "Dec 29 07:42:00"
    assert rest == "sme11 qpsmtpd-forkserver[942177]:DENY spam"


def test_split_timestamp_and_data_normalizes_padded_day():
    ts, rest = split_timestamp_and_data("Dec  2 07:42:00 host msg")
    assert ts == "Dec 2 07:42:00"
    assert rest == "host msg"


def test_split_timestamp_and_data_no_match():
    assert split_timestamp_and_data("garbage line") == [None, "garbage line"]


# --- config parsing --------------------------------------------------------


def test_parse_entity_line():
    name, d = parse_entity_line("qpsmtpd=service|TCPPort|25|BadCountries|CN,NZ")
    assert name == "qpsmtpd"
    assert d == {"type": "service", "TCPPort": "25", "BadCountries": "CN,NZ"}


def test_parse_config_skips_comments():
    cfg = parse_config(
        "qpsmtpd=service|TCPPort|25\n"
        "# a comment line\n"
        "mailstats=service|Status|enabled"
    )
    assert cfg["qpsmtpd"]["TCPPort"] == "25"
    assert cfg["mailstats"]["Status"] == "enabled"
    assert len(cfg) == 2


def test_get_value_with_defaults():
    cfg = {"qpsmtpd": {"TCPPort": "25"}}
    assert get_value(cfg, "qpsmtpd", "TCPPort") == "25"
    assert get_value(cfg, "qpsmtpd", "Missing", default="80") == "80"
    assert get_value(cfg, "missing", "key") is None


# --- is_private_ip --------------------------------------------------------


def test_is_private_ip_ranges():
    assert is_private_ip("10.0.0.1") is True
    assert is_private_ip("172.16.0.1") is True
    assert is_private_ip("172.31.255.255") is True
    assert is_private_ip("192.168.1.5") is True


def test_is_private_ip_public_and_invalid():
    assert is_private_ip("8.8.8.8") is False
    assert is_private_ip("172.15.0.1") is False      # just outside 172.16/12
    assert is_private_ip("not-an-ip") is False
    assert is_private_ip("256.1.1.1") is False


# --- parse_data ------------------------------------------------------------


def test_parse_data_maps_fields():
    data = ("sme11 qpsmtpd 123 DENY terse 1.2.3.4`"
            "foo@example.com\tbar@example.com\tpluginX\tnumber5\t"
            "sender9\tvir\terrmsg\tspamst\tresX")
    r = parse_data(data)
    assert r["id"] == "sme11"
    assert r["action"] == "qpsmtpd"
    assert r["logterse"] == "123"
    assert r["ip"] == "DENY"
    assert r["sendurl1"] == "1.2.3.4"
    assert r["from-email"] == "foo@example.com"
    assert r["to-email"] == "bar@example.com"
    assert r["error-plugin"] == "pluginX"
    assert r["error-number"] == "number5"
    assert r["sender"] == "sender9"
    assert r["error-msg"] == "vir"
    assert r["spam-status"] == "vir"
    assert r["error-result"] == "errmsg"


def test_create_empty_return_all_empty():
    r = create_empty_return()
    assert set(r.keys()) == {
        "sme", "qpsmtpd", "id", "action", "logterse", "ip", "sendurl",
        "sendurl1", "from-email", "error-reason", "to-email", "error-plugin",
        "action1", "error-number", "sender", "virus", "error-msg",
        "spam-status", "error-result",
    }
    assert all(v == "" for v in r.values())


def test_safe_strip():
    assert safe_strip(["a", " b"], 1) == "b"
    assert safe_strip(["a", None], 1) == ""
    assert safe_strip([], 0) == ""
    assert safe_strip(["a"], 5) == ""


# --- summary record helpers ------------------------------------------------


def test_filter_summary_records_keeps_ticked():
    entries = [
        {"MESSAGE": "a`b"},
        {"MESSAGE": "no-backtick"},
        {"MESSAGE": "x`y"},
    ]
    kept, skipped = filter_summary_records(entries)
    assert len(kept) == 2
    assert skipped == 1


def test_sort_log_entries_returns_sorted_dict():
    entries = [
        {"__REALTIME_TIMESTAMP": datetime(2026, 1, 5, 12), "MESSAGE": "later"},
        {"__REALTIME_TIMESTAMP": datetime(2026, 1, 5, 0), "MESSAGE": "early"},
    ]
    out = sort_log_entries(entries)
    assert list(out.keys()) == [datetime(2026, 1, 5, 0), datetime(2026, 1, 5, 12)]
    assert out[datetime(2026, 1, 5, 0)] == "early"


# --- transform_to_dict ----------------------------------------------------


def _data_26x17():
    return [[i for _ in range(17)] for i in range(26)]


def test_transform_to_dict_happy_path():
    keys = ["k%d" % i for i in range(17)]
    result = transform_to_dict(_data_26x17(), keys, "2026-11-20")
    assert len(result) == 24                     # rows 25/26 dropped
    assert result[0]["Time"] == "0"
    assert result[23]["Time"] == "23"
    assert len(result[0]) == 18                 # "Time" + all 17 columns by default


def test_transform_to_dict_include_cols_subsets():
    keys = ["k%d" % i for i in range(17)]
    result = transform_to_dict(_data_26x17(), keys, "2026-11-20",
                               include_cols=[1, 3])
    assert set(result[0].keys()) == {"Time", "k1", "k3"}
    assert result[0]["k1"] == 0 and result[0]["k3"] == 0


def test_transform_to_dict_validates_dimensions():
    try:
        transform_to_dict(_data_26x17()[:25], ["k"] * 17, "d")
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for <26 rows")


# --- select_rows_just_below -----------------------------------------------


def test_select_rows_show_all_filters_by_min_count():
    rows, total, note = select_rows_just_below([("a", 10), ("b", 4), ("c", 2)], show_all=True)
    assert note is None
    assert total == 16
    assert rows == [("a", 10, "62.5%"), ("b", 4, "25.0%")]


def test_select_rows_show_all_empty_data():
    assert select_rows_just_below([], show_all=True) == ([], 0, "No data.")


def test_select_rows_not_show_all_aggregates_other():
    items = [("a", 50), ("b", 30), ("c", 15), ("d", 5)]
    rows, total, note = select_rows_just_below(items, show_all=False, max_total_rows=3)
    assert total == 100
    assert note is None
    # cap of 3 rows (incl. Other) -> top 2 plus Other(2)
    assert rows == [
        ("a", 50, "50.0%"),
        ("b", 30, "30.0%"),
        ("Other(2)", 20, "20.0%"),
    ]


def test_select_rows_not_show_all_when_other_tiny():
    items = [("a", 60), ("b", 30), ("c", 10)]
    rows, total, note = select_rows_just_below(items, show_all=False)
    assert total == 100
    assert rows[-1] == ("Other(0)", 0, "0.0%")
    assert rows[0] == ("a", 60, "60.0%")


# --- string helpers --------------------------------------------------------


def test_insert_string_after():
    assert insert_string_after("Hello world", " X", "Hello") == "Hello X world"
    assert insert_string_after("abc", "X", "z") == "abc"   # not found -> unchanged


def test_format_duration():
    assert format_duration(3661) == "1:01:01"
    assert format_duration(59) == "0:00:59"
    assert format_duration(0) == "0:00:00"


def test_get_first_word():
    assert get_first_word("Mail Stats Panel") == "Mail"
    assert get_first_word("single") == "single"
    assert get_first_word("  lead ing") == "lead"


# --- blacklist / email helpers --------------------------------------------


def test_extract_blacklist_domain_exact_host():
    assert extract_blacklist_domain("reject zen.spamhaus.org") == "zen.spamhaus.org"


def test_extract_blacklist_domain_base_fallback():
    # black.uribl.com's base domain matches lookup.uribl.com
    assert extract_blacklist_domain("reject lookup.uribl.com") == "black.uribl.com"


def test_extract_blacklist_domain_no_match():
    assert extract_blacklist_domain("clean.example.com") == ""


def test_get_first_email_with_domain():
    assert get_first_email_with_domain("a@b.com", "anything") == "a@b.com"  # single
    assert get_first_email_with_domain("x@foo.com, y@bar.com", "bar.com") == "y@bar.com"
    assert get_first_email_with_domain("x@foo.com, y@bar.com", "foo.com") == "x@foo.com"
    assert get_first_email_with_domain("x@foo.com, y@z.com", "bar.com") is None


def test_get_character_in_reject_list():
    assert get_character_in_reject_list("CN") == "*"
    assert get_character_in_reject_list("US") == ""


# --- file / php config helpers --------------------------------------------


def test_parse_php_config():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "db.php")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("<?php\n$config = array(\n"
                     "    'host' => 'localhost',\n"
                     "    'user' => 'mailstats',\n"
                     ");\n")
        cfg = parse_php_config(path)
        assert cfg == {"host": "localhost", "user": "mailstats"}


def test_parse_php_config_missing_file_returns_empty():
    assert parse_php_config("/no/such/file.php") == {}


def test_read_text_from_file():
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "note.txt")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("hello\nworld\n")
        assert read_text_from_file(path) == "hello\nworld\n"


def test_read_text_from_file_missing_returns_none():
    assert read_text_from_file("/no/such/file.txt") is None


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
