"""Tests for the column-visibility state logic in mailstats.py.

Metric columns (plus the Fail2ban/Crowdsec security columns) are hidden until
they have EVER produced data; once seen they stay visible even on days when the
column is zero. The "ever seen" record lives in a small JSON state file (not the
DB), keyed by column index, with a migration path from the pre-security index
numbering.

The helpers under test live in root/usr/bin/mailstats.py, which imports heavy
optional modules (pymysql, matplotlib, systemd.journal, ...). Following the
repo's convention we load only the needed constants/functions via `ast` and run
them in a controlled namespace.

Run directly:  python3 tests/test_column_visibility.py
or via pytest:  pytest tests/test_column_visibility.py
"""

import ast
import json
import logging
import os
import tempfile

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_MAILSTATS_PY = os.path.join(_REPO_ROOT, "root", "usr", "bin", "mailstats.py")

_CONSTANTS = {
    "Hour", "WebMail", "Local", "MailMan", "Relay", "DMARC", "Virus",
    "RBLDNS", "Geoip", "NonConf", "RejLoad", "Karma", "DelSpam",
    "QuedSpam", "Ham", "TOTALS", "PERCENT", "ColTotals", "ColPercent",
    "Fail2Ban", "CrowdSec", "ALWAYS_VISIBLE", "EMAIL_METRIC_COLS",
    "SECURITY_COLS", "METRIC_COLS", "STATE_FILE_ENV", "DEFAULT_STATE_FILE",
    "STATE_VERSION",
}

_FUNCTIONS = {
    "_column_state_path", "load_column_state", "save_column_state",
    "refresh_column_state", "active_columns_mask", "filter_graph_data",
}

_COLUMN_HEADERS = [
    "Fail2ban", "Crowdsec", "Count", "WebMail", "Local", "MailMan", "Relay",
    "DMARC", "Virus", "RBL/DNS", "Geoip.", "Non.Conf.", "Rej.Load", "Karma",
    "Del.Spam", "Qued.Spam?", "  Ham", "TOTALS", "PERCENT",
]


def _load_namespace():
    with open(_MAILSTATS_PY, encoding="utf-8") as fh:
        tree = ast.parse(fh.read())

    def _exec_node(node):
        mod = ast.Module()
        mod.body = [node]
        ast.fix_missing_locations(mod)
        exec(compile(mod, "<mailstats>", "exec"), ns)

    ns = {"os": os, "json": json, "logging": logging}
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name) and t.id in _CONSTANTS for t in node.targets
        ):
            _exec_node(node)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in _FUNCTIONS:
            _exec_node(node)
    ns["columnHeaders"] = _COLUMN_HEADERS
    return ns


_NS = _load_namespace()


def _grid(metrics):
    """A 26x19 columnCounts_2d grid with per-column daily totals from `metrics`
    (a dict of column_index -> total)."""
    grid = [[0] * 19 for _ in range(26)]
    for col, total in metrics.items():
        grid[_NS["ColTotals"]][col] = total
    return grid


def test_fresh_install_hides_all_metric_columns():
    mask = _NS["active_columns_mask"]({})
    assert mask[_NS["Hour"]] is True   # Hour label always shown
    assert mask[_NS["TOTALS"]] is True
    assert mask[_NS["PERCENT"]] is True
    for col in _NS["METRIC_COLS"]:
        assert mask[col] is False


def test_refresh_marks_seen_columns_and_persists():
    with tempfile.TemporaryDirectory() as d:
        state_path = os.path.join(d, "column_state.json")
        os.environ[_NS["STATE_FILE_ENV"]] = state_path
        try:
            # CrowdSec (1), WebMail (3), Karma (13) have data today.
            state = _NS["refresh_column_state"](_grid({1: 5, 3: 5, 13: 3}))
            assert state[1] is True and state[3] is True and state[13] is True
            assert 0 not in state and 4 not in state
            assert os.path.exists(state_path)
            assert _NS["load_column_state"]() == state
            # zero-day run keeps them visible
            mask = _NS["active_columns_mask"](
                _NS["refresh_column_state"](_grid({}))
            )
            assert mask[1] is True and mask[3] is True and mask[13] is True
            assert mask[0] is False
        finally:
            os.environ.pop(_NS["STATE_FILE_ENV"], None)


def test_legacy_state_migrates():
    # Legacy (pre-security) state: keys 1..14 were the email metric columns.
    # Two security columns were prepended, so old k -> k+2.
    with tempfile.TemporaryDirectory() as d:
        state_path = os.path.join(d, "column_state.json")
        os.environ[_NS["STATE_FILE_ENV"]] = state_path
        try:
            with open(state_path, "w") as fh:
                json.dump({"5": True, "14": True}, fh)   # legacy no version
            state = _NS["load_column_state"]()
            # 5 -> 7, 14 -> 16
            assert state.get(7) is True and state.get(16) is True
            assert 5 not in state and 14 not in state
        finally:
            os.environ.pop(_NS["STATE_FILE_ENV"], None)


def test_suppressed_column_never_revealed_by_graph_filter():
    with tempfile.TemporaryDirectory() as d:
        os.environ[_NS["STATE_FILE_ENV"]] = os.path.join(d, "column_state.json")
        try:
            state = _NS["refresh_column_state"](_grid({3: 1, 1: 2}))
            mask = _NS["active_columns_mask"](state)
            headers = _NS["columnHeaders"]
            data = [
                dict([("Time", str(i))] + [(headers[c], i) for c in range(19)])
                for i in range(24)
            ]
            all_filtered = _NS["filter_graph_data"](
                data, mask, _NS["EMAIL_METRIC_COLS"] + _NS["SECURITY_COLS"]
            )
            keys = set(all_filtered[0].keys())
            assert headers[3] in keys and headers[1] in keys
            assert "Count" not in keys and "TOTALS" not in keys
            # pie-style filter excludes security columns
            pie_filtered = _NS["filter_graph_data"](
                data, mask, _NS["EMAIL_METRIC_COLS"]
            )
            pie_keys = set(pie_filtered[0].keys())
            assert headers[3] in pie_keys and headers[1] not in pie_keys
        finally:
            os.environ.pop(_NS["STATE_FILE_ENV"], None)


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
