"""Tests for the column-visibility state logic in mailstats.py.

Metric columns are hidden until they have EVER produced data; once seen they
stay visible even on days when the column is zero. The "ever seen" record lives
in a small JSON state file (not the DB).

The helpers under test live in root/usr/bin/mailstats.py, which has heavy and
optional runtime imports (pymysql, matplotlib, systemd.journal, ...). Following
the repo's existing convention we load only the specific top-level constants
and functions via `ast` and execute them in a controlled namespace instead of
importing the whole module.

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

# Constants we must extract into the test namespace before executing the
# functions (they reference these at call time).
_CONSTANTS = {
    "Hour", "WebMail", "Local", "MailMan", "Relay", "DMARC", "Virus",
    "RBLDNS", "Geoip", "NonConf", "RejLoad", "Karma", "DelSpam",
    "QuedSpam", "Ham", "TOTALS", "PERCENT", "ColTotals", "ColPercent",
    "ALWAYS_VISIBLE", "METRIC_COLS", "STATE_FILE_ENV", "DEFAULT_STATE_FILE",
}

_FUNCTIONS = {
    "_column_state_path", "load_column_state", "save_column_state",
    "refresh_column_state", "active_columns_mask", "filter_graph_data",
}

_COLUMN_HEADERS = [
    "Count", "WebMail", "Local", "MailMan", "Relay", "DMARC", "Virus",
    "RBL/DNS", "Geoip.", "Non.Conf.", "Rej.Load", "Karma", "Del.Spam",
    "Qued.Spam?", "  Ham", "TOTALS", "PERCENT",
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
    """A 26x17 columnCounts_2d grid with per-column daily totals from `metrics`
    (a dict of column_index -> total)."""
    grid = [[0] * 17 for _ in range(26)]
    for col, total in metrics.items():
        grid[_NS["ColTotals"]][col] = total
    return grid


def test_fresh_install_hides_all_metric_columns():
    mask = _NS["active_columns_mask"]({})
    # Structural columns always visible.
    assert mask[0] is True
    assert mask[15] is True
    assert mask[16] is True
    # Metric columns hidden until ever-seen.
    for col in _NS["METRIC_COLS"]:
        assert mask[col] is False


def test_refresh_marks_seen_columns_and_persists():
    with tempfile.TemporaryDirectory() as d:
        state_path = os.path.join(d, "column_state.json")
        os.environ[_NS["STATE_FILE_ENV"]] = state_path
        try:
            # Local (2) and Karma (11) have data today.
            state = _NS["refresh_column_state"](_grid({2: 5, 11: 3}))
            assert state[2] is True and state[11] is True
            assert 1 not in state and 14 not in state
            # File written.
            assert os.path.exists(state_path)
            # Reload from disk gives the same state.
            assert _NS["load_column_state"]() == state
            # A later zero-day run keeps them visible.
            mask = _NS["active_columns_mask"](
                _NS["refresh_column_state"](_grid({}))
            )
            assert mask[2] is True and mask[11] is True
            assert mask[1] is False
        finally:
            os.environ.pop(_NS["STATE_FILE_ENV"], None)


def test_suppressed_column_never_revealed_by_graph_filter():
    with tempfile.TemporaryDirectory() as d:
        os.environ[_NS["STATE_FILE_ENV"]] = os.path.join(d, "column_state.json")
        try:
            state = _NS["refresh_column_state"](_grid({2: 1}))
            mask = _NS["active_columns_mask"](state)
            headers = _NS["columnHeaders"]
            data = [
                dict([("Time", str(i))] + [(headers[c], i) for c in range(1, 15)])
                for i in range(24)
            ]
            filtered = _NS["filter_graph_data"](data, mask)
            keys = set(filtered[0].keys())
            assert "Time" in keys
            assert headers[2] in keys   # Local included
            assert headers[1] not in keys  # WebMail still hidden
            assert headers[14] not in keys  # Ham still hidden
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
