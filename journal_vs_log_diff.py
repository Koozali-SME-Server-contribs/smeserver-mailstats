#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
journal_vs_log_diff.py
=======================

Diagnostic tool: compare the systemd journal against the qpsmtpd text-log
files for the same day, and report the journal lines that are NOT getting
through to the .log files.

It reuses the actual parsing routines from mailstats.py, so the comparison
uses exactly the same timestamp/message normalization the real code uses:

  * get_logs_from_Journalctl()   - journal entries (local-naive timestamps)
  * get_logs_from_files()         - qpsmtpd .log / .1 / .gz entries
  * _dedup_key()                 - (second-truncated ts, stripped message)

Usage:
    python3 journal_vs_log_diff.py [DATE] [options]

    DATE            day to analyze, 'yesterday' (default) or YYYY-MM-DD

Options:
    --all           print every unmatched journal line (default: first 50)
    --fuzzy         also count near-misses (same message at a different second)
    --max N         cap the number of unmatched lines printed (default 50)
    --mailstats PATH  path to mailstats.py (auto-detected otherwise)

Exit status: 0 always (it is a diagnostic, not a gate).
"""

import argparse
import importlib.util
import os
import sys


def find_mailstats_py():
    """Locate mailstats.py: explicit path, then local repo, then installed."""
    candidates = [
        os.environ.get("MAILSTATS_PY"),
        "/usr/bin/mailstats.py",
        os.path.join(os.path.dirname(os.path.abspath(__file__)),
                     "root", "usr", "bin", "mailstats.py"),
        os.path.join(os.getcwd(), "root", "usr", "bin", "mailstats.py"),
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    sys.exit("ERROR: could not find mailstats.py (set MAILSTATS_PY or use --mailstats)")


def load_mailstats(path):
    """Load mailstats.py as a module without running its __main__ block."""
    spec = importlib.util.spec_from_file_location("mailstats_diag", path)
    if spec is None or spec.loader is None:
        sys.exit(f"ERROR: cannot load module from {path}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as e:
        sys.exit(f"ERROR: importing {path} failed: {e}")
    return mod


def main():
    ap = argparse.ArgumentParser(description="Diff journal vs qpsmtpd log files.")
    ap.add_argument("date", nargs="?", default="yesterday",
                    help="day to analyze; 'yesterday' or YYYY-MM-DD")
    ap.add_argument("--all", action="store_true",
                    help="print every unmatched journal line")
    ap.add_argument("--fuzzy", action="store_true",
                    help="also count near-misses (same message at a different second)")
    ap.add_argument("--max", type=int, default=50,
                    help="max unmatched lines to print (default 50)")
    ap.add_argument("--mailstats", default=None, help="path to mailstats.py")
    args = ap.parse_args()

    path = args.mailstats or find_mailstats_py()
    mod = load_mailstats(path)

    # Reuse the real parsing/compare routines from mailstats.py.
    get_journal = mod.get_logs_from_Journalctl
    get_files = mod.get_logs_from_files
    dedup_key = mod._dedup_key
    from datetime import datetime, timedelta

    # Resolve the target day into a datetime (both routines accept it).
    if isinstance(args.date, str) and args.date.lower() == "yesterday":
        day = datetime.now() - timedelta(days=1)
    elif isinstance(args.date, str):
        day = datetime.strptime(args.date, "%Y-%m-%d")
    else:
        day = args.date
    day_label = day.strftime("%Y-%m-%d")

    print(f"Analyzing {day_label}  (mailstats.py: {path})\n")

    journal_entries, journal_hourly = get_journal(day)
    file_entries, file_skip, file_ignored = get_files(day)

    # Journal entries that would be affected by rotation = those at the very
    # start of the day. We still compare the WHOLE day, but we can note which
    # hour each unmatched line belongs to so the early-hours gap is obvious.
    file_keys = {}
    for e in file_entries:
        file_keys[dedup_key(e)] = True

    file_msgs = set()
    if args.fuzzy:
        for e in file_entries:
            m = (e.get("MESSAGE") or "").strip().lower()
            if m:
                file_msgs.add(m)

    matched = 0
    unmatched = []
    fuzzy = 0
    for e in journal_entries:
        k = dedup_key(e)
        if k in file_keys:
            matched += 1
            continue
        if args.fuzzy:
            m = (e.get("MESSAGE") or "").strip().lower()
            if m in file_msgs:
                fuzzy += 1
                continue
        unmatched.append(e)

    print("=" * 72)
    print("SUMMARY")
    print("=" * 72)
    print(f"  journal entries (whole day)  : {len(journal_entries)}")
    print(f"  log-file entries (whole day) : {len(file_entries)}")
    print(f"  journal entries matched in files: {matched}")
    if args.fuzzy:
        print(f"  near-miss (same msg, diff sec): {fuzzy}")
    print(f"  journal entries NOT in files    : {len(unmatched)}")
    print(f"  file-parse skipped / ignored    : {file_skip} / {file_ignored}")
    print()

    # ------------------------------------------------------------------
    # Multiplicity histogram: how many raw entries map to each dedup key.
    # The journal can carry multiple identical (second, message) events;
    # the file parser collapses them via _dedup_key. Comparing the two
    # distributions shows whether raw-count differences are just duplicate
    # collapsing rather than missing data.
    # ------------------------------------------------------------------
    from collections import Counter

    def _multiplicity(entries):
        c = Counter()
        for e in entries:
            c[dedup_key(e)] += 1
        return c

    def _buckets(counts):
        b = {"1": 0, "2": 0, "3-5": 0, "6-10": 0, ">10": 0}
        for n in counts.values():
            if n == 1:
                b["1"] += 1
            elif n == 2:
                b["2"] += 1
            elif n <= 5:
                b["3-5"] += 1
            elif n <= 10:
                b["6-10"] += 1
            else:
                b[">10"] += 1
        return b

    j_counts = _multiplicity(journal_entries)
    f_counts = _multiplicity(file_entries)

    # Overlap hours = hours where BOTH sources have entries.
    def _hours(entries):
        h = Counter()
        for e in entries:
            ts = e.get("__REALTIME_TIMESTAMP")
            if isinstance(ts, datetime):
                h[ts.hour] += 1
        return h

    jjh = _hours(journal_entries)
    fhh = _hours(file_entries)
    overlap_hours = {h for h in jjh if fhh.get(h, 0) > 0}
    j_overlap = [e for e in journal_entries
                 if e.get("__REALTIME_TIMESTAMP").hour in overlap_hours]
    f_overlap = [e for e in file_entries
                 if e.get("__REALTIME_TIMESTAMP").hour in overlap_hours]
    jo_counts = _multiplicity(j_overlap)
    fo_counts = _multiplicity(f_overlap)

    def _print_table(title, jc, fc, jtot, ftot):
        print(title)
        print(f"    {'multiplicity':<12}{'journal keys':>14}{'file keys':>14}")
        print(f"    {'':<12}{'--------':>14}{'--------':>14}")
        jb, fb = _buckets(jc), _buckets(fc)
        for label in ("1", "2", "3-5", "6-10", ">10"):
            print(f"    {label:<12}{jb[label]:>14}{fb[label]:>14}")
        print(f"    {'distinct keys':<12}{len(jc):>14}{len(fc):>14}")
        print(f"    {'raw entries':<12}{jtot:>14}{ftot:>14}")
        if jtot and ftot:
            print(f"    {'avg mult':<12}{jtot / len(jc):>14.2f}{ftot / len(fc):>14.2f}")
        print()

    _print_table("Multiplicity histogram - ENTIRE DAY",
                 j_counts, f_counts, len(journal_entries), len(file_entries))
    if overlap_hours:
        _print_table(f"Multiplicity histogram - OVERLAP HOURS only "
                     f"({sorted(overlap_hours)})",
                     jo_counts, fo_counts, len(j_overlap), len(f_overlap))
    else:
        print("(no overlapping hours - sources cover disjoint parts of the day)\n")

    if not unmatched:
        print("No unmatched journal lines. The .log files capture everything "
              "the journal does (for this day).")
        return

    # Group unmatched lines by hour + identifier so the user can see patterns
    # without reading every line.
    from collections import Counter
    by_hour = Counter()
    by_ident = Counter()
    for e in unmatched:
        ts = e.get("__REALTIME_TIMESTAMP")
        hour = ts.hour if isinstance(ts, datetime) else "?"
        by_hour[hour] += 1
        by_ident[e.get("SYSLOG_IDENTIFIER", "?")] += 1

    print("Unmatched journal lines by hour:")
    for h in range(24):
        if by_hour[h]:
            print(f"    {h:02d}:00  {by_hour[h]:6d}")
    print()
    print("Unmatched journal lines by SYSLOG_IDENTIFIER:")
    for name, n in by_ident.most_common(15):
        print(f"    {name:<28} {n:6d}")
    print()

    show = len(unmatched) if args.all else min(len(unmatched), args.max)
    print(f"First {show} unmatched journal lines "
          f"(of {len(unmatched)}):\n")
    for e in unmatched[:show]:
        ts = e.get("__REALTIME_TIMESTAMP")
        ident = e.get("SYSLOG_IDENTIFIER", "?")
        msg = e.get("MESSAGE", "")
        print(f"  [{ts}] ({ident}) {msg}")
    if show < len(unmatched):
        print(f"\n  ... and {len(unmatched) - show} more (use --all to see them).")


if __name__ == "__main__":
    main()
