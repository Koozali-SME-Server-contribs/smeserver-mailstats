# <img src="https://www.koozali.org/images/koozali/Logo/Png/Koozali_logo_2016.png" width="25%" vertical="auto" style="vertical-align:bottom"> smeserver-mailstats

Koozali SME Server contrib package for daily mail statistics. It packages a Python analysis engine, a web UI, a Server Manager panel, and a setuid C wrapper that reads the systemd journal.

## Overview

`smeserver-mailstats` is a package designed for the SME Server environment to provide comprehensive email traffic statistics and monitoring. It helps administrators track and analyze email usage, ensuring effective email management and enhanced security.

## Resources

### Wiki

https://wiki.koozali.org/Mailstats

### Bugzilla

Show list of outstanding bugs:

- [All](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=UNCONFIRMED&bug_status=CONFIRMED&bug_status=NEEDINFO&bug_status=IN_PROGRESS&bug_status=RESOLVED&bug_status=VERIFIED&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [Confirmed](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=CONFIRMED&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [Unconfirmed](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=UNCONFIRMED&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [Need Info](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=NEEDINFO&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [In Progress](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=IN_PROGRESS&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [Verified](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=VERIFIED&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)
- [Resolved](https://bugs.koozali.org/buglist.cgi?action=wrap&bug_status=RESOLVED&classification=Contribs&component=smeserver-mailstats&list_id=105781&order=changeddate+DESC%2Ccomponent%2Cpriority%2Cbug_severity&product=SME+Contribs&query_format=advanced)

## Features

1. **Email Traffic Analysis** — tracks all inbound and outbound email traffic, providing detailed statistics on email usage patterns.
2. **User Activity Logging** — logs email activities for each user, enabling detailed monitoring and accountability.
3. **Reporting** — generates clear, concise reports that offer visual insights into email traffic data.
4. **Historical Data Maintenance** — maintains historical email statistics, allowing for trend analysis over different periods.
5. **Customizable Alerts** — enables administrators to set up alerts for specific conditions, such as volume thresholds or unusual email activity.
6. **Security Monitoring** — helps identify unusual email patterns or spikes, which may indicate spam attacks or unauthorized access.
7. **Performance Optimization** — provides data that helps in optimizing server performance by identifying resource bottlenecks.
8. **User-Friendly Interface** — offers an easy-to-use interface for configuring and accessing email statistics and reports.

### Benefits

- **Enhanced Security**: quickly identify and respond to potential email-based threats.
- **Resource Management**: efficiently manage server resources based on email traffic analysis.
- **User Accountability**: maintain detailed logs for compliance and auditing.
- **Proactive Administration**: set up alerts to stay ahead of potential issues.

For more detailed information, refer to the official [SME Server wiki](https://wiki.contribs.org/Main_Page) and the respective package documentation.

## Administration

### Journal retention tuning

`mailstats.py` reads qpsmtpd data from the systemd journal. Because the journal is a size-limited ring, it progressively evicts its oldest entries as it fills. On busy mail servers this can drop the early-morning portion of the previous day before the daily run happens, which is why the code falls back to the qpsmtpd `.log` files when the journal is missing a day's earliest data. This recovery applies to the summary table and (via the `journalwrap` helper) to the per-transaction drill-down pages too — see [Drill-down pages](#drill-down-pages).

The daily run detects this automatically and recovers the missing entries from the log files. The diagnostic warning that confirms it is only emitted when `DEBUG` is enabled in `mailstats.py` (the `DEBUG = False` flag near the top):

```
WARNING - Journal missing the day's earliest data for YYYY-MM-DD ...
```

To see this warning, set `DEBUG = True` in `mailstats.py` (or run your own journal-vs-log comparison with the [Diagnostic tool](#diagnostic-tool)). The warning appears when the journal is evicting data before a full day is retained. This is governed by the journal's size cap (`SystemMaxUse`), not by `MaxRetentionSec`/`MaxFileSec` (which are time-based upper bounds). To keep at least the last day:

1. Measure current usage and how far back it goes:
   ```sh
   journalctl --disk-usage
   ```
2. Estimate the daily rate: `usage × (24 / hours-covered)`.
3. Set the cap via a drop-in override (leave `journald.conf` untouched):
   ```sh
   # Create the custom template directory
   mkdir -p /etc/e-smith/templates-custom/etc/systemd/journald.conf

   # Copy the base fragment in
   cp /etc/e-smith/templates/etc/systemd/journald.conf/30System \
      /etc/e-smith/templates-custom/etc/systemd/journald.conf/

   # Edit the fragment file — anchor to start-of-line and keep the optional `#`
   sed -i 's|^#SystemMaxUse=|SystemMaxUse=8G|' \
       /etc/e-smith/templates-custom/etc/systemd/journald.conf/30System

   # Expand templates to regenerate the live config
   expand-template /etc/systemd/journald.conf
   ```

   At a typical ~2.5–3 GB/day, `8G` retains roughly three days. Adjust to your measured rate (e.g. `SystemMaxUse` ≈ daily rate × desired days). Optionally pair with `SystemKeepFree=2G` to always leave free space for the rest of the system.

### Drill-down pages

The Summary → detail pages (`ShowDetailedLogs.php`) show all log lines for a single transaction, identified by its PID. They normally read straight from the systemd journal via the setuid `journalwrap` helper. When the journal has rotated away that transaction, the page automatically falls back to reading the qpsmtpd log files for that PID on the record's date (`journalwrap --logs PID YYYY-MM-DD`), so recovered transactions remain fully viewable.

The `journalwrap` binary only ever reads a hardcoded allowlist of qpsmtpd log paths (`/var/log/{qpsmtpd,sqpsmtpd,uqpsmtpd}/*.log{,.1,.gz,.1.gz}`) — it never accepts a file path from the caller — and it performs strict PID/date validation before reading anything. Log files are compressed with gzip via the runtime `libz.so.1`; the wrapper is built with a minimal self-declared zlib interface, so it builds even where `zlib-devel` is not installed. See [SME: 13452](https://bugs.koozali.org/show_bug.cgi?id=13452).

### Column visibility

The main traffic table always shows the structural columns (Count, TOTALS, PERCENT) but hides metric columns (WebMail, Local, MailMan, Relay, DMARC, Virus, RBL/DNS, Geoip, Non.Conf., Rej.Load, Karma, Del.Spam, Qued.Spam, Ham) until they have ever recorded any traffic. A column is shown once it has produced data, and stays shown even on days when that particular column is zero.

The "ever seen" record is kept in a small JSON state file (not the database), so installs that don't want DB accumulation get stable column display: `/var/lib/mailstats/column_state.json`. It can be redirected for testing with the `MAILSTATS_COLUMN_STATE_FILE` environment variable. The generated graphs apply the same visibility, so hidden columns are omitted from the line/bar/scatter/pie views as well. See [SME: 13880](https://bugs.koozali.org/show_bug.cgi?id=13880).

### Security stats (Fail2ban / Crowdsec)

Two extra columns on the **left** of the traffic table, `Fail2ban` and `Crowdsec`, count security events rather than email traffic. They are visually distinguished (shaded, with a left border, and a tooltip noting they are security events), and they **never** contribute to the email `Count`, `TOTALS`, or `PERCENT` figures. Like the email metric columns, they are hidden until they have ever recorded data, and stay visible thereafter.

Data is read from the dedicated log files (not the journal):

- **Fail2ban** — `/var/log/fail2ban/daemon.log` (fallback `/var/log/fail2ban.log`, plus `.1/.gz` archives). Only `Ban` events are counted; the attack type is the jail name (`sshd`, `postfix`, …).
- **Crowdsec** — `/var/log/crowdsec.log` (fallback `/var/log/crowdsec/crowdsec.log`, plus archives). Only the *decision/ban* lines (the ones ending `: <duration> ban on Ip …`) are counted; plain "alert" lines are ignored. The attack type is the scenario (`crowdsecurity/…`).

Two league tables are added below the main traffic table: **Fail2ban attacks (by jail)** and **Crowdsec attacks (by scenario)**.

Graphs: the Fail2ban and Crowdsec columns are shown on the line, bar and scatter graphs, but are **excluded from the pie chart** (a share-of-total chart, where mixing non-email counts would distort percentages).

This feature can be disabled with the `mailstats` config key `EnableSecurityStats` (default `yes`); when disabled the columns and league tables are hidden.

The security parsers are covered by `tests/test_security_events.py`.

## Development

### Unit tests

A small test suite lives in `tests/`. It has no third-party runtime dependencies and can be run with either plain Python or pytest:

```sh
python3 tests/test_mailstats_functions.py    # pure-logic functions
python3 tests/test_mailstats_journal.py      # journal-rotation helpers
python3 tests/test_column_visibility.py       # column-visibility state
python3 tests/test_security_events.py         # Fail2ban / Crowdsec parsers
python3 tests/test_journalwrap_logs.py        # journalwrap --logs fallback
# or all at once:
pytest tests/
```

Most suites do **not** import `mailstats.py` directly. The module pulls in heavy, optional imports (`chameleon`, `pymysql`, `systemd.journal`, `matplotlib`, …) and writes to `/var/log` at import time, so the tests load only the specific constants/functions under test via `ast` and execute them in a controlled namespace. This keeps them dependency-light and runnable in a plain Python environment. Each Python test file also works as a standalone script (its `_run_all()` runner prints `PASS`/`FAIL` per test and exits non-zero on any failure).

- **test_mailstats_functions.py** — the main pure-logic routines from `mailstats.py`: version extraction, ANSI stripping, timestamp splitting, syslog/config entity parsing, private-IP detection, summary-record filtering, log sorting, table transforms (`transform_to_dict`, `select_rows_just_below`), string/duration helpers, blacklist/email helpers, PHP config parsing, and file readers.
- **test_mailstats_journal.py** — the journal-rotation helpers (`journal_coverage_is_complete`, `hourly_coverage_counts`, `missing_file_entries`, `read_in_relevant_log_file`, `get_logs_from_files`), covering full-day/quiet-gap detection, local-hour bucketing, and missing-entry recovery from plain and gzip log archives.
- **test_column_visibility.py** — the column-visibility state machine (`load_column_state`, `save_column_state`, `refresh_column_state`, `active_columns_mask`, `filter_graph_data`): fresh-install hiding, seen-column persistence, zero-day stability, legacy state migration, and graph filtering (including pie-chart exclusion of security columns).
- **test_security_events.py** — the Fail2ban/Crowdsec parsers (`read_fail2ban_log`, `read_crowdsec_log`): ban-only counting, per-jail / per-scenario attack types, day filtering, and a real production `crowdsec.log` sample set.
- **test_journalwrap_logs.py** — exercises the setuid `journalwrap` helper's `--logs` fallback by compiling the committed C test harness (`tests/journalwrap_log_harness.c`) against `journalwrap.c` with a temporary log directory baked in, writing sample qpsmtpd syslog files (plain and gzip), and checking that `--logs <pid> <date>` returns the right transaction lines in chronological order. It validates PID/date matching, cross-archive ordering, empty results, and rejection of invalid input. This suite requires a C toolchain (`cc`/`gcc`) and `libsystemd`; if none is available the tests are skipped automatically.

### Diagnostic tool

`journal_vs_log_diff.py` compares the journal against the qpsmtpd log files for a given day, reusing the actual parsing routines from `mailstats.py`. It reports journal lines missing from the log files and prints a multiplicity histogram so you can distinguish genuine data loss from duplicate same-second/same-message events being collapsed by the file parser.

```sh
python3 journal_vs_log_diff.py               # yesterday (default)
python3 journal_vs_log_diff.py 2026-12-02    # a specific day
python3 journal_vs_log_diff.py --fuzzy 2026-12-02   # also count near-misses
python3 journal_vs_log_diff.py --all         # print every unmatched line
```

It auto-detects `mailstats.py` (`/usr/bin/mailstats.py` on the server, or the repo's `root/usr/bin/` locally); use `--mailstats PATH` to point at a specific copy. It is a read-only diagnostic and is not part of the RPM build.
