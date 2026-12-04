#include <systemd/sd-journal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>

// zlib is used only for .gz rotated archives. Rather than require zlib.h
// (which may be absent from build hosts), we declare the small subset of the
// zlib API we need and link against the runtime library. Enable with
// -DMAILSTATS_WITH_GZIP and link with -l:libz.so.1.
#if defined(MAILSTATS_WITH_GZIP)
typedef void *gzFile;
extern gzFile gzopen(const char *path, const char *mode);
extern char *gzgets(gzFile file, char *buf, int len);
extern int gzclose(gzFile file);
#ifndef Z_NULL
#define Z_NULL ((void *)0)
#endif
#endif

#ifndef MAX_OUTPUT_BYTES
#define MAX_OUTPUT_BYTES (2 * 1000 * 1000) // 2 MB
#endif

static int append_bytes(char **buf, size_t *len, size_t *cap, const char *src, size_t n) {
    if (*len + n + 1 > *cap) {
        size_t newcap = (*cap == 0) ? 8192 : *cap;
        while (*len + n + 1 > newcap) {
            newcap *= 2;
            if (newcap > (size_t)(MAX_OUTPUT_BYTES + 65536)) {
                newcap = (size_t)(MAX_OUTPUT_BYTES + 65536);
                break;
            }
        }
        char *nbuf = realloc(*buf, newcap);
        if (!nbuf) return -1;
        *buf = nbuf; *cap = newcap;
    }
    memcpy(*buf + *len, src, n);
    *len += n;
    (*buf)[*len] = '\0';
    return 0;
}

static int append_cstr(char **buf, size_t *len, size_t *cap, const char *s) {
    return append_bytes(buf, len, cap, s, strlen(s));
}

static size_t min_size(size_t a, size_t b) { return a < b ? a : b; }

static void sanitize_text(char *s, size_t n) {
    for (size_t i = 0; i < n; i++) if (s[i] == '\0') s[i] = ' ';
}

static void format_ts(char *out, size_t outsz, uint64_t usec) {
    time_t sec = (time_t)(usec / 1000000ULL);
    struct tm tm;
    localtime_r(&sec, &tm);
    strftime(out, outsz, "%Y-%m-%d %H:%M:%S", &tm);
}

static const char* field_value(const void *data, size_t len, const char *key, size_t *vlen) {
    size_t klen = strlen(key);
    if (len < klen + 1) return NULL;
    const char *p = (const char *)data;
    if (memcmp(p, key, klen) != 0 || p[klen] != '=') return NULL;
    *vlen = len - (klen + 1);
    return p + klen + 1;
}

static int append_entry_line(sd_journal *j, char **buf, size_t *len, size_t *cap) {
    uint64_t usec = 0;
    (void)sd_journal_get_realtime_usec(j, &usec);
    char ts[32];
    format_ts(ts, sizeof(ts), usec);

    const void *data = NULL;
    size_t dlen = 0;
    const char *message = NULL;
    size_t mlen = 0;

    int r = sd_journal_get_data(j, "MESSAGE", &data, &dlen);
    if (r >= 0) message = field_value(data, dlen, "MESSAGE", &mlen);

    const char *ident = NULL;
    size_t ilen = 0;
    r = sd_journal_get_data(j, "SYSLOG_IDENTIFIER", &data, &dlen);
    if (r >= 0) {
        ident = field_value(data, dlen, "SYSLOG_IDENTIFIER", &ilen);
    } else if (sd_journal_get_data(j, "_COMM", &data, &dlen) >= 0) {
        ident = field_value(data, dlen, "_COMM", &ilen);
    }

    if (append_cstr(buf, len, cap, "[") < 0) return -1;
    if (append_cstr(buf, len, cap, ts) < 0) return -1;
    if (append_cstr(buf, len, cap, "] ") < 0) return -1;
    if (ident && ilen > 0) {
        if (append_bytes(buf, len, cap, ident, ilen) < 0) return -1;
        if (append_cstr(buf, len, cap, ": ") < 0) return -1;
    }

    if (message && mlen > 0) {
        char *tmp = malloc(mlen);
        if (!tmp) return -1;
        memcpy(tmp, message, mlen);
        sanitize_text(tmp, mlen);
        size_t to_copy = min_size(mlen, (size_t)(MAX_OUTPUT_BYTES > *len ? MAX_OUTPUT_BYTES - *len : 0));
        int ok = append_bytes(buf, len, cap, tmp, to_copy);
        free(tmp);
        if (ok < 0) return -1;
    } else {
        const char *keys[] = {"PRIORITY","SYSLOG_IDENTIFIER","_COMM","_EXE","_CMDLINE","MESSAGE"};
        for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); i++) {
            if (sd_journal_get_data(j, keys[i], &data, &dlen) < 0) continue;
            if (append_cstr(buf, len, cap, (i == 0 ? "" : " ")) < 0) return -1;
            if (append_bytes(buf, len, cap, (const char*)data, min_size(dlen, (size_t)(MAX_OUTPUT_BYTES - *len))) < 0) return -1;
        }
    }

    if (*len < MAX_OUTPUT_BYTES) {
        if (append_cstr(buf, len, cap, "\n") < 0) return -1;
    }
    return 0;
}

static char* journal_get_by_pid_impl(int pid) {
    if (pid <= 0) { char *z = malloc(1); if (z) z[0] = '\0'; return z; }

    sd_journal *j = NULL;
    if (sd_journal_open(&j, SD_JOURNAL_LOCAL_ONLY) < 0) {
        char *z = malloc(1); if (z) z[0] = '\0'; return z;
    }

    char match[64];
    snprintf(match, sizeof(match), "_PID=%d", pid);
    if (sd_journal_add_match(j, match, 0) < 0) {
        sd_journal_close(j);
        char *z = malloc(1); if (z) z[0] = '\0'; return z;
    }

    sd_journal_seek_head(j);

    char *buf = NULL; size_t len = 0, cap = 0;
    int r;
    while ((r = sd_journal_next(j)) > 0) {
        if (len >= MAX_OUTPUT_BYTES) break;
        if (append_entry_line(j, &buf, &len, &cap) < 0) {
            free(buf); sd_journal_close(j); return NULL;
        }
    }

    if (len >= MAX_OUTPUT_BYTES) {
        const char *trunc = "[output truncated]\n";
        (void)append_bytes(&buf, &len, &cap, trunc, strlen(trunc));
    }

    if (!buf) { buf = malloc(1); if (!buf) { sd_journal_close(j); return NULL; } buf[0] = '\0'; }
    sd_journal_close(j);
    return buf;
}

/* ------------------------------------------------------------------ */
/* qpsmtpd log-file reading (fallback when the journal is rotated).    */
/* ------------------------------------------------------------------ */

// Base directory for qpsmtpd logs. Production builds use /var/log; the
// MAILSTATS_LOG_DIR_OVERRIDE macro lets tests point this at a temporary tree
// (compile-time only; never read from the environment at runtime).
#ifdef MAILSTATS_LOG_DIR_OVERRIDE
#define LOG_BASE MAILSTATS_LOG_DIR_OVERRIDE
#else
#define LOG_BASE "/var/log"
#endif

static const char *LOG_DIRS[][2] = {
    { LOG_BASE "/qpsmtpd",  "qpsmtpd.log"  },
    { LOG_BASE "/sqpsmtpd", "sqpsmtpd.log" },
    { LOG_BASE "/uqpsmtpd", "uqpsmtpd.log" },
};
static const char *LOG_SUFFIXES[] = { "", ".1", ".gz", ".1.gz" };

static const char *MONTHS[] = {"Jan","Feb","Mar","Apr","May","Jun",
                               "Jul","Aug","Sep","Oct","Nov","Dec"};

// Parse a syslog qpsmtpd line of the form:
//   "Mon DD HH:MM:SS <hostname> <process>[<pid>]: <message>"
// The day may be space-padded (e.g. "Dec  2"). Fills the timestamp fields,
// the process PID, and the process name and message pointers on success.
static int parse_log_line(const char *line,
                          int *month, int *day,
                          int *hour, int *minute, int *second,
                          int *pid,
                          char *name, size_t namesz,
                          const char **msg) {
    const char *p = line;
    while (*p == ' ') p++;

    char mbuf[4]; int ni = 0;
    while (*p && ni < 3 && !isspace((unsigned char)*p)) { mbuf[ni++] = *p; p++; }
    mbuf[ni] = '\0';
    if (ni != 3) return 0;
    int mo = -1;
    for (int i = 0; i < 12; i++) if (strncmp(MONTHS[i], mbuf, 3) == 0) { mo = i + 1; break; }
    if (mo < 0) return 0;
    while (*p == ' ') p++;
    if (!isdigit((unsigned char)*p)) return 0;
    int dd = 0;
    while (isdigit((unsigned char)*p)) { dd = dd * 10 + (*p - '0'); p++; }
    if (dd < 1 || dd > 31) return 0;
    while (*p == ' ') p++;
    int hh = 0, mm = 0, ss = 0;
    if (sscanf(p, "%d:%d:%d", &hh, &mm, &ss) != 3) return 0;
    if (hh > 23 || mm > 59 || ss > 59) return 0;
    while (*p && *p != ' ') p++;
    while (*p == ' ') p++;
    while (*p && *p != ' ' && *p != '\t') p++;           // hostname
    while (*p == ' ' || *p == '\t') p++;
    const char *namestart = p;
    while (*p && *p != '[' && *p != ' ' && *p != ':') p++;
    const char *nameend = p;
    int linepid = -1;
    if (*p == '[') {
        p++;
        linepid = 0;
        while (isdigit((unsigned char)*p)) { linepid = linepid * 10 + (*p - '0'); p++; }
        if (*p == ']') p++; else linepid = -1;
    }
    if (*p != ':') return 0;
    p++;
    if (*p == ' ') p++;

    size_t nl = (size_t)(nameend - namestart);
    if (nl >= namesz) nl = namesz - 1;
    memcpy(name, namestart, nl); name[nl] = '\0';

    *month = mo; *day = dd;
    *hour = hh; *minute = mm; *second = ss;
    *pid = linepid;
    *msg = p;
    return 1;
}

// Pick the year whose date (month/day) is closest to now, handling the New
// Year rollover the same way the Python _infer_year() does.
static int infer_year(int month, int day) {
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    int cy = tmv.tm_year + 1900;
    int best = cy;
    long best_diff = 1L << 60;
    for (int s = -1; s <= 1; s++) {
        int y = cy + s;
        struct tm t; memset(&t, 0, sizeof(t));
        t.tm_year = y - 1900; t.tm_mon = month - 1; t.tm_mday = day;
        time_t tt = mktime(&t);
        if (tt == (time_t)-1) continue;
        long diff = (long)(tt - now);
        if (diff < 0) diff = -diff;
        if (diff < best_diff) { best_diff = diff; best = y; }
    }
    return best;
}

static int parse_date(const char *s, int *year, int *month, int *day) {
    int y, m, d;
    if (sscanf(s, "%d-%d-%d", &y, &m, &d) != 3) return -1;
    if (y < 2000 || y > 2100 || m < 1 || m > 12 || d < 1 || d > 31) return -1;
    *year = y; *month = m; *day = d;
    return 0;
}

// Format one matched log line as "[YYYY-MM-DD HH:MM:SS] name: msg\n" into a
// fresh malloc'd string (NULL on OOM), and store its local epoch seconds for
// sorting in *ts_out.
static char *make_log_line(int year, int mo, int dd, int hh, int mm, int ss,
                           const char *nm, const char *msg, long *ts_out) {
    char *one = NULL; size_t l = 0, c = 0;
    char ts[64];
    snprintf(ts, sizeof(ts), "%04d-%02d-%02d %02d:%02d:%02d",
             year, mo, dd, hh, mm, ss);
    if (append_cstr(&one, &l, &c, "[") < 0) goto fail;
    if (append_cstr(&one, &l, &c, ts) < 0) goto fail;
    if (append_cstr(&one, &l, &c, "] ") < 0) goto fail;
    if (append_cstr(&one, &l, &c, nm) < 0) goto fail;
    if (append_cstr(&one, &l, &c, ": ") < 0) goto fail;
    if (append_bytes(&one, &l, &c, msg, strlen(msg)) < 0) goto fail;
    if (append_cstr(&one, &l, &c, "\n") < 0) goto fail;
    struct tm tmv; memset(&tmv, 0, sizeof(tmv));
    tmv.tm_year = year - 1900; tmv.tm_mon = mo - 1; tmv.tm_mday = dd;
    tmv.tm_hour = hh; tmv.tm_min = mm; tmv.tm_sec = ss;
    *ts_out = (long)mktime(&tmv);
    return one;
fail:
    if (one) free(one);
    return NULL;
}

static char* log_get_by_pid_impl(int target_pid, int year, int month, int day) {
    // Collect (epoch_seconds, formatted_line) pairs, then sort by time so the
    // output is chronological even when matches come from several files.
    long *tsv = NULL;
    char **lines = NULL;
    size_t n = 0, ecap = 0;

    char path[512];
    char line[16384];

    for (size_t di = 0; di < sizeof(LOG_DIRS)/sizeof(LOG_DIRS[0]); di++) {
        for (size_t si = 0; si < sizeof(LOG_SUFFIXES)/sizeof(LOG_SUFFIXES[0]); si++) {
            snprintf(path, sizeof(path), "%s/%s%s",
                     LOG_DIRS[di][0], LOG_DIRS[di][1], LOG_SUFFIXES[si]);

            int is_gz = strstr(LOG_SUFFIXES[si], "gz") != NULL;
#if defined(MAILSTATS_WITH_GZIP)
            gzFile gzf = Z_NULL;
            FILE *fp = NULL;
            if (is_gz) {
                gzf = gzopen(path, "rb");
                if (gzf == Z_NULL) continue;
            } else {
                fp = fopen(path, "r");
                if (!fp) continue;
            }
#else
            if (is_gz) continue;   // built without zlib: skip compressed archives
            FILE *fp = fopen(path, "r");
            if (!fp) continue;
#endif

            for (;;) {
                int got;
#if defined(MAILSTATS_WITH_GZIP)
                got = is_gz ? (gzgets(gzf, line, (int)sizeof(line)) != NULL)
                            : (fgets(line, (int)sizeof(line), fp) != NULL);
#else
                got = fgets(line, (int)sizeof(line), fp) != NULL;
#endif
                if (!got) break;
                size_t ll = strlen(line);
                while (ll > 0 && (line[ll-1] == '\n' || line[ll-1] == '\r')) line[--ll] = '\0';
                if (ll == 0) continue;

                int mo, dd, hh, mm, ss, linepid;
                char nm[128];
                const char *msg;
                if (!parse_log_line(line, &mo, &dd, &hh, &mm, &ss,
                                    &linepid, nm, sizeof(nm), &msg)) continue;
                if (mo != month || dd != day) continue;
                int ly = infer_year(mo, dd);
                if (ly != year) continue;
                if (linepid != target_pid) continue;

                long ts;
                char *one = make_log_line(year, mo, dd, hh, mm, ss, nm, msg, &ts);
                if (!one) goto fail;

                if (n >= ecap) {
                    size_t newcap = ecap ? ecap * 2 : 32;
                    long *nt = realloc(tsv, newcap * sizeof(*nt));
                    if (!nt) { free(one); goto fail; }
                    tsv = nt;
                    char **nl = realloc(lines, newcap * sizeof(*nl));
                    if (!nl) { free(one); goto fail; }
                    lines = nl;
                    ecap = newcap;
                }
                tsv[n] = ts;
                lines[n] = one;
                n++;
            }

#if defined(MAILSTATS_WITH_GZIP)
            if (is_gz) gzclose(gzf); else fclose(fp);
#else
            fclose(fp);
#endif
        }
    }

    // Stable sort by timestamp via an index array (a transaction is small, so
    // insertion sort is fine; ties keep their original file order).
    {
        // Create an index array to sort; avoids moving the string pointers in
        // a way that loses ties' original file order.
        size_t *idx = malloc(n * sizeof(*idx));
        if (n && !idx) goto fail;
        for (size_t i = 0; i < n; i++) idx[i] = i;
        // Simple insertion sort over indices (n is small: one transaction).
        for (size_t i = 1; i < n; i++) {
            size_t j = i;
            while (j > 0 && tsv[idx[j-1]] > tsv[idx[j]]) {
                size_t t = idx[j-1]; idx[j-1] = idx[j]; idx[j] = t;
                j--;
            }
        }
        // Emit in sorted order.
        char *buf = NULL; size_t len = 0, cap = 0;
        for (size_t i = 0; i < n; i++) {
            if (len >= MAX_OUTPUT_BYTES) break;
            if (append_cstr(&buf, &len, &cap, lines[idx[i]]) < 0) {
                free(idx);
                for (size_t k = 0; k < n; k++) free(lines[k]);
                free(tsv); free(lines); free(buf);
                return NULL;
            }
        }
        free(idx);
        if (len >= MAX_OUTPUT_BYTES) {
            const char *trunc = "[output truncated]\n";
            (void)append_bytes(&buf, &len, &cap, trunc, strlen(trunc));
        }
        if (!buf) { buf = malloc(1); if (!buf) goto fail; buf[0] = '\0'; }
        for (size_t k = 0; k < n; k++) free(lines[k]);
        free(tsv); free(lines);
        return buf;
    }

fail:
    for (size_t k = 0; k < n; k++) free(lines[k]);
    if (tsv) free(tsv);
    if (lines) free(lines);
    return NULL;
}

#ifdef __GNUC__
__attribute__((visibility("default")))
#endif
char* journal_get_by_pid(int pid) { return journal_get_by_pid_impl(pid); }

#ifdef __GNUC__
__attribute__((visibility("default")))
#endif
void journal_free(char* p) { free(p); }

#ifdef BUILD_CLI
static int parse_pid(const char *s, int *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v <= 0 || v > 0x7fffffffL) return -1;
    *out = (int)v; return 0;
}

int main(int argc, char **argv) {
    // journalwrap <pid>                 -> read the systemd journal by _PID
    // journalwrap --logs <pid> <date>   -> read qpsmtpd log files by PID
    if (argc == 2) {
        int pid = 0;
        if (parse_pid(argv[1], &pid) != 0) { fprintf(stderr, "Invalid pid\n"); return 2; }
        char *out = journal_get_by_pid_impl(pid);
        if (!out) { fprintf(stderr, "Out of memory or error\n"); return 1; }
        fputs(out, stdout);
        free(out);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--logs") == 0) {
        int pid = 0;
        int year = 0, month = 0, day = 0;
        if (parse_pid(argv[2], &pid) != 0) { fprintf(stderr, "Invalid pid\n"); return 2; }
        if (parse_date(argv[3], &year, &month, &day) != 0) {
            fprintf(stderr, "Invalid date (expected YYYY-MM-DD)\n");
            return 2;
        }
        char *out = log_get_by_pid_impl(pid, year, month, day);
        if (!out) { fprintf(stderr, "Out of memory or error\n"); return 1; }
        fputs(out, stdout);
        free(out);
        return 0;
    }
    fprintf(stderr, "Usage: %s <pid>\n"
                    "       %s --logs <pid> <YYYY-MM-DD>\n", argv[0], argv[0]);
    return 2;
}
#endif
