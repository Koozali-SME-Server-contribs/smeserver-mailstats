/*
 * Test harness for journalwrap's qpsmtpd log-file fallback (--logs mode).
 *
 * Built by tests/test_journalwrap_logs.py with something like:
 *
 *   cc -O2 -Wall -lsystemd \
 *      -DTEST_LOG_BASE='"/tmp/..."' \
 *      -DMAILSTATS_WITH_GZIP -Wl,-l:libz.so.1 \
 *      -o journalwrap_test journalwrap_log_harness.c
 *
 * MAILSTATS_LOG_DIR_OVERRIDE points the hardcoded /var/log path at a
 * temporary directory so the tests can run unprivileged. The program takes
 * <pid> <YYYY-MM-DD> and prints exactly what log_get_by_pid_impl() returns,
 * i.e. the same output as `journalwrap --logs`.
 */
#ifdef TEST_LOG_BASE
#define MAILSTATS_LOG_DIR_OVERRIDE TEST_LOG_BASE
#endif
#include "../journalwrap.c"

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <pid> <YYYY-MM-DD>\n", argv[0]);
        return 2;
    }
    // Validate the PID like the wrapper does (reject non-numeric / out-of-range).
    char *end = NULL;
    errno = 0;
    long v = strtol(argv[1], &end, 10);
    if (errno != 0 || end == argv[1] || *end != '\0'
        || v <= 0 || v > 0x7fffffffL) {
        fprintf(stderr, "Invalid pid\n");
        return 2;
    }
    int pid = (int)v;
    int y = 0, m = 0, d = 0;
    if (sscanf(argv[2], "%d-%d-%d", &y, &m, &d) != 3
        || y < 2000 || m < 1 || m > 12 || d < 1 || d > 31) {
        fprintf(stderr, "bad date\n");
        return 2;
    }
    char *out = log_get_by_pid_impl(pid, y, m, d);
    if (!out) {
        printf("<<NULL>>\n");
        return 1;
    }
    fputs(out, stdout);
    free(out);
    return 0;
}
