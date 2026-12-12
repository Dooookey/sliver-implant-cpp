/* tests/unit/test_pty.c - the PTY carrier on its own, without a tunnel.
 *
 * src/modes/shell.c wires a PTY to tunnel frames; this file covers the layer
 * underneath it, which is where a silently broken terminal would hide:
 *   1. spawn: the child runs and the handle is usable in both directions;
 *   2. echo: what the operator types comes back through the terminal;
 *   3. geometry: the rows/cols asked for at spawn, and after sliver_pty_resize,
 *      are the numbers the child's own probe reports;
 *   4. EOF: after the child exits the read returns 0, which is what makes the
 *      reader thread close the tunnel (a -2 here would poll forever).
 *
 * The child probe differs per platform: POSIX asks stty, Windows asks
 * "mode con" (ConPTY reports the pseudo console's buffer). Both run without a
 * console of our own, which is the whole point of ConPTY / a master fd.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/pty.h"

static int failures = 0;

static void ok(const char *what) { printf("ok   %s\n", what); }

static void fail(const char *what, const char *detail) {
  printf("FAIL %s: %s\n", what, detail != NULL ? detail : "");
  failures++;
}

/* First bytes of a transcript as hex, so a terminal that answers with only escape
 * sequences can be told from one that answers with nothing at all. */
static void dump_head(const char *what, const char *text) {
  char hex[200];
  size_t n = strlen(text);
  size_t i;
  size_t used = 0;

  if (n > 48) {
    n = 48;
  }
  hex[0] = '\0';
  for (i = 0; i < n; ++i) {
    int w = snprintf(hex + used, sizeof(hex) - used, "%02x ", (unsigned char)text[i]);
    if (w <= 0 || (size_t)w >= sizeof(hex) - used) {
      break;
    }
    used += (size_t)w;
  }
  printf("     %s: %u byte(s) [%s]\n", what, (unsigned)strlen(text), hex);
}

/* Appends everything the terminal has right now; returns 1 when `needle` is in
 * the transcript, 0 on budget expiry, -1 on EOF/error. Non-blocking reads are why
 * this polls instead of reading once. */
static int read_until(sliver_pty_t *p, char *acc, size_t cap, const char *needle,
                      uint32_t budget_ms) {
  uint32_t waited = 0;

  for (;;) {
    char buf[4096];
    long n = sliver_pty_read(p, buf, sizeof(buf));
    if (n > 0) {
      size_t have = strlen(acc);
      if (have + (size_t)n + 1 < cap) {
        memcpy(acc + have, buf, (size_t)n);
        acc[have + (size_t)n] = '\0';
      }
      if (strstr(acc, needle) != NULL) {
        return 1;
      }
      continue; /* drain whatever else is queued before sleeping */
    }
    if (n == -1) {
      return -1;
    }
    if (n == 0) {
      return -1;
    }
    /* -2: nothing available yet. */
    if (waited >= budget_ms) {
      return 0;
    }
    sliver_sleep_ms(20);
    waited += 20;
  }
}

/* Waits for EOF (0). Returns 0 on EOF, -1 when data kept arriving or the budget
 * expired. */
static int wait_eof(sliver_pty_t *p, uint32_t budget_ms) {
  uint32_t waited = 0;

  for (;;) {
    char buf[256];
    long n = sliver_pty_read(p, buf, sizeof(buf));
    if (n == 0) {
      return 0;
    }
    if (n == -1) {
      return -1;
    }
    if (waited >= budget_ms) {
      return -1;
    }
    sliver_sleep_ms(20);
    waited += 20;
  }
}

#if defined(_WIN32)
/* Finds "<label>  <digits>" in the transcript. The console pads with spaces, and
 * ConPTY interleaves escape sequences around lines, not inside them, so the label
 * and its value stay adjacent. POSIX reads the geometry straight from stty, so
 * only the Windows branch needs this. */
static int parse_label_uint(const char *text, const char *label, unsigned long *out) {
  const char *p = text;
  size_t n = strlen(label);

  while ((p = strstr(p, label)) != NULL) {
    const char *q = p + n;
    while (*q == ' ' || *q == '\t') {
      q++;
    }
    if (*q >= '0' && *q <= '9') {
      *out = strtoul(q, NULL, 10);
      return 0;
    }
    p = q;
  }
  return -1;
}
#endif

#if defined(_WIN32)
static const char *k_shell = "cmd.exe";
static const char *const pty_args[] = {"/K"};
static const size_t pty_argc = 1;
#define PTY_GEOMETRY_CMD "mode con\r\n"
#define PTY_LABEL_ROWS "Lines:"
#define PTY_LABEL_COLS "Columns:"
#define PTY_EXIT_CMD "exit\r\n"
#else
static const char *k_shell = "/bin/sh";
static const char *const *pty_args = NULL;
static const size_t pty_argc = 0;
#define PTY_GEOMETRY_CMD "stty size\n" /* "rows cols" */
#define PTY_EXIT_CMD "exit\n"
#endif

static void test_spawn_echo_and_size(void) {
  sliver_pty_t pty;
  char acc[16384];
  const unsigned want_rows = 30;
  const unsigned want_cols = 100;
  const unsigned resize_rows = 50;
  const unsigned resize_cols = 132;

  acc[0] = '\0';
  if (sliver_pty_spawn(k_shell, pty_args, pty_argc, (uint16_t)want_rows, (uint16_t)want_cols,
                       &pty) != 0) {
    fail("spawn", k_shell);
    return;
  }
  ok("spawn");
  if (pty.pid == 0) {
    fail("spawn reports the child pid", "pid=0");
  } else {
    printf("ok   spawn pid=%lu\n", (unsigned long)pty.pid);
  }

  if (sliver_pty_write(&pty, "echo pty-unit-ok\r\n", 18) <= 0) {
    fail("write to the terminal", "sliver_pty_write returned <= 0");
    sliver_pty_close(&pty);
    return;
  }
  if (read_until(&pty, acc, sizeof(acc), "pty-unit-ok", 8000) == 1) {
    ok("echo comes back through the terminal");
  } else {
    char detail[256];
    (void)snprintf(detail, sizeof(detail), "transcript=%u bytes", (unsigned)strlen(acc));
    fail("echo comes back through the terminal", detail);
    dump_head("transcript", acc);
  }

#if defined(_WIN32)
  /* ConPTY only reports the size it was created/resized with; ask the child. */
  if (sliver_pty_write(&pty, PTY_GEOMETRY_CMD, strlen(PTY_GEOMETRY_CMD)) > 0 &&
      read_until(&pty, acc, sizeof(acc), PTY_LABEL_COLS, 8000) == 1) {
    unsigned long rows = 0;
    unsigned long cols = 0;
    if (parse_label_uint(acc, PTY_LABEL_ROWS, &rows) == 0) {
      parse_label_uint(acc, PTY_LABEL_COLS, &cols);
      if (rows == want_rows && cols == want_cols) {
        printf("ok   spawn geometry %lux%lu\n", cols, rows);
      } else {
        char detail[128];
        (void)snprintf(detail, sizeof(detail), "child reports %lux%lu, asked %ux%u", cols, rows,
                       want_cols, want_rows);
        fail("spawn geometry", detail);
      }
    } else {
      fail("spawn geometry", "mode con printed no Lines:");
    }
  } else {
    fail("spawn geometry", "mode con produced no output");
  }
#else
  if (sliver_pty_write(&pty, PTY_GEOMETRY_CMD, strlen(PTY_GEOMETRY_CMD)) > 0 &&
      read_until(&pty, acc, sizeof(acc), "30 100", 8000) == 1) {
    ok("spawn geometry 100x30 (stty size)");
  } else {
    fail("spawn geometry", "stty size did not report 30 100");
  }
#endif

  if (sliver_pty_resize(&pty, (uint16_t)resize_rows, (uint16_t)resize_cols) != 0) {
    fail("resize", "sliver_pty_resize returned non-zero");
  } else {
#if defined(_WIN32)
    acc[0] = '\0';
    if (sliver_pty_write(&pty, PTY_GEOMETRY_CMD, strlen(PTY_GEOMETRY_CMD)) > 0 &&
        read_until(&pty, acc, sizeof(acc), PTY_LABEL_COLS, 8000) == 1) {
      unsigned long rows = 0;
      unsigned long cols = 0;
      parse_label_uint(acc, PTY_LABEL_ROWS, &rows);
      parse_label_uint(acc, PTY_LABEL_COLS, &cols);
      if (rows == resize_rows && cols == resize_cols) {
        printf("ok   resize geometry %lux%lu\n", cols, rows);
      } else {
        char detail[128];
        (void)snprintf(detail, sizeof(detail), "child reports %lux%lu, asked %ux%u", cols, rows,
                       resize_cols, resize_rows);
        fail("resize geometry", detail);
      }
    } else {
      fail("resize geometry", "mode con produced no output after resize");
    }
#else
    acc[0] = '\0';
    if (sliver_pty_write(&pty, PTY_GEOMETRY_CMD, strlen(PTY_GEOMETRY_CMD)) > 0 &&
        read_until(&pty, acc, sizeof(acc), "50 132", 8000) == 1) {
      ok("resize geometry 132x50 (stty size)");
    } else {
      fail("resize geometry", "stty size did not report 50 132");
    }
#endif
  }

  if (sliver_pty_write(&pty, PTY_EXIT_CMD, strlen(PTY_EXIT_CMD)) > 0 &&
      wait_eof(&pty, 8000) == 0) {
    ok("read reports EOF after the child exits");
  } else {
    fail("read reports EOF after the child exits", "no EOF within the budget");
  }

  sliver_pty_close(&pty);
  if (pty.open != 0) {
    fail("close marks the handle closed", "open is still set");
  } else {
    ok("close");
  }
}

int main(void) {
  /* SLIVER_LOG_LEVEL=debug turns on the carrier's own diagnostics ("CreatePseudoConsole
   * failed (N)", "pty: child ... on /dev/pts/N"), which is what a red run needs. */
  sliver_log_init_from_env();
  printf("--- pty (%s) ---\n", k_shell);
  if (!sliver_pty_available()) {
    /* Not a pass and not a failure: on this host the platform layer has already
     * proven that a PTY child's stdio does not reach the master, and the shell
     * command answers EnablePTY=0 for exactly that reason. */
    printf("skip: sliver_pty_available() reports no usable PTY on this host\n");
    return 0;
  }
  printf("ok   sliver_pty_available() reports a usable PTY\n");
  test_spawn_echo_and_size();
  if (failures != 0) {
    printf("%d pty check(s) failed\n", failures);
    return 1;
  }
  printf("all pty checks passed\n");
  return 0;
}
