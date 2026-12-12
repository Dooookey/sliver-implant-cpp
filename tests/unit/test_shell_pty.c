/* tests/unit/test_shell_pty.c - the shell command's PTY wiring, without a network.
 *
 * What the operator consoles cannot show on their own:
 *   - a Windows-target console never asks for a PTY (`client/command/shell/shell.go`
 *     forces no-pty unless the *target* is linux/darwin), so the Windows run only
 *     ever proves the piped carrier;
 *   - a Linux console that is not attached to a real terminal aborts the PTY path
 *     with "Failed to save terminal state" before it forwards a single keystroke.
 *
 * This test drives exactly the handlers the session loop calls, in the order a
 * console would: ShellReq{EnablePTY} -> TunnelData in -> TunnelData out ->
 * ShellResizeReq -> MsgTunnelClose, and checks the child's own answers. It is the
 * POSIX proof that EnablePTY=1 really lands on a terminal.
 *
 * Windows is skipped: `sliver_pty_available()` already reports that a ConPTY child's
 * stdio does not reach the master on this host (docs/refactor/97 #118), and cmd.exe
 * has no `stty` to ask about geometry.
 */
#if defined(_WIN32)

#include <stdio.h>

int main(void) {
  printf("--- shell --pty wiring ---\n");
  printf("skip: the PTY carrier is not usable on this host (see 97 #118); cmd.exe has "
         "no stty\n");
  return 0;
}

#else

/* kill()/pid_t live behind a POSIX feature macro under -std=c11. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proto.h"
#include "sliver/pty.h"
#include "sliver/rpc.h"

static int failures = 0;
static int checks = 0;

static void ok(const char *what, const char *detail) {
  printf("ok   %s%s%s\n", what, detail != NULL ? ": " : "", detail != NULL ? detail : "");
  checks++;
}

static void fail(const char *what, const char *detail) {
  printf("FAIL %s: %s\n", what, detail != NULL ? detail : "");
  failures++;
}

/* --- captured outbound frames ------------------------------------------- */

#define CAP_TEXT 65536

static sliver_mutex_t *g_cap_lock = NULL;
static char g_text[CAP_TEXT];
static size_t g_text_len = 0;
static int g_close_frames = 0;
static int g_data_frames = 0;

static int capture_send(uint32_t type, const void *data, size_t len) {
  if (type == SLIVER_MSG_TUNNEL_DATA) {
    sliver_tunnel_data_t td;
    if (sliver_tunnel_data_decode(data, len, &td) == 0 && td.data_len != 0) {
      if (g_cap_lock != NULL) {
        sliver_mutex_lock(g_cap_lock);
      }
      if (g_text_len + td.data_len < sizeof(g_text)) {
        memcpy(g_text + g_text_len, td.data, td.data_len);
        g_text_len += td.data_len;
        g_text[g_text_len] = '\0';
      }
      g_data_frames++;
      if (g_cap_lock != NULL) {
        sliver_mutex_unlock(g_cap_lock);
      }
    }
    return 0;
  }
  if (type == SLIVER_MSG_TUNNEL_CLOSE) {
    if (g_cap_lock != NULL) {
      sliver_mutex_lock(g_cap_lock);
    }
    g_close_frames++;
    if (g_cap_lock != NULL) {
      sliver_mutex_unlock(g_cap_lock);
    }
    return 0;
  }
  return 0;
}

/* Waits until `needle` shows up in the captured console text. */
static int wait_for_text(const char *needle, uint32_t budget_ms) {
  uint32_t waited = 0;

  for (;;) {
    int found;
    if (g_cap_lock != NULL) {
      sliver_mutex_lock(g_cap_lock);
    }
    found = strstr(g_text, needle) != NULL;
    if (g_cap_lock != NULL) {
      sliver_mutex_unlock(g_cap_lock);
    }
    if (found) {
      return 1;
    }
    if (waited >= budget_ms) {
      return 0;
    }
    sliver_sleep_ms(20);
    waited += 20;
  }
}

static int close_frames(void) {
  int n;
  if (g_cap_lock != NULL) {
    sliver_mutex_lock(g_cap_lock);
  }
  n = g_close_frames;
  if (g_cap_lock != NULL) {
    sliver_mutex_unlock(g_cap_lock);
  }
  return n;
}

static void text_snapshot(char *out, size_t cap) {
  if (g_cap_lock != NULL) {
    sliver_mutex_lock(g_cap_lock);
  }
  (void)snprintf(out, cap, "%s", g_text);
  if (g_cap_lock != NULL) {
    sliver_mutex_unlock(g_cap_lock);
  }
}

/* --- request frames ------------------------------------------------------ */

/* ShellReq{Path=1,EnablePTY=2,Rows=4,Cols=5,TunnelID=8}. */
static int shell_req(const char *path, int pty, uint32_t rows, uint32_t cols, uint64_t tunnel,
                     sliver_buf_t *out) {
  sliver_buf_init(out);
  if (sliver_buf_put_string(out, 1, path) != 0) {
    return -1;
  }
  if (pty && sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 4, rows) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 5, cols) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel);
}

/* ShellResizeReq{Rows=1,Cols=2,TunnelID=8}. */
static int resize_req(uint32_t rows, uint32_t cols, uint64_t tunnel, sliver_buf_t *out) {
  sliver_buf_init(out);
  if (sliver_buf_put_uint32(out, 1, rows) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 2, cols) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel);
}

/* Pushes one operator keystroke blob down the tunnel, as the session loop does. */
static void send_stdin(uint64_t tunnel, uint64_t seq, const char *line) {
  sliver_buf_t td;
  sliver_envelope_t env;
  sliver_buf_t out;

  sliver_buf_init(&td);
  if (sliver_tunnel_data_encode(&td, line, strlen(line), 0, seq, tunnel, 0) != 0) {
    fail("encode TunnelData", NULL);
    return;
  }
  env.id = 100 + (int64_t)seq;
  env.type = SLIVER_MSG_TUNNEL_DATA;
  env.data = td.data;
  env.data_len = td.len;
  env.unknown_message_type = 0;
  sliver_buf_init(&out);
  (void)sliver_rpc_handle_tunnel_data(&env, &out);
  sliver_buf_free(&out);
  sliver_buf_free(&td);
}

/* Reads a varint field out of the Shell response without a dedicated decoder. */
static int response_varint(const sliver_buf_t *msg, uint32_t field, uint64_t *value) {
  sliver_reader_t r;
  uint32_t f, wire;
  int rc;

  sliver_reader_init(&r, msg->data, msg->len);
  while ((rc = sliver_reader_next(&r, &f, &wire)) == 0) {
    if (wire == 0 && f == field) {
      return sliver_reader_varint(&r, value) == 0 ? 1 : 0;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return 0;
    }
  }
  return 0;
}

/* A reaped child is gone; a zombie counts as gone too (the reader thread is what
 * ends it, and the PTY close only waits without blocking). */
static int child_gone(uint32_t pid) {
  char path[64];
  char buf[512];
  FILE *f;
  size_t n;
  char *p;

  if (pid == 0) {
    return 1;
  }
  if (kill((pid_t)pid, 0) != 0) {
    return errno == ESRCH;
  }
  (void)snprintf(path, sizeof(path), "/proc/%u/stat", (unsigned)pid);
  f = fopen(path, "r");
  if (f == NULL) {
    return 0;
  }
  n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  buf[n] = '\0';
  p = strrchr(buf, ')'); /* the state follows "(comm) " */
  if (p != NULL && p[1] == ' ') {
    return p[2] == 'Z';
  }
  return 0;
}

int main(void) {
  const uint64_t tunnel = 0x5151AABB;
  sliver_buf_t req;
  sliver_buf_t resp;
  sliver_envelope_t env;
  uint64_t pty_flag = 0;
  uint64_t tunnel_echo = 0;
  uint64_t pid = 0;
  char transcript[2048];

  sliver_log_init_from_env();
  printf("--- shell --pty wiring (/bin/sh) ---\n");

  if (!sliver_pty_available()) {
    printf("skip: sliver_pty_available() reports no usable PTY on this host\n");
    return 0;
  }

  g_cap_lock = sliver_mutex_create();
  sliver_rpc_set_capabilities(SLIVER_CAP_TUNNEL);
  sliver_shell_set_sender(capture_send);

  /* 1) ShellReq{EnablePTY:1, Rows:24, Cols:80, TunnelID} */
  if (shell_req("/bin/sh", 1, 24, 80, tunnel, &req) != 0) {
    fail("build ShellReq", NULL);
    return 1;
  }
  env.id = 1;
  env.type = SLIVER_MSG_SHELL_REQ;
  env.data = req.data;
  env.data_len = req.len;
  env.unknown_message_type = 0;
  sliver_buf_init(&resp);
  if (sliver_rpc_handle_shell(&env, &resp) != 0) {
    fail("sliver_rpc_handle_shell", "handler returned non-zero");
    sliver_buf_free(&req);
    return 1;
  }
  sliver_buf_free(&req);
  if (!response_varint(&resp, 2, &pty_flag) || pty_flag != 1) {
    fail("Shell.EnablePTY", "the response does not claim the PTY carrier");
  } else {
    ok("Shell.EnablePTY=1 (the PTY carrier answered)", NULL);
  }
  if (!response_varint(&resp, 8, &tunnel_echo) || tunnel_echo != tunnel) {
    fail("Shell.TunnelID", "the client-allocated tunnel id is not echoed");
  } else {
    ok("Shell.TunnelID echoed", NULL);
  }
  if (!response_varint(&resp, 3, &pid) || pid == 0) {
    fail("Shell.Pid", "no child pid in the response");
  } else {
    char detail[64];
    (void)snprintf(detail, sizeof(detail), "pid=%lu", (unsigned long)pid);
    ok("Shell.Pid", detail);
  }
  sliver_buf_free(&resp);

  /* 2) keystrokes reach the terminal and the echo comes back through the tunnel. */
  send_stdin(tunnel, 0, "echo wire-echo-ok\n");
  if (wait_for_text("wire-echo-ok", 8000)) {
    ok("echo comes back over TunnelData", NULL);
  } else {
    text_snapshot(transcript, sizeof(transcript));
    fail("echo comes back over TunnelData", transcript);
  }

  /* 3) ShellResizeReq -> sliver_pty_resize, checked with the child's own view. */
  if (resize_req(30, 100, tunnel, &req) == 0) {
    env.id = 2;
    env.type = SLIVER_MSG_SHELL_RESIZE_REQ;
    env.data = req.data;
    env.data_len = req.len;
    sliver_buf_init(&resp);
    if (sliver_rpc_handle_shell_resize(&env, &resp) != 0) {
      fail("sliver_rpc_handle_shell_resize", "handler returned non-zero");
    }
    sliver_buf_free(&resp);
    sliver_buf_free(&req);
  } else {
    fail("build ShellResizeReq", NULL);
  }
  send_stdin(tunnel, 1, "stty size\n");
  if (wait_for_text("30 100", 8000)) {
    ok("resize reached the terminal", "stty size = 30 100");
  } else {
    text_snapshot(transcript, sizeof(transcript));
    fail("resize reached the terminal", transcript);
  }

  /* 4) MsgTunnelClose -> the reader ends the tunnel on its own and takes the child
   *    with it. The implant does not echo the close back at the peer, so the proof is
   *    the child's disappearance, not a frame. */
  if (close_frames() != 0) {
    fail("tunnel close", "a close frame arrived before the peer asked");
  }
  {
    sliver_buf_t td;
    sliver_buf_init(&td);
    if (sliver_tunnel_data_encode(&td, NULL, 0, 0, 0, tunnel, 0) == 0) {
      env.id = 3;
      env.type = SLIVER_MSG_TUNNEL_CLOSE;
      env.data = td.data;
      env.data_len = td.len;
      sliver_buf_init(&resp);
      (void)sliver_rpc_handle_tunnel_close(&env, &resp);
      sliver_buf_free(&resp);
      sliver_buf_free(&td);
    }
  }
  {
    uint32_t waited = 0;
    while (!child_gone((uint32_t)pid) && waited < 8000) {
      sliver_sleep_ms(20);
      waited += 20;
    }
  }
  if (child_gone((uint32_t)pid)) {
    ok("peer close ends the child", "the terminal and its shell are gone");
  } else {
    char detail[96];
    (void)snprintf(detail, sizeof(detail), "pid %lu still alive after the close",
                   (unsigned long)pid);
    fail("peer close ends the child", detail);
  }
  if (close_frames() == 0) {
    ok("no close frame is echoed back at the peer", NULL);
  } else {
    fail("no close frame is echoed back at the peer", "the implant sent MsgTunnelClose");
  }

  sliver_shell_shutdown();
  if (failures != 0) {
    printf("%d of %d shell pty check(s) failed\n", failures, failures + checks);
    return 1;
  }
  printf("all %d shell pty checks passed\n", checks);
  return 0;
}

#endif /* !_WIN32 */
