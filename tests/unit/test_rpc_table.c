/* tests/unit/test_rpc_table.c - invariants of the message -> handler table.
 *
 * The table is maintained by hand, so the failure modes are silent: a duplicate
 * req_type shadows the second handler, a missing row degrades to
 * UnknownMessageType at runtime, and a row accidentally placed inside
 * `#if defined(_WIN32)` makes a whole platform deaf (that is exactly how POSIX lost
 * its PING handler once). These checks make all three loud.
 */
#include <stdio.h>
#include <string.h>

#include "sliver/proto.h"
#include "sliver/rpc.h"

static int failures = 0;

static void check(int condition, const char *what) {
  if (!condition) {
    printf("FAIL %s\n", what);
    failures++;
  }
}

static int row_for(uint32_t req_type, uint32_t *resp_type) {
  size_t i;
  size_t count = sliver_rpc_table_count();

  for (i = 0; i < count; ++i) {
    uint32_t rt = 0;
    uint32_t st = 0;
    int has = 0;
    if (sliver_rpc_table_info(i, &rt, &st, &has) == 0 && rt == req_type) {
      if (resp_type != NULL) {
        *resp_type = st;
      }
      return has;
    }
  }
  return -1; /* absent */
}

static void test_rows_present(void) {
  /* Platform-agnostic rows every build must have: a missing one makes the implant
   * look dead or silently ignore a whole feature. */
  static const struct {
    uint32_t req_type;
    const char *name;
  } must_have[] = {
      {SLIVER_MSG_PING, "PING"},
      {SLIVER_MSG_LS_REQ, "LS_REQ"},
      {SLIVER_MSG_PWD_REQ, "PWD_REQ"},
      {SLIVER_MSG_EXECUTE_REQ, "EXECUTE_REQ"},
      {SLIVER_MSG_SHELL_REQ, "SHELL_REQ"},
      {SLIVER_MSG_TUNNEL_DATA, "TUNNEL_DATA"},
      {SLIVER_MSG_CP_REQ, "CP_REQ"},
      {SLIVER_MSG_MV_REQ, "MV_REQ"},
      {SLIVER_MSG_KILL_SESSION_REQ, "KILL_SESSION_REQ"},
      {SLIVER_MSG_SET_ENV_REQ, "SET_ENV_REQ"},
      {SLIVER_MSG_UNSET_ENV_REQ, "UNSET_ENV_REQ"},
  };
  size_t i;

  for (i = 0; i < sizeof(must_have) / sizeof(must_have[0]); ++i) {
    char what[96];
    int has = row_for(must_have[i].req_type, NULL);
    (void)snprintf(what, sizeof(what), "row present and handled: %s", must_have[i].name);
    check(has == 1, what);
  }
}

static void test_no_duplicates(void) {
  size_t count = sliver_rpc_table_count();
  size_t i;
  size_t j;

  check(count > 0, "table is not empty");
  for (i = 0; i < count; ++i) {
    uint32_t a = 0;
    int has_a = 0;
    if (sliver_rpc_table_info(i, &a, NULL, &has_a) != 0) {
      continue;
    }
    check(has_a == 1, "every row has a handler");
    check(a != 0, "no row uses req_type 0");
    for (j = i + 1; j < count; ++j) {
      uint32_t b = 0;
      if (sliver_rpc_table_info(j, &b, NULL, NULL) == 0 && b == a) {
        char what[96];
        (void)snprintf(what, sizeof(what), "req_type %u is registered once (row %u vs %u)",
                       (unsigned)a, (unsigned)i, (unsigned)j);
        check(0, what);
      }
    }
  }
}

static void test_response_types(void) {
  uint32_t resp = 0;

  /* A request that produces a message must answer with its documented type; a
   * mismatch makes the server unmarshal the reply as something else. */
  if (row_for(SLIVER_MSG_LS_REQ, &resp) == 1) {
    check(resp == SLIVER_MSG_LS, "LS_REQ answers with LS");
  }
  if (row_for(SLIVER_MSG_PWD_REQ, &resp) == 1) {
    check(resp == SLIVER_MSG_PWD, "PWD_REQ answers with PWD");
  }
  if (row_for(SLIVER_MSG_EXECUTE_REQ, &resp) == 1) {
    check(resp == SLIVER_MSG_EXECUTE_REQ, "EXECUTE_REQ answers on the same type");
  }
  if (row_for(SLIVER_MSG_SHELL_REQ, &resp) == 1) {
    check(resp == SLIVER_MSG_SHELL, "SHELL_REQ answers with SHELL");
  }
  if (row_for(SLIVER_MSG_CP_REQ, &resp) == 1) {
    check(resp == SLIVER_MSG_CP, "CP_REQ answers with CP");
  }
  /* Fire-and-forget rows: the handler replies itself, so the table must not claim a
   * response type that would make the dispatcher send a second message. */
  check(row_for(SLIVER_MSG_TUNNEL_DATA, &resp) == 1 && resp == 0,
        "TUNNEL_DATA is fire-and-forget");
  check(row_for(SLIVER_MSG_KILL_SESSION_REQ, &resp) == 1 && resp == 0,
        "KILL_SESSION_REQ is fire-and-forget");
}


static void test_fire_and_forget_rows(void) {
  /* Rows with resp_type == 0 must be exactly the known fire-and-forget set: a new row
   * without a response type would silently answer nothing to a request that expects a
   * reply (and a failure there can only be logged, not reported). */
  static const uint32_t allowed[] = {SLIVER_MSG_TUNNEL_DATA, SLIVER_MSG_TUNNEL_CLOSE,
                                     SLIVER_MSG_SHELL_RESIZE_REQ,
                                     SLIVER_MSG_KILL_SESSION_REQ,
                                     /* SOCKS5 relay: the handshake replies and the reader thread
                                      * send their own MsgSocksData frames. */
                                     SLIVER_MSG_SOCKS_DATA};
  size_t count = sliver_rpc_table_count();
  size_t i;

  for (i = 0; i < count; ++i) {
    uint32_t req = 0;
    uint32_t resp = 0;
    size_t k;
    int known = 0;

    if (sliver_rpc_table_info(i, &req, &resp, NULL) != 0 || resp != 0) {
      continue;
    }
    for (k = 0; k < sizeof(allowed) / sizeof(allowed[0]); ++k) {
      if (req == allowed[k]) {
        known = 1;
        break;
      }
    }
    if (!known) {
      char what[96];
      (void)snprintf(what, sizeof(what),
                     "req_type %u has no response type but is not a known fire-and-forget row",
                     (unsigned)req);
      check(0, what);
    }
  }
}
int main(void) {
  test_rows_present();
  test_no_duplicates();
  test_response_types();
  test_fire_and_forget_rows();

  printf("table rows: %u\n", (unsigned)sliver_rpc_table_count());
  if (failures != 0) {
    printf("%d rpc table check(s) failed\n", failures);
    return 1;
  }
  printf("all rpc table checks passed\n");
  return 0;
}
