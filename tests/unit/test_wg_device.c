/* tests/unit/test_wg_device.c - stage C part 1: WireGuard device over UDP.
 *
 * Usage: test_wg_device [STUB_PORT]
 * With no argument (plain `ctest`) this prints SKIP and exits 0 - the live UDP round trip
 * needs the Go responder stub (tests/wgstub, run by tests/wgstub/run_wg_device_test.sh).
 * With a port it does: handshake over UDP (3 tries, 1s each) -> send a 16-byte transport
 * packet -> expect the stub's echo -> send a keepalive (empty packet) -> expect its echo.
 */
#include "sliver/wg_device.h"
#include "sliver/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *INIT_PRIV = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e6f";
static const char *RESP_PUB = "392d174a38b3b1beafaf1fe824870841c5fa531bc6eafdb6402c124664488c1c";

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}

int main(int argc, char **argv) {
  sliver_wg_device_t d;
  char err[256];
  unsigned char plain[16] = "SLIVER-WG-UDP!!!";
  unsigned char buf[2048];
  size_t len = 0;
  int port;
  int i;
  int got_echo = 0;

  if (argc < 2) {
    printf("SKIP wg_device (needs a running wgstub UDP responder; pass its port)\n");
    return 0;
  }
  (void)sliver_plat_init(); /* WSAStartup on Windows */
  port = atoi(argv[1]);
  if (port <= 0 || port > 65535) {
    printf("FAIL bad port argument\n");
    return 1;
  }
  if (sliver_wg_device_open(&d, "127.0.0.1", (uint16_t)port, INIT_PRIV, RESP_PUB, err,
                            sizeof(err)) != 0) {
    printf("FAIL open: %s\n", err);
    return 1;
  }
  check(1, "device open (UDP socket + Noise session)");

  if (sliver_wg_device_handshake(&d, 1000, 3, err, sizeof(err)) != 0) {
    printf("FAIL handshake: %s\n", err);
    sliver_wg_device_close(&d);
    return 1;
  }
  check(d.handshake_done && d.session.keys_ready, "UDP handshake: initiation -> response consumed");

  if (sliver_wg_device_send(&d, plain, sizeof(plain)) != 0) {
    check(0, "transport send");
    sliver_wg_device_close(&d);
    return 1;
  }
  check(1, "transport send (16 bytes)");
  for (i = 0; i < 30 && !got_echo; ++i) {
    int r = sliver_wg_device_poll(&d, buf, sizeof(buf), &len, 100);
    if (r == 1 && len == sizeof(plain) && memcmp(buf, plain, sizeof(plain)) == 0) {
      got_echo = 1;
    } else if (r < 0) {
      break;
    }
  }
  check(got_echo, "stub echoed the transport plaintext back");

  if (sliver_wg_device_send(&d, NULL, 0) != 0) {
    check(0, "keepalive send");
  } else {
    int got_ka = 0;
    for (i = 0; i < 30 && !got_ka; ++i) {
      int r = sliver_wg_device_poll(&d, buf, sizeof(buf), &len, 100);
      if (r == 1 && len == 0) {
        got_ka = 1;
      } else if (r < 0) {
        break;
      }
    }
    check(got_ka, "keepalive (empty transport packet) echoed back");
  }

  sliver_wg_device_close(&d);
  if (failures == 0) {
    printf("wg device checks passed\n");
    return 0;
  }
  printf("%d wg device check(s) failed\n", failures);
  return 1;
}
