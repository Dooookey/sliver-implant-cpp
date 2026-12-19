/* tests/unit/test_wg.c - Stage A of the WireGuard transport: the bootstrap pieces that can be
 * tested without a tunnel. The build-config accessors (ports, Go defaults 1337/8888) and the
 * key-exchange response parser (server writes "<privHex64>|<serverPubHex64>|<tunIPv4>"; Go
 * doKeyExchange: <=256 bytes, 3 fields, 64 hex digits per key, IPv4 tunnel address). */
#include "sliver/channel.h"
#include "sliver/config.h"

#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}

static const char *K1 = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
static const char *K2 = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

int main(void) {
  char priv[128];
  char pub[128];
  char ip[128];
  char err[256];
  char buf[600];
  int rc;

  /* valid response */
  (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0.2", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == 0 && strcmp(priv, K1) == 0 && strcmp(pub, K2) == 0 && strcmp(ip, "10.7.0.2") == 0,
        "valid response parsed (priv, pub, tun ip)");

  /* missing fields */
  (void)snprintf(buf, sizeof(buf), "%s|%s", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1 && strstr(err, "fields") != NULL, "two fields rejected");

  /* too many fields */
  (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0.2|extra", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1 && strstr(err, "4 fields") != NULL, "four fields rejected");

  /* bad key length */
  (void)snprintf(buf, sizeof(buf), "%.63s|%s|10.7.0.2", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1 && strstr(err, "key length") != NULL, "63-char key rejected");

  /* non-hex character */
  (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0.2", K1, K2);
  buf[5] = 'z';
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1 && strstr(err, "encoding") != NULL, "non-hex key rejected");

  /* invalid tunnel IPs */
  (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0.256", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1 && strstr(err, "tunnel IP") != NULL, "octet 256 rejected");
  (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1, "three-part IPv4 rejected");
  (void)snprintf(buf, sizeof(buf), "%s|%s|01.2.3.4", K1, K2);
  rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                    sizeof(ip), err, sizeof(err));
  check(rc == -1, "leading-zero octet rejected");

  /* too long (>256) */
  memset(buf, 'a', sizeof(buf));
  rc = sliver_wg_parse_key_exchange(buf, 257, priv, sizeof(priv), pub, sizeof(pub), ip, sizeof(ip),
                                    err, sizeof(err));
  check(rc == -1 && strstr(err, "maximum length") != NULL, ">256 bytes rejected");

  /* uppercase hex accepted, same as Go hex.DecodeString */
  {
    char up[65];
    memcpy(up, K1, 65);
    up[0] = 'A';
    (void)snprintf(buf, sizeof(buf), "%s|%s|10.7.0.2", up, K2);
    rc = sliver_wg_parse_key_exchange(buf, strlen(buf), priv, sizeof(priv), pub, sizeof(pub), ip,
                                      sizeof(ip), err, sizeof(err));
    check(rc == 0 && priv[0] == 'A', "uppercase hex accepted");
  }

  /* config accessors: Go defaults when the config carries no ports */
  check(sliver_config_wg_key_exchange_port() == 1337, "default WG key-exchange port = 1337");
  check(sliver_config_wg_tcp_comms_port() == 8888, "default WG TCP comms port = 8888");

  if (failures == 0) {
    printf("wg stage A checks passed\n");
    return 0;
  }
  printf("%d wg check(s) failed\n", failures);
  return 1;
}
