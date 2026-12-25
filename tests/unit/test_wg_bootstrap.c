/* tests/unit/test_wg_bootstrap.c - manual diagnostics harness for the wg:// bootstrap.
 *
 * Usage: test_wg_bootstrap HOST PORT PRIV_HEX64 PUB_HEX64 TUN_IP KX_PORT COMMS_PORT
 * Runs the same steps as sliver_channel_wg_dial and prints where it stops:
 *   1) UDP device + handshake with the build-time static keys
 *   2) tunnel TCP to 100.64.0.1:KX_PORT -> read the key exchange reply -> parse
 *   3) device + handshake with the session keys
 *   4) tunnel TCP to 100.64.0.1:COMMS_PORT -> write "MUX/1"
 * Not part of ctest (needs a running server wg listener). */
#include "sliver/channel.h"
#include "sliver/platform.h"
#include "sliver/wg_device.h"
#include "sliver/wg_noise.h"
#include "sliver/wg_tcp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t hex2bin(const char *hex, unsigned char *out, size_t cap) {
  size_t n = 0, i = 0;
  while (hex[i] != 0 && hex[i + 1] != 0 && n < cap) {
    int hi = hexval((unsigned char)hex[i]);
    int lo = hexval((unsigned char)hex[i + 1]);
    if (hi < 0 || lo < 0) return 0;
    out[n++] = (unsigned char)((hi << 4) | lo);
    i += 2;
  }
  return hex[i] == 0 ? n : 0;
}

static void hexdump(const char *tag, const unsigned char *p, size_t n) {
  size_t i;
  printf("%s (%u bytes): ", tag, (unsigned)n);
  for (i = 0; i < n && i < 300; ++i) printf("%02x", p[i]);
  printf("\n");
}

int main(int argc, char **argv) {
  uint16_t port, kx_port, cm_port;
  uint32_t local_ip = 0, remote_ip = 0;
  sliver_wg_device_t dev;
  char err[256];
  sliver_wg_tcp_t *tcp;
  unsigned char reply[512];
  size_t rlen = 0;
  char new_priv[65], new_pub[65], new_ip[64];
  long n;

  if (argc < 8) {
    printf("usage: %s HOST PORT PRIV_HEX64 PUB_HEX64 TUN_IP KX_PORT COMMS_PORT\n", argv[0]);
    return 2;
  }
  (void)sliver_plat_init();
  (void)hex2bin;
  (void)hexdump;
  port = (uint16_t)atoi(argv[2]);
  kx_port = (uint16_t)atoi(argv[6]);
  cm_port = (uint16_t)atoi(argv[7]);
  if (sliver_wg_parse_ipv4(argv[5], &local_ip) != 0 ||
      sliver_wg_parse_ipv4("100.64.0.1", &remote_ip) != 0) {
    printf("bad tun ip\n");
    return 2;
  }

  /* 1: bootstrap tunnel + handshake */
  err[0] = 0;
  if (sliver_wg_device_open(&dev, argv[1], port, argv[3], argv[4], err, sizeof(err)) != 0) {
    printf("STEP1 open FAILED: %s\n", err);
    return 1;
  }
  if (sliver_wg_device_handshake(&dev, 1000, 5, err, sizeof(err)) != 0) {
    printf("STEP1 handshake FAILED: %s\n", err);
    sliver_wg_device_close(&dev);
    return 1;
  }
  printf("STEP1 handshake OK\n");

  /* 2: key exchange over the tunnel */
  tcp = sliver_wg_tcp_connect(&dev, local_ip, 0x4d31, remote_ip, kx_port, 4000, err,
                              sizeof(err));
  if (tcp == NULL) {
    printf("STEP2 tcp connect FAILED: %s\n", err);
    sliver_wg_device_close(&dev);
    return 1;
  }
  printf("STEP2 tcp connect OK\n");
  {
    uint64_t deadline = sliver_now_ms() + 4000;
    while (rlen < sizeof(reply) - 1) {
      n = sliver_wg_tcp_read(tcp, reply + rlen, sizeof(reply) - 1 - rlen);
      if (n == -2) {
        if (sliver_now_ms() >= deadline) break;
        continue;
      }
      if (n <= 0) break;
      rlen += (size_t)n;
    }
  }
  printf("STEP2 key exchange reply: %u bytes\n", (unsigned)rlen);
  if (rlen != 0) hexdump("reply", reply, rlen);
  {
    char kerr[128];
    if (sliver_wg_parse_key_exchange((char *)reply, rlen, new_priv, sizeof(new_priv), new_pub,
                                     sizeof(new_pub), new_ip, sizeof(new_ip), kerr,
                                     sizeof(kerr)) != 0) {
      printf("STEP2 parse FAILED: %s\n", kerr);
    } else {
      printf("STEP2 parse OK (session tun ip %s)\n", new_ip);
    }
  }
  sliver_wg_tcp_close(tcp);
  sliver_wg_device_close(&dev);
  if (sliver_wg_parse_ipv4(new_ip, &local_ip) != 0) {
    printf("bad session tun ip\n");
    return 1;
  }

  /* 3: session tunnel */
  err[0] = 0;
  if (sliver_wg_device_open(&dev, argv[1], port, new_priv, new_pub, err, sizeof(err)) != 0 ||
      sliver_wg_device_handshake(&dev, 1000, 5, err, sizeof(err)) != 0) {
    printf("STEP3 session tunnel FAILED: %s\n", err);
    /* raw diagnostic for the session-key peer */
    {
      unsigned char p32[32], q32[32], msg[148], rbuf[256];
      sliver_wg_session_t ss;
      sliver_socket_t *sk;
      long rn;
      hex2bin(new_priv, p32, 32);
      hex2bin(new_pub, q32, 32);
      if (sliver_wg_session_init(&ss, p32, q32) == 0 &&
          sliver_wg_handshake_initiate(&ss, 0x22334455u, msg) == 0) {
        sk = sliver_udp_open(argv[1], port);
        if (sk != NULL) {
          sliver_socket_send(sk, msg, sizeof(msg));
          sliver_socket_set_recv_timeout(sk, 2000);
          rn = sliver_socket_recv(sk, rbuf, sizeof(rbuf));
          printf("STEP3 RAW recv n=%ld\n", rn);
          if (rn == 92) {
            printf("STEP3 RAW consume rc=%d\n",
                   sliver_wg_handshake_consume_response(&ss, rbuf, (size_t)rn));
          }
          sliver_socket_close(sk);
        }
      }
    }
    sliver_wg_device_close(&dev);
    return 1;
  }
  printf("STEP3 session handshake OK\n");

  /* 4: comms TCP + MUX/1 */
  tcp = sliver_wg_tcp_connect(&dev, local_ip, 0x4d32, remote_ip, cm_port, 4000, err,
                              sizeof(err));
  if (tcp == NULL) {
    printf("STEP4 tcp connect FAILED: %s\n", err);
    sliver_wg_device_close(&dev);
    return 1;
  }
  printf("STEP4 tcp connect OK\n");
  if (sliver_wg_tcp_write(tcp, "MUX/1", 5) != 5) {
    printf("STEP4 MUX/1 write FAILED\n");
  } else {
    printf("STEP4 MUX/1 write OK\n");
  }
  sliver_wg_tcp_close(tcp);
  sliver_wg_device_close(&dev);
  printf("wg bootstrap harness done\n");
  return 0;
}
