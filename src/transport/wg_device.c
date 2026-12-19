/* src/transport/wg_device.c - WireGuard device over a connected UDP socket (stage C, part 1). */
#include "sliver/wg_device.h"

#include <stdio.h>
#include <string.h>

#include "sliver/crypto.h"
#include "sliver/log.h"
#include "sliver/platform.h"

static int wg_hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Decodes a 64-char hex key into 32 bytes. Returns 0 or -1. */
static int wg_hex_key(const char *hex, uint8_t out[SLIVER_WG_KEY_LEN]) {
  int i;
  if (hex == NULL) {
    return -1;
  }
  for (i = 0; i < SLIVER_WG_KEY_LEN; ++i) {
    int hi = wg_hexval((unsigned char)hex[2 * i]);
    int lo = wg_hexval((unsigned char)hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      return -1;
    }
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return hex[64] == '\0' ? 0 : -1;
}

static uint32_t wg_get_le32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wg_set_err(char *err, size_t err_cap, const char *msg) {
  if (err != NULL && err_cap > 0) {
    (void)snprintf(err, err_cap, "%s", msg);
  }
}

int sliver_wg_device_open(sliver_wg_device_t *d, const char *peer_ip, uint16_t peer_port,
                          const char *local_priv_hex, const char *remote_pub_hex, char *err,
                          size_t err_cap) {
  uint8_t priv[SLIVER_WG_KEY_LEN];
  uint8_t pub[SLIVER_WG_KEY_LEN];

  if (d == NULL || peer_ip == NULL || peer_port == 0) {
    wg_set_err(err, err_cap, "wg: bad peer endpoint");
    return -1;
  }
  memset(d, 0, sizeof(*d));
  if (wg_hex_key(local_priv_hex, priv) != 0 || wg_hex_key(remote_pub_hex, pub) != 0) {
    wg_set_err(err, err_cap, "wg: invalid 64-char hex key");
    return -1;
  }
  if (sliver_wg_session_init(&d->session, priv, pub) != 0) {
    wg_set_err(err, err_cap, "wg: session init failed (bad peer key?)");
    return -1;
  }
  (void)snprintf(d->peer_ip, sizeof(d->peer_ip), "%s", peer_ip);
  d->peer_port = peer_port;
  d->sock = sliver_udp_open(peer_ip, peer_port);
  if (d->sock == NULL) {
    wg_set_err(err, err_cap, "wg: cannot open UDP socket to the peer");
    return -1;
  }
  d->index_counter = 1;
  return 0;
}

void sliver_wg_device_close(sliver_wg_device_t *d) {
  if (d == NULL) {
    return;
  }
  if (d->sock != NULL) {
    sliver_socket_close((sliver_socket_t *)d->sock);
    d->sock = NULL;
  }
  memset(&d->session, 0, sizeof(d->session));
  d->handshake_done = 0;
}

int sliver_wg_device_handshake(sliver_wg_device_t *d, int timeout_ms, int tries, char *err,
                               size_t err_cap) {
  uint8_t msg[SLIVER_WG_INIT_MSG_SIZE];
  uint8_t buf[256];
  int attempt;

  if (d == NULL || d->sock == NULL) {
    wg_set_err(err, err_cap, "wg: device not open");
    return -1;
  }
  if (tries < 1) {
    tries = 1;
  }
  for (attempt = 0; attempt < tries; ++attempt) {
    uint32_t sender;
    uint8_t rb[4];
    int64_t deadline;

    if (sliver_random_bytes(rb, sizeof(rb)) != 0) {
      wg_set_err(err, err_cap, "wg: random failed");
      return -1;
    }
    sender = wg_get_le32(rb) ^ (d->index_counter++ * 2654435761u);
    if (sender == 0) {
      sender = 1;
    }
    if (sliver_wg_handshake_initiate(&d->session, sender, msg) != 0) {
      wg_set_err(err, err_cap, "wg: initiation failed");
      return -1;
    }
    if (sliver_socket_send((sliver_socket_t *)d->sock, msg, sizeof(msg)) !=
        (long)sizeof(msg)) {
      wg_set_err(err, err_cap, "wg: initiation send failed");
      return -1;
    }
    LOG_DEBUG("wg: initiation sent (sender index %u)", (unsigned)sender);
    deadline = (int64_t)sliver_now_ms() + timeout_ms;
    for (;;) {
      int64_t now = (int64_t)sliver_now_ms();
      long n;
      if (now >= deadline) {
        break;
      }
      sliver_socket_set_recv_timeout((sliver_socket_t *)d->sock, (int)(deadline - now));
      n = sliver_socket_recv((sliver_socket_t *)d->sock, buf, sizeof(buf));
      if (n <= 0) {
        break; /* timeout or socket error: retry */
      }
      if (n == SLIVER_WG_RESP_MSG_SIZE && wg_get_le32(buf) == SLIVER_WG_MSG_RESPONSE) {
        int rc = sliver_wg_handshake_consume_response(&d->session, buf, (size_t)n);
        if (rc == 0) {
          d->handshake_done = 1;
          LOG_DEBUG("wg: handshake response consumed");
          return 0;
        }
        LOG_DEBUG("wg: response rejected, retrying");
      }
    }
    LOG_DEBUG("wg: handshake attempt %d timed out", attempt + 1);
  }
  wg_set_err(err, err_cap, "wg: handshake timed out");
  return -1;
}

int sliver_wg_device_send(sliver_wg_device_t *d, const uint8_t *ip_pkt, size_t len) {
  uint8_t out[16 + 2048 + 16];
  size_t out_len = 0;
  size_t padded;

  if (d == NULL || d->sock == NULL || !d->session.keys_ready) {
    return -1;
  }
  padded = (len + 15u) & ~(size_t)15u;
  if (padded + 32 > sizeof(out)) {
    return -1;
  }
  if (sliver_wg_transport_seal(&d->session, ip_pkt, len, out, sizeof(out), &out_len) != 0) {
    return -1;
  }
  d->last_send_ms = (int64_t)sliver_now_ms();
  if (sliver_socket_send((sliver_socket_t *)d->sock, out, out_len) != (long)out_len) {
    return -1;
  }
  return 0;
}

int sliver_wg_device_poll(sliver_wg_device_t *d, uint8_t *out, size_t out_cap, size_t *out_len,
                          int timeout_ms) {
  uint8_t buf[16 + 2048 + 16];
  long n;

  if (d == NULL || d->sock == NULL || out == NULL || out_len == NULL) {
    return -1;
  }
  sliver_socket_set_recv_timeout((sliver_socket_t *)d->sock, timeout_ms);
  n = sliver_socket_recv((sliver_socket_t *)d->sock, buf, sizeof(buf));
  if (n <= 0) {
    return 0; /* timeout */
  }
  d->last_recv_ms = (int64_t)sliver_now_ms();
  if ((size_t)n == SLIVER_WG_RESP_MSG_SIZE && wg_get_le32(buf) == SLIVER_WG_MSG_RESPONSE) {
    if (d->session.state == 1 &&
        sliver_wg_handshake_consume_response(&d->session, buf, (size_t)n) == 0) {
      d->handshake_done = 1;
    }
    return 0; /* no IP packet in a handshake message */
  }
  if (n < SLIVER_WG_TRANSPORT_HEADER + 16 || wg_get_le32(buf) != SLIVER_WG_MSG_TRANSPORT) {
    return 0; /* cookie reply or garbage: ignore */
  }
  if (sliver_wg_transport_open(&d->session, buf, (size_t)n, out, out_cap, out_len) != 0) {
    return -1;
  }
  return 1;
}
