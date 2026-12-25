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

/* WireGuard rekey timings: the initiator should rekey after RekeyAfterTime (120 s) and
 * the responder rejects a keypair after RejectAfterTime (180 s). Start early and retry. */
#define WG_REKEY_AFTER_MS 100000
#define WG_REKEY_RETRY_MS 2000
#define WG_REKEY_GRACE_MS 15000

static uint32_t wg_next_index(sliver_wg_device_t *d) {
  uint8_t rb[4];
  uint32_t sender;
  if (sliver_random_bytes(rb, sizeof(rb)) != 0) {
    return 0;
  }
  sender = wg_get_le32(rb) ^ (d->index_counter++ * 2654435761u);
  return sender == 0 ? 1 : sender;
}

/* Sends a handshake initiation on the scratch `rekey` session (statics from open()). */
static int wg_rekey_start(sliver_wg_device_t *d) {
  uint8_t msg[SLIVER_WG_INIT_MSG_SIZE];
  uint32_t sender = wg_next_index(d);
  /* session_init memsets the scratch session; carry the cookie state over so a cookie
   * obtained during a rekey makes the resent initiation carry MAC2. */
  uint8_t cookie[16];
  int64_t cookie_set_ms;
  int has_last_mac1;
  uint8_t last_mac1[16];
  if (sender == 0) {
    return -1;
  }
  memcpy(cookie, d->rekey.cookie, sizeof(cookie));
  cookie_set_ms = d->rekey.cookie_set_ms;
  has_last_mac1 = d->rekey.has_last_mac1;
  memcpy(last_mac1, d->rekey.last_mac1, sizeof(last_mac1));
  if (sliver_wg_session_init(&d->rekey, d->static_priv, d->static_pub) != 0) {
    return -1;
  }
  memcpy(d->rekey.cookie, cookie, sizeof(cookie));
  d->rekey.cookie_set_ms = cookie_set_ms;
  d->rekey.has_last_mac1 = has_last_mac1;
  memcpy(d->rekey.last_mac1, last_mac1, sizeof(last_mac1));
  if (sliver_wg_handshake_initiate(&d->rekey, sender, msg) != 0) {
    return -1;
  }
  if (sliver_socket_send((sliver_socket_t *)d->sock, msg, sizeof(msg)) !=
      (long)sizeof(msg)) {
    return -1;
  }
  d->rekey_active = 1;
  d->rekey_started_ms = (int64_t)sliver_now_ms();
  LOG_DEBUG("wg: rekey initiation sent (sender index %u)", (unsigned)sender);
  return 0;
}

static void wg_device_maybe_rekey(sliver_wg_device_t *d) {
  int64_t now;
  if (d == NULL || d->sock == NULL || !d->handshake_done || d->session.state != 2) {
    return;
  }
  now = (int64_t)sliver_now_ms();
  if (!d->rekey_active) {
    if (d->keys_installed_ms == 0) {
      d->keys_installed_ms = now;
      return;
    }
    if (now - d->keys_installed_ms >= WG_REKEY_AFTER_MS) {
      (void)wg_rekey_start(d);
    }
    return;
  }
  if (now - d->rekey_started_ms >= WG_REKEY_RETRY_MS) {
    (void)wg_rekey_start(d); /* no response yet: fresh ephemeral + sender index */
  }
}

/* Installs the keypair derived by a consumed rekey response into the live session. */
static int wg_rekey_consume(sliver_wg_device_t *d, const uint8_t *buf, size_t n) {
  int64_t now = (int64_t)sliver_now_ms();
  if (sliver_wg_handshake_consume_response(&d->rekey, buf, n) != 0) {
    return -1;
  }
  memcpy(&d->prev, &d->session, sizeof(d->prev));
  d->prev_until_ms = now + WG_REKEY_GRACE_MS;
  memcpy(d->session.send_key, d->rekey.send_key, SLIVER_WG_KEY_LEN);
  memcpy(d->session.recv_key, d->rekey.recv_key, SLIVER_WG_KEY_LEN);
  memcpy(d->session.remote_ephemeral_pub, d->rekey.remote_ephemeral_pub, SLIVER_WG_KEY_LEN);
  d->session.local_index = d->rekey.local_index;
  d->session.remote_index = d->rekey.remote_index;
  d->session.send_counter = 0;
  d->session.recv_counter = 0;
  sliver_wg_replay_reset(&d->session);
  d->session.keys_ready = 1;
  d->session.state = 2;
  d->keys_installed_ms = now;
  d->rekey_active = 0;
  d->last_send_ms = 0;
  LOG_DEBUG("wg: rekey complete");
  /* Confirm the new keypair with an empty transport packet (same as wireguard-go after
   * consuming a handshake response): promotes the responder's next keypair to current. */
  (void)sliver_wg_device_send(d, NULL, 0);
  return 0;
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
  memcpy(d->static_priv, priv, SLIVER_WG_KEY_LEN);
  memcpy(d->static_pub, pub, SLIVER_WG_KEY_LEN);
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
          d->keys_installed_ms = (int64_t)sliver_now_ms();
          LOG_DEBUG("wg: handshake response consumed");
          /* Handshake confirmation: an empty transport packet proves the new keypair to the
           * responder so it promotes it for sending (wireguard-go's ConsumeMessageResponse
           * path calls peer.SendKeepalive()). Without it an idle rekey leaves the responder
           * sending with the old keypair, which the initiator no longer accepts. */
          (void)sliver_wg_device_send(d, NULL, 0);
          return 0;
        }
        LOG_DEBUG("wg: response rejected, retrying");
      }
      if ((size_t)n == SLIVER_WG_COOKIE_REPLY_SIZE &&
          wg_get_le32(buf) == SLIVER_WG_MSG_COOKIE_REPLY) {
        /* Responder is under load: it requires MAC2 computed with this cookie. Decrypt it
         * (bound to our last MAC1) and resend the initiation with MAC2 filled in. */
        if (sliver_wg_consume_cookie_reply(&d->session, buf, (size_t)n) == 0 &&
            sliver_wg_handshake_initiate(&d->session, d->session.local_index, msg) == 0) {
          (void)sliver_socket_send((sliver_socket_t *)d->sock, msg, sizeof(msg));
          LOG_DEBUG("wg: cookie reply consumed, initiation resent with MAC2");
        }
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
  wg_device_maybe_rekey(d);
  sliver_socket_set_recv_timeout((sliver_socket_t *)d->sock, timeout_ms);
  n = sliver_socket_recv((sliver_socket_t *)d->sock, buf, sizeof(buf));
  if (n <= 0) {
    return 0; /* timeout */
  }
  d->last_recv_ms = (int64_t)sliver_now_ms();
  if ((size_t)n == SLIVER_WG_RESP_MSG_SIZE && wg_get_le32(buf) == SLIVER_WG_MSG_RESPONSE) {
    if (d->rekey_active && wg_rekey_consume(d, buf, (size_t)n) == 0) {
      return 0; /* no IP packet in a handshake message */
    }
    if (d->session.state == 1 &&
        sliver_wg_handshake_consume_response(&d->session, buf, (size_t)n) == 0) {
      d->handshake_done = 1;
      d->keys_installed_ms = (int64_t)sliver_now_ms();
      (void)sliver_wg_device_send(d, NULL, 0); /* handshake confirmation keepalive */
    }
    return 0; /* no IP packet in a handshake message */
  }
  if ((size_t)n == SLIVER_WG_COOKIE_REPLY_SIZE && wg_get_le32(buf) == SLIVER_WG_MSG_COOKIE_REPLY) {
    /* Cookie reply: consume it and resend the matching initiation with MAC2. The rekey
     * scratch session is checked first (rekey_active), then an in-flight initial handshake. */
    if (d->rekey_active && sliver_wg_consume_cookie_reply(&d->rekey, buf, (size_t)n) == 0) {
      (void)wg_rekey_start(d); /* fresh initiation, cookie carried over -> MAC2 set */
    } else if (d->session.state == 1 &&
               sliver_wg_consume_cookie_reply(&d->session, buf, (size_t)n) == 0) {
      uint8_t msg[SLIVER_WG_INIT_MSG_SIZE];
      if (sliver_wg_handshake_initiate(&d->session, d->session.local_index, msg) == 0) {
        (void)sliver_socket_send((sliver_socket_t *)d->sock, msg, sizeof(msg));
      }
    }
    return 0; /* no IP packet in a handshake message */
  }
  if (n < SLIVER_WG_TRANSPORT_HEADER + 16 || wg_get_le32(buf) != SLIVER_WG_MSG_TRANSPORT) {
    return 0; /* garbage: ignore */
  }
  if (sliver_wg_transport_open(&d->session, buf, (size_t)n, out, out_cap, out_len) != 0) {
    /* A packet the responder encrypted with the previous keypair may still be in flight
     * right after a rekey. Try it, and drop anything undecryptable: a stray packet must
     * never tear the tunnel down (WireGuard silently discards). */
    if (d->prev_until_ms > (int64_t)sliver_now_ms() &&
        sliver_wg_transport_open(&d->prev, buf, (size_t)n, out, out_cap, out_len) == 0) {
      return 1;
    }
    LOG_DEBUG("wg: dropped undecryptable transport packet (%u bytes)", (unsigned)n);
    return 0;
  }
  return 1;
}
