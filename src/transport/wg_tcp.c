/* src/transport/wg_tcp.c - minimal IPv4 + TCP client over sliver_wg_device (stage C part 2). */
#include "sliver/wg_tcp.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/crypto.h"
#include "sliver/log.h"
#include "sliver/platform.h"

#define WG_TCP_MSS 1200
#define WG_TCP_RX_CAP 65536u
#define WG_TCP_TX_CAP (256u * 1024u)
#define WG_TCP_RTO_MS 300
#define WG_TCP_HDR 20

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

/* Out-of-order receive cache: later segments are kept here until the gap they follow
 * arrives, instead of being dropped and waiting for the peer's retransmission timer. */
#define WG_TCP_OOO_SLOTS 8
typedef struct {
  uint8_t used;
  uint32_t seq;
  uint16_t len;
  uint8_t data[WG_TCP_MSS];
} wg_tcp_ooo_t;

struct sliver_wg_tcp {
  sliver_wg_device_t *dev;
  uint32_t local_ip, remote_ip;
  uint16_t local_port, remote_port;
  uint32_t snd_una, snd_nxt, rcv_nxt;
  uint16_t peer_wnd;
  uint16_t mss;
  int state; /* 1 syn sent, 2 established, 3 fin sent, 4 reset */
  int peer_closed;
  int failed;
  uint8_t *rx;
  size_t rx_len, rx_cap;
  uint8_t *tx; /* bytes from snd_una (sent-unacked + unsent) */
  size_t tx_len, tx_cap;
  wg_tcp_ooo_t ooo[WG_TCP_OOO_SLOTS];
  int64_t last_tx_ms;
  sliver_mutex_t *lock;
  /* Packets on the tunnel device that are not for this stream (wg-portfwd listeners). */
  void *spare;
  sliver_wg_tcp_spare_rx_fn spare_rx;
  sliver_wg_tcp_spare_tick_fn spare_tick;
};

static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static uint16_t get_be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0] << 8) | p[1]); }

static uint32_t get_be32(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t csum_add(uint32_t sum, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  while (len > 1) {
    sum += ((uint32_t)p[0] << 8) | p[1];
    p += 2;
    len -= 2;
  }
  if (len != 0) {
    sum += (uint32_t)p[0] << 8;
  }
  return sum;
}

static uint16_t csum_fold(uint32_t sum) {
  while ((sum >> 16) != 0) {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)~sum;
}

int sliver_wg_parse_ipv4(const char *s, uint32_t *out) {
  uint32_t v = 0;
  int part = 0;
  const char *p = s;
  if (s == NULL || out == NULL) {
    return -1;
  }
  while (part < 4) {
    int n = 0;
    int have = 0;
    while (*p >= '0' && *p <= '9') {
      n = n * 10 + (*p - '0');
      if (n > 255 || ++have > 3) {
        return -1;
      }
      p++;
    }
    if (!have) {
      return -1;
    }
    v = (v << 8) | (uint32_t)n;
    part++;
    if (part < 4) {
      if (*p != '.') {
        return -1;
      }
      p++;
    }
  }
  if (*p != '\0') {
    return -1;
  }
  *out = v;
  return 0;
}

static int tcp_send_seg(sliver_wg_tcp_t *t, uint8_t flags, uint32_t seq, uint32_t ack,
                        const uint8_t *data, size_t len, int with_mss) {
  uint8_t pkt[1500];
  size_t hdrlen = 20 + (with_mss ? 4 : 0);
  size_t total = WG_TCP_HDR + hdrlen + len;
  uint8_t *ip = pkt;
  uint8_t *tcp = pkt + WG_TCP_HDR;
  uint16_t win = (uint16_t)(WG_TCP_RX_CAP > 65535u ? 65535u : (WG_TCP_RX_CAP - t->rx_len));

  if (len > WG_TCP_MSS || total > sizeof(pkt)) {
    return -1;
  }
  memset(pkt, 0, total);
  ip[0] = 0x45;
  put_be16(ip + 2, (uint16_t)total);
  put_be16(ip + 6, (uint16_t)(0x4000u)); /* flags/fragment offset: DF */
  ip[8] = 64;
  ip[9] = 6;
  put_be32(ip + 12, t->local_ip);
  put_be32(ip + 16, t->remote_ip);

  put_be16(tcp + 0, t->local_port);
  put_be16(tcp + 2, t->remote_port);
  put_be32(tcp + 4, seq);
  put_be32(tcp + 8, ack);
  tcp[12] = (uint8_t)((hdrlen / 4) << 4);
  tcp[13] = flags;
  put_be16(tcp + 14, win);
  if (with_mss) {
    tcp[20] = 2;
    tcp[21] = 4;
    put_be16(tcp + 22, WG_TCP_MSS);
  }
  if (len > 0 && data != NULL) {
    memcpy(tcp + hdrlen, data, len);
  }
  {
    uint32_t sum = 0;
    uint8_t pseudo[12];
    put_be32(pseudo, t->local_ip);
    put_be32(pseudo + 4, t->remote_ip);
    pseudo[8] = 0;
    pseudo[9] = 6;
    put_be16(pseudo + 10, (uint16_t)(hdrlen + len));
    sum = csum_add(sum, pseudo, sizeof(pseudo));
    sum = csum_add(sum, tcp, hdrlen + len);
    put_be16(tcp + 16, csum_fold(sum));
  }
  {
    uint32_t sum = csum_add(0, ip, WG_TCP_HDR);
    put_be16(ip + 10, csum_fold(sum));
  }
  if (sliver_wg_device_send(t->dev, pkt, total) != 0) {
    return -1;
  }
  t->last_tx_ms = (int64_t)sliver_now_ms();
  return 0;
}

static int tcp_flush(sliver_wg_tcp_t *t) {
  size_t sent;
  if (t->state != 2 || t->failed) {
    return -1;
  }
  sent = (size_t)(t->snd_nxt - t->snd_una);
  while (sent < t->tx_len) {
    size_t n = t->tx_len - sent;
    size_t inflight = sent;
    if (t->peer_wnd != 0 && inflight >= (size_t)t->peer_wnd) {
      break;
    }
    if (n > t->mss) {
      n = t->mss;
    }
    if (tcp_send_seg(t, F_ACK | (n == t->tx_len ? F_PSH : 0), t->snd_nxt, t->rcv_nxt,
                     t->tx + sent, n, 0) != 0) {
      return -1;
    }
    t->snd_nxt += (uint32_t)n;
    sent += n;
  }
  return 0;
}

static int rx_append(sliver_wg_tcp_t *t, const uint8_t *data, size_t len) {
  if (t->rx_len + len > WG_TCP_RX_CAP) {
    return -1;
  }
  if (t->rx_len + len > t->rx_cap) {
    size_t ncap = t->rx_cap == 0 ? 4096 : t->rx_cap * 2;
    uint8_t *nb;
    while (ncap < t->rx_len + len) {
      ncap *= 2;
    }
    if (ncap > WG_TCP_RX_CAP) {
      ncap = WG_TCP_RX_CAP;
    }
    nb = (uint8_t *)realloc(t->rx, ncap);
    if (nb == NULL) {
      return -1;
    }
    t->rx = nb;
    t->rx_cap = ncap;
  }
  memcpy(t->rx + t->rx_len, data, len);
  t->rx_len += len;
  return 0;
}

static void tcp_ooo_store(sliver_wg_tcp_t *t, uint32_t seq, const uint8_t *data, size_t len) {
  int i;
  int free_slot = -1;
  if (len == 0 || len > WG_TCP_MSS ||
      (int32_t)(seq + (uint32_t)len - t->rcv_nxt) <= 0) {
    return; /* entire segment is already before rcv_nxt */
  }
  for (i = 0; i < WG_TCP_OOO_SLOTS; ++i) {
    if (t->ooo[i].used && t->ooo[i].seq == seq) {
      return; /* duplicate */
    }
    if (!t->ooo[i].used && free_slot < 0) {
      free_slot = i;
    }
  }
  if (free_slot < 0) {
    return; /* cache full: the peer retransmits and the gap-filling segment wins */
  }
  memcpy(t->ooo[free_slot].data, data, len);
  t->ooo[free_slot].seq = seq;
  t->ooo[free_slot].len = (uint16_t)len;
  t->ooo[free_slot].used = 1;
}

/* Appends buffered segments that have become contiguous with rcv_nxt. */
static void tcp_ooo_drain(sliver_wg_tcp_t *t) {
  for (;;) {
    int i;
    int progressed = 0;
    for (i = 0; i < WG_TCP_OOO_SLOTS; ++i) {
      wg_tcp_ooo_t *o = &t->ooo[i];
      if (!o->used) {
        continue;
      }
      if (o->seq == t->rcv_nxt) {
        if (rx_append(t, o->data, o->len) != 0) {
          continue;
        }
        t->rcv_nxt += o->len;
        o->used = 0;
        progressed = 1;
        break;
      }
      if ((int32_t)(t->rcv_nxt - o->seq) > 0) {
        uint32_t diff = t->rcv_nxt - o->seq;
        if (diff < o->len) {
          if (rx_append(t, o->data + diff, o->len - diff) != 0) {
            continue;
          }
          t->rcv_nxt += o->len - diff;
        }
        o->used = 0;
        progressed = 1;
        break;
      }
    }
    if (!progressed) {
      break;
    }
  }
}

/* Processes one IPv4 packet from the device. Locked. */
static void tcp_handle_packet(sliver_wg_tcp_t *t, const uint8_t *buf, size_t plen) {
  size_t ihl, total, tlen, off, dlen;
  const uint8_t *tcp;
  uint16_t sport, dport, win;
  uint32_t seq, ack;
  uint8_t flags;

  if (plen < 40 || (buf[0] >> 4) != 4) {
    return;
  }
  ihl = (size_t)(buf[0] & 0x0f) * 4;
  total = get_be16(buf + 2);
  if (ihl < 20 || total < ihl + 20 || total > plen || buf[9] != 6) {
    return;
  }
  tcp = buf + ihl;
  tlen = total - ihl;
  sport = get_be16(tcp + 0);
  dport = get_be16(tcp + 2);
  if (sport != t->remote_port || dport != t->local_port ||
      get_be32(buf + 12) != t->remote_ip || get_be32(buf + 16) != t->local_ip) {
    /* Not for this stream: hand it to the shared-tunnel listeners (wg-portfwd etc.). */
    if (t->spare_rx != NULL) {
      t->spare_rx(t->spare, t->dev, buf, total);
    }
    return;
  }
  seq = get_be32(tcp + 4);
  ack = get_be32(tcp + 8);
  off = (size_t)(tcp[12] >> 4) * 4;
  flags = tcp[13];
  win = get_be16(tcp + 14);
  if (off < 20 || off > tlen) {
    return;
  }
  dlen = tlen - off;

  if (flags & F_RST) {
    t->state = 4;
    t->failed = 1;
    t->peer_closed = 1;
    return;
  }

  if (flags & F_SYN) {
    if (t->state == 1 && (flags & F_ACK) && ack == t->snd_nxt) {
      if (off > 20) {
        size_t o = 20;
        while (o < off) {
          uint8_t kind = tcp[o];
          if (kind == 0) {
            break;
          }
          if (kind == 1) {
            o++;
            continue;
          }
          if (o + 1 >= off) {
            break;
          }
          {
            uint8_t olen = tcp[o + 1];
            if (olen < 2 || o + olen > off) {
              break;
            }
            if (kind == 2 && olen == 4) {
              uint16_t m = get_be16(tcp + o + 2);
              if (m >= 536) {
                t->mss = m < WG_TCP_MSS ? m : WG_TCP_MSS;
              }
            }
            o += olen;
          }
        }
      }
      t->rcv_nxt = seq + 1;
      t->snd_una = ack;
      t->peer_wnd = win;
      t->state = 2;
      (void)tcp_send_seg(t, F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
    }
    return;
  }

  if ((flags & F_ACK) && t->state >= 2) {
    if (ack > t->snd_una && (int32_t)(ack - t->snd_nxt) <= 0) {
      size_t acked = (size_t)(ack - t->snd_una);
      if (acked > t->tx_len) {
        acked = t->tx_len;
      }
      memmove(t->tx, t->tx + acked, t->tx_len - acked);
      t->tx_len -= acked;
      t->snd_una = ack;
      if ((int32_t)(t->snd_nxt - t->snd_una) < 0) {
        t->snd_nxt = t->snd_una;
      }
    }
    t->peer_wnd = win;
  }

  if (dlen > 0 && t->state == 2) {
    if (seq == t->rcv_nxt) {
      if (rx_append(t, tcp + off, dlen) == 0) {
        t->rcv_nxt += (uint32_t)dlen;
      }
      tcp_ooo_drain(t);
      (void)tcp_send_seg(t, F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
    } else if ((int32_t)(seq - t->rcv_nxt) > 0) {
      tcp_ooo_store(t, seq, tcp + off, dlen);
      (void)tcp_send_seg(t, F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0); /* dup ACK */
    } else {
      uint32_t diff = t->rcv_nxt - seq;
      if (diff < dlen) {
        size_t rest = dlen - diff;
        if (rx_append(t, tcp + off + diff, rest) == 0) {
          t->rcv_nxt = seq + (uint32_t)dlen;
        }
      }
      tcp_ooo_drain(t);
      (void)tcp_send_seg(t, F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
    }
  }

  if ((flags & F_FIN) && t->state == 2) {
    uint32_t finseq = seq + (uint32_t)dlen;
    if (finseq == t->rcv_nxt) {
      t->rcv_nxt++;
      (void)tcp_send_seg(t, F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
      t->peer_closed = 1;
    }
  }
  if (t->state == 2) {
    (void)tcp_flush(t);
  }
}

/* One poll + retransmit timer + flush. Locked. Returns the poll result. */
static int tcp_pump_locked(sliver_wg_tcp_t *t, int timeout_ms) {
  uint8_t buf[1600];
  size_t plen = 0;
  int r = sliver_wg_device_poll(t->dev, buf, sizeof(buf), &plen, timeout_ms);
  int64_t now = (int64_t)sliver_now_ms();

  if (r == 1) {
    tcp_handle_packet(t, buf, plen);
  }
  if (r < 0) {
    t->failed = 1;
    return -1;
  }
  if (t->state == 1 && now - t->last_tx_ms >= WG_TCP_RTO_MS) {
    (void)tcp_send_seg(t, F_SYN, t->snd_nxt, 0, NULL, 0, 1);
  } else if (t->state == 2 && t->snd_nxt > t->snd_una &&
             now - t->last_tx_ms >= WG_TCP_RTO_MS) {
    size_t sent = (size_t)(t->snd_nxt - t->snd_una);
    size_t n = sent > 0 ? sent : 0;
    if (n > t->tx_len) {
      n = t->tx_len;
    }
    if (n > t->mss) {
      n = t->mss;
    }
    if (n > 0) {
      (void)tcp_send_seg(t, F_ACK, t->snd_una, t->rcv_nxt, t->tx, n, 0);
    }
  }
  if (t->state == 2) {
    (void)tcp_flush(t);
  }
  if (t->spare_tick != NULL) {
    t->spare_tick(t->spare, t->dev, now);
  }
  return r;
}

sliver_wg_tcp_t *sliver_wg_tcp_connect(sliver_wg_device_t *dev, uint32_t local_ip,
                                       uint16_t local_port, uint32_t remote_ip,
                                       uint16_t remote_port, int timeout_ms, char *err,
                                       size_t err_cap) {
  sliver_wg_tcp_t *t;
  uint8_t rb[4];
  uint32_t iss;
  int64_t deadline;

  if (dev == NULL || local_port == 0 || remote_port == 0) {
    if (err != NULL && err_cap > 0) {
      snprintf(err, err_cap, "tcp: bad arguments");
    }
    return NULL;
  }
  t = (sliver_wg_tcp_t *)calloc(1, sizeof(*t));
  if (t == NULL) {
    return NULL;
  }
  t->dev = dev;
  t->local_ip = local_ip;
  t->remote_ip = remote_ip;
  t->local_port = local_port;
  t->remote_port = remote_port;
  t->mss = WG_TCP_MSS;
  t->peer_wnd = 65535;
  t->lock = sliver_mutex_create();
  if (t->lock == NULL || sliver_random_bytes(rb, sizeof(rb)) != 0) {
    free(t);
    return NULL;
  }
  iss = get_be32(rb);
  t->snd_una = iss;
  t->snd_nxt = iss + 1;
  t->state = 1;
  if (tcp_send_seg(t, F_SYN, t->snd_una, 0, NULL, 0, 1) != 0) {
    if (err != NULL && err_cap > 0) {
      snprintf(err, err_cap, "tcp: SYN send failed");
    }
    sliver_mutex_destroy(t->lock);
    free(t);
    return NULL;
  }
  deadline = (int64_t)sliver_now_ms() + timeout_ms;
  while (t->state == 1 && !t->failed && (int64_t)sliver_now_ms() < deadline) {
    (void)tcp_pump_locked(t, 50);
  }
  if (t->state != 2) {
    if (err != NULL && err_cap > 0) {
      snprintf(err, err_cap, "tcp: connect timed out (SYN/SYN-ACK)");
    }
    sliver_mutex_destroy(t->lock);
    free(t->rx);
    free(t->tx);
    free(t);
    return NULL;
  }
  return t;
}

void sliver_wg_tcp_set_device(sliver_wg_tcp_t *t, sliver_wg_device_t *dev) {
  if (t != NULL && dev != NULL) {
    t->dev = dev;
  }
}

void sliver_wg_tcp_shutdown(sliver_wg_tcp_t *t) {
  if (t == NULL || t->lock == NULL) {
    return;
  }
  sliver_mutex_lock(t->lock);
  if (t->state == 2) {
    (void)tcp_send_seg(t, F_FIN | F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
    t->snd_nxt += 1;
    t->state = 3;
    t->peer_closed = 1; /* a pending read returns 0 (EOF) */
  }
  sliver_mutex_unlock(t->lock);
}

void sliver_wg_tcp_set_spare(sliver_wg_tcp_t *t, void *ctx, sliver_wg_tcp_spare_rx_fn rx,
                             sliver_wg_tcp_spare_tick_fn tick) {
  if (t == NULL) {
    return;
  }
  sliver_mutex_lock(t->lock);
  t->spare = ctx;
  t->spare_rx = rx;
  t->spare_tick = tick;
  sliver_mutex_unlock(t->lock);
}

long sliver_wg_tcp_write(sliver_wg_tcp_t *t, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;

  if (t == NULL || t->lock == NULL) {
    return -1;
  }
  for (;;) {
    size_t free_space;
    size_t n;
    sliver_mutex_lock(t->lock);
    if (t->state != 2 || t->failed) {
      sliver_mutex_unlock(t->lock);
      return -1;
    }
    free_space = WG_TCP_TX_CAP - t->tx_len;
    if (free_space > 0 && off < len) {
      n = len - off < free_space ? len - off : free_space;
      if (t->tx_len + n > t->tx_cap) {
        size_t ncap = t->tx_cap == 0 ? 4096 : t->tx_cap * 2;
        uint8_t *nb;
        while (ncap < t->tx_len + n) {
          ncap *= 2;
        }
        if (ncap > WG_TCP_TX_CAP) {
          ncap = WG_TCP_TX_CAP;
        }
        nb = (uint8_t *)realloc(t->tx, ncap);
        if (nb == NULL) {
          sliver_mutex_unlock(t->lock);
          return -1;
        }
        t->tx = nb;
        t->tx_cap = ncap;
      }
      memcpy(t->tx + t->tx_len, p + off, n);
      t->tx_len += n;
      off += n;
      (void)tcp_flush(t);
    }
    if (off >= len) {
      sliver_mutex_unlock(t->lock);
      return (long)len;
    }
    /* Buffer is full: poll for ACKs for a short slice without holding the lock while sleeping,
     * so the yamux reader thread is not starved by a blocked writer. */
    (void)tcp_pump_locked(t, 20);
    sliver_mutex_unlock(t->lock);
    sliver_sleep_ms(5);
  }
}

long sliver_wg_tcp_read(sliver_wg_tcp_t *t, void *buf, size_t len) {
  uint8_t *out = (uint8_t *)buf;
  uint64_t deadline;
  size_t n;

  if (t == NULL || t->lock == NULL || buf == NULL) {
    return -1;
  }
  /* Mirror the TLS transport: -2 means "nothing available yet" after one short poll
   * window, so yamux keeps its partial header and retries; -1 is a fatal transport
   * error. Returning -1 on an idle timeout made yamux fail the session after ~30 s
   * without traffic (server: "yamux: keepalive failed: i/o deadline reached"). */
  deadline = sliver_now_ms() + 100;
  for (;;) {
    sliver_mutex_lock(t->lock);
    if (t->rx_len > 0) {
      n = t->rx_len < len ? t->rx_len : len;
      memcpy(out, t->rx, n);
      memmove(t->rx, t->rx + n, t->rx_len - n);
      t->rx_len -= n;
      sliver_mutex_unlock(t->lock);
      return (long)n;
    }
    if (t->failed) {
      sliver_mutex_unlock(t->lock);
      return -1;
    }
    if (t->peer_closed || t->state != 2) {
      sliver_mutex_unlock(t->lock);
      return 0;
    }
    if (sliver_now_ms() >= deadline) {
      sliver_mutex_unlock(t->lock);
      return -2;
    }
    /* Poll for at most ~40 ms while holding the state lock, then release it briefly
     * so concurrent senders (heartbeat thread, handlers) can use the tunnel. */
    (void)tcp_pump_locked(t, 40);
    sliver_mutex_unlock(t->lock);
    sliver_sleep_ms(5);
  }
}

int sliver_wg_tcp_is_open(sliver_wg_tcp_t *t) {
  int open;
  if (t == NULL || t->lock == NULL) {
    return 0;
  }
  sliver_mutex_lock(t->lock);
  open = t->state == 2 && !t->peer_closed && !t->failed;
  sliver_mutex_unlock(t->lock);
  return open;
}

void sliver_wg_tcp_close(sliver_wg_tcp_t *t) {
  if (t == NULL) {
    return;
  }
  if (t->lock != NULL) {
    sliver_mutex_lock(t->lock);
    if (t->state == 2 && !t->failed) {
      (void)tcp_send_seg(t, F_FIN | F_ACK, t->snd_nxt, t->rcv_nxt, NULL, 0, 0);
      t->snd_nxt++;
    }
    t->state = 3;
    sliver_mutex_unlock(t->lock);
    sliver_mutex_destroy(t->lock);
  }
  free(t->rx);
  free(t->tx);
  free(t);
}
