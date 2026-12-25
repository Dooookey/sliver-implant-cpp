/* tests/unit/test_wg_noise.c - stage B of the WireGuard transport: Noise_IK initiator.
 *
 * Known-answer vectors generated with a Go reference that mirrors
 * vendor/golang.zx2c4.com/wireguard/device/noise-protocol.go (Go's own x/crypto
 * blake2s / chacha20poly1305 / curve25519 packages), fixed keys + ephemeral + timestamp:
 *   - BLAKE2s("abc") / BLAKE2s("") digests
 *   - the 148-byte handshake initiation must match byte for byte (incl. MAC1)
 *   - consuming the 92-byte response must yield the Go-derived send/recv keys
 *   - a transport packet sealed by the C code must equal the Go ciphertext (len 16 -> 48 bytes)
 *   - the C code must decrypt the Go responder-to-initiator packet
 *   - an empty (keepalive) packet with counter 1 must match
 *   - a tampered response is rejected and leaves the state as "initiation created"
 */
#include "sliver/blake2s.h"
#include "sliver/wg_noise.h"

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

static int hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static size_t hex2bin(const char *hex, unsigned char *out, size_t cap) {
  size_t n = 0;
  size_t i = 0;
  while (hex[i] != 0 && hex[i + 1] != 0 && n < cap) {
    int hi = hexval((unsigned char)hex[i]);
    int lo = hexval((unsigned char)hex[i + 1]);
    if (hi < 0 || lo < 0) {
      return 0;
    }
    out[n++] = (unsigned char)((hi << 4) | lo);
    i += 2;
  }
  return hex[i] == 0 ? n : 0;
}

static const char *B2S_ABC = "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982";
static const char *B2S_EMPTY = "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9";
static const char *INIT_PRIV = "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e6f";
static const char *INIT_PUB = "d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66";
static const char *RESP_PUB = "392d174a38b3b1beafaf1fe824870841c5fa531bc6eafdb6402c124664488c1c";
static const char *INIT_EPH_PRIV = "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadae6f";
static const char *INIT_CHAIN = "60e26daef327efc02ec335e2a025d2d016eb4206f87277f52d38d1988b78cd36";
static const char *INIT_HASH = "2211b361081ac566691243db458ad5322d9c6c662293e8b70ee19c65ba079ef3";
static const char *INIT_MSG =
    "01000000443322119fd7ad6dcff4298dd3f96d5b1b2af910a0535b1488d7f8fabb349a982880b6157828e8"
    "c6445ff1323b3430545d78e25210ba668b83edf5ad470f2d1272ebea5e6eb99e9cea534b176858184ad2ce87"
    "fdb9f4f136774cad7bf78a8957711b230f3c3a0fd708de5c1efbf526b482f35f2d6def761a92052d5ee3d31e"
    "a200000000000000000000000000000000";
static const char *RESP_MSG =
    "020000008877665544332211dc2cca31e8e43bbd91dff7e475cca3347eb478107d5bd765aba4ae4a"
    "30c35d443e0005517640f597be66b23107d6b6dd6e86856d64a2be75d66a608fd4b73a2e00000000"
    "000000000000000000000000";
static const char *SEND_KEY = "0e4cbdd40f44bdf304bb28a2e562dfba1c8d74617cfd79953ca6d791dd02619b";
static const char *RECV_KEY = "a1025fe6dc32bae133ebaae7445202fa54b7e11e499abfaf70d6a161aa7f667c";
static const char *T_SEND_PKT =
    "0400000088776655000000000000000061600634f4b4c24e16e259bf4ee8aeecf8347d858dc38e9a1934c42f"
    "336fc647";
static const char *T_RECV_PKT =
    "04000000443322110000000000000000c83fb8006423cd5ec86b0d5f9829393ee77adef3c68535de4a81077"
    "49a96f7e1";
static const char *T_KEEPALIVE_PKT =
    "04000000887766550100000000000000ccaf2657de574242e25721ff294b2498";
static const char *TS_HEX = "40000000005f5e1000000001";

static int eq_hex(const unsigned char *bin, size_t len, const char *hex, const char *what) {
  unsigned char want[256];
  size_t wn;
  if (len > sizeof(want)) {
    check(0, what);
    return 0;
  }
  wn = hex2bin(hex, want, sizeof(want));
  if (wn != len || memcmp(bin, want, len) != 0) {
    check(0, what);
    return 0;
  }
  check(1, what);
  return 1;
}

int main(void) {
  unsigned char digest[32];
  unsigned char init_priv[32], init_pub[32], resp_pub[32], init_eph[32];
  unsigned char chain[32], hash[32], ts[12];
  unsigned char init_msg[SLIVER_WG_INIT_MSG_SIZE];
  unsigned char resp_msg[SLIVER_WG_RESP_MSG_SIZE];
  unsigned char tampered[SLIVER_WG_RESP_MSG_SIZE];
  unsigned char send_key[32], recv_key[32];
  unsigned char pkt[64];
  unsigned char plain[64];
  size_t plen = 0;
  sliver_wg_session_t s;

  (void)sliver_blake2s(digest, 32, NULL, 0, "abc", 3);
  eq_hex(digest, 32, B2S_ABC, "blake2s-256(\"abc\") matches the Go vector");
  (void)sliver_blake2s(digest, 32, NULL, 0, "", 0);
  eq_hex(digest, 32, B2S_EMPTY, "blake2s-256(\"\") matches the Go vector");

  sliver_wg_initial_state(chain, hash);
  eq_hex(chain, 32, INIT_CHAIN, "InitialChainKey matches");
  eq_hex(hash, 32, INIT_HASH, "InitialHash matches");

  (void)hex2bin(INIT_PRIV, init_priv, sizeof(init_priv));
  (void)hex2bin(INIT_EPH_PRIV, init_eph, sizeof(init_eph));
  (void)hex2bin(RESP_PUB, resp_pub, sizeof(resp_pub));
  (void)hex2bin(TS_HEX, ts, sizeof(ts));

  sliver_wg_x25519_pub(init_priv, init_pub);
  eq_hex(init_pub, 32, INIT_PUB, "X25519 public key of the static private key matches");

  if (sliver_wg_session_init(&s, init_priv, resp_pub) != 0) {
    check(0, "session init");
    return 1;
  }
  check(1, "session init");

  if (sliver_wg_handshake_initiate_det(&s, init_eph, ts, 0x11223344u, init_msg) != 0) {
    check(0, "handshake initiation");
    return 1;
  }
  eq_hex(init_msg, sizeof(init_msg), INIT_MSG, "handshake initiation matches the Go vector (148 bytes)");

  (void)hex2bin(RESP_MSG, resp_msg, sizeof(resp_msg));
  if (sliver_wg_handshake_consume_response(&s, resp_msg, sizeof(resp_msg)) != 0) {
    check(0, "consume response");
    return 1;
  }
  check(1, "consume response");
  eq_hex(s.send_key, 32, SEND_KEY, "initiator send_key matches the Go derivation");
  eq_hex(s.recv_key, 32, RECV_KEY, "initiator recv_key matches the Go derivation");
  check(s.remote_index == 0x55667788u, "remote index taken from the response sender");

  if (sliver_wg_transport_seal(&s, (const unsigned char *)"SLIVER-WG-TEST!!", 16, pkt, sizeof(pkt),
                               &plen) != 0 ||
      plen != 48) {
    check(0, "transport seal");
    return 1;
  }
  eq_hex(pkt, plen, T_SEND_PKT, "transport packet (counter 0) matches the Go ciphertext");

  /* Keepalive: empty plaintext, next counter (1). */
  if (sliver_wg_transport_seal(&s, NULL, 0, pkt, sizeof(pkt), &plen) != 0 || plen != 32) {
    check(0, "keepalive seal");
    return 1;
  }
  eq_hex(pkt, plen, T_KEEPALIVE_PKT, "keepalive packet (counter 1) matches the Go ciphertext");

  /* Inbound: Go responder -> initiator packet, decrypted with recv_key. */
  {
    unsigned char rpkt[64];
    size_t rlen = hex2bin(T_RECV_PKT, rpkt, sizeof(rpkt));
    if (sliver_wg_transport_open(&s, rpkt, rlen, plain, sizeof(plain), &plen) != 0) {
      check(0, "transport open (responder -> initiator)");
    } else {
      check(plen == 16 && memcmp(plain, "FROM-RESPONDER!!", 16) == 0,
            "responder -> initiator transport packet decrypts to the expected plaintext");
    }
  }

  /* Tampered response: reject, state stays "initiation created". */
  memcpy(tampered, resp_msg, sizeof(tampered));
  tampered[50] ^= 0x01; /* inside the encrypted empty field (offset 44..60) */
  if (sliver_wg_handshake_initiate_det(&s, init_eph, ts, 0x11223344u, init_msg) == 0) {
    check(sliver_wg_handshake_consume_response(&s, tampered, sizeof(tampered)) == -1,
          "tampered response is rejected");
    check(s.state == 1, "state stays initiation-created after a rejected response");
  } else {
    check(0, "re-initiate for tamper test");
  }

  /* Consume without an initiation -> rejected. */
  {
    sliver_wg_session_t fresh;
    if (sliver_wg_session_init(&fresh, init_priv, resp_pub) == 0) {
      check(sliver_wg_handshake_consume_response(&fresh, resp_msg, sizeof(resp_msg)) == -1,
            "response before initiation is rejected");
    }
  }

  /* --- P-C1: cookie / MAC2 ---------------------------------------------------- */
  {
    sliver_wg_session_t cs;
    unsigned char cinit[SLIVER_WG_INIT_MSG_SIZE];
    unsigned char creply[SLIVER_WG_COOKIE_REPLY_SIZE];
    unsigned char cookie[16];
    unsigned char bad[SLIVER_WG_COOKIE_REPLY_SIZE];
    static const char *COOKIE_HEX = "00112233445566778899aabbccddeeff";
    static const char *REPLY_HEX =
        "0300000044332211000102030405060708090a0b0c0d0e0f1011121314151617"
        "f086408b5f7a3765ce3959aca9dbd5e1be9db711c954559d046929a4a3bf0c1e";
    (void)hex2bin(COOKIE_HEX, cookie, sizeof(cookie));
    if (sliver_wg_session_init(&cs, init_priv, resp_pub) != 0) {
      check(0, "cookie: session init");
    } else {
      sliver_wg_set_cookie(&cs, cookie);
      if (sliver_wg_handshake_initiate_det(&cs, init_eph, ts, 0x11223344u, cinit) != 0) {
        check(0, "cookie: initiation");
      } else {
        /* keyed BLAKE2s-128(cookie, msg[:132]) from Go x/crypto/blake2s */
        eq_hex(cinit + 132, 16, "6565f211a734b3f3e3d1b32187f6b5d0",
               "MAC2 = keyed BLAKE2s-128(cookie, msg[:132]) matches the Go vector");
        check(memcmp(cinit + 116, init_msg + 116, 16) == 0,
              "MAC1 is unchanged by the cookie");
        check(hex2bin(REPLY_HEX, creply, sizeof(creply)) == sizeof(creply) &&
                  sliver_wg_consume_cookie_reply(&cs, creply, sizeof(creply)) == 0 &&
                  memcmp(cs.cookie, cookie, 16) == 0,
              "cookie reply decrypts (XChaCha20-Poly1305, AAD=MAC1) to the expected cookie");
        memcpy(bad, creply, sizeof(bad));
        bad[40] ^= 1;
        memset(cs.cookie, 0, sizeof(cs.cookie));
        check(sliver_wg_consume_cookie_reply(&cs, bad, sizeof(bad)) == -1 && cs.cookie[0] == 0,
              "tampered cookie reply is rejected and leaves the cookie alone");
      }
    }
  }

  /* --- P-C2: replay window ---------------------------------------------------- */
  {
    sliver_wg_session_t tx;
    sliver_wg_session_t rx;
    unsigned char tmpmsg[SLIVER_WG_INIT_MSG_SIZE];
    unsigned char rp[5][64];
    size_t rpl[5];
    unsigned char kp[64];
    unsigned char out[64];
    size_t ol = 0;
    size_t kl = 0;
    int i;

    /* Fresh derived keypair (the tamper test above put s back into state 1). */
    (void)sliver_wg_session_init(&tx, init_priv, resp_pub);
    (void)sliver_wg_handshake_initiate_det(&tx, init_eph, ts, 0x11223344u, tmpmsg);
    (void)sliver_wg_handshake_consume_response(&tx, resp_msg, sizeof(resp_msg));
    rx = tx;
    rx.local_index = tx.remote_index;
    /* The responder half decrypts initiator->responder packets with out1 (the initiator's send_key). */
    memcpy(rx.recv_key, tx.send_key, 32);
    sliver_wg_replay_reset(&rx);
    tx.send_counter = 0;
    for (i = 0; i < 5; ++i) {
      if (sliver_wg_transport_seal(&tx, (const unsigned char *)"REPLAY-TEST-16B!", 16, rp[i],
                                   sizeof(rp[i]), &rpl[i]) != 0) {
        check(0, "replay: seal helper");
      }
    }
    check(sliver_wg_transport_open(&rx, rp[0], rpl[0], out, sizeof(out), &ol) == 0,
          "replay: in-order counter 0 accepted");
    check(sliver_wg_transport_open(&rx, rp[3], rpl[3], out, sizeof(out), &ol) == 0,
          "replay: later counter 3 accepted out of order");
    check(sliver_wg_transport_open(&rx, rp[1], rpl[1], out, sizeof(out), &ol) == 0,
          "replay: skipped counter 1 accepted later");
    check(sliver_wg_transport_open(&rx, rp[3], rpl[3], out, sizeof(out), &ol) == -1,
          "replay: duplicate counter 3 rejected");
    check(sliver_wg_transport_open(&rx, rp[2], rpl[2], out, sizeof(out), &ol) == 0,
          "replay: counter 2 accepted");
    check(sliver_wg_transport_open(&rx, rp[4], rpl[4], out, sizeof(out), &ol) == 0,
          "replay: counter 4 accepted");
    for (i = 0; i < 2100; ++i) {
      if (sliver_wg_transport_seal(&tx, NULL, 0, kp, sizeof(kp), &kl) != 0 ||
          sliver_wg_transport_open(&rx, kp, kl, out, sizeof(out), &ol) != 0) {
        break;
      }
    }
    check(i == 2100, "replay: 2100 consecutive keepalive counters accepted");
    check(sliver_wg_transport_open(&rx, rp[0], rpl[0], out, sizeof(out), &ol) == -1,
          "replay: counter older than the 2048 window rejected");
  }

  if (failures == 0) {
    printf("wg noise checks passed\n");
    return 0;
  }
  printf("%d wg noise check(s) failed\n", failures);
  return 1;
}
