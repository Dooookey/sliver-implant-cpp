/* src/transport/channel_dns.c - DNS C2 channel (POLL) - seam only.
 *
 * Why this file exists at all: the scheduler (modes/) must never learn that a new
 * transport showed up, so the factory in channel.c needs a symbol to call. Keeping
 * the seam here means implementing DNS is "fill in this file", not "add a branch
 * in three places".
 *
 * What is already true on the C side (verified against the Go implant):
 *   - the crypto/session layer is the same as HTTP C2: age key exchange
 *     (sliver_age_keyex_to_server_config) + CipherContext (gzip+Aead), and the
 *     downstream direction is signature checked exactly like the HTTP poll body
 *     (implant/sliver/cryptography CipherContext.Decrypt);
 *   - base32 is the encoder used for the query subdata, and the C port already
 *     matches util/encoders byte for byte (sliver_encoder_encode BASE32);
 *   - the dispatch seam is a POLL channel, so `poll()` in channel.h (batching) is
 *     what a DNS implementation should use; the scheduler needs no change.
 *
 * What is missing (see docs/refactor/26-dns-wg-transport-plan.md):
 *   - dnspb message framing (DNSMessage{ ID, Type, Size, ... } with
 *     SESSION_INIT / SESSION / POLL / CLEAR etc.),
 *   - subdomain splitting with the 254 byte budget and the per-query metadata
 *     (Type 2B, ID 4B, Start 4B, Stop 4B, Size 4B -> ~60 bytes of payload),
 *   - TXT (or AAAA when NoTXT) query construction and answer parsing,
 *   - resolver discovery (resolv.conf / system API) plus the worker fan-out.
 *
 * Until those land, dialling a dns:// URL fails loudly: silently treating it as
 * another transport would look like a working build that never checks in.
 */
#include "sliver/channel.h"

#include <stdio.h>

#include "sliver/log.h"

int sliver_channel_dns_dial(const char *c2_url, const char *age_private_key,
                            const char *server_minisign_pubkey, sliver_channel_t **out,
                            char *err, size_t err_len) {
  (void)age_private_key;
  (void)server_minisign_pubkey;
  if (out != NULL) {
    *out = NULL;
  }
  LOG_WARN("dns: transport not implemented yet (dnspb wire + resolver discovery)");
  if (err != NULL && err_len != 0) {
    (void)snprintf(err, err_len,
                   "dns: transport not implemented yet (%s) - see "
                   "docs/refactor/26-dns-wg-transport-plan.md",
                   c2_url != NULL ? c2_url : "dns://");
  }
  return -1;
}
