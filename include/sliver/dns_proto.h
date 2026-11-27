/* sliver/dns_proto.h - dnspb.DNSMessage codec (DNS C2).
 *
 * The wire type is protobuf/dnspb/dns.proto:
 *
 *   DNSMessage { Type=1(enum) ID=2(uint32) Start=3 Stop=4 Size=5 Data=6(bytes) }
 *
 * One DNSMessage travels base32-encoded as the query name (split into <=63 char
 * labels) and its answer comes back as a TXT record holding the bytes
 * base64-encoded with Sliver's custom alphabet. See
 * docs/refactor/26-dns-wg-transport-plan.md for the full conversation.
 */
#ifndef SLIVER_DNS_PROTO_H
#define SLIVER_DNS_PROTO_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* dnspb.DNSMessageType */
#define SLIVER_DNS_NOP 0u
#define SLIVER_DNS_INIT 2u
#define SLIVER_DNS_POLL 3u
#define SLIVER_DNS_CLOSE 4u
#define SLIVER_DNS_MANIFEST 6u
#define SLIVER_DNS_DATA_TO_IMPLANT 7u
#define SLIVER_DNS_DATA_FROM_IMPLANT 8u
#define SLIVER_DNS_CLEAR 9u

typedef struct {
  uint32_t type;
  uint32_t id;
  uint32_t start;
  uint32_t stop;
  uint32_t size;
  const unsigned char *data; /* points into the decoded buffer */
  size_t data_len;
} sliver_dns_msg_t;

int sliver_dns_msg_encode(sliver_buf_t *out, const sliver_dns_msg_t *msg);
int sliver_dns_msg_decode(const void *data, size_t len, sliver_dns_msg_t *out);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_DNS_PROTO_H */
