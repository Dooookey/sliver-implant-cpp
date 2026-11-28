/* src/transport/dns_resolvers.c - parsing of the dns:// resolver list.
 *
 * Kept out of channel_dns.c so the syntax can be unit tested without opening a
 * socket: "a[:port][,b[:port]]...", IPv6 literals in brackets.
 */
#include "sliver/channel.h"

#include <stdlib.h>
#include <string.h>

int sliver_dns_parse_resolvers(const char *value, size_t value_len, char hosts[][128],
                               uint16_t *ports, size_t max) {
  const char *p;
  const char *end;
  size_t count = 0;

  if (value == NULL || hosts == NULL || ports == NULL || max == 0) {
    return -1;
  }
  p = value;
  end = value + value_len;
  while (p < end && count < max) {
    const char *comma = p;
    char entry[128];
    size_t len;
    uint16_t port = 53;

    while (comma < end && *comma != ',') {
      comma++;
    }
    len = (size_t)(comma - p);
    if (len == 0 || len >= sizeof(entry)) {
      return -1;
    }
    memcpy(entry, p, len);
    entry[len] = '\0';

    {
      char *colon = strrchr(entry, ':');
      char *bracket = strchr(entry, ']');
      if (colon != NULL && (bracket == NULL || colon > bracket)) {
        *colon = '\0';
        port = (uint16_t)strtoul(colon + 1, NULL, 10);
      }
    }
    {
      size_t hl = strlen(entry);
      if (entry[0] == '[' && hl > 1 && entry[hl - 1] == ']') {
        memmove(entry, entry + 1, hl - 2);
        entry[hl - 2] = '\0';
      }
    }
    if (entry[0] == '\0' || strlen(entry) >= 128) {
      return -1;
    }
    (void)strncpy(hosts[count], entry, 127);
    hosts[count][127] = '\0';
    ports[count] = port;
    count++;
    p = comma < end ? comma + 1 : end;
  }
  return (int)count;
}