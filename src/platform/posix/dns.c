/* src/platform/posix/dns.c - system resolver discovery (/etc/resolv.conf). */
#if !!defined(_WIN32)
#error "src/platform/posix/dns.c must only be compiled for posix targets"
#endif

#include "sliver/platform.h"

#include <stdio.h>
#include <string.h>

#include "sliver/log.h"

int sliver_dns_system_resolvers(char out[][128], size_t max) {
  FILE *f;
  char line[256];
  int count = 0;

  if (out == NULL || max == 0) {
    return -1;
  }
  f = fopen("/etc/resolv.conf", "r");
  if (f == NULL) {
    return 0;
  }
  while (count < (int)max && fgets(line, sizeof(line), f) != NULL) {
    char *p = line;
    while (*p == ' ' || *p == '\t') {
      p++;
    }
    if (strncmp(p, "nameserver", 10) != 0) {
      continue;
    }
    p += 10;
    while (*p == ' ' || *p == '\t') {
      p++;
    }
    {
      size_t len = strcspn(p, " \t\r\n");
      if (len == 0 || len >= 128) {
        continue;
      }
      memcpy(out[count], p, len);
      out[count][len] = '\0';
      if (strchr(out[count], ':') != NULL) {
        continue; /* IPv6 resolver: the transport is IPv4-only for now */
      }
      LOG_DEBUG("dns: system resolver %s", out[count]);
      count++;
    }
  }
  (void)fclose(f);
  return count;
}
