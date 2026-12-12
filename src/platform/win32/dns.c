/* src/platform/win32/dns.c - system resolver discovery (GetAdaptersAddresses). */
#if !defined(_WIN32)
#error "src/platform/win32/dns.c must only be compiled for win32 targets"
#endif

#include "sliver/platform.h"

#include <winsock2.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>

#include <stdlib.h>

#include "sliver/log.h"

int sliver_dns_system_resolvers(char out[][128], size_t max) {
  ULONG size = 0;
  IP_ADAPTER_ADDRESSES *addrs;
  IP_ADAPTER_ADDRESSES *a;
  int count = 0;
  DWORD rc;

  if (out == NULL || max == 0) {
    return -1;
  }
  /* First call sizes the buffer (it fails with ERROR_BUFFER_OVERFLOW by design). */
  rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, NULL,
                            NULL, &size);
  if (size == 0) {
    LOG_DEBUG("dns: GetAdaptersAddresses sizing failed (%lu)", (unsigned long)rc);
    return 0;
  }
  addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
  if (addrs == NULL) {
    return -1;
  }
  rc = GetAdaptersAddresses(AF_INET, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST, NULL,
                            addrs, &size);
  if (rc != ERROR_SUCCESS) {
    LOG_DEBUG("dns: GetAdaptersAddresses failed (%lu)", (unsigned long)rc);
    free(addrs);
    return 0;
  }
  for (a = addrs; a != NULL && count < (int)max; a = a->Next) {
    IP_ADAPTER_DNS_SERVER_ADDRESS *dns;
    if (a->OperStatus != IfOperStatusUp) {
      continue;
    }
    for (dns = a->FirstDnsServerAddress; dns != NULL && count < (int)max; dns = dns->Next) {
      struct sockaddr_in *sin;
      if (dns->Address.lpSockaddr == NULL ||
          dns->Address.lpSockaddr->sa_family != AF_INET) {
        continue; /* the DNS transport is IPv4-only for now */
      }
      sin = (struct sockaddr_in *)dns->Address.lpSockaddr;
      if (InetNtopA(AF_INET, &sin->sin_addr, out[count], 128) == NULL) {
        continue;
      }
      LOG_DEBUG("dns: system resolver %s (adapter %ls)", out[count], a->FriendlyName);
      count++;
    }
  }
  (void)free(addrs);
  return count;
}
