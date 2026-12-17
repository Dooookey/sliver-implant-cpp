/* src/platform/win32/net.c - blocking TCP sockets (Win32). */
#if !defined(_WIN32)
#error "src/platform/win32/net.c must only be compiled for win32 targets"
#endif

#include "sliver/platform.h"
#include "sliver/proc.h"
#include "sliver/token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <tlhelp32.h>
#include <tcpmib.h>
#include <mstcpip.h>

struct sliver_socket {
  SOCKET fd;
};

sliver_socket_t *sliver_tcp_connect(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  SOCKET fd = INVALID_SOCKET;

  if (host == NULL) {
    return NULL;
  }
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
  if (getaddrinfo(host, service, &hints, &res) != 0) {
    return NULL;
  }
  for (it = res; it != NULL; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd == INVALID_SOCKET) {
      continue;
    }
    /* Never hand the C2 socket to a spawned child: a killed implant would
     * otherwise leave the connection (and the session) alive. */
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
    if (connect(fd, it->ai_addr, (int)it->ai_addrlen) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = INVALID_SOCKET;
      }
      break;
    }
    closesocket(fd);
    fd = INVALID_SOCKET;
  }
  freeaddrinfo(res);
  if (fd != INVALID_SOCKET) {
    closesocket(fd);
  }
  return sock;
}

sliver_socket_t *sliver_tcp_listen(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  SOCKET fd = INVALID_SOCKET;
  const char *node = (host != NULL && host[0] != '\0') ? host : NULL;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_protocol = IPPROTO_TCP;
  hints.ai_flags = AI_PASSIVE;
  (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
  if (getaddrinfo(node, service, &hints, &res) != 0) {
    return NULL;
  }
  for (it = res; it != NULL; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd == INVALID_SOCKET) {
      continue;
    }
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
    if (bind(fd, it->ai_addr, (int)it->ai_addrlen) == 0 && listen(fd, SOMAXCONN) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = INVALID_SOCKET;
      }
      break;
    }
    closesocket(fd);
    fd = INVALID_SOCKET;
  }
  freeaddrinfo(res);
  if (fd != INVALID_SOCKET) {
    closesocket(fd);
  }
  return sock;
}

sliver_socket_t *sliver_tcp_accept(sliver_socket_t *listener, int timeout_ms) {
  fd_set rfds;
  struct timeval tv;
  SOCKET fd;
  sliver_socket_t *sock;
  int rc;

  if (listener == NULL) {
    return NULL;
  }
  if (timeout_ms < 0) {
    timeout_ms = 0;
  }
  FD_ZERO(&rfds);
  FD_SET(listener->fd, &rfds);
  tv.tv_sec = timeout_ms / 1000;
  tv.tv_usec = (timeout_ms % 1000) * 1000;
  rc = select(0, &rfds, NULL, NULL, &tv);
  if (rc <= 0) {
    return NULL;
  }
  fd = accept(listener->fd, NULL, NULL);
  if (fd == INVALID_SOCKET) {
    return NULL;
  }
  (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
  sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
  if (sock == NULL) {
    closesocket(fd);
    return NULL;
  }
  sock->fd = fd;
  return sock;
}

void sliver_socket_set_keepalive(sliver_socket_t *s, int enable, int period_seconds) {
  BOOL on = enable ? 1 : 0;
  struct tcp_keepalive ka;
  DWORD bytes = 0;

  if (s == NULL) {
    return;
  }
  (void)setsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, (int)sizeof(on));
  if (!enable) {
    return;
  }
  if (period_seconds <= 0) {
    period_seconds = 30;
  }
  memset(&ka, 0, sizeof(ka));
  ka.onoff = 1;
  ka.keepalivetime = (ULONG)period_seconds * 1000u;
  ka.keepaliveinterval = 1000u;
  (void)WSAIoctl(s->fd, SIO_KEEPALIVE_VALS, &ka, sizeof(ka), NULL, 0, &bytes, NULL, NULL);
}

sliver_socket_t *sliver_udp_open(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  SOCKET fd = INVALID_SOCKET;

  if (host == NULL) {
    return NULL;
  }
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  hints.ai_protocol = IPPROTO_UDP;
  (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
  if (getaddrinfo(host, service, &hints, &res) != 0) {
    return NULL;
  }
  for (it = res; it != NULL; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd == INVALID_SOCKET) {
      continue;
    }
    (void)SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
    /* Connecting keeps send/recv usable and makes the OS drop stray datagrams
     * from anything but the resolver. */
    if (connect(fd, it->ai_addr, (int)it->ai_addrlen) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = INVALID_SOCKET;
      }
      break;
    }
    closesocket(fd);
    fd = INVALID_SOCKET;
  }
  freeaddrinfo(res);
  if (fd != INVALID_SOCKET) {
    closesocket(fd);
  }
  return sock;
}

long sliver_socket_send(sliver_socket_t *s, const void *buf, size_t len) {
  int n;
  if (s == NULL || buf == NULL) {
    return -1;
  }
  n = send(s->fd, (const char *)buf, (int)len, 0);
  if (n == SOCKET_ERROR) {
    int err = WSAGetLastError();
    if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
      return -2; /* send buffer full / send timeout: retry later */
    }
    return -1;
  }
  return (long)n;
}

long sliver_socket_recv(sliver_socket_t *s, void *buf, size_t len) {
  int n;
  if (s == NULL || buf == NULL) {
    return -1;
  }
  n = recv(s->fd, (char *)buf, (int)len, 0);
  if (n == SOCKET_ERROR) {
    int err = WSAGetLastError();
    if (err == WSAETIMEDOUT || err == WSAEWOULDBLOCK) {
      return -2; /* receive timeout: nothing available yet */
    }
    /* WSAECONNRESET / WSAENETDOWN / ...: the peer is gone for good. */
    return -1;
  }
  return (long)n;
}

void sliver_socket_shutdown(sliver_socket_t *s) {
  if (s == NULL) {
    return;
  }
  (void)shutdown(s->fd, SD_BOTH);
}

void sliver_socket_close(sliver_socket_t *s) {
  if (s == NULL) {
    return;
  }
  closesocket(s->fd);
  free(s);
}

/* --- identity helpers --------------------------------------------------- */
int sliver_hostname(char *buf, size_t cap) {
  DWORD len;
  if (buf == NULL || cap == 0) {
    return -1;
  }
  len = (DWORD)cap;
  if (!GetComputerNameA(buf, &len)) {
    return -1;
  }
  buf[cap - 1] = '\0';
  return 0;
}

int sliver_username(char *buf, size_t cap) {
  /* The Go implant registers the account as DOMAIN\user, and that string is what `sessions` and
   * whoami's "Logon ID" line show. A bare USERNAME made our sessions read "Dokey" where the
   * official implant reads "DESKTOP-X\Dokey". */
  const char *domain;
  const char *user;

  if (buf == NULL || cap == 0) {
    return -1;
  }
  domain = getenv("USERDOMAIN");
  user = getenv("USERNAME");
  if (user != NULL && user[0] != '\0') {
    if (domain != NULL && domain[0] != '\0') {
      (void)snprintf(buf, cap, "%s\\%s", domain, user);
    } else {
      (void)snprintf(buf, cap, "%s", user);
    }
    return 0;
  }
  /* No environment (service context): resolve the token's owner SID instead. */
  return sliver_token_owner(buf, cap);
}

/* The account SID of the token in effect, as a string: this is what Go's user.Current() reports on
 * Windows for both Uid and Gid. */
static int token_sid_string(char *buf, size_t cap) {
  HANDLE token = NULL;
  TOKEN_USER *user = NULL;
  DWORD size = 0;
  int rc = -1;

  if (buf == NULL || cap == 0) {
    return -1;
  }
  buf[0] = 0;
  if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) &&
      !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    return -1;
  }
  (void)GetTokenInformation(token, TokenUser, NULL, 0, &size);
  if (size != 0) {
    user = (TOKEN_USER *)malloc(size);
  }
  if (user != NULL && GetTokenInformation(token, TokenUser, user, size, &size)) {
    /* S-1-5-21-... assembled from the raw SID layout. The SID helper API needs headers that clash
     * with the ordering this file uses, and the layout is three fixed fields plus a DWORD array:
     * revision, sub-authority count, 6-byte authority, then the sub-authorities little-endian. */
    const unsigned char *raw = (const unsigned char *)user->User.Sid;
    unsigned revision;
    unsigned count;
    const unsigned char *authority;
    const unsigned char *subs;
    size_t used;
    unsigned i;

    /* A SID always starts with the revision byte; a zero revision means the buffer is not a SID. */
    revision = raw[0];
    if (revision == 0 || revision > 15) {
      free(user);
      (void)CloseHandle(token);
      return -1;
    }
    count = raw[1];
    authority = raw + 2;
    subs = raw + 8;
    used = (size_t)snprintf(buf, cap, "S-%u-", revision);
    if (authority[0] == 0 && authority[1] == 0) {
      unsigned long value = ((unsigned long)authority[2] << 24) | ((unsigned long)authority[3] << 16) |
                            ((unsigned long)authority[4] << 8) | (unsigned long)authority[5];
      used += (size_t)snprintf(buf + used, cap > used ? cap - used : 0, "%lu", value);
    } else {
      used += (size_t)snprintf(buf + used, cap > used ? cap - used : 0, "0x%02x%02x%02x%02x%02x%02x",
                               authority[0], authority[1], authority[2], authority[3], authority[4],
                               authority[5]);
    }
    for (i = 0; i < count && used < cap; ++i) {
      unsigned long sub = (unsigned long)subs[i * 4] | ((unsigned long)subs[i * 4 + 1] << 8) |
                          ((unsigned long)subs[i * 4 + 2] << 16) |
                          ((unsigned long)subs[i * 4 + 3] << 24);
      used += (size_t)snprintf(buf + used, cap - used, "-%lu", sub);
    }
    rc = 0;
  }
  free(user);
  (void)CloseHandle(token);
  return rc;
}

int sliver_uid(char *buf, size_t cap) { return token_sid_string(buf, cap); }
int sliver_gid(char *buf, size_t cap) { return token_sid_string(buf, cap); }

unsigned sliver_current_pid(void) { return (unsigned)GetCurrentProcessId(); }

void sliver_socket_set_recv_timeout(sliver_socket_t *s, int ms) {
  DWORD tv;
  if (s == NULL) {
    return;
  }
  tv = (DWORD)ms;
  (void)setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
}

void sliver_socket_set_send_timeout(sliver_socket_t *s, int ms) {
  DWORD tv;
  if (s == NULL) {
    return;
  }
  tv = (DWORD)ms;
  (void)setsockopt(s->fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
}


/* --- interfaces (ifconfig) ---------------------------------------------- */
int sliver_net_list(sliver_iface_t *out, int max) {
  ULONG size = 0;
  IP_ADAPTER_ADDRESSES *addrs;
  IP_ADAPTER_ADDRESSES *cur;
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                           GAA_FLAG_SKIP_DNS_SERVER,
                           NULL, NULL, &size) != ERROR_BUFFER_OVERFLOW) {
    return -1;
  }
  addrs = (IP_ADAPTER_ADDRESSES *)malloc(size);
  if (addrs == NULL) {
    return -1;
  }
  if (GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                           GAA_FLAG_SKIP_DNS_SERVER,
                           NULL, addrs, &size) != NO_ERROR) {
    free(addrs);
    return -1;
  }
  for (cur = addrs; cur != NULL && count < max; cur = cur->Next) {
    IP_ADAPTER_UNICAST_ADDRESS *ua;
    sliver_iface_t *it = &out[count];
    memset(it, 0, sizeof(*it));
    it->index = (int)cur->IfIndex;
    if (cur->FriendlyName != NULL && cur->FriendlyName[0] != 0) {
      (void)WideCharToMultiByte(CP_UTF8, 0, cur->FriendlyName, -1, it->name, (int)sizeof(it->name),
                                NULL, NULL);
    } else {
      (void)snprintf(it->name, sizeof(it->name), "%s",
                     cur->AdapterName != NULL ? cur->AdapterName : "");
    }
    if (cur->PhysicalAddressLength >= 6) {
      (void)snprintf(it->mac, sizeof(it->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                     cur->PhysicalAddress[0], cur->PhysicalAddress[1], cur->PhysicalAddress[2],
                     cur->PhysicalAddress[3], cur->PhysicalAddress[4], cur->PhysicalAddress[5]);
    }
    for (ua = cur->FirstUnicastAddress; ua != NULL && it->ip_count < 8; ua = ua->Next) {
      char host[64];
      if (getnameinfo(ua->Address.lpSockaddr, ua->Address.iSockaddrLength, host, sizeof(host),
                      NULL, 0, NI_NUMERICHOST) == 0) {
        /* Sliver's client shows "addr/prefix" and uses the prefix to tell local
         * addresses apart (client/command/network/ifconfig.go); the Go implant
         * sends net.IPNet.String(). */
        (void)snprintf(it->ips[it->ip_count], sizeof(it->ips[0]), "%s/%u", host,
                       (unsigned)ua->OnLinkPrefixLength);
        it->ip_count++;
      }
    }
    count++;
  }
  free(addrs);
  return count;
}




/* --- sockets (netstat) --------------------------------------------------- */
static const char *tcp_state_name(DWORD state) {
  switch (state) {
    case 1: return "CLOSED";
    case 2: return "LISTEN";
    case 3: return "SYN_SENT";
    case 4: return "SYN_RCVD";
    case 5: return "ESTABLISHED";
    case 6: return "FIN_WAIT1";
    case 7: return "FIN_WAIT2";
    case 8: return "CLOSE_WAIT";
    case 9: return "CLOSING";
    case 10: return "LAST_ACK";
    case 11: return "TIME_WAIT";
    case 12: return "DELETE_TCB";
    default: return "UNKNOWN";
  }
}

static void format_v4(DWORD addr, char *out, size_t cap) {
  (void)snprintf(out, cap, "%u.%u.%u.%u", (unsigned)(addr & 0xff), (unsigned)((addr >> 8) & 0xff),
                 (unsigned)((addr >> 16) & 0xff), (unsigned)((addr >> 24) & 0xff));
}

int sliver_net_sockets(sliver_sock_t *out, int max) {
  DWORD size = 0;
  MIB_TCPTABLE_OWNER_PID *table;
  int count = 0;
  HANDLE snap = INVALID_HANDLE_VALUE;

  if (out == NULL || max <= 0) {
    return -1;
  }
  snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) !=
      ERROR_INSUFFICIENT_BUFFER) {
    if (snap != INVALID_HANDLE_VALUE) {
      (void)CloseHandle(snap);
    }
    return -1;
  }
  table = (MIB_TCPTABLE_OWNER_PID *)malloc(size);
  if (table == NULL) {
    if (snap != INVALID_HANDLE_VALUE) {
      (void)CloseHandle(snap);
    }
    return -1;
  }
  if (GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
    free(table);
    if (snap != INVALID_HANDLE_VALUE) {
      (void)CloseHandle(snap);
    }
    return -1;
  }
  for (DWORD i = 0; i < table->dwNumEntries && count < max; ++i) {
    MIB_TCPROW_OWNER_PID *row = &table->table[i];
    sliver_sock_t *e = &out[count];
    memset(e, 0, sizeof(*e));
    format_v4(row->dwLocalAddr, e->local_ip, sizeof(e->local_ip));
    e->local_port = (uint32_t)ntohs((u_short)row->dwLocalPort);
    format_v4(row->dwRemoteAddr, e->remote_ip, sizeof(e->remote_ip));
    e->remote_port = (uint32_t)ntohs((u_short)row->dwRemotePort);
    (void)snprintf(e->state, sizeof(e->state), "%s", tcp_state_name(row->dwState));
    e->pid = (int32_t)row->dwOwningPid;
    (void)snprintf(e->proto, sizeof(e->proto), "%s", "tcp");
    if (snap != INVALID_HANDLE_VALUE && e->pid > 0) {
      PROCESSENTRY32 pe;
      pe.dwSize = sizeof(pe);
      if (Process32First(snap, &pe)) {
        do {
          if (pe.th32ProcessID == (DWORD)e->pid) {
            (void)snprintf(e->exe, sizeof(e->exe), "%s", pe.szExeFile);
            break;
          }
        } while (Process32Next(snap, &pe));
      }
    }
    count++;
  }
  free(table);

  /* UDP: stateless, so no remote address/state; report the owning pid + exe. */
  {
    MIB_UDPTABLE_OWNER_PID *utable;
    DWORD usize = 0;
    if (GetExtendedUdpTable(NULL, &usize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) ==
            ERROR_INSUFFICIENT_BUFFER &&
        usize != 0) {
      utable = (MIB_UDPTABLE_OWNER_PID *)malloc(usize);
      if (utable != NULL) {
        if (GetExtendedUdpTable(utable, &usize, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) ==
            NO_ERROR) {
          for (DWORD i = 0; i < utable->dwNumEntries && count < max; ++i) {
            MIB_UDPROW_OWNER_PID *row = &utable->table[i];
            sliver_sock_t *e = &out[count];
            memset(e, 0, sizeof(*e));
            format_v4(row->dwLocalAddr, e->local_ip, sizeof(e->local_ip));
            e->local_port = (uint32_t)ntohs((u_short)row->dwLocalPort);
            (void)snprintf(e->remote_ip, sizeof(e->remote_ip), "%s", "0.0.0.0");
            e->remote_port = 0;
            e->state[0] = '\0';
            e->pid = (int32_t)row->dwOwningPid;
            (void)snprintf(e->proto, sizeof(e->proto), "%s", "udp");
            if (snap != INVALID_HANDLE_VALUE && e->pid > 0) {
              PROCESSENTRY32 pe;
              pe.dwSize = sizeof(pe);
              if (Process32First(snap, &pe)) {
                do {
                  if (pe.th32ProcessID == (DWORD)e->pid) {
                    (void)snprintf(e->exe, sizeof(e->exe), "%s", pe.szExeFile);
                    break;
                  }
                } while (Process32Next(snap, &pe));
              }
            }
            count++;
          }
        }
        free(utable);
      }
    }
  }

  if (snap != INVALID_HANDLE_VALUE) {
    (void)CloseHandle(snap);
  }
  return count;
}

int sliver_str_is_ipv4_literal(const char *host) {
  int octets = 0;
  int digits = 0;
  const char *p;

  if (host == NULL || *host == '\0') {
    return 0;
  }
  for (p = host; *p != '\0'; ++p) {
    if (*p >= '0' && *p <= '9') {
      if (++digits > 3) {
        return 0; /* not a valid octet */
      }
      continue;
    }
    if (*p == '.') {
      if (digits == 0) {
        return 0;
      }
      digits = 0;
      ++octets;
      if (octets > 3) {
        return 0;
      }
      continue;
    }
    return 0; /* any other character means this is a name, not an address */
  }
  return octets == 3 && digits > 0;
}
