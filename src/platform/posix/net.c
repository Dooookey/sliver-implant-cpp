/* src/platform/posix/net.c - blocking TCP sockets (POSIX). */
#if !defined(_POSIX_C_SOURCE) || (_POSIX_C_SOURCE < 200809L)
#undef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#if !!defined(_WIN32)
#error "src/platform/posix/net.c must only be compiled for posix targets"
#endif

#include "sliver/platform.h"
#include "sliver/proc.h"

#include <netdb.h>
#if defined(__APPLE__)
#include <net/if_dl.h>
#endif
#include <errno.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h> /* struct timeval for SO_*TIMEO */
#include <pwd.h> /* getpwuid */
#include <unistd.h> /* geteuid */
#include <sys/types.h>
#if defined(__linux__)
#include <arpa/inet.h>
#include <netpacket/packet.h>
#endif
#include <unistd.h>

struct sliver_socket {
  int fd;
};

sliver_socket_t *sliver_udp_open(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  int fd = -1;

  if (host == NULL) {
    return NULL;
  }
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_DGRAM;
  (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
  if (getaddrinfo(host, service, &hints, &res) != 0) {
    return NULL;
  }
  for (it = res; it != NULL; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd < 0) {
      continue;
    }
    /* Connected UDP: send/recv work and datagrams from other peers are dropped. */
    if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = -1;
      }
      break;
    }
    (void)close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd >= 0) {
    (void)close(fd);
  }
  return sock;
}

sliver_socket_t *sliver_tcp_connect(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  int fd = -1;

  if (host == NULL) {
    return NULL;
  }
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  (void)snprintf(service, sizeof(service), "%u", (unsigned)port);
  if (getaddrinfo(host, service, &hints, &res) != 0) {
    return NULL;
  }
  for (it = res; it != NULL; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (fd < 0) {
      continue;
    }
    if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = -1;
      }
      break;
    }
    (void)close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd >= 0) {
    (void)close(fd);
  }
  return sock;
}

long sliver_socket_send(sliver_socket_t *s, const void *buf, size_t len) {
  ssize_t n;
  if (s == NULL) {
    return -1;
  }
  /* MSG_NOSIGNAL: a peer reset must not raise SIGPIPE and kill the implant. */
#ifdef MSG_NOSIGNAL
  n = send(s->fd, buf, len, MSG_NOSIGNAL);
#else
  n = send(s->fd, buf, len, 0);
#endif
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return -2; /* send buffer full / send timeout: retry later */
    }
    return -1;
  }
  return (long)n;
}

long sliver_socket_recv(sliver_socket_t *s, void *buf, size_t len) {
  ssize_t n;
  if (s == NULL || buf == NULL) {
    return -1;
  }
  n = recv(s->fd, buf, len, 0);
  if (n < 0) {
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
      return -2; /* receive timeout: nothing available yet */
    }
    /* ECONNRESET / ENETDOWN / ...: the peer is gone for good. */
    return -1;
  }
  return (long)n;
}

void sliver_socket_shutdown(sliver_socket_t *s) {
  if (s == NULL) {
    return;
  }
  (void)shutdown(s->fd, SHUT_RDWR);
}

void sliver_socket_close(sliver_socket_t *s) {
  if (s == NULL) {
    return;
  }
  (void)close(s->fd);
  free(s);
}

/* --- identity helpers --------------------------------------------------- */
#include <stdio.h>

int sliver_hostname(char *buf, size_t cap) {
  if (buf == NULL || cap == 0) {
    return -1;
  }
  if (gethostname(buf, cap) != 0) {
    return -1;
  }
  buf[cap - 1] = '\0';
  return 0;
}

int sliver_username(char *buf, size_t cap) {
  /* os/user.Current(): the passwd entry for the effective uid, not an environment variable a
   * service context may not have. */
  struct passwd *pw;

  if (buf == NULL || cap == 0) {
    return -1;
  }
  pw = getpwuid(geteuid());
  if (pw != NULL && pw->pw_name != NULL && pw->pw_name[0] != '\0') {
    (void)snprintf(buf, cap, "%s", pw->pw_name);
    return 0;
  }
  {
    const char *user = getenv("USER");
    if (user == NULL) {
      user = getenv("LOGNAME");
    }
    if (user != NULL) {
      (void)snprintf(buf, cap, "%s", user);
      return 0;
    }
  }
  (void)snprintf(buf, cap, "%u", (unsigned)geteuid());
  return 0;
}

unsigned sliver_current_pid(void) { return (unsigned)getpid(); }

void sliver_socket_set_recv_timeout(sliver_socket_t *s, int ms) {
  struct timeval tv;
  if (s == NULL) {
    return;
  }
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  (void)setsockopt(s->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

void sliver_socket_set_send_timeout(sliver_socket_t *s, int ms) {
  struct timeval tv;
  if (s == NULL) {
    return;
  }
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  (void)setsockopt(s->fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}


/* --- interfaces (ifconfig) ---------------------------------------------- */
#if defined(__linux__)
/* Linux has no sockaddr_dl/LLADDR: link-layer addresses live in sockaddr_ll. */
static void iface_copy_mac(const struct ifaddrs *cur, char *out, size_t cap) {
  const struct sockaddr_ll *sll;
  const unsigned char *m;
  if (cur->ifa_addr == NULL || cur->ifa_addr->sa_family != AF_PACKET) {
    return;
  }
  sll = (const struct sockaddr_ll *)cur->ifa_addr;
  if (sll->sll_halen < 6) {
    return;
  }
  m = sll->sll_addr;
  (void)snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static unsigned netmask_prefix(const struct ifaddrs *cur) {
  const struct sockaddr_in *m4;
  const struct sockaddr_in6 *m6;
  unsigned bits = 0;
  if (cur->ifa_netmask == NULL) {
    return 0;
  }
  if (cur->ifa_netmask->sa_family == AF_INET) {
    m4 = (const struct sockaddr_in *)cur->ifa_netmask;
    uint32_t mask = ntohl(m4->sin_addr.s_addr);
    while (mask != 0 && (mask & 0x80000000u) != 0) {
      bits++;
      mask <<= 1;
    }
    return bits;
  }
  if (cur->ifa_netmask->sa_family == AF_INET6) {
    const unsigned char *m;
    int i;
    m6 = (const struct sockaddr_in6 *)cur->ifa_netmask;
    m = (const unsigned char *)&m6->sin6_addr;
    for (i = 0; i < 16; ++i) {
      unsigned char byte = m[i];
      while (byte != 0 && (byte & 0x80) != 0) {
        bits++;
        byte = (unsigned char)(byte << 1);
      }
    }
    return bits;
  }
  return 0;
}
#elif defined(__APPLE__)
static void iface_copy_mac(const struct ifaddrs *cur, char *out, size_t cap) {
  const struct sockaddr_dl *sdl;
  const unsigned char *m;
  if (cur->ifa_addr == NULL || cur->ifa_addr->sa_family != AF_LINK) {
    return;
  }
  sdl = (const struct sockaddr_dl *)cur->ifa_addr;
  if (sdl->sdl_alen != 6) {
    return;
  }
  m = (const unsigned char *)LLADDR(sdl);
  (void)snprintf(out, cap, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
}

static unsigned netmask_prefix(const struct ifaddrs *cur) {
  return 0;
}
#else
static void iface_copy_mac(const struct ifaddrs *cur, char *out, size_t cap) {
  (void)cur;
  (void)out;
  (void)cap;
}
static unsigned netmask_prefix(const struct ifaddrs *cur) {
  (void)cur;
  return 0;
}
#endif

/* getnameinfo needs the sockaddr length; BSD carries it in sa_len, Linux does
 * not, so derive it from the family. */
static socklen_t sockaddr_len(const struct sockaddr *sa) {
  if (sa == NULL) {
    return 0;
  }
#if defined(__APPLE__)
  return sa->sa_len;
#else
  switch (sa->sa_family) {
    case AF_INET:
      return (socklen_t)sizeof(struct sockaddr_in);
    case AF_INET6:
      return (socklen_t)sizeof(struct sockaddr_in6);
    default:
      return 0;
  }
#endif
}

int sliver_net_list(sliver_iface_t *out, int max) {
  struct ifaddrs *list = NULL;
  struct ifaddrs *cur;
  int count = 0;
  int i;

  if (out == NULL || max <= 0) {
    return -1;
  }
  if (getifaddrs(&list) != 0) {
    return -1;
  }
  for (i = 0; i < max; ++i) {
    memset(&out[i], 0, sizeof(out[i]));
    out[i].index = i;
  }
  for (cur = list; cur != NULL && count < max; cur = cur->ifa_next) {
    char host[64];
    int idx = -1;
    /* Group addresses by interface name. */
    for (i = 0; i < count; ++i) {
      if (strcmp(out[i].name, cur->ifa_name) == 0) {
        idx = i;
        break;
      }
    }
    if (idx < 0) {
      idx = count++;
      (void)snprintf(out[idx].name, sizeof(out[idx].name), "%s", cur->ifa_name != NULL ? cur->ifa_name : "");
    }
    if (cur->ifa_addr == NULL) {
      continue;
    }
    if (out[idx].mac[0] == 0) {
      iface_copy_mac(cur, out[idx].mac, sizeof(out[idx].mac));
      if (out[idx].mac[0] != 0) {
        continue;
      }
    }
    if ((cur->ifa_addr->sa_family == AF_INET || cur->ifa_addr->sa_family == AF_INET6) &&
        out[idx].ip_count < 8) {
      socklen_t salen = sockaddr_len(cur->ifa_addr);
      if (salen != 0 &&
          getnameinfo(cur->ifa_addr, salen, host, sizeof(host), NULL, 0, NI_NUMERICHOST) == 0) {
        /* Sliver's client shows "addr/prefix" and uses the prefix to tell local
         * addresses apart (client/command/network/ifconfig.go). */
        (void)snprintf(out[idx].ips[out[idx].ip_count], sizeof(out[idx].ips[0]), "%.*s/%u",
                       (int)(sizeof(out[idx].ips[0]) / 2), host, netmask_prefix(cur));
        out[idx].ip_count++;
      }
    }
  }
  freeifaddrs(list);
  return count;
}



/* --- sockets (netstat) --------------------------------------------------- */
static int hex_addr_to_ip(const char *hex, int v6, char *out, size_t cap) {
  unsigned int b[16];
  int i;
  if (!v6) {
    unsigned int v = (unsigned int)strtoul(hex, NULL, 16);
    return snprintf(out, cap, "%u.%u.%u.%u", v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff,
                    (v >> 24) & 0xff) > 0
               ? 0
               : -1;
  }
  for (i = 0; i < 4; ++i) {
    char chunk[9];
    memcpy(chunk, hex + i * 8, 8);
    chunk[8] = 0;
    b[i] = (unsigned int)strtoul(chunk, NULL, 16);
  }
  /* /proc/net/tcp6 stores four 32-bit words in host byte order; print all eight 16-bit
   * groups. The old format printed only the first two words, so every IPv6 address came
   * out truncated (and the callers passed v6 = 0, so they were parsed as IPv4). */
  return snprintf(out, cap, "%04x:%04x:%04x:%04x:%04x:%04x:%04x:%04x", (b[0] >> 16) & 0xffff,
                  b[0] & 0xffff, (b[1] >> 16) & 0xffff, b[1] & 0xffff, (b[2] >> 16) & 0xffff,
                  b[2] & 0xffff, (b[3] >> 16) & 0xffff, b[3] & 0xffff) > 0
             ? 0
             : -1;
}

static int read_net_file(const char *path, const char *proto, sliver_sock_t *out, int max, int v6,
                         int count) {
  FILE *f = fopen(path, "r");
  char line[512];

  if (f == NULL) {
    return count;
  }
  (void)fgets(line, sizeof(line), f); /* header */
  while (count < max && fgets(line, sizeof(line), f) != NULL) {
    char local[64];
    char remote[64];
    char state[16];
    unsigned int lport = 0;
    unsigned int rport = 0;
    unsigned long uid = 0;
    sliver_sock_t *e;

    if (sscanf(line, "%*d: %63[0-9A-Fa-f]:%X %63[0-9A-Fa-f]:%X %15s %*x:%*x %*x:%*x %*x %lu",
               local, &lport, remote, &rport, state, &uid) < 6) {
      continue;
    }
    e = &out[count];
    memset(e, 0, sizeof(*e));
    (void)hex_addr_to_ip(local, v6, e->local_ip, sizeof(e->local_ip));
    (void)hex_addr_to_ip(remote, v6, e->remote_ip, sizeof(e->remote_ip));
    e->local_port = lport;
    e->remote_port = rport;
    (void)snprintf(e->state, sizeof(e->state), "%s", state);
    e->uid = (uint32_t)uid;
    e->pid = -1;
    (void)snprintf(e->proto, sizeof(e->proto), "%s", proto);
    count++;
  }
  (void)fclose(f);
  return count;
}

int sliver_net_sockets(sliver_sock_t *out, int max) {
  int count;
  if (out == NULL || max <= 0) {
    return -1;
  }
  count = read_net_file("/proc/net/tcp", "tcp", out, max, 0, 0);
  count = read_net_file("/proc/net/tcp6", "tcp6", out, max, 1, count);
  /* UDP matters too: a listener the operator cannot see is a listener they will not investigate.
   * The files share the tcp layout, so the same reader serves both. */
  count = read_net_file("/proc/net/udp", "udp", out, max, 0, count);
  count = read_net_file("/proc/net/udp6", "udp6", out, max, 1, count);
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
