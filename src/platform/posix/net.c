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
#include <net/if.h> /* if_nametoindex */
#include <dirent.h>
#include <strings.h> /* strcasecmp */
#if defined(__APPLE__)
#include <net/if_dl.h>
#endif
#include <errno.h>
#include <poll.h>
#include <netinet/tcp.h>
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

sliver_socket_t *sliver_tcp_listen(const char *host, uint16_t port) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *it;
  char service[8];
  sliver_socket_t *sock = NULL;
  int fd = -1;
  int yes = 1;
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
    if (fd < 0) {
      continue;
    }
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (bind(fd, it->ai_addr, it->ai_addrlen) == 0 && listen(fd, SOMAXCONN) == 0) {
      sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
      if (sock != NULL) {
        sock->fd = fd;
        fd = -1;
      }
      break;
    }
    close(fd);
    fd = -1;
  }
  freeaddrinfo(res);
  if (fd >= 0) {
    close(fd);
  }
  return sock;
}

sliver_socket_t *sliver_tcp_accept(sliver_socket_t *listener, int timeout_ms) {
  struct pollfd pfd;
  int rc;
  int fd;
  sliver_socket_t *sock;

  if (listener == NULL) {
    return NULL;
  }
  if (timeout_ms < 0) {
    timeout_ms = 0;
  }
  pfd.fd = listener->fd;
  pfd.events = POLLIN;
  pfd.revents = 0;
  do {
    rc = poll(&pfd, 1, timeout_ms);
  } while (rc < 0 && errno == EINTR);
  if (rc <= 0) {
    return NULL;
  }
  fd = accept(listener->fd, NULL, NULL);
  if (fd < 0) {
    return NULL;
  }
  sock = (sliver_socket_t *)calloc(1, sizeof(*sock));
  if (sock == NULL) {
    close(fd);
    return NULL;
  }
  sock->fd = fd;
  return sock;
}

void sliver_socket_set_keepalive(sliver_socket_t *s, int enable, int period_seconds) {
  int on = enable ? 1 : 0;

  if (s == NULL) {
    return;
  }
  (void)setsockopt(s->fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
  if (!enable) {
    return;
  }
  if (period_seconds <= 0) {
    period_seconds = 30;
  }
#if defined(TCP_KEEPIDLE)
  (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPIDLE, &period_seconds, sizeof(period_seconds));
  {
    int interval = 1;
    (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPINTVL, &interval, sizeof(interval));
    (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPCNT, &interval, sizeof(interval));
  }
#elif defined(TCP_KEEPALIVE)
  (void)setsockopt(s->fd, IPPROTO_TCP, TCP_KEEPALIVE, &period_seconds, sizeof(period_seconds));
#endif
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

int sliver_uid(char *buf, size_t cap) {
  if (buf == NULL || cap == 0) {
    return -1;
  }
  (void)snprintf(buf, cap, "%u", (unsigned)geteuid());
  return 0;
}

int sliver_gid(char *buf, size_t cap) {
  if (buf == NULL || cap == 0) {
    return -1;
  }
  (void)snprintf(buf, cap, "%u", (unsigned)getegid());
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
  if (m[0] == 0 && m[1] == 0 && m[2] == 0 && m[3] == 0 && m[4] == 0 && m[5] == 0) {
    /* `lo` reports a zero-filled hardware address; Go's net.Interfaces() leaves HardwareAddr
     * nil for it and the console prints an empty cell. Six zeros looked like a real MAC. */
    return;
  }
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
      (void)snprintf(out[idx].name, sizeof(out[idx].name), "%s",
                     cur->ifa_name != NULL ? cur->ifa_name : "");
      /* Go reports net.Interface.Index, which is if_nametoindex(): the console sorts by it and
       * operators cross-check against `ip link`. A positional number looked wrong next to it. */
      out[idx].index = (int)if_nametoindex(out[idx].name);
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
/* /proc/net/tcp{,6} state column is a hex code; the console and the Go implant use the names.
 * Without this `netstat -l` matched nothing (it filters on "LISTEN") and every row showed "0A". */
static const char *sock_state_name(const char *hex) {
  static const struct {
    const char *code;
    const char *name;
  } kStates[] = {
      {"01", "ESTABLISHED"}, {"02", "SYN_SENT"},   {"03", "SYN_RECV"}, {"04", "FIN_WAIT1"},
      {"05", "FIN_WAIT2"},   {"06", "TIME_WAIT"},  {"07", "CLOSE"},    {"08", "CLOSE_WAIT"},
      {"09", "LAST_ACK"},    {"0A", "LISTEN"},     {"0B", "CLOSING"},
  };
  size_t i;
  for (i = 0; i < sizeof(kStates) / sizeof(kStates[0]); ++i) {
    if (strcasecmp(hex, kStates[i].code) == 0) {
      return kStates[i].name;
    }
  }
  return hex;
}

static int hex_addr_to_ip(const char *hex, int v6, char *out, size_t cap) {
  if (out == NULL || cap == 0) {
    return -1;
  }
  if (!v6) {
    /* "0100007F" is the little-endian 32-bit word. */
    unsigned int v = (unsigned int)strtoul(hex, NULL, 16);
    return snprintf(out, cap, "%u.%u.%u.%u", v & 0xff, (v >> 8) & 0xff, (v >> 16) & 0xff,
                    (v >> 24) & 0xff) > 0
               ? 0
               : -1;
  }
  {
    /* Four 32-bit words, each in host (little-endian) order: byte-swap every word, then let
     * inet_ntop produce the canonical compressed form the Go implant prints (":", "::1", ...).
     * The old code printed the words as-is, so every IPv6 address came out mangled. */
    unsigned char raw[16];
    char canon[64];
    int i;
    for (i = 0; i < 4; ++i) {
      char chunk[9];
      unsigned int word;
      memcpy(chunk, hex + i * 8, 8);
      chunk[8] = 0;
      word = (unsigned int)strtoul(chunk, NULL, 16);
      /* The file prints each 32-bit word as a number in host (little-endian) order, so the
       * address bytes are the word stored little-endian: 01000000 -> 00 00 00 01 (::1). */
      raw[i * 4 + 0] = (unsigned char)(word & 0xff);
      raw[i * 4 + 1] = (unsigned char)((word >> 8) & 0xff);
      raw[i * 4 + 2] = (unsigned char)((word >> 16) & 0xff);
      raw[i * 4 + 3] = (unsigned char)((word >> 24) & 0xff);
    }
    if (inet_ntop(AF_INET6, raw, canon, sizeof(canon)) == NULL) {
      return -1;
    }
    return snprintf(out, cap, "%s", canon) > 0 ? 0 : -1;
  }
}

/* --- inode -> pid --------------------------------------------------------- */
/* /proc/net/tcp lists the socket inode, and the owner is whichever process holds
 * /proc/<pid>/fd/<n> -> socket:[<inode>]. Without this the PID column was always empty on Linux,
 * while the Windows table fills it from the OS (the Go implant scans the same way). */
#define SLIVER_SOCK_INODES 8192

typedef struct {
  unsigned long inode;
  int32_t pid;
  char exe[64];
} sock_inode_entry_t;

static sock_inode_entry_t g_sock_inodes[SLIVER_SOCK_INODES];
static int g_sock_inode_count = 0;

static void sock_inode_add(unsigned long inode, int32_t pid, const char *exe) {
  if (g_sock_inode_count >= SLIVER_SOCK_INODES) {
    return;
  }
  g_sock_inodes[g_sock_inode_count].inode = inode;
  g_sock_inodes[g_sock_inode_count].pid = pid;
  (void)snprintf(g_sock_inodes[g_sock_inode_count].exe, sizeof(g_sock_inodes[0].exe), "%s",
                 exe != NULL ? exe : "");
  g_sock_inode_count++;
}

static const sock_inode_entry_t *sock_inode_find(unsigned long inode) {
  int i;
  for (i = 0; i < g_sock_inode_count; ++i) {
    if (g_sock_inodes[i].inode == inode) {
      return &g_sock_inodes[i];
    }
  }
  return NULL;
}

static void sock_scan_fds(void) {
  DIR *d;
  struct dirent *e;

  g_sock_inode_count = 0;
  d = opendir("/proc");
  if (d == NULL) {
    return;
  }
  while ((e = readdir(d)) != NULL) {
    char fddir[96];
    char path[256];
    char comm[64];
    char *end = NULL;
    long pid;
    DIR *fds;
    struct dirent *fd;
    FILE *cf;

    pid = strtol(e->d_name, &end, 10);
    if (end == NULL || *end != '\0' || pid <= 0) {
      continue;
    }
    (void)snprintf(comm, sizeof(comm), "?");
    (void)snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
    cf = fopen(path, "r");
    if (cf != NULL) {
      if (fgets(comm, sizeof(comm), cf) != NULL) {
        size_t n = strlen(comm);
        while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r')) {
          comm[--n] = 0;
        }
      }
      (void)fclose(cf);
    }
    (void)snprintf(fddir, sizeof(fddir), "/proc/%ld/fd", pid);
    fds = opendir(fddir);
    if (fds == NULL) {
      continue;
    }
    while ((fd = readdir(fds)) != NULL) {
      char target[128];
      ssize_t got;
      if (fd->d_name[0] == '.') {
        continue;
      }
      (void)snprintf(path, sizeof(path), "%.90s/%.100s", fddir, fd->d_name);
      got = readlink(path, target, sizeof(target) - 1);
      if (got <= 0) {
        continue;
      }
      target[got] = 0;
      if (strncmp(target, "socket:[", 8) == 0) {
        unsigned long inode = strtoul(target + 8, NULL, 10);
        if (inode != 0) {
          sock_inode_add(inode, (int32_t)pid, comm);
        }
      }
    }
    (void)closedir(fds);
  }
  (void)closedir(d);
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
    unsigned long inode = 0;
    sliver_sock_t *e;

    if (sscanf(line, "%*d: %63[0-9A-Fa-f]:%X %63[0-9A-Fa-f]:%X %15s %*x:%*x %*x:%*x %*x %lu %*u %lu",
               local, &lport, remote, &rport, state, &uid, &inode) < 6) {
      continue;
    }
    e = &out[count];
    memset(e, 0, sizeof(*e));
    (void)hex_addr_to_ip(local, v6, e->local_ip, sizeof(e->local_ip));
    (void)hex_addr_to_ip(remote, v6, e->remote_ip, sizeof(e->remote_ip));
    e->local_port = lport;
    e->remote_port = rport;
    (void)snprintf(e->state, sizeof(e->state), "%s", sock_state_name(state));
    e->uid = (uint32_t)uid;
    e->pid = -1;
    {
      const sock_inode_entry_t *owner = (inode != 0) ? sock_inode_find(inode) : NULL;
      if (owner != NULL) {
        e->pid = owner->pid;
        (void)snprintf(e->exe, sizeof(e->exe), "%s", owner->exe);
      }
    }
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
  sock_scan_fds();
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
