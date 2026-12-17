/* sliver/platform.h - the only place where Windows/POSIX differences live.
 *
 * Rules for the rest of the tree:
 *   - no <windows.h> outside src/platform/win32
 *   - no #ifdef _WIN32 in src/rpc, src/wire, src/transport, src/tunnel
 */
#ifndef SLIVER_PLATFORM_H
#define SLIVER_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_mutex sliver_mutex_t;
typedef struct sliver_thread sliver_thread_t;
typedef struct sliver_socket sliver_socket_t;
typedef struct sliver_cond sliver_cond_t;

typedef void (*sliver_thread_fn)(void *arg);

/* Process-wide init/cleanup (WSAStartup on Windows, no-op elsewhere). */
int sliver_plat_init(void);
void sliver_plat_cleanup(void);

uint64_t sliver_now_ms(void);

/* The implant's current time zone: the abbreviation the Go implant reports (time.Now().Zone())
 * and the offset in seconds east of UTC. The console rebuilds a FixedZone from both, so a wrong
 * or missing offset shifts every timestamp ls prints. */
int sliver_local_timezone(char *name, size_t cap, int32_t *offset_seconds);

/* fopen() that treats `path` as UTF-8. The C runtime opens ANSI paths, so on Windows a Chinese
 * file name arrived as mojibake ("upload 中文.txt" created a different name). */
FILE *sliver_fs_fopen(const char *path, const char *mode);

/* "win32" on Windows, "errno" elsewhere: the number in an error text is platform specific and
 * printing "win32/errno 1" on Linux confuses the operator. */
const char *sliver_fs_error_tag(void);
void sliver_sleep_ms(uint32_t ms);

sliver_mutex_t *sliver_mutex_create(void);
void sliver_mutex_destroy(sliver_mutex_t *m);
void sliver_mutex_lock(sliver_mutex_t *m);
void sliver_mutex_unlock(sliver_mutex_t *m);

/* Condition variable, always paired with a sliver_mutex_t. Used for
 * backpressure: a producer waits here while a bounded queue is full and the
 * consumer signals after draining it. sliver_cond_wait() releases the mutex
 * while blocked and re-acquires it before returning, so the caller must re-check
 * its predicate in a loop. Returns 0 when woken, -1 on error/unsupported. */
sliver_cond_t *sliver_cond_create(void);
void sliver_cond_destroy(sliver_cond_t *c);
int sliver_cond_wait(sliver_cond_t *c, sliver_mutex_t *m);
void sliver_cond_signal(sliver_cond_t *c);
void sliver_cond_broadcast(sliver_cond_t *c);

sliver_thread_t *sliver_thread_create(sliver_thread_fn fn, void *arg);
/* Blocks until the thread finishes; destroys the handle. */
int sliver_thread_join(sliver_thread_t *t);
/* Fire-and-forget: the thread keeps running; the handle is released now. */
void sliver_thread_detach(sliver_thread_t *t);

/* --- TCP sockets (blocking) -------------------------------------------- */
/* Returns NULL on failure. host may be a name or a literal address. */
sliver_socket_t *sliver_tcp_connect(const char *host, uint16_t port);
/* Listening socket (reverse port forwarding listener): host may be "" / NULL for any interface.
 * Returns NULL when bind/listen fails (port in use, permission, ...). */
sliver_socket_t *sliver_tcp_listen(const char *host, uint16_t port);
/* Waits up to timeout_ms for an inbound connection; NULL on timeout/error. */
sliver_socket_t *sliver_tcp_accept(sliver_socket_t *listener, int timeout_ms);
/* TCP keepalive (rportfwd -k): enable=0 turns it off; period_seconds<=0 uses 30s. */
void sliver_socket_set_keepalive(sliver_socket_t *s, int enable, int period_seconds);
/* Connected UDP socket to host:port (the DNS C2 transport needs datagrams). A
 * connected UDP socket still uses sliver_socket_send/recv and honours
 * sliver_socket_set_recv_timeout(). */
sliver_socket_t *sliver_udp_open(const char *host, uint16_t port);
/* Returns the number of bytes transferred, or -1 on error. */
long sliver_socket_send(sliver_socket_t *s, const void *buf, size_t len);
long sliver_socket_recv(sliver_socket_t *s, void *buf, size_t len);
/* Shuts the connection down without freeing the socket object: a blocked
 * reader/writer wakes up, but the owner of the object stays the only party that
 * may call sliver_socket_close(). Used to stop relay threads safely. */
void sliver_socket_shutdown(sliver_socket_t *s);
void sliver_socket_close(sliver_socket_t *s);
/* Makes blocking reads return -1 (EAGAIN/WSAETIMEDOUT) after `ms`, so the
 * reader can release its lock and let writers use the TLS context. */
void sliver_socket_set_recv_timeout(sliver_socket_t *s, int ms);
/* Bounds a blocking send so a stalled peer cannot pin a thread (and the lock it
 * holds) forever. */
void sliver_socket_set_send_timeout(sliver_socket_t *s, int ms);

/* --- identity helpers --------------------------------------------------- */
int sliver_hostname(char *buf, size_t cap);
/* True for a dotted-quad IPv4 literal ("10.0.0.1"). Used to decide whether a TLS ClientHello may carry an
 * SNI HostName: RFC 6066 requires a host name there, and servers that select a certificate by name reject
 * an IP. */
int sliver_str_is_ipv4_literal(const char *host);

/* System-configured DNS resolvers (IPv4 dotted quad), for the DNS C2 transport when
 * the C2 URL does not name any. Windows reads the adapter DNS servers, POSIX parses
 * /etc/resolv.conf. Returns the number copied (0 when the host has none), -1 on error. */
int sliver_dns_system_resolvers(char out[][128], size_t max);

/* Resolves a command name to the string handed to CreateProcess: forward slashes
 * become backslashes and a bare name is looked up on PATH. Exposed for unit tests
 * (the exec path itself is end-to-end tested). */
void sliver_resolve_exe(const char *path, char *out, size_t cap);


int sliver_username(char *buf, size_t cap);

/* The account identifiers the Go implant reports in Register.Uid/Gid: the numeric ids on POSIX,
 * the account SID string on Windows (both fields carry it there). */
int sliver_uid(char *buf, size_t cap);
int sliver_gid(char *buf, size_t cap);
unsigned sliver_current_pid(void);
/* Terminates the implant process (KillSessionReq). Does not return. */
void sliver_process_exit(int code);

#ifdef __cplusplus
}
#endif

/* --- atomics ---------------------------------------------------------------- */
/* A single-word atomic int. yamux uses it for the session-level `failed` / `go_away`
 * flags, which the reader thread writes while open/write/accept read them from other
 * threads: a plain int there is a data race that the compiler is free to cache. */
typedef struct {
  /* int, not long: the Windows LONG and the POSIX int are both 32-bit, while long is
   * 64-bit on LP64 - a mismatch made __atomic_compare_exchange write 8 bytes into a
   * 4-byte expected value (caught by a -Werror build). */
  volatile int v;
} sliver_atomic_int_t;

void sliver_atomic_init(sliver_atomic_int_t *a, int value);
int sliver_atomic_load(const sliver_atomic_int_t *a);        /* acquire */
void sliver_atomic_store(sliver_atomic_int_t *a, int value); /* release */
int sliver_atomic_exchange(sliver_atomic_int_t *a, int value);
/* Returns non-zero when the swap happened. */
int sliver_atomic_cas(sliver_atomic_int_t *a, int expected, int desired);

#endif /* SLIVER_PLATFORM_H */
