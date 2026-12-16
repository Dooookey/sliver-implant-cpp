/* sliver/proc.h - process and environment inspection used by the RPC layer. */
#ifndef SLIVER_PROC_H
#define SLIVER_PROC_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  int32_t pid;
  int32_t ppid;
  char exe[256];
  char owner[64];
  int32_t session_id;
  char cmdline[512];
  char arch[16];
} sliver_proc_t;

typedef struct {
  /* Heap strings owned by sliver_env_free(). They used to be fixed arrays (256/4096 bytes), which
   * silently emptied any value past 4096 bytes - Windows allows 32767 characters per value and the
   * Go implant sends them whole. */
  char *key;
  char *value;
} sliver_env_t;

/* Returns a malloc'd array (caller frees with sliver_proc_free). */
/* full == 0 is the fast `ps` path: pid/ppid/exe only, no token or command-line lookups (each
 * of those opens the target process, which is slow and can be denied). */
int sliver_proc_list(int full, sliver_proc_t **out, size_t *count);
void sliver_proc_free(sliver_proc_t *procs);

/* force != 0 uses SIGKILL / TerminateProcess without waiting. */
int sliver_proc_terminate(int32_t pid, int force);

int sliver_env_list(sliver_env_t **out, size_t *count);
/* P2: mutate this process environment (SetEnvReq / UnsetEnvReq). 0 on success. */
/* Win32 (or errno) code of the last failed environment mutation, for the handler's error text. */
extern unsigned long sliver_env_last_error;
int sliver_env_set(const char *key, const char *value);
/* P2: minidump a process into a heap buffer (caller frees). 0 on success. */
int sliver_process_dump(int32_t pid, unsigned char **out, size_t *out_len);
int sliver_env_unset(const char *key);
/* Compares environment variable *names* the way this platform's getenv does: case-insensitive on
 * Windows, case-sensitive on POSIX. `env <name>` needs it to answer like os.Getenv does. */
int sliver_env_key_equal(const char *a, const char *b);

/* Compares two executable names the way the platform does: case-insensitive on Windows,
 * case-sensitive on POSIX. `getsystem` needs it to find the hosting process. */
int sliver_exe_name_equal(const char *a, const char *b);
void sliver_env_free(sliver_env_t *vars);

/* Converts valid UTF-8 into the system ANSI code page (936 on Chinese Windows)
 * so shell output renders correctly in the Sliver client console. Returns -1
 * when the input is not UTF-8 or does not fit. */
int sliver_acp_from_utf8(const char *in, size_t in_len, char *out, size_t out_cap,
                         size_t *out_len);

/* Converts the system ANSI code page into UTF-8. Protobuf `string` fields must
 * be valid UTF-8 or the Go server rejects the whole message
 * ("string field contains invalid UTF-8"), so every A-API string that reaches
 * the wire goes through this. Truncates on a character boundary. */
int sliver_utf8_from_acp(const char *in, char *out, size_t out_cap);

/* Runs `path` with `args`, capturing stdout/stderr when capture != 0.
 * Blocks until the child exits (60s cap on Windows). When env_count > 0, `env`
 * overrides/inherits the parent environment (mirrors the Go implant). */
#if defined(_WIN32)
/* Windows environment block ("K=V\0...\0") with `env` overriding the inherited
 * environment. NULL when env_count == 0 (inherit). Caller frees. Exposed for tests. */
/* env_inherit != 0 keeps the parent environment and overlays `env`; otherwise `env` alone is
 * passed. env_count == 0 always inherits (the Go implant's "cmd.Env unset" case). */
char *sliver_build_env_block(const sliver_exec_env_t *env, size_t env_count, int env_inherit);
#endif

/* Windows: give the next sliver_proc_exec call on this thread a pipe stdin (EOF) instead of NUL. */
void sliver_proc_stdin_pipe(int on);

int sliver_proc_exec(const char *path, const char *const *args, size_t argc, int capture,
                     sliver_buf_t *out, sliver_buf_t *err, uint32_t *pid_out,
                     uint32_t *status_out, uint32_t ppid,
                     const sliver_exec_env_t *env, size_t env_count, int env_inherit);

/* --- interactive child (shell tunnels) ---------------------------------- */
typedef struct sliver_child sliver_child_t;

int sliver_child_spawn(const char *path, const char *const *args, size_t argc,
                       sliver_child_t **out, uint32_t *pid_out);
/* Starts a child that outlives the call: NUL stdin/stdout/stderr, no handles kept, pid returned.
 * `execute --background` needs this; the interactive spawn above hands back pipes whose read end
 * dies with the caller, and the child's first write then fails (see 97 #42). */
int sliver_child_spawn_detached(const char *path, const char *const *args, size_t argc,
                                uint32_t *pid_out);
long sliver_child_write(sliver_child_t *c, const void *buf, size_t len);
long sliver_child_read(sliver_child_t *c, void *buf, size_t len);
void sliver_child_close_stdin(sliver_child_t *c);
int sliver_child_wait(sliver_child_t *c, uint32_t *status_out);
void sliver_child_terminate(sliver_child_t *c);
void sliver_child_free(sliver_child_t *c);
/* Last failure detail for the spawn helpers (GetLastError / errno). */
unsigned long sliver_child_last_error(void);

#ifdef __cplusplus
}
#endif

/* --- network interfaces (ifconfig) -------------------------------------- */
typedef struct {
  int index;
  char name[128];
  char mac[32];
  char ips[8][64];
  int ip_count;
} sliver_iface_t;

/* Fills up to `max` interfaces; returns the count or -1. */
int sliver_net_list(sliver_iface_t *out, int max);
/* Ifconfig{NetInterfaces=1 repeated NetInterface{Index,Name,MAC,IPAddresses}}. */
int sliver_ifconfig_encode(sliver_buf_t *out, const sliver_iface_t *ifs, int count,
                           const char *err);



/* --- sockets (netstat) --------------------------------------------------- */
typedef struct {
  char local_ip[64];
  uint32_t local_port;
  char remote_ip[64];
  uint32_t remote_port;
  char state[24];
  uint32_t uid;
  int32_t pid;
  char proto[8];
  char exe[256];
} sliver_sock_t;

int sliver_net_sockets(sliver_sock_t *out, int max);

/* Ifconfig + Netstat + Mount encoders (kept next to the data they encode). */
int sliver_netstat_encode(sliver_buf_t *out, const sliver_sock_t *entries, int count,
                          const char *err);

/* --- child processes (execute-children) --------------------------------- */
typedef struct {
  int32_t pid;
  int32_t ppid;
  char path[512];
  int64_t start_time_unix;
} sliver_child_proc_t;

int sliver_proc_children(sliver_child_proc_t *out, int max);
/* ExecuteChildren{Children=1 repeated ExecuteChild{Pid,Path}}. */
int sliver_execute_children_encode(sliver_buf_t *out, const sliver_child_proc_t *children,
                                   int count, const char *err);

#endif /* SLIVER_PROC_H */
/* Builds the Windows command line for CreateProcess. Returns 0 on success and -1 when
 * the result would be truncated: silently dropping arguments used to make the implant
 * run a different command than the operator typed, which is worse than failing. The
 * POSIX build has no equivalent and returns -1. Exposed for tests. */
int sliver_build_cmdline(char *out, size_t cap, const char *path, const char *const *args,
                         size_t argc);
