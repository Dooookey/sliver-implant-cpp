/* sliver/runas.h - RunAs: run a process as another user and capture its output (v0.22). */
#ifndef SLIVER_RUNAS_H
#define SLIVER_RUNAS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Runs `program args` as `domain\user` (password supplied) and copies the merged
 * stdout/stderr into `out` (NUL terminated, `*out_len` = bytes written).
 * `net_only` selects LOGON_NETCREDENTIALS_ONLY (credentials for the network only), which is
 * what the reference does for "run as, but keep my local identity".
 * Windows only; returns -1 elsewhere. */
int sliver_run_as(const char *user, const char *password, const char *domain, const char *program,
                  const char *args, int hide_window, int net_only, char *out, size_t cap,
                  size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif
