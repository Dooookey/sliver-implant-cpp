/* sliver/sideload.h - run a sideloaded library (v0.28 W1 step 9).
 *
 * Alignment with the reference (Go) implant:
 *   - Windows: the server converts the DLL to Donut shellcode and sends only Data,
 *     ProcessName, Kill, PPid and ProcessArgs (Args/EntryPoint/IsDLL are consumed
 *     server-side). The implant spawns the host process suspended, writes the
 *     shellcode into it, runs a remote thread at the payload start address and (when
 *     Kill is set) waits for the thread, terminates the host and returns its output.
 *   - POSIX (Linux): Data is the shared object itself. It is placed in a memfd and
 *     the host process is started with LD_PRELOAD=<memfd path> and
 *     LD_PARAMS=<Args joined by space>; the implant waits for the host to exit.
 *     A non-empty stderr is reported as the error, stdout is the Result.
 *
 * All platform differences live in src/platform/<os>/sideload.c, the RPC handler
 * stays neutral.
 */
#ifndef SLIVER_SIDELOAD_H
#define SLIVER_SIDELOAD_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SLIVER_SIDELOAD_OK 0
#define SLIVER_SIDELOAD_UNSUPPORTED 1
#define SLIVER_SIDELOAD_FAILED (-1)

typedef struct {
  const char *process_name;    /* host process path (non-empty) */
  const char *process_args;    /* host-process arguments, joined by space (from -A) */
  const char *args;            /* library arguments, joined by space (from trailing args) */
  const char *entry;           /* consumed server-side; kept for the spawndll handler */
  uint32_t ppid;               /* Windows: spoof this parent pid (0 = none) */
  int kill;                    /* Windows: wait for the thread + terminate the host */
  size_t offset;               /* Windows spawndll: export offset inside Data (sideload keeps 0) */
  const unsigned char *data;   /* Windows: shellcode / reflective DLL; POSIX: shared object */
  size_t data_len;
} sliver_sideload_req_t;

/* Runs the sideload request. On success returns SLIVER_SIDELOAD_OK with `captured`
 * carrying the host process output (Windows: stdout+stderr; POSIX: stdout) and `err`
 * carrying stderr on POSIX (the caller reports non-empty `err` as the error).
 * On failure returns SLIVER_SIDELOAD_FAILED with a NUL-terminated message in `err`
 * when it has one. */
int sliver_sideload_run(const sliver_sideload_req_t *req, sliver_buf_t *captured, sliver_buf_t *err,
                        uint32_t *pid, uint32_t *status);

/* spawndll (Windows only): like sliver_sideload_run, but the remote thread starts at
 * Data + req->offset (the export resolved by the server) and Args is passed as the thread argument.
 * POSIX returns SLIVER_SIDELOAD_UNSUPPORTED. */
int sliver_spawndll_run(const sliver_sideload_req_t *req, sliver_buf_t *captured, sliver_buf_t *err,
                        uint32_t *pid, uint32_t *status);

#ifdef __cplusplus
}
#endif

#endif
