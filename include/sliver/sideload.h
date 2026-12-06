/* sliver/sideload.h - run a sideloaded library (v0.28 W1 step 9).
 *
 * Windows has rundll32; POSIX has no equivalent worth faking, and pretending to succeed would be
 * worse than saying so. The difference is a platform fact, so it lives in
 * src/platform/<os>/sideload.c and the RPC handler stays neutral.
 */
#ifndef SLIVER_SIDELOAD_H
#define SLIVER_SIDELOAD_H

#include <stdint.h>

#include "sliver/proto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SLIVER_SIDELOAD_OK 0
#define SLIVER_SIDELOAD_UNSUPPORTED 1
#define SLIVER_SIDELOAD_FAILED (-1)

/* Runs `lib_path` with `entry` as its entry point, capturing stdout/stderr.
 * Returns SLIVER_SIDELOAD_UNSUPPORTED when the platform has no loader to drive. */
/* `args` is the operator's argument string for the loaded library and may be NULL or empty. */
int sliver_sideload_run(const char *lib_path, const char *entry, const char *args,
                        sliver_buf_t *captured, sliver_buf_t *err, uint32_t *pid, uint32_t *status);

#ifdef __cplusplus
}
#endif

#endif
