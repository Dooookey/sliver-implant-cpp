/* sliver/tempfile.h - the implant's temp-file policy, per platform (v0.28 W1 step 4).
 *
 * Why this lives in the platform layer: the directory comes from a different environment variable
 * on each OS, the fallback differs, and the naming policy belongs with the cleanup expectations of
 * that OS. Keeping it here also means a single place to change when the naming has to become less
 * conspicuous (see docs/refactor/65-stealth-guidelines.md).
 */
#ifndef SLIVER_TEMPFILE_H
#define SLIVER_TEMPFILE_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Writes the temp directory into `out` (no trailing separator). Returns 1 on success, 0 when the
 * buffer is too small. */
int sliver_temp_dir(char *out, size_t cap);

/* Writes `data` to a fresh file inside the temp directory and returns its path.
 * The name is derived from the current time and the payload size; `suffix` is appended verbatim
 * (e.g. ".dll"). Returns 0 on success, -1 otherwise (nothing is left behind on failure). */
int sliver_temp_write(const char *suffix, const void *data, size_t len, char *path, size_t cap);

#ifdef __cplusplus
}
#endif

#endif
