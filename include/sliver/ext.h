/* sliver/ext.h - run a Sliver wasm extension (v0.23 A3).
 *
 * Sliver extensions are plain WASI modules (docs/refactor/51-wasm-abi.md): the entry point is
 * `_start`, arguments arrive as argv, output is whatever the module writes to fd 1/2 and the
 * exit code is what `proc_exit` was given. There are no custom host functions and no exported
 * callback to invoke.
 */
#ifndef SLIVER_EXT_H
#define SLIVER_EXT_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Runs `wasm_path` with `argv`/`argc` as the module's arguments.
 *
 * On success returns 0 and hands back a malloc'ed buffer holding everything the module wrote
 * to stdout and stderr (in call order), plus the exit code reported by `proc_exit` (0 when the
 * module simply returned from `_start`). The caller frees *out.
 *
 * Returns -1 when the module cannot be parsed or instantiated, or when it needs a WASI
 * function this build does not provide; `err` then carries a one-line reason.
 * Only built when SLIVER_ENABLE_WASM_EXT=ON. */
int sliver_ext_run(const char *wasm_path, const char *const *argv, size_t argc, unsigned char **out,
                   size_t *out_len, int *exit_code, char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif
