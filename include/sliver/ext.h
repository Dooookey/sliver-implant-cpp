/* sliver/ext.h - run a Sliver wasm extension (v0.24 W1).
 *
 * Sliver extensions are plain WASI modules (docs/refactor/51-wasm-abi.md): the entry point is
 * `_start`, arguments arrive as argv, output is whatever the module writes to fd 1/2 and the
 * exit code is what `proc_exit` was given. There are no custom host functions.
 *
 * The reference also hands the module a **memory filesystem** as a WASI preopen
 * (implant/sliver/extension/wasm.go: WithFS(makeWasmMemFS(memFS))). Files are passed in by the
 * caller as `files`; they appear inside the module under the preopened directory ".".
 */
#ifndef SLIVER_EXT_H
#define SLIVER_EXT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* One file visible to the extension. `name` is relative to the preopened "." directory.
 *
 * `data` is mutable so a module can write through `fd_write`; `cap` is the allocated size and
 * `dirty` records that the contents no longer match what the caller handed in (those are the
 * files persisted back after the call). */
typedef struct {
  const char *name;
  uint8_t *data;
  size_t len;
  size_t cap;
  int dirty;
} sliver_ext_file_t;

/* Runs `wasm_path` with `argv`/`argc` as the module's arguments and `files` as its memory
 * filesystem.
 *
 * On success returns 0 and hands back a malloc'ed buffer holding everything the module wrote
 * to stdout and stderr (in call order), plus the exit code reported by `proc_exit` (0 when the
 * module simply returned from `_start`). The caller frees *out.
 *
 * Returns -1 when the module cannot be parsed or instantiated, or when it needs a WASI
 * function this build does not provide; `err` then carries a one-line reason.
 * `files` is mutated in place: entries the module created or wrote get `dirty` set, and
 * `file_count` may grow (up to the internal limit), which is how produced files reach the
 * caller for persistence.
 *
 * Only built when SLIVER_ENABLE_WASM_EXT=ON. */
/* `file_count` is in/out: pass how many entries `files` holds, and it comes back updated - a
 * module that creates a file through path_open(CREAT) adds an entry, so the caller must use the
 * returned count when persisting results (that is exactly the bug this signature prevents). */
int sliver_ext_run(const char *wasm_path, const char *const *argv, size_t argc,
                   sliver_ext_file_t *files, size_t *file_count, unsigned char **out,
                   size_t *out_len, int *exit_code, char *err, size_t err_cap);

/* Same runner for a module already in memory (the `wasm` RPC family caches the gzip'ed module).
 * stdout/stderr are captured separately (fd 1 -> *out_stdout, fd 2 -> *out_stderr); both buffers
 * are malloc'ed and owned by the caller. CallExtension keeps using sliver_ext_run (merged output).
 * Only built when SLIVER_ENABLE_WASM_EXT=ON. */
int sliver_ext_run_mem(const unsigned char *wasm, size_t wasm_len, const char *const *argv,
                       size_t argc, sliver_ext_file_t *files, size_t *file_count,
                       unsigned char **out_stdout, size_t *stdout_len,
                       unsigned char **out_stderr, size_t *stderr_len, int *exit_code,
                       char *err, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif
