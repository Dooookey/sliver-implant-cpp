/* src/platform/posix/sideload.c - no loader to drive on POSIX. */
#if defined(_WIN32)
#error "src/platform/posix/sideload.c must not be compiled for win32 targets"
#endif

#include "sliver/sideload.h"

int sliver_sideload_run(const char *lib_path, const char *entry, const char *args,
                        sliver_buf_t *captured, sliver_buf_t *err, uint32_t *pid,
                        uint32_t *status) {
  (void)lib_path;
  (void)entry;
  (void)args;
  (void)captured;
  (void)err;
  (void)pid;
  (void)status;
  /* No LoadLibrary equivalent worth faking: report it instead of silently "succeeding". */
  return SLIVER_SIDELOAD_UNSUPPORTED;
}
