/* src/platform/win32/memfiles.c - the reference Go implant registers no memfiles handler on Windows,
 * so the implant answers explicitly instead of inventing temp-file semantics. */
#include "sliver/memfiles.h"

int sliver_memfiles_add(int64_t *fd_out, char *err, size_t err_cap) {
  (void)fd_out; (void)err; (void)err_cap;
  return SLIVER_MEMFILES_UNSUPPORTED;
}

int sliver_memfiles_list(sliver_memfile_t *out, int max) {
  (void)out; (void)max;
  return SLIVER_MEMFILES_UNSUPPORTED;
}

int sliver_memfiles_rm(int64_t fd, char *err, size_t err_cap) {
  (void)fd; (void)err; (void)err_cap;
  return SLIVER_MEMFILES_UNSUPPORTED;
}
