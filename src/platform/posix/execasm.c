/* src/platform/posix/execasm.c - in-process .NET hosting does not exist on POSIX. */
#if defined(_WIN32)
#error "src/platform/posix/execasm.c must not be compiled for win32 targets"
#endif

#include "sliver/execasm.h"

#include <string.h>

int sliver_inproc_assembly_run(const unsigned char *data, size_t len, const char *const *args,
                               size_t argc, const char *runtime, int amsi_bypass,
                               int etw_bypass, sliver_buf_t *captured, sliver_buf_t *err) {
  (void)data;
  (void)len;
  (void)args;
  (void)argc;
  (void)runtime;
  (void)amsi_bypass;
  (void)etw_bypass;
  (void)captured;
  (void)sliver_buf_append(err, "execute-assembly: in-process CLR hosting is not implemented on this platform",
                          strlen("execute-assembly: in-process CLR hosting is not implemented on this platform"));
  return -1;
}
