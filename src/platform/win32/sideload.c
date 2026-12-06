/* src/platform/win32/sideload.c - rundll32 is the loader on Windows. */
#if !defined(_WIN32)
#error "src/platform/win32/sideload.c must only be compiled for win32 targets"
#endif

#include "sliver/sideload.h"

#include "sliver/log.h"
#include "sliver/proc.h"

#include <stdio.h>

int sliver_sideload_run(const char *lib_path, const char *entry, sliver_buf_t *captured,
                        sliver_buf_t *err, uint32_t *pid, uint32_t *status) {
  char target[640];
  const char *argv[2];

  (void)snprintf(target, sizeof(target), "%s,%s", lib_path,
                 (entry != NULL && entry[0] != 0) ? entry : "DefaultEntry");
  argv[0] = target;
  argv[1] = NULL; /* rundll32 gets the "dll,entry" pair as its single argument */

  if (sliver_proc_exec("rundll32.exe", argv, 1, 1, captured, err, pid, status, 0, NULL, 0) != 0) {
    return SLIVER_SIDELOAD_FAILED;
  }
  return SLIVER_SIDELOAD_OK;
}
