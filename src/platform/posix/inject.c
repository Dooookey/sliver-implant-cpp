/* src/platform/posix/inject.c - TaskReq is a Windows primitive in this implant. */
#if defined(_WIN32)
#error "src/platform/posix/inject.c must not be compiled for win32 targets"
#endif

#include "sliver/inject.h"

#include "sliver/log.h"

int sliver_inject_shellcode(uint32_t pid, const unsigned char *data, size_t len, int rwx_pages) {
  (void)pid;
  (void)data;
  (void)len;
  (void)rwx_pages;
  LOG_DEBUG("inject: remote shellcode injection is not implemented on this platform");
  return -1;
}

unsigned long sliver_inject_last_error(void) { return 0; }
const char *sliver_inject_last_step(void) { return "unsupported"; }
