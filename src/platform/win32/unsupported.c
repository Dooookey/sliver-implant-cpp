/* src/platform/win32/unsupported.c - no message is "unsupported" on Windows. */
#if !defined(_WIN32)
#error "src/platform/win32/unsupported.c must only be compiled for win32 targets"
#endif

#include "sliver/unsupported.h"

const char *sliver_platform_unsupported_name(uint32_t msg_type) {
  (void)msg_type;
  return 0;
}
