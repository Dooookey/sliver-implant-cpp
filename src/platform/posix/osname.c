/* src/platform/posix/osname.c */
#if defined(_WIN32)
#error "src/platform/posix/osname.c must not be compiled for win32 targets"
#endif

#include "sliver/osname.h"

const char *sliver_platform_os_name(void) {
#if defined(__APPLE__)
  return "darwin";
#else
  return "linux";
#endif
}
