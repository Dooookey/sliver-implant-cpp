/* src/platform/win32/osname.c */
#if !defined(_WIN32)
#error "src/platform/win32/osname.c must only be compiled for win32 targets"
#endif

#include "sliver/osname.h"

const char *sliver_platform_os_name(void) {
  return "windows";
}
