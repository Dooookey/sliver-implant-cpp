/* src/platform/win32/shellhost.c */
#if !defined(_WIN32)
#error "win32 only"
#endif

#include "sliver/shellhost.h"

const char *sliver_shell_host(void) {
  return "powershell.exe"; /* Windows PowerShell 5 is present on every supported build */
}

