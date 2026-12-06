/* src/platform/posix/shellhost.c */
#if defined(_WIN32)
#error "posix only"
#endif

#include "sliver/shellhost.h"

const char *sliver_shell_host(void) {
  return "pwsh"; /* PowerShell 7 is the portable one; 5.x does not exist here */
}

