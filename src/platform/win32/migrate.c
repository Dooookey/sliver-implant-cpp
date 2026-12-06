/* src/platform/win32/migrate.c */
#if !defined(_WIN32)
#error "win32 only"
#endif

#include "sliver/migrate.h"

#include "sliver/inject.h"

int sliver_migrate_inject(uint32_t pid, const unsigned char *data, size_t len) {
  if (sliver_inject_shellcode(pid, data, len, 1) != 0) {
    return -1;
  }
  return 1;
}

