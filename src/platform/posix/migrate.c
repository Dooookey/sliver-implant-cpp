/* src/platform/posix/migrate.c */
#if defined(_WIN32)
#error "posix only"
#endif

#include "sliver/migrate.h"

int sliver_migrate_inject(uint32_t pid, const unsigned char *data, size_t len) {
  (void)pid;
  (void)data;
  (void)len;
  /* No injection path here; the handler turns 0 into "not implemented on this platform". */
  return 0;
}

