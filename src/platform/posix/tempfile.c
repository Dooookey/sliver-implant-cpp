/* src/platform/posix/tempfile.c - temp-file policy for POSIX (v0.28 W1 step 4). */
#if defined(_WIN32)
#error "src/platform/posix/tempfile.c must not be compiled for win32 targets"
#endif

#include "sliver/tempfile.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int sliver_temp_dir(char *out, size_t cap) {
  const char *base = getenv("TMPDIR");

  if (base == NULL || base[0] == 0) {
    base = "/tmp";
  }
  return snprintf(out, cap, "%s", base) < (int)cap ? 1 : 0;
}

int sliver_temp_write(const char *suffix, const void *data, size_t len, char *path, size_t cap) {
  char dir[512];
  FILE *f;
  size_t written;

  if (!sliver_temp_dir(dir, sizeof(dir))) {
    return -1;
  }
  if (snprintf(path, cap, "%s/sl-%u-%u%s", dir, (unsigned)time(NULL),
               (unsigned)(len & 0xffffu), suffix ? suffix : "") >= (int)cap) {
    return -1;
  }
  f = fopen(path, "wb");
  if (f == NULL) {
    return -1;
  }
  written = fwrite(data, 1, len, f);
  (void)fclose(f);
  if (written != len) {
    (void)remove(path);
    return -1;
  }
  return 0;
}
