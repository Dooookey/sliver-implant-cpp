/* src/platform/posix/tempfile.c - temp-file policy for POSIX (v0.28 W1 step 4). */
#if defined(_WIN32)
#error "src/platform/posix/tempfile.c must not be compiled for win32 targets"
#endif

#include "sliver/tempfile.h"

#include <unistd.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int sliver_temp_dir(char *out, size_t cap) {
  const char *base = getenv("TMPDIR");

  if (base == NULL || base[0] == 0) {
    base = "/tmp";
  }
  return snprintf(out, cap, "%s", base) < (int)cap ? 1 : 0;
}

int sliver_temp_write(const char *suffix, const void *data, size_t len, char *path, size_t cap) {
  /* Same reasoning as the Windows side: TMPDIR may be unset, read-only, or point at a directory the
   * implant cannot create files in. Keep the first candidate that accepts the write. */
  char candidates[3][512];
  size_t i;

  if (!sliver_temp_dir(candidates[0], sizeof(candidates[0]))) {
    return -1;
  }
  (void)snprintf(candidates[1], sizeof(candidates[1]), "%s", ".");
  (void)snprintf(candidates[2], sizeof(candidates[2]), "%s", "/tmp");

  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    FILE *f;
    size_t written;
    if (candidates[i][0] == 0) {
      continue;
    }
    if (snprintf(path, cap, "%s/sl-%ld-%u%s", candidates[i], (long)getpid(),
                 (unsigned)(len & 0xffffu), suffix ? suffix : "") >= (int)cap) {
      continue;
    }
    f = fopen(path, "wb");
    if (f == NULL) {
      continue;
    }
    written = fwrite(data, 1, len, f);
    (void)fclose(f);
    if (written != len) {
      (void)remove(path);
      continue;
    }
    return 0;
  }
  return -1;
}
