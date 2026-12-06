/* src/platform/win32/tempfile.c - temp-file policy for Windows (v0.28 W1 step 4). */
#if !defined(_WIN32)
#error "src/platform/win32/tempfile.c must only be compiled for win32 targets"
#endif

#include "sliver/tempfile.h"

#include <windows.h> /* GetTickCount */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int sliver_temp_dir(char *out, size_t cap) {
  const char *base = getenv("TEMP");

  if (base == NULL || base[0] == 0) {
    base = getenv("TMP");
  }
  if (base == NULL || base[0] == 0) {
    base = ".";
  }
  return snprintf(out, cap, "%s", base) < (int)cap ? 1 : 0;
}

int sliver_temp_write(const char *suffix, const void *data, size_t len, char *path, size_t cap) {
  /* A locked-down host can deny %TEMP% (observed: errno 13), and a process can be started with an
   * environment that points it somewhere read-only. Try the usual places in order, the way ext_dir()
   * already does, and keep the first that accepts the file. */
  char candidates[3][512];
  size_t i;

  if (!sliver_temp_dir(candidates[0], sizeof(candidates[0]))) {
    return -1;
  }
  (void)snprintf(candidates[1], sizeof(candidates[1]), "%s", ".");
  candidates[2][0] = 0;

  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    FILE *f;
    size_t written;
    if (candidates[i][0] == 0) {
      continue;
    }
    if (snprintf(path, cap, "%s\\sl-%u-%u%s", candidates[i], (unsigned)GetTickCount(),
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
