/* src/platform/win32/tempfile.c - temp-file policy for Windows (v0.28 W1 step 4, W3 stealth). */
#if !defined(_WIN32)
#error "src/platform/win32/tempfile.c must only be compiled for win32 targets"
#endif

#include "sliver/tempfile.h"

#include "sliver/crypto.h"

#include <windows.h> /* GetTempPath */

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
   * environment that points it somewhere read-only. Keep the first candidate that accepts the write.
   *
   * The name carries no marker on purpose: a distinctive prefix is how an implant gets found. */
  char candidates[3][512];
  size_t i;
  int attempt;

  if (!sliver_temp_dir(candidates[0], sizeof(candidates[0]))) {
    return -1;
  }
  (void)snprintf(candidates[1], sizeof(candidates[1]), "%s", ".");
  candidates[2][0] = 0;

  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    if (candidates[i][0] == 0) {
      continue;
    }
    for (attempt = 0; attempt < 8; ++attempt) {
      unsigned char rnd[8];
      char stem[17];
      FILE *f;
      size_t written;
      int k;

      if (sliver_random_bytes(rnd, sizeof(rnd)) != 0) {
        return -1;
      }
      for (k = 0; k < 8; ++k) {
        static const char hex[] = "0123456789abcdef";
        stem[k * 2] = hex[rnd[k] >> 4];
        stem[k * 2 + 1] = hex[rnd[k] & 0x0f];
      }
      stem[16] = 0;
      if (snprintf(path, cap, "%s\\%s%s", candidates[i], stem, suffix ? suffix : "") >= (int)cap) {
        continue;
      }
      f = fopen(path, "wb");
      if (f == NULL) {
        continue; /* taken, or this directory refuses writes - try the next name */
      }
      written = fwrite(data, 1, len, f);
      (void)fclose(f);
      if (written != len) {
        (void)remove(path);
        continue;
      }
      return 0;
    }
  }
  return -1;
}
