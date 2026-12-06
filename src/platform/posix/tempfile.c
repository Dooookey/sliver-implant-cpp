/* src/platform/posix/tempfile.c - temp-file policy for POSIX (v0.28 W1 step 4, W3 stealth). */
#if defined(_WIN32)
#error "src/platform/posix/tempfile.c must not be compiled for win32 targets"
#endif

#include "sliver/tempfile.h"

#include "sliver/crypto.h"

#include <fcntl.h>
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
  /* Same reasoning as the Windows side, plus two things that matter more here:
   *   * the file is created with open(..., 0600) rather than fopen(), so it is not readable by other
   *     local users (fopen gives 0666 & ~umask, usually 0644);
   *   * O_EXCL makes the create atomic, so a name collision cannot silently reuse somebody's file. */
  char candidates[3][512];
  size_t i;
  int attempt;

  if (!sliver_temp_dir(candidates[0], sizeof(candidates[0]))) {
    return -1;
  }
  (void)snprintf(candidates[1], sizeof(candidates[1]), "%s", ".");
  (void)snprintf(candidates[2], sizeof(candidates[2]), "%s", "/tmp");

  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    if (candidates[i][0] == 0) {
      continue;
    }
    for (attempt = 0; attempt < 8; ++attempt) {
      unsigned char rnd[8];
      char stem[17];
      int fd;
      size_t off = 0;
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
      if (snprintf(path, cap, "%s/%s%s", candidates[i], stem, suffix ? suffix : "") >= (int)cap) {
        continue;
      }
      fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd < 0) {
        continue;
      }
      while (off < len) {
        ssize_t n = write(fd, (const char *)data + off, len - off);
        if (n <= 0) {
          break;
        }
        off += (size_t)n;
      }
      (void)close(fd);
      if (off != len) {
        (void)unlink(path);
        continue;
      }
      return 0;
    }
  }
  return -1;
}
