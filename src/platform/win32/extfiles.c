/* src/platform/win32/extfiles.c - stage files for an extension (FindFirstFile). */
#if !defined(_WIN32)
#error "src/platform/win32/extfiles.c must only be compiled for win32 targets"
#endif

#include "sliver/extfiles.h"

#include "sliver/log.h"

#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int read_whole_file(const char *path, unsigned char **out, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  long size;
  unsigned char *buf;

  if (f == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    (void)fclose(f);
    return -1;
  }
  size = ftell(f);
  if (size < 0 || fseek(f, 0, SEEK_SET) != 0) {
    (void)fclose(f);
    return -1;
  }
  buf = (unsigned char *)malloc((size_t)size + 1);
  if (buf == NULL) {
    (void)fclose(f);
    return -1;
  }
  if (size > 0 && fread(buf, 1, (size_t)size, f) != (size_t)size) {
    free(buf);
    (void)fclose(f);
    return -1;
  }
  (void)fclose(f);
  *out = buf;
  *out_len = (size_t)size;
  return 0;
}

int sliver_ext_files_load(const char *dir, sliver_ext_file_t *out, size_t max) {
  char pattern[640];
  WIN32_FIND_DATAA fd;
  HANDLE h;
  size_t count = 0;

  if (dir == NULL || out == NULL || max == 0) {
    return -1;
  }
  if (snprintf(pattern, sizeof(pattern), "%s/*", dir) >= (int)sizeof(pattern)) {
    return -1;
  }
  h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE) {
    return 0; /* no directory: the extension simply gets an empty filesystem */
  }
  do {
    char path[640];
    unsigned char *data = NULL;
    size_t len = 0;
    char *name_copy;

    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      continue;
    }
    if (snprintf(path, sizeof(path), "%s/%s", dir, fd.cFileName) >= (int)sizeof(path)) {
      continue;
    }
    if (read_whole_file(path, &data, &len) != 0) {
      LOG_DEBUG("extfiles: cannot read %s", path);
      continue;
    }
    name_copy = (char *)malloc(strlen(fd.cFileName) + 1);
    if (name_copy == NULL) {
      free(data);
      continue;
    }
    (void)snprintf(name_copy, strlen(fd.cFileName) + 1, "%s", fd.cFileName);
    out[count].name = name_copy;
    out[count].data = data;
    out[count].len = len;
    count++;
    if (count >= max) {
      break;
    }
  } while (FindNextFileA(h, &fd));
  (void)FindClose(h);
  return (int)count;
}

void sliver_ext_files_free(sliver_ext_file_t *files, size_t count) {
  size_t i;
  if (files == NULL) {
    return;
  }
  for (i = 0; i < count; ++i) {
    free((void *)files[i].name);
    free((void *)files[i].data);
    files[i].name = NULL;
    files[i].data = NULL;
    files[i].len = 0;
  }
}
