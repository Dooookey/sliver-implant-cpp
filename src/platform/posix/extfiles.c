/* src/platform/posix/extfiles.c - stage files for an extension (dirent). */
#if defined(_WIN32)
#error "src/platform/posix/extfiles.c must not be compiled for win32 targets"
#endif

#include "sliver/extfiles.h"

#include "sliver/log.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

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
  DIR *d;
  struct dirent *entry;
  size_t count = 0;

  if (dir == NULL || out == NULL || max == 0) {
    return -1;
  }
  d = opendir(dir);
  if (d == NULL) {
    return 0; /* no directory: the extension simply gets an empty filesystem */
  }
  while ((entry = readdir(d)) != NULL && count < max) {
    char path[640];
    struct stat st;
    unsigned char *data = NULL;
    size_t len = 0;
    char *name_copy;

    if (entry->d_name[0] == '.') {
      continue;
    }
    if (snprintf(path, sizeof(path), "%s/%s", dir, entry->d_name) >= (int)sizeof(path)) {
      continue;
    }
    if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
      continue;
    }
    if (read_whole_file(path, &data, &len) != 0) {
      LOG_DEBUG("extfiles: cannot read %s", path);
      continue;
    }
    name_copy = (char *)malloc(strlen(entry->d_name) + 1);
    if (name_copy == NULL) {
      free(data);
      continue;
    }
    (void)snprintf(name_copy, strlen(entry->d_name) + 1, "%s", entry->d_name);
    out[count].name = name_copy;
    out[count].data = data;
    out[count].len = len;
    count++;
  }
  (void)closedir(d);
  return (int)count;
}


/* Writes every file the module created or modified into `dir`, so the operator can pull the
 * results back with the ordinary download RPC. Returns the number of files written, or -1. */
int sliver_ext_files_persist(const char *dir, const sliver_ext_file_t *files, size_t count) {
  size_t i;
  int written = 0;

  if (dir == NULL || files == NULL || count == 0) {
    return 0;
  }
#if defined(_WIN32)
  (void)_mkdir(dir);
#else
  (void)mkdir(dir, 0700);
#endif
  for (i = 0; i < count; ++i) {
    char path[640];
    FILE *f;
    if (!files[i].dirty || files[i].name == NULL) {
      continue;
    }
    if (snprintf(path, sizeof(path), "%s/%s", dir, files[i].name) >= (int)sizeof(path)) {
      continue;
    }
    f = fopen(path, "wb");
    if (f == NULL) {
      LOG_DEBUG("extfiles: cannot persist %s", path);
      continue;
    }
    if (files[i].len > 0 && files[i].data != NULL) {
      (void)fwrite(files[i].data, 1, files[i].len, f);
    }
    (void)fclose(f);
    written++;
  }
  return written;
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
