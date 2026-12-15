/* src/platform/posix/memfiles.c - Linux memfd implementation (the reference uses memfd_create and
 * /proc/<pid>/fd). Non-Linux POSIX has no memfd_create and reports unsupported. */
#if !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#if !defined(_XOPEN_SOURCE) || (_XOPEN_SOURCE < 700)
#undef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#define _POSIX_C_SOURCE 200809L

#include "sliver/memfiles.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(__linux__)
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif

static void name_for(long pid, char *out, size_t cap) {
  (void)snprintf(out, cap, "sliver-%ld-%lld", pid, (long long)time(NULL));
}

int sliver_memfiles_add(int64_t *fd_out, char *err, size_t err_cap) {
  char name[64];
  long fd;

  if (fd_out == NULL) {
    return -1;
  }
#if defined(__NR_memfd_create)
  name_for((long)getpid(), name, sizeof(name));
  fd = syscall(__NR_memfd_create, name, (int)MFD_CLOEXEC);
  if (fd < 0) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "memfiles: memfd_create failed (errno %d)", errno);
    }
    return -1;
  }
  *fd_out = (int64_t)fd;
  return 0;
#else
  (void)name;
  (void)fd;
  (void)err;
  (void)err_cap;
  return SLIVER_MEMFILES_UNSUPPORTED;
#endif
}

int sliver_memfiles_list(sliver_memfile_t *out, int max) {
  DIR *dir;
  struct dirent *ent;
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  dir = opendir("/proc/self/fd");
  if (dir == NULL) {
    return -1;
  }
  while (count < max && (ent = readdir(dir)) != NULL) {
    char path[64];
    char link[SLIVER_MEMFILE_LINK_MAX];
    struct stat st;
    ssize_t n;
    sliver_memfile_t *m;

    if (ent->d_name[0] == '.') {
      continue;
    }
    (void)snprintf(path, sizeof(path), "/proc/self/fd/%s", ent->d_name);
    if (lstat(path, &st) != 0 || !S_ISLNK(st.st_mode)) {
      continue;
    }
    n = readlink(path, link, sizeof(link) - 1);
    if (n <= 0) {
      continue;
    }
    link[n] = '\0';
    if (strstr(link, "/memfd:") == NULL) {
      continue;
    }
    m = &out[count];
    memset(m, 0, sizeof(*m));
    m->fd = atoi(ent->d_name);
    (void)snprintf(m->link, sizeof(m->link), "%s", link);
    if (stat(path, &st) == 0) {
      m->size = (int64_t)st.st_size;
      m->mtime = (int64_t)st.st_mtime;
      (void)snprintf(m->mode, sizeof(m->mode), "%o", (unsigned)(st.st_mode & 0777));
    }
    count++;
  }
  closedir(dir);
  return count;
}

int sliver_memfiles_rm(int64_t fd, char *err, size_t err_cap) {
  char path[64];
  char link[SLIVER_MEMFILE_LINK_MAX];
  ssize_t n;

  (void)snprintf(path, sizeof(path), "/proc/self/fd/%lld", (long long)fd);
  n = readlink(path, link, sizeof(link) - 1);
  if (n <= 0) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "file descriptor does not represent a memfd");
    }
    return -1;
  }
  link[n] = '\0';
  if (strstr(link, "/memfd:") == NULL) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "file descriptor does not represent a memfd");
    }
    return -1;
  }
  if (close((int)fd) != 0) {
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "memfiles: close failed (errno %d)", errno);
    }
    return -1;
  }
  return 0;
}

#else /* non-Linux POSIX */

int sliver_memfiles_add(int64_t *fd_out, char *err, size_t err_cap) {
  (void)fd_out; (void)err; (void)err_cap;
  return SLIVER_MEMFILES_UNSUPPORTED;
}
int sliver_memfiles_list(sliver_memfile_t *out, int max) {
  (void)out; (void)max;
  return SLIVER_MEMFILES_UNSUPPORTED;
}
int sliver_memfiles_rm(int64_t fd, char *err, size_t err_cap) {
  (void)fd; (void)err; (void)err_cap;
  return SLIVER_MEMFILES_UNSUPPORTED;
}

#endif
