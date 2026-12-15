/* include/sliver/memfiles.h - memfd helpers (Linux); Windows has no reference handler and refuses. */
#ifndef SLIVER_MEMFILES_H
#define SLIVER_MEMFILES_H

#include <stddef.h>
#include <stdint.h>

#define SLIVER_MEMFILES_UNSUPPORTED (-2)
#define SLIVER_MEMFILE_LINK_MAX 256

typedef struct {
  int fd;
  char link[SLIVER_MEMFILE_LINK_MAX];
  int64_t size;
  int64_t mtime;
  char mode[16];
  char uid[32];
  char gid[32];
} sliver_memfile_t;

/* Create a memfd (Linux); returns 0 and *fd_out, SLIVER_MEMFILES_UNSUPPORTED, or -1 with err. */
int sliver_memfiles_add(int64_t *fd_out, char *err, size_t err_cap);
/* Collect memfd entries from /proc/self/fd (Linux); returns count, SLIVER_MEMFILES_UNSUPPORTED, or -1. */
int sliver_memfiles_list(sliver_memfile_t *out, int max);
/* Close a descriptor only when it points at /memfd: ; returns 0, SLIVER_MEMFILES_UNSUPPORTED, or -1. */
int sliver_memfiles_rm(int64_t fd, char *err, size_t err_cap);

#endif /* SLIVER_MEMFILES_H */
