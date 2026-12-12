/* include/sliver/pty.h - pseudo-terminal for `shell` (ConPTY on Windows, /dev/ptmx on POSIX). */
#ifndef SLIVER_PTY_H
#define SLIVER_PTY_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  intptr_t read_handle;  /* POSIX: master fd; Windows: pipe HANDLE */
  intptr_t write_handle; /* POSIX: master fd; Windows: pipe HANDLE */
  intptr_t state;        /* POSIX unused; Windows: HPCON */
  uint32_t pid;
  int open;
} sliver_pty_t;

/* Starts `path` attached to a fresh PTY of the given size. Returns 0 on success. */
int sliver_pty_spawn(const char *path, const char *const *args, size_t argc, uint16_t rows,
                     uint16_t cols, sliver_pty_t *out);

/* Reads what the child has written. Returns bytes, -2 when nothing is available yet, 0 at EOF. */
long sliver_pty_read(sliver_pty_t *p, void *buf, size_t len);

/* Writes operator input to the child. Returns the byte count or -1. */
long sliver_pty_write(sliver_pty_t *p, const void *buf, size_t len);

int sliver_pty_resize(sliver_pty_t *p, uint16_t rows, uint16_t cols);

void sliver_pty_close(sliver_pty_t *p);

#endif /* SLIVER_PTY_H */
