/* grantpt/unlockpt/ptsname_r live behind _GNU_SOURCE on glibc. */
#define _GNU_SOURCE 1

/* src/platform/posix/pty.c - PTY via /dev/ptmx (no libutil dependency: musl builds stay clean). */
#if defined(_WIN32)
#error "src/platform/posix/pty.c must not be compiled for win32 targets"
#endif

#include "sliver/pty.h"

#include "sliver/log.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

static int pty_open_master(char *name, size_t name_cap) {
  int fd = open("/dev/ptmx", O_RDWR | O_NOCTTY);
  if (fd < 0) {
    return -1;
  }
  if (grantpt(fd) != 0 || unlockpt(fd) != 0 || ptsname_r(fd, name, name_cap) != 0) {
    (void)close(fd);
    return -1;
  }
  return fd;
}

/* A 0 row/col request means "the console could not measure its terminal". Leaving the kernel
 * default gives 0x0, and a 0x0 terminal renders nothing at all - vim/top draw an empty screen.
 * 80x24 matches the Windows side's default and is what a PTY-less console expects. */
#define SLIVER_PTY_DEFAULT_ROWS 24u
#define SLIVER_PTY_DEFAULT_COLS 80u

static int pty_set_size(int fd, uint16_t rows, uint16_t cols) {
  struct winsize ws;
  if (rows == 0) {
    rows = SLIVER_PTY_DEFAULT_ROWS;
  }
  if (cols == 0) {
    cols = SLIVER_PTY_DEFAULT_COLS;
  }
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = rows;
  ws.ws_col = cols;
  return ioctl(fd, TIOCSWINSZ, &ws) == 0 ? 0 : -1;
}

int sliver_pty_spawn(const char *path, const char *const *args, size_t argc, uint16_t rows,
                     uint16_t cols, sliver_pty_t *out) {
  char slave_name[128];
  int master;
  int flags;
  pid_t pid;

  if (path == NULL || out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  master = pty_open_master(slave_name, sizeof(slave_name));
  if (master < 0) {
    LOG_DEBUG("pty: /dev/ptmx unavailable (%s)", strerror(errno));
    return -1;
  }
  if (rows == 0) {
    rows = SLIVER_PTY_DEFAULT_ROWS;
  }
  if (cols == 0) {
    cols = SLIVER_PTY_DEFAULT_COLS;
  }
  (void)pty_set_size(master, rows, cols);
  /* Non-blocking so the session loop can poll it: EAGAIN becomes "nothing yet" (-2). */
  flags = fcntl(master, F_GETFL, 0);
  if (flags >= 0) {
    (void)fcntl(master, F_SETFL, flags | O_NONBLOCK);
  }

  pid = fork();
  if (pid < 0) {
    (void)close(master);
    return -1;
  }
  if (pid == 0) {
    int slave;
    char **argv_local;

    (void)setsid();
    slave = open(slave_name, O_RDWR);
    if (slave < 0) {
      _exit(127);
    }
    (void)ioctl(slave, TIOCSCTTY, 0);
    (void)dup2(slave, STDIN_FILENO);
    (void)dup2(slave, STDOUT_FILENO);
    (void)dup2(slave, STDERR_FILENO);
    if (slave > STDERR_FILENO) {
      (void)close(slave);
    }
    (void)close(master);
    argv_local = (char **)calloc(argc + 2, sizeof(char *));
    if (argv_local == NULL) {
      _exit(127);
    }
    argv_local[0] = (char *)path;
    for (size_t i = 0; i < argc; ++i) {
      argv_local[i + 1] = (char *)(args[i] != NULL ? args[i] : "");
    }
    argv_local[argc + 1] = NULL;
    execvp(path, argv_local);
    _exit(127);
  }

  out->read_handle = (intptr_t)master;
  out->write_handle = (intptr_t)master;
  out->state = (intptr_t)master;
  out->pid = (uint32_t)pid;
  out->open = 1;
  LOG_DEBUG("pty: child %lu on %s (%ux%u)", (unsigned long)pid, slave_name, (unsigned)cols,
            (unsigned)rows);
  return 0;
}

/* A master fd is a master fd: if /dev/ptmx opens, a child on the slave talks
 * through it. A host without /dev/ptmx reports it at spawn time instead, and the
 * shell handler falls back to pipes then. */
int sliver_pty_available(void) { return 1; }

long sliver_pty_read(sliver_pty_t *p, void *buf, size_t len) {
  ssize_t n;
  if (p == NULL || !p->open || buf == NULL || len == 0) {
    return -1;
  }
  n = read((int)p->read_handle, buf, len);
  if (n > 0) {
    return (long)n;
  }
  if (n == 0) {
    return 0;
  }
  if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
    return -2;
  }
  /* The last slave fd closing is reported as EIO on a Linux master, not as 0.
   * Reporting it as EOF is what lets the shell reader close the tunnel; mapping
   * it to -1 would poll a dead terminal forever. */
  if (errno == EIO) {
    return 0;
  }
  return -1;
}

long sliver_pty_write(sliver_pty_t *p, const void *buf, size_t len) {
  ssize_t n;
  if (p == NULL || !p->open || buf == NULL || len == 0) {
    return -1;
  }
  n = write((int)p->write_handle, buf, len);
  return n > 0 ? (long)n : -1;
}

int sliver_pty_resize(sliver_pty_t *p, uint16_t rows, uint16_t cols) {
  if (p == NULL || !p->open) {
    return -1;
  }
  return pty_set_size((int)p->state, rows, cols);
}

void sliver_pty_close(sliver_pty_t *p) {
  if (p == NULL || !p->open) {
    return;
  }
  (void)close((int)p->read_handle);
  if (p->pid != 0) {
    (void)kill((pid_t)p->pid, SIGTERM);
    (void)waitpid((pid_t)p->pid, NULL, WNOHANG);
  }
  p->open = 0;
  p->read_handle = -1;
  p->write_handle = -1;
}
