/* execvpe() lives behind _GNU_SOURCE. */
#define _GNU_SOURCE 1

/* src/platform/posix/exec.c - capture a child process (POSIX). */
#define _POSIX_C_SOURCE 200809L

#if !!defined(_WIN32)
#error "src/platform/posix/exec.c must only be compiled for posix targets"
#endif

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proc.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "sliver/proto.h"


int sliver_proc_exec(const char *path, const char *const *args, size_t argc, int capture,
                     sliver_buf_t *out, sliver_buf_t *err, uint32_t *pid_out,
                     uint32_t *status_out, uint32_t ppid,
                     const sliver_exec_env_t *env, size_t env_count, int env_inherit) {
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  pid_t pid;
  int status = 0;
  char **child_envp = NULL;

  (void)ppid;      /* parent-process pinning is a Windows feature (PROC_THREAD_ATTRIBUTE) */

  if (path == NULL) {
    return -1;
  }
  if (capture) {
    if (pipe(out_pipe) != 0) {
      return -1;
    }
    if (pipe(err_pipe) != 0) {
      /* The first pipe is already open: a repeated failure here used to leak both of
       * its descriptors, which adds up fast on a long-lived implant. */
      (void)close(out_pipe[0]);
      (void)close(out_pipe[1]);
      return -1;
    }
  }
  if (env_count != 0) {
    /* env_inherit keeps the parent environment and overlays `env`; without it only `env` is
     * passed. env_count == 0 leaves the inherited environment alone (Go: cmd.Env unset). */
    extern char **environ;
    size_t base = 0;
    size_t i;
    if (env_inherit) {
      while (environ != NULL && environ[base] != NULL) {
        base++;
      }
    }
    child_envp = (char **)calloc(base + env_count + 1, sizeof(char *));
    if (child_envp == NULL) {
      return -1;
    }
    for (i = 0; i < base; ++i) {
      child_envp[i] = environ[i];
    }
    for (i = 0; i < env_count; ++i) {
      size_t need = strlen(env[i].key) + strlen(env[i].value) + 2;
      char *pair = (char *)malloc(need);
      if (pair == NULL) {
        free(child_envp);
        child_envp = NULL;
        return -1;
      }
      (void)snprintf(pair, need, "%s=%s", env[i].key, env[i].value);
      child_envp[base + i] = pair;
    }
    child_envp[base + env_count] = NULL;
  }
  pid = fork();
  if (pid < 0) {
    if (capture) {
      (void)close(out_pipe[0]);
      (void)close(out_pipe[1]);
      (void)close(err_pipe[0]);
      (void)close(err_pipe[1]);
    }
    return -1;
  }
  if (pid == 0) {
    char *argv_local[64];
    size_t i;
    if (argc + 2 > sizeof(argv_local) / sizeof(argv_local[0])) {
      _exit(127);
    }
    argv_local[0] = (char *)path;
    for (i = 0; i < argc; ++i) {
      argv_local[i + 1] = (char *)(args[i] != NULL ? args[i] : "");
    }
    argv_local[argc + 1] = NULL;
    /* stdin must not be the implant's: a child that reads input would block the RPC (Go leaves
     * cmd.Stdin nil, so the child gets the null device). */
    {
      int devnull_in = open("/dev/null", O_RDONLY);
      if (devnull_in >= 0) {
        (void)dup2(devnull_in, STDIN_FILENO);
        if (devnull_in > STDERR_FILENO) {
          (void)close(devnull_in);
        }
      }
    }
    if (capture) {
      (void)dup2(out_pipe[1], STDOUT_FILENO);
      (void)dup2(err_pipe[1], STDERR_FILENO);
      (void)close(out_pipe[0]);
      (void)close(out_pipe[1]);
      (void)close(err_pipe[0]);
      (void)close(err_pipe[1]);
    }
    if (child_envp != NULL) {
      execvpe(path, argv_local, child_envp);
    } else {
      execvp(path, argv_local);
    }
    _exit(127);
  }
  if (capture) {
    (void)close(out_pipe[1]);
    (void)close(err_pipe[1]);
    /* Both pipes at once: draining stdout to EOF first deadlocks as soon as the
     * child fills its stderr pipe. */
    {
      struct pollfd pfds[2];
      int open_fds = 2;
      pfds[0].fd = out_pipe[0];
      pfds[0].events = POLLIN;
      pfds[1].fd = err_pipe[0];
      pfds[1].events = POLLIN;
      /* Overall deadline: a child that never exits and never closes its pipes used to
       * pin this worker thread forever (a hand-picked command string doubled as a
       * resource-exhaustion primitive). Windows has the same 60 s budget. */
      uint64_t deadline = sliver_now_ms() + 60000;
      while (open_fds > 0) {
        int rc;
        if (sliver_now_ms() >= deadline) {
          LOG_WARN("exec: capture timed out after 60 s, killing pid %ld", (long)pid);
          (void)kill(pid, SIGKILL);
          break;
        }
        rc = poll(pfds, 2, 500);
        if (rc < 0) {
          if (errno == EINTR) {
            continue;
          }
          break;
        }
        for (int i = 0; i < 2; ++i) {
          if (pfds[i].fd < 0) {
            continue;
          }
          if (rc == 0) {
            continue;
          }
          if ((pfds[i].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            char buf[4096];
            ssize_t n = read(pfds[i].fd, buf, sizeof(buf));
            if (n > 0) {
              (void)sliver_buf_append(i == 0 ? out : err, buf, (size_t)n);
            } else {
              (void)close(pfds[i].fd);
              pfds[i].fd = -1;
              open_fds--;
            }
          }
        }
      }
    }
    (void)close(out_pipe[0]);
    (void)close(err_pipe[0]);
  }
  {
    /* Bounded reap: after a SIGKILL the child always exits, but never block a worker
     * thread on a process that is stuck in an uninterruptible state. */
    uint64_t reap_deadline = sliver_now_ms() + 5000;
    int reaped = 0;
    while (sliver_now_ms() < reap_deadline) {
      pid_t r = waitpid(pid, &status, WNOHANG);
      if (r == pid || (r < 0 && errno != EINTR)) {
        reaped = 1;
        break;
      }
      sliver_sleep_ms(10);
    }
    if (!reaped) {
      LOG_WARN("exec: pid %ld did not reap within 5 s", (long)pid);
    }
  }
  if (pid_out != NULL) {
    *pid_out = (uint32_t)pid;
  }
  if (status_out != NULL) {
    *status_out = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 1u;
  }
  return 0;
}

/* --- interactive child ------------------------------------------------- */
struct sliver_child {
  int stdin_w;
  int stdout_r;
  pid_t pid;
};

unsigned long sliver_child_last_error(void) { return (unsigned long)errno; }

int sliver_child_spawn(const char *path, const char *const *args, size_t argc,
                       sliver_child_t **out, uint32_t *pid_out) {
  int in_pipe[2] = {-1, -1};
  int out_pipe[2] = {-1, -1};
  pid_t pid;
  sliver_child_t *child;

  if (path == NULL || out == NULL) {
    return -1;
  }
  if (pipe(in_pipe) != 0) {
    return -1;
  }
  if (pipe(out_pipe) != 0) {
    (void)close(in_pipe[0]);
    (void)close(in_pipe[1]);
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    char *argv_local[64];
    size_t i;
    if (argc + 2 > sizeof(argv_local) / sizeof(argv_local[0])) {
      _exit(127);
    }
    argv_local[0] = (char *)path;
    for (i = 0; i < argc; ++i) {
      argv_local[i + 1] = (char *)(args[i] != NULL ? args[i] : "");
    }
    argv_local[argc + 1] = NULL;
    (void)dup2(in_pipe[0], STDIN_FILENO);
    (void)dup2(out_pipe[1], STDOUT_FILENO);
    (void)dup2(out_pipe[1], STDERR_FILENO);
    (void)close(in_pipe[0]);
    (void)close(in_pipe[1]);
    (void)close(out_pipe[0]);
    (void)close(out_pipe[1]);
    execvp(path, argv_local);
    _exit(127);
  }
  (void)close(in_pipe[0]);
  (void)close(out_pipe[1]);
  child = (sliver_child_t *)calloc(1, sizeof(*child));
  if (child == NULL) {
    (void)kill(pid, SIGKILL);
    return -1;
  }
  child->stdin_w = in_pipe[1];
  child->stdout_r = out_pipe[0];
  child->pid = pid;
  *out = child;
  if (pid_out != NULL) {
    *pid_out = (uint32_t)pid;
  }
  return 0;
}

long sliver_child_write(sliver_child_t *c, const void *buf, size_t len) {
  ssize_t n;
  if (c == NULL || c->stdin_w < 0) {
    return -1;
  }
  n = write(c->stdin_w, buf, len);
  return n < 0 ? -1 : (long)n;
}

long sliver_child_read(sliver_child_t *c, void *buf, size_t len) {
  ssize_t n;
  if (c == NULL || c->stdout_r < 0) {
    return -1;
  }
  n = read(c->stdout_r, buf, len);
  return n < 0 ? -1 : (long)n;
}

void sliver_child_close_stdin(sliver_child_t *c) {
  int fd;
  if (c == NULL) {
    return;
  }
  /* Two threads may reach this (tunnel close and the reader thread): exchange
   * first so the descriptor is closed exactly once and never reused twice. */
  fd = __atomic_exchange_n(&c->stdin_w, -1, __ATOMIC_ACQ_REL);
  if (fd >= 0) {
    (void)close(fd);
  }
}

int sliver_child_wait(sliver_child_t *c, uint32_t *status_out) {
  int status = 0;
  if (c == NULL) {
    return -1;
  }
  (void)waitpid(c->pid, &status, 0);
  if (status_out != NULL) {
    *status_out = WIFEXITED(status) ? (uint32_t)WEXITSTATUS(status) : 1u;
  }
  return 0;
}

void sliver_child_terminate(sliver_child_t *c) {
  if (c != NULL && c->pid > 0) {
    (void)kill(c->pid, SIGKILL);
    /* Reap right away: otherwise every shell/tunnel leaves a zombie behind and a
     * long-lived implant slowly fills the pid table. */
    (void)waitpid(c->pid, NULL, 0);
    c->pid = -1;
  }
}

void sliver_child_free(sliver_child_t *c) {
  if (c == NULL) {
    return;
  }
  sliver_child_close_stdin(c);
  if (c->stdout_r >= 0) {
    (void)close(c->stdout_r);
  }
  if (c->pid > 0) {
    /* Best effort, never blocks: a child that already exited is reaped here. */
    (void)waitpid(c->pid, NULL, WNOHANG);
  }
  free(c);
}



void sliver_resolve_exe(const char *path, char *out, size_t cap) {
  if (out == NULL || cap == 0) {
    return;
  }
  out[0] = '\0';
  if (path != NULL) {
    (void)snprintf(out, cap, "%s", path);
  }
}

/* Starts a child that outlives the call: detached session, /dev/null stdio, pid returned.
 * Same reason as the Windows version: the interactive spawn's pipes are closed by the caller as
 * soon as it returns, and a background child writing to a closed pipe dies. */
int sliver_child_spawn_detached(const char *path, const char *const *args, size_t argc,
                                uint32_t *pid_out) {
  pid_t pid;

  if (path == NULL || pid_out == NULL) {
    return -1;
  }
  pid = fork();
  if (pid < 0) {
    return -1;
  }
  if (pid == 0) {
    char *argv_local[64];
    size_t i;
    int devnull;
    if (argc + 2 > sizeof(argv_local) / sizeof(argv_local[0])) {
      _exit(127);
    }
    argv_local[0] = (char *)path;
    for (i = 0; i < argc; ++i) {
      argv_local[i + 1] = (char *)(args[i] != NULL ? args[i] : "");
    }
    argv_local[argc + 1] = NULL;
    (void)setsid();
    devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      (void)dup2(devnull, STDIN_FILENO);
      (void)dup2(devnull, STDOUT_FILENO);
      (void)dup2(devnull, STDERR_FILENO);
      if (devnull > STDERR_FILENO) {
        (void)close(devnull);
      }
    }
    execvp(path, argv_local);
    _exit(127);
  }
  *pid_out = (uint32_t)pid;
  return 0;
}
