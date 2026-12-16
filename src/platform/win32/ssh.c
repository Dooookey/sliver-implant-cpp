/* src/platform/win32/ssh.c - drive the system ssh client (Windows 10+ ships one). */
#if !defined(_WIN32)
#error "src/platform/win32/ssh.c must only be compiled for win32 targets"
#endif

#include "sliver/ssh.h"

#include "sliver/proc.h"

int sliver_ssh_exec(const char *const argv[], size_t argc, sliver_buf_t *out, sliver_buf_t *err,
                    uint32_t *pid, uint32_t *status) {
  int rc;
  /* ssh-only: OpenSSH on Windows cannot take a NUL stdin (GetConsoleMode fails), give it a pipe EOF. */
  sliver_proc_stdin_pipe(1);
  rc = sliver_proc_exec("ssh.exe", argv, argc, 1, out, err, pid, status, 0, NULL, 0, 0);
  sliver_proc_stdin_pipe(0);
  return rc;
}
