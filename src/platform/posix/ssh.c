/* src/platform/posix/ssh.c - drive the system ssh client. */
#if defined(_WIN32)
#error "src/platform/posix/ssh.c must not be compiled for win32 targets"
#endif

#include "sliver/ssh.h"

#include "sliver/proc.h"

int sliver_ssh_exec(const char *const argv[], size_t argc, sliver_buf_t *out, sliver_buf_t *err,
                    uint32_t *pid, uint32_t *status) {
  return sliver_proc_exec("ssh", argv, argc, 1, out, err, pid, status, 0, NULL,
                          0, 0);
}
