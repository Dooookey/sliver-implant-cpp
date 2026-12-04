/* src/platform/posix/runas.c - RunAs needs credentials the POSIX implant does not carry. */
#if defined(_WIN32)
#error "src/platform/posix/runas.c must not be compiled for win32 targets"
#endif

#include "sliver/runas.h"

#include "sliver/log.h"

int sliver_run_as(const char *user, const char *password, const char *domain, const char *program,
                  const char *args, int hide_window, int net_only, char *out, size_t cap,
                  size_t *out_len) {
  (void)user;
  (void)password;
  (void)domain;
  (void)program;
  (void)args;
  (void)hide_window;
  (void)net_only;
  if (out != NULL && cap > 0) {
    out[0] = 0;
  }
  if (out_len != NULL) {
    *out_len = 0;
  }
  LOG_DEBUG("runas: switching user is not implemented on this platform");
  return -1;
}
