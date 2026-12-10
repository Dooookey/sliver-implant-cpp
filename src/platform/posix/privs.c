/* POSIX stub: token privileges are a Windows concept. */
#if !!defined(_WIN32)
#error "src/platform/posix/privs.c must only be compiled for posix targets"
#endif

#include "sliver/privs.h"

int sliver_getprivs(sliver_priv_t *out, int max, char *integrity, size_t integrity_cap,
                    char *process_name, size_t process_name_cap) {
  (void)out; (void)max; (void)integrity; (void)integrity_cap; (void)process_name;
  (void)process_name_cap;
  return -1;
}

/* POSIX has no Windows-style token privileges: nothing to enable. The caller treats a
 * non-zero answer as "not privileged" and reports it, which is the truth on this platform. */
int sliver_priv_enable(const char *name) {
  (void)name;
  return -1;
}
