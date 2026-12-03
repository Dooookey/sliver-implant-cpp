/* POSIX stub: services are a Windows concept. */
#if !!defined(_WIN32)
#error "src/platform/posix/services.c must only be compiled for posix targets"
#endif

#include "sliver/services.h"
#include "sliver/log.h"

int sliver_services_list(sliver_service_t *out, int max) { (void)out; (void)max; return -1; }
int sliver_service_detail(const char *name, sliver_service_t *out) { (void)name; (void)out; return -1; }
int sliver_service_start(const char *name) { (void)name; return -1; }
int sliver_revert_to_self(void) { return -1; }

int sliver_service_stop(const char *name) { (void)name; return -1; }
int sliver_service_remove(const char *name) { (void)name; return -1; }

/* v0.22 StartServiceReq on POSIX: creating a unit is scheduled for W2 (docs/refactor/48).
 * Returning a clear "unsupported" keeps the operator's client from hanging on a timeout. */
int sliver_service_create_start(const char *name, const char *bin_path, const char *args,
                                const char *description) {
  (void)name;
  (void)bin_path;
  (void)args;
  (void)description;
  LOG_DEBUG("services: create-start is not implemented on this platform yet");
  return -1;
}
