/* POSIX stub: services are a Windows concept. */
#if !!defined(_WIN32)
#error "src/platform/posix/services.c must only be compiled for posix targets"
#endif

#include "sliver/services.h"
#include "sliver/log.h"

#include <stdio.h>
#include <stdlib.h>

unsigned long sliver_service_last_error = 0;

int sliver_services_list(sliver_service_t *out, int max) { (void)out; (void)max; return -1; }
int sliver_service_detail(const char *name, sliver_service_t *out) { (void)name; (void)out; return -1; }
int sliver_service_start(const char *name) { (void)name; return -1; }
int sliver_revert_to_self(void) { return -1; }

int sliver_service_stop(const char *name) { (void)name; return -1; }
int sliver_service_remove(const char *name) { (void)name; return -1; }

/* v0.22 StartServiceReq on POSIX: write a systemd unit and enable it now.
 *
 * systemd is the only init system worth targeting here; when it is absent (containers,
 * BSD) the call fails with a clear log line instead of pretending to work. The unit file
 * name is derived from the requested service name, so an operator can find and remove it
 * with the same name they passed in. */
int sliver_service_create_start(const char *name, const char *bin_path, const char *args,
                                const char *description) {
  char unit[512];
  char cmd[1024];
  FILE *f;
  int rc;

  if (name == NULL || name[0] == 0 || bin_path == NULL || bin_path[0] == 0) {
    return -1;
  }
  if (system("command -v systemctl >/dev/null 2>&1") != 0) {
    LOG_DEBUG("services: systemctl not found, cannot create %s", name);
    return -1;
  }
  (void)snprintf(unit, sizeof(unit), "/etc/systemd/system/%s.service", name);
  f = fopen(unit, "w");
  if (f == NULL) {
    LOG_DEBUG("services: cannot write %s", unit);
    return -1;
  }
  (void)fprintf(f, "[Unit]\nDescription=%s\n\n[Service]\nType=simple\nExecStart=%s",
                (description != NULL && description[0] != 0) ? description : name, bin_path);
  if (args != NULL && args[0] != 0) {
    (void)fprintf(f, " %s", args);
  }
  (void)fprintf(f, "\nRestart=no\n\n[Install]\nWantedBy=multi-user.target\n");
  (void)fclose(f);

  rc = system("systemctl daemon-reload >/dev/null 2>&1");
  if (rc == 0) {
    (void)snprintf(cmd, sizeof(cmd), "systemctl enable --now %s >/dev/null 2>&1", name);
    rc = system(cmd);
  }
  if (rc != 0) {
    LOG_DEBUG("services: systemctl could not start %s", name);
    return -1;
  }
  return 0;
}
