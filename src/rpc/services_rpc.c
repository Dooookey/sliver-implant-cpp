/* src/rpc/services_rpc.c - services and environment RPCs (v0.28 W1 migration step 2).
 *
 * These used to live inside `#if defined(_WIN32)` in dispatch.c although both platforms implement
 * sliver_services_* / sliver_env_*; on POSIX the platform layer answers "unsupported" itself. The
 * handlers are therefore platform-neutral, and the Linux build finally routes the messages instead
 * of replying "unknown message type".
 */
#include "handlers/handlers.h"

#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/services.h"
#include "sliver/proc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int handle_services(const sliver_envelope_t *req, sliver_buf_t *out) {
  /* Static because 256 entries are too big for the stack, and safe because handlers run
   * only on the session/beacon read loop. Dispatch must never call this from a worker
   * thread; make it per-call the moment that changes. */
  static sliver_service_t svcs[256];
  int n;
  (void)req;
  n = sliver_services_list(svcs, 256);
  LOG_DEBUG("rpc: services -> %d", n);
  if (n < 0) {
    return sliver_services_encode(out, NULL, 0, "services: SCM enumeration failed");
  }
  return sliver_services_encode(out, svcs, n, NULL);
}

int handle_service_detail(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_service_t svc;
  char name[256];
  (void)req;
  memset(&svc, 0, sizeof(svc));
  name[0] = 0;
  if (sliver_service_name_decode(req->data, req->data_len, name, sizeof(name)) != 0 || name[0] == 0) {
    return sliver_service_detail_encode(out, NULL, NULL, "service-detail: missing service name");
  }
  if (sliver_service_detail(name, &svc) != 0) {
    {
      char err[512];
      (void)snprintf(err, sizeof(err),
                     "service-detail %s: cannot query the service (win32 %lu)", name,
                     sliver_service_last_error);
      return sliver_service_detail_encode(out, NULL, NULL, err);
    }
  }
  return sliver_service_detail_encode(out, &svc, NULL, NULL);
}

int handle_service_start(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  name[0] = 0;
  if (sliver_service_name_decode(req->data, req->data_len, name, sizeof(name)) != 0 || name[0] == 0) {
    return sliver_empty_response_encode(out, "start-service: missing service name");
  }
  if (sliver_service_start(name) != 0) {
    char err[512];
    (void)snprintf(err, sizeof(err), "start-service %s: cannot start (win32 %lu)", name,
                   sliver_service_last_error);
    return sliver_empty_response_encode(out, err);
  }
  return sliver_empty_response_encode(out, NULL);
}

int handle_service_stop(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  char hostname[256];
  if (sliver_service_info_req_decode(req->data, req->data_len, name, sizeof(name), hostname,
                                     sizeof(hostname)) != 0) {
    return sliver_empty_response_encode(out, "service-stop: missing service name");
  }
  /* The SCM handle is opened for the local machine: a remote hostname is accepted
   * but answered locally (remote SCM is not implemented). */
  LOG_DEBUG("service-stop: %s (hostname %s)", name, hostname);
  if (sliver_service_stop(name) != 0) {
    char err[512];
    (void)snprintf(err, sizeof(err), "stop-service %s: cannot stop (win32 %lu)", name,
                   sliver_service_last_error);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("service-stop: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

int handle_service_remove(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  char hostname[256];
  if (sliver_service_info_req_decode(req->data, req->data_len, name, sizeof(name), hostname,
                                     sizeof(hostname)) != 0) {
    return sliver_empty_response_encode(out, "service-remove: missing service name");
  }
  LOG_DEBUG("service-remove: %s (hostname %s)", name, hostname);
  if (sliver_service_remove(name) != 0) {
    char err[512];
    (void)snprintf(err, sizeof(err), "remove-service %s: cannot remove (win32 %lu)", name,
                   sliver_service_last_error);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("service-remove: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

/* Windows allows 32767 characters per environment value; the old 4096-byte buffer rejected
 * anything longer as "missing variable", which is both wrong and unactionable. Keys are kept
 * short (1024) because every platform limits them far below that in practice. */
#define SLIVER_SETENV_KEY_MAX 1024
#define SLIVER_SETENV_VALUE_MAX 32768

int handle_setenv(const sliver_envelope_t *req, sliver_buf_t *out) {
  char key[SLIVER_SETENV_KEY_MAX];
  char *value;
  int rc;

  /* On the heap: 32 KiB on the session read loop's stack is avoidable, and the buffer is short
   * lived. */
  value = (char *)malloc(SLIVER_SETENV_VALUE_MAX);
  if (value == NULL) {
    return sliver_empty_response_encode(out, "setenv: out of memory");
  }
  if (sliver_setenv_req_decode(req->data, req->data_len, key, sizeof(key), value,
                               SLIVER_SETENV_VALUE_MAX) != 0) {
    free(value);
    /* The decoder rejects rather than truncates, so this covers malformed, missing and
     * oversized fields; say which limits apply instead of blaming a missing variable. */
    return sliver_empty_response_encode(
        out, "setenv: malformed request (needs EnvVar{Key, Value}; key < 1024 bytes, value < 32768 bytes)");
  }
  rc = sliver_env_set(key, value);
  if (rc != 0) {
    char err[1200];
    (void)snprintf(err, sizeof(err), "setenv %s: cannot set the variable (win32/errno %lu)", key,
                   sliver_env_last_error);
    free(value);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("setenv: %s set (%u bytes)", key, (unsigned)strlen(value));
  free(value);
  return sliver_empty_response_encode(out, NULL);
}

int handle_unsetenv(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[SLIVER_SETENV_KEY_MAX];
  if (sliver_unsetenv_req_decode(req->data, req->data_len, name, sizeof(name)) != 0) {
    return sliver_empty_response_encode(
        out, "unsetenv: malformed request (needs Name=1, non-empty, < 1024 bytes)");
  }
  if (sliver_env_unset(name) != 0) {
    char err[1200];
    (void)snprintf(err, sizeof(err), "unsetenv %s: cannot unset the variable (win32/errno %lu)", name,
                   sliver_env_last_error);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("unsetenv: %s", name);
  return sliver_empty_response_encode(out, NULL);
}
