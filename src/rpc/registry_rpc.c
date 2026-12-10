/* src/rpc/registry_rpc.c - registry RPCs (v0.28 W1 migration step 1).
 *
 * These handlers used to sit inside `#if defined(_WIN32)` in dispatch.c, although both platforms
 * implement sliver_reg_*: on POSIX the platform layer answers "unsupported" itself. So the
 * conditional was removed and the handlers became platform-neutral - the platform still decides
 * what actually happens, which is the whole point of the layering rule.
 */
#include "handlers/handlers.h"

#include "sliver/log.h"
#include "sliver/registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int handle_reg_read(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char value[1024];
  uint8_t binary[4096];
  size_t binary_len = 0;
  uint32_t type = 0;
  char err[256];
  int rc;

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  value[0] = 0;
  err[0] = 0;
  rc = sliver_reg_read(rr.hive, rr.path, rr.key, value, sizeof(value), binary, sizeof(binary),
                       &binary_len, &type);
  if (rc != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not read value");
  }
  LOG_DEBUG("rpc: registry read %s\\%s -> %s", rr.path, rr.key, rc == 0 ? "ok" : "failed");
  return sliver_reg_read_encode(out, value, binary, binary_len, type, err);
}

int handle_reg_write(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_write(rr.hive, rr.path, rr.key, rr.type, rr.string_value, rr.byte_value,
                       rr.byte_len, rr.dword, rr.qword) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not write value");
  }
  return sliver_empty_response_encode(out, err);
}

int handle_reg_create(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_create(rr.hive, rr.path, rr.key) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not create key");
  }
  return sliver_empty_response_encode(out, err);
}

int handle_reg_delete(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_delete(rr.hive, rr.path, rr.key) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not delete key or value");
  }
  return sliver_empty_response_encode(out, err);
}

int handle_reg_subkeys(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char names[256][256];
  int n;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  n = sliver_reg_subkeys(rr.hive, rr.path, names, 256);
  if (n < 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not list subkeys");
    n = 0;
  }
  return sliver_reg_names_encode(out, names, n, err);
}

int handle_reg_values(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char names[256][256];
  int n;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  n = sliver_reg_values(rr.hive, rr.path, names, 256);
  if (n < 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not list values");
    n = 0;
  }
  return sliver_reg_names_encode(out, names, n, err);
}

/* read-hive joined the neutral set in step 8: the platform layer answers unsupported on
 * POSIX, so the routing table no longer needs a conditional for it. */
int handle_reg_read_hive(const sliver_envelope_t *req, sliver_buf_t *out) {
  char root[64];
  char requested[256];
  uint8_t *data = NULL;
  size_t len = 0;
  int rc;

  if (sliver_reg_hive_req_decode(req->data, req->data_len, root, sizeof(root), requested,
                                 sizeof(requested)) != 0) {
    return -1;
  }
  rc = sliver_reg_read_hive(root[0] != 0 ? root : "HKLM", requested, &data, &len);
  if (rc != 0) {
    /* Name the key the operator asked for: "RegSaveKeyEx failed" alone cannot tell a missing
     * subkey from a missing privilege, and before the fix the root hive was dumped instead of
     * the requested one, so this message was the only clue that something else was saved. */
    char err[512];
    (void)snprintf(err, sizeof(err),
                   "read-hive %s\\%.200s: cannot save the key (needs SeBackupPrivilege and a "
                   "writable %%TEMP%%)",
                   root[0] != 0 ? root : "HKLM", requested);
    return sliver_reg_hive_encode(out, NULL, 0, NULL, err);
  }
  /* Encoder "" tells the operator client the payload is a bare hive dump
   * (client/command/registry/reg-read.go treats "raw" as an unknown encoder and
   * throws the data away; the Go implant sends "gzip"). */
  rc = sliver_reg_hive_encode(out, data, len, "", NULL);
  free(data);
  LOG_DEBUG("rpc: read-hive %s -> %u bytes", root, (unsigned)len);
  return rc;
}
