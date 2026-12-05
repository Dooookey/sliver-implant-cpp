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
