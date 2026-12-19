/* src/core/config.c - accessors over the generated build configuration. */
#include "sliver/config.h"

#include <stdio.h>
#include <string.h>

#include "implant_build_config.h"

/* The generated TU defines this array; the enum in config.h must match. */
extern const char *const sliver_secret_values[];
extern const size_t sliver_secret_value_count;

const char *sliver_config_name(void) { return sliver_implant_name; }
const char *sliver_config_build_id(void) { return sliver_build_id_string; }

size_t sliver_config_c2_count(void) { return sliver_c2_url_count; }

const char *sliver_config_c2_url(size_t index) {
  if (index >= sliver_c2_url_count) {
    return NULL;
  }
  return sliver_c2_urls[index];
}

char sliver_config_strategy(void) { return SLIVER_CONNECTION_STRATEGY; }

long long sliver_config_reconnect_interval_ns(void) { return SLIVER_RECONNECT_INTERVAL_NS; }
long long sliver_config_beacon_interval_ns(void) { return SLIVER_BEACON_INTERVAL_NS; }
long long sliver_config_beacon_jitter_ns(void) { return SLIVER_BEACON_JITTER_NS; }
int sliver_config_max_connection_errors(void) { return SLIVER_MAX_CONNECTION_ERRORS; }
long long sliver_config_poll_timeout_ns(void) { return SLIVER_POLL_TIMEOUT_NS; }
long long sliver_config_heartbeat_interval_ns(void) { return SLIVER_HEARTBEAT_INTERVAL_NS; }
int sliver_config_is_beacon(void) { return SLIVER_IS_BEACON; }

int sliver_config_feature_mtls(void) { return SLIVER_FEATURE_MTLS; }
int sliver_config_feature_http(void) { return SLIVER_FEATURE_HTTP; }int sliver_config_feature_dns(void) { return SLIVER_FEATURE_DNS; }
int sliver_config_feature_wg(void) { return SLIVER_FEATURE_WG; }
int sliver_config_feature_pivot(void) { return SLIVER_FEATURE_PIVOT; }
int sliver_config_wg_key_exchange_port(void) { return SLIVER_WG_KEY_EXCHANGE_PORT; }
int sliver_config_wg_tcp_comms_port(void) { return SLIVER_WG_TCP_COMMS_PORT; }

const char *sliver_config_secret(sliver_secret_id_t id) {
  if ((int)id < 0 || (size_t)id >= sliver_secret_value_count) {
    return NULL;
  }
  if (sliver_secret_values[id] == NULL || sliver_secret_values[id][0] == '\0') {
    return NULL;
  }
  return sliver_secret_values[id];
}

size_t sliver_config_secret_length(sliver_secret_id_t id) {
  const char *value = sliver_config_secret(id);
  return value == NULL ? 0 : strlen(value);
}

static void set_err(char *err, size_t err_len, const char *msg) {
  if (err == NULL || err_len == 0) {
    return;
  }
  (void)snprintf(err, err_len, "%s", msg);
}

int sliver_config_self_check(char *err, size_t err_len) {
  if (sliver_config_name() == NULL || sliver_config_name()[0] == '\0') {
    set_err(err, err_len, "implant name is empty");
    return -1;
  }
  /* The build id is informational (config_id/reporting). Upstream assigns the
   * ImplantBuild UUID only after the artifact exists, so an empty value is
   * legitimate at build time - do not fail the implant over it. */
  if (sliver_config_c2_count() == 0) {
    set_err(err, err_len, "no c2 endpoint configured");
    return -1;
  }
  for (size_t i = 0; i < sliver_config_c2_count(); ++i) {
    const char *url = sliver_config_c2_url(i);
    if (url == NULL || strstr(url, "://") == NULL) {
      set_err(err, err_len, "c2 endpoint is not a URI");
      return -1;
    }
  }
  if (sliver_config_reconnect_interval_ns() <= 0) {
    set_err(err, err_len, "reconnect interval must be positive");
    return -1;
  }
  /* Beacon timing only matters for beacon builds. A session build legitimately
   * carries beacon_interval_ns = 0 (the server writes 0 when IsBeacon is false),
   * so validating it unconditionally rejected every session implant. */
  if (sliver_config_is_beacon() && sliver_config_beacon_interval_ns() <= 0) {
    set_err(err, err_len, "beacon interval must be positive");
    return -1;
  }
  if (sliver_config_max_connection_errors() <= 0) {
    set_err(err, err_len, "max connection errors must be positive");
    return -1;
  }
  if ((size_t)SLIVER_SECRET_COUNT != sliver_secret_value_count) {
    set_err(err, err_len, "secret slot count mismatch (generator/C header drift)");
    return -1;
  }
  return 0;
}

/* --- HTTP(S) C2 profile accessors ---------------------------------------- */
/* Arrays are defined by the generated implant_http_c2.c. */
extern const sliver_http_header_t sliver_http_headers[];
extern const size_t sliver_http_header_count;
extern const sliver_http_header_t sliver_http_url_parameters[];
extern const size_t sliver_http_url_parameter_count;
extern const char *const sliver_http_extensions[];
extern const size_t sliver_http_extension_count;
extern const sliver_http_path_seg_t sliver_http_path_segments[];
extern const size_t sliver_http_path_segment_count;

int sliver_config_http_c2(sliver_http_c2_t *out) {
  if (out == NULL) {
    return 0;
  }
  memset(out, 0, sizeof(*out));
  if (!SLIVER_HTTP_C2_PRESENT) {
    return 0;
  }
  out->present = 1;
  out->user_agent = SLIVER_HTTP_UA;
  out->nonce_query_arg_chars = SLIVER_HTTP_NONCE_CHARS;
  out->nonce_query_arg_len = (int)SLIVER_HTTP_NONCE_LEN;
  out->nonce_mode = SLIVER_HTTP_NONCE_MODE;
  out->min_path_length = (int)SLIVER_HTTP_MIN_PATH_LENGTH;
  out->max_path_length = (int)SLIVER_HTTP_MAX_PATH_LENGTH;
  out->min_file_gen = (int)SLIVER_HTTP_MIN_FILE_GEN;
  out->max_file_gen = (int)SLIVER_HTTP_MAX_FILE_GEN;
  return 1;
}

const sliver_http_header_t *sliver_config_http_headers(size_t *count) {
  if (count != NULL) {
    *count = sliver_http_header_count;
  }
  return sliver_http_headers;
}

const sliver_http_header_t *sliver_config_http_url_parameters(size_t *count) {
  if (count != NULL) {
    *count = sliver_http_url_parameter_count;
  }
  return sliver_http_url_parameters;
}

const char *const *sliver_config_http_extensions(size_t *count) {
  if (count != NULL) {
    *count = sliver_http_extension_count;
  }
  return sliver_http_extensions;
}

const sliver_http_path_seg_t *sliver_config_http_path_segments(size_t *count) {
  if (count != NULL) {
    *count = sliver_http_path_segment_count;
  }
  return sliver_http_path_segments;
}

/* --- encoder ids (HTTP C2) ----------------------------------------------- */
unsigned long long sliver_config_encoder_id(sliver_encoder_kind_t kind) {
  switch (kind) {
    case SLIVER_ENCODER_BASE64:
      return SLIVER_ENCODER_ID_BASE64;
    case SLIVER_ENCODER_BASE58:
      return SLIVER_ENCODER_ID_BASE58;
    case SLIVER_ENCODER_BASE32:
      return SLIVER_ENCODER_ID_BASE32;
    case SLIVER_ENCODER_HEX:
      return SLIVER_ENCODER_ID_HEX;
    case SLIVER_ENCODER_ENGLISH:
      return SLIVER_ENCODER_ID_ENGLISH;
    case SLIVER_ENCODER_GZIP:
      return SLIVER_ENCODER_ID_GZIP;
    case SLIVER_ENCODER_PNG:
      return SLIVER_ENCODER_ID_PNG;
    default:
      return 0;
  }
}
