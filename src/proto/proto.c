/* src/proto/proto.c - minimal protobuf writer/reader and Sliver messages. */
#include "sliver/proto.h"

#include <stdlib.h>
#include <string.h>

static int encode_response(sliver_buf_t *out, const char *err);

static int buf_reserve(sliver_buf_t *b, size_t extra) {
  size_t need;
  uint8_t *grown;
  if (b->failed) {
    return -1;
  }
  if (extra > SIZE_MAX - b->len) {
    b->failed = 1;
    return -1;
  }
  need = b->len + extra;
  if (need <= b->cap) {
    return 0;
  }
  {
    size_t cap = b->cap == 0 ? 128 : b->cap;
    while (cap < need) {
      if (cap > SIZE_MAX / 2) {
        cap = need;
        break;
      }
      cap *= 2;
    }
    grown = (uint8_t *)realloc(b->data, cap);
    if (grown == NULL) {
      b->failed = 1;
      return -1;
    }
    b->data = grown;
    b->cap = cap;
  }
  return 0;
}

void sliver_buf_init(sliver_buf_t *b) {
  if (b != NULL) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->failed = 0;
  }
}

void sliver_buf_free(sliver_buf_t *b) {
  if (b != NULL) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    /* A failed buffer used to stay "poisoned" forever: every later write returned -1
     * with no way to clear it, even after free + reuse. */
    b->failed = 0;
  }
}

int sliver_buf_append(sliver_buf_t *b, const void *data, size_t len) {
  if (b == NULL || (data == NULL && len != 0)) {
    return -1;
  }
  if (len == 0) {
    return 0;
  }
  if (buf_reserve(b, len) != 0) {
    return -1;
  }
  memcpy(b->data + b->len, data, len);
  b->len += len;
  return 0;
}

int sliver_buf_put_varint(sliver_buf_t *b, uint64_t value) {
  uint8_t tmp[10];
  size_t n = 0;
  do {
    uint8_t byte = (uint8_t)(value & 0x7f);
    value >>= 7;
    if (value != 0) {
      byte |= 0x80;
    }
    tmp[n++] = byte;
  } while (value != 0);
  if (buf_reserve(b, n) != 0) {
    return -1;
  }
  memcpy(b->data + b->len, tmp, n);
  b->len += n;
  return 0;
}

int sliver_buf_put_tag(sliver_buf_t *b, uint32_t field, uint32_t wire_type) {
  return sliver_buf_put_varint(b, ((uint64_t)field << 3) | (wire_type & 7));
}

int sliver_buf_put_bytes(sliver_buf_t *b, uint32_t field, const void *data, size_t len) {
  if (data == NULL && len != 0) {
    return -1; /* memcpy from NULL is a crash, not an empty field */
  }
  if (sliver_buf_put_tag(b, field, 2) != 0 || sliver_buf_put_varint(b, len) != 0) {
    return -1;
  }
  if (len == 0) {
    return 0;
  }
  if (buf_reserve(b, len) != 0) {
    return -1;
  }
  memcpy(b->data + b->len, data, len);
  b->len += len;
  return 0;
}

int sliver_buf_put_string(sliver_buf_t *b, uint32_t field, const char *s) {
  if (s == NULL || s[0] == '\0') {
    return 0; /* proto3 omits default values */
  }
  return sliver_buf_put_bytes(b, field, s, strlen(s));
}

int sliver_buf_put_uint64(sliver_buf_t *b, uint32_t field, uint64_t value) {
  if (value == 0) {
    return 0;
  }
  return sliver_buf_put_tag(b, field, 0) == 0 && sliver_buf_put_varint(b, value) == 0 ? 0 : -1;
}

int sliver_buf_put_uint32(sliver_buf_t *b, uint32_t field, uint32_t value) {
  return sliver_buf_put_uint64(b, field, value);
}

int sliver_buf_put_int64(sliver_buf_t *b, uint32_t field, int64_t value) {
  /* proto3 int64: two's complement varint (negatives take 10 bytes). */
  return sliver_buf_put_uint64(b, field, (uint64_t)value);
}

int sliver_buf_put_int32(sliver_buf_t *b, uint32_t field, int32_t value) {
  return sliver_buf_put_uint64(b, field, (uint64_t)(int64_t)value);
}

int sliver_buf_put_bool(sliver_buf_t *b, uint32_t field, int value) {
  if (!value) {
    return 0;
  }
  return sliver_buf_put_tag(b, field, 0) == 0 && sliver_buf_put_varint(b, 1) == 0 ? 0 : -1;
}

void sliver_reader_init(sliver_reader_t *r, const void *data, size_t len) {
  r->data = (const uint8_t *)data;
  r->len = len;
  r->pos = 0;
  r->failed = 0;
}

int sliver_reader_varint(sliver_reader_t *r, uint64_t *value) {
  uint64_t result = 0;
  int shift = 0;
  int bytes = 0;

  while (r->pos < r->len && bytes < 10) {
    uint8_t byte = r->data[r->pos++];
    bytes++;
    /* 10 bytes is the most a uint64 varint can need; the last byte only carries the
     * 64th bit, so anything above it is an out-of-range value that used to wrap. */
    if (bytes == 10 && (byte & 0x7e) != 0) {
      r->failed = 1;
      return -1;
    }
    result |= (uint64_t)(byte & 0x7f) << shift;
    if ((byte & 0x80) == 0) {
      *value = result;
      return 0;
    }
    shift += 7;
  }
  r->failed = 1;
  return -1;
}

int sliver_reader_next(sliver_reader_t *r, uint32_t *field, uint32_t *wire_type) {
  uint64_t key;
  uint64_t number;

  if (r->failed || r->pos >= r->len) {
    return 1; /* end of message */
  }
  if (sliver_reader_varint(r, &key) != 0) {
    return -1;
  }
  number = key >> 3;
  /* Field 0 and fields past 2^29-1 are invalid. The old cast onto uint32_t silently
   * aliased them onto a legitimate field number, so a decoy message could be read as a
   * different field than the Go side sees (a parser differential). */
  if (number == 0 || number > 0x1FFFFFFFu) {
    r->failed = 1;
    return -1;
  }
  *wire_type = (uint32_t)(key & 7);
  /* 3/4 are the deprecated group encodings (we never emit them), 6/7 are invalid. */
  if (*wire_type == 3 || *wire_type == 4 || *wire_type == 6 || *wire_type == 7) {
    r->failed = 1;
    return -1;
  }
  *field = (uint32_t)number;
  return 0;
}

int sliver_reader_bytes(sliver_reader_t *r, const uint8_t **data, size_t *len) {
  uint64_t n;
  if (sliver_reader_varint(r, &n) != 0 || n > (uint64_t)(r->len - r->pos)) {
    r->failed = 1;
    return -1;
  }
  *data = r->data + r->pos;
  *len = (size_t)n;
  r->pos += (size_t)n;
  return 0;
}

int sliver_reader_string(sliver_reader_t *r, char *out, size_t cap) {
  const uint8_t *data;
  size_t len;

  if (out == NULL || cap == 0) {
    return -1;
  }
  if (sliver_reader_bytes(r, &data, &len) != 0) {
    return -1;
  }
  if (len >= cap) {
    /* Never truncate silently: a shortened path would delete/write the wrong
     * file instead of reporting a protocol error. */
    out[0] = 0;
    r->failed = 1;
    return -1;
  }
  if (len != 0) {
    memcpy(out, data, len);
  }
  out[len] = 0;
  return 0;
}

int sliver_reader_skip(sliver_reader_t *r, uint32_t wire_type) {
  switch (wire_type) {
    case 0: { /* varint */
      uint64_t v;
      return sliver_reader_varint(r, &v);
    }
    case 1: /* fixed64 */
      if (r->len - r->pos < 8) {
        r->failed = 1;
        return -1;
      }
      r->pos += 8;
      return 0;
    case 2: { /* length delimited */
      const uint8_t *d;
      size_t l;
      return sliver_reader_bytes(r, &d, &l);
    }
    case 5: /* fixed32 */
      if (r->len - r->pos < 4) {
        r->failed = 1;
        return -1;
      }
      r->pos += 4;
      return 0;
    default:
      r->failed = 1;
      return -1;
  }
}

int sliver_envelope_encode(sliver_buf_t *out, int64_t id, uint32_t type,
                           const void *data, size_t data_len) {
  if (sliver_buf_put_int64(out, 1, id) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 2, type) != 0) {
    return -1;
  }
  if (data != NULL && data_len != 0 && sliver_buf_put_bytes(out, 3, data, data_len) != 0) {
    return -1;
  }
  return out->failed ? -1 : 0;
}

int sliver_envelope_decode(const void *data, size_t len, sliver_envelope_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  if (data == NULL || out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    switch (field) {
      case 1: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) {
          return -1;
        }
        out->id = (int64_t)v;
        break;
      }
      case 2: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) {
          return -1;
        }
        out->type = (uint32_t)v;
        break;
      }
      case 3: {
        const uint8_t *d = NULL;
        size_t l = 0;
        if (wire != 2 || sliver_reader_bytes(&r, &d, &l) != 0) {
          return -1;
        }
        out->data = d;
        out->data_len = l;
        break;
      }
      case 4: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) {
          return -1;
        }
        out->unknown_message_type = v != 0;
        break;
      }
      default:
        if (sliver_reader_skip(&r, wire) != 0) {
          return -1;
        }
        break;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_register_encode(sliver_buf_t *out, const sliver_register_t *reg) {
  if (reg == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, reg->name) != 0 ||
      sliver_buf_put_string(out, 2, reg->hostname) != 0 ||
      sliver_buf_put_string(out, 3, reg->uuid) != 0 ||
      sliver_buf_put_string(out, 4, reg->username) != 0 ||
      sliver_buf_put_string(out, 5, reg->uid) != 0 ||
      sliver_buf_put_string(out, 6, reg->gid) != 0 ||
      sliver_buf_put_string(out, 7, reg->os) != 0 ||
      sliver_buf_put_string(out, 8, reg->arch) != 0 ||
      sliver_buf_put_int32(out, 9, reg->pid) != 0 ||
      sliver_buf_put_string(out, 10, reg->filename) != 0 ||
      sliver_buf_put_string(out, 11, reg->active_c2) != 0 ||
      sliver_buf_put_string(out, 12, reg->version) != 0 ||
      sliver_buf_put_int64(out, 13, reg->reconnect_interval) != 0 ||
      sliver_buf_put_string(out, 14, reg->proxy_url) != 0 ||
      sliver_buf_put_string(out, 16, reg->config_id) != 0 ||
      sliver_buf_put_int64(out, 17, reg->peer_id) != 0 ||
      sliver_buf_put_string(out, 18, reg->locale) != 0 ||
      sliver_buf_put_uint64(out, 19, reg->capabilities) != 0) {
    return -1;
  }
  return out->failed ? -1 : 0;
}

int sliver_register_decode(const void *data, size_t len, sliver_register_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  if (data == NULL || out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    switch (field) {
      case 1: if (sliver_reader_string(&r, out->name, sizeof(out->name)) != 0) return -1; break;
      case 2: if (sliver_reader_string(&r, out->hostname, sizeof(out->hostname)) != 0) return -1; break;
      case 3: if (sliver_reader_string(&r, out->uuid, sizeof(out->uuid)) != 0) return -1; break;
      case 4: if (sliver_reader_string(&r, out->username, sizeof(out->username)) != 0) return -1; break;
      case 5: if (sliver_reader_string(&r, out->uid, sizeof(out->uid)) != 0) return -1; break;
      case 6: if (sliver_reader_string(&r, out->gid, sizeof(out->gid)) != 0) return -1; break;
      case 7: if (sliver_reader_string(&r, out->os, sizeof(out->os)) != 0) return -1; break;
      case 8: if (sliver_reader_string(&r, out->arch, sizeof(out->arch)) != 0) return -1; break;
      case 9: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) return -1;
        out->pid = (int32_t)v;
        break;
      }
      case 10: if (sliver_reader_string(&r, out->filename, sizeof(out->filename)) != 0) return -1; break;
      case 11: if (sliver_reader_string(&r, out->active_c2, sizeof(out->active_c2)) != 0) return -1; break;
      case 12: if (sliver_reader_string(&r, out->version, sizeof(out->version)) != 0) return -1; break;
      case 13: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) return -1;
        out->reconnect_interval = (int64_t)v;
        break;
      }
      case 14: if (sliver_reader_string(&r, out->proxy_url, sizeof(out->proxy_url)) != 0) return -1; break;
      case 16: if (sliver_reader_string(&r, out->config_id, sizeof(out->config_id)) != 0) return -1; break;
      case 17: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) return -1;
        out->peer_id = (int64_t)v;
        break;
      }
      case 18: if (sliver_reader_string(&r, out->locale, sizeof(out->locale)) != 0) return -1; break;
      case 19: {
        uint64_t v;
        if (wire != 0 || sliver_reader_varint(&r, &v) != 0) return -1;
        out->capabilities = v;
        break;
      }
      default:
        if (sliver_reader_skip(&r, wire) != 0) return -1;
        break;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_ping_encode(sliver_buf_t *out, int32_t nonce) {
  return sliver_buf_put_int32(out, 1, nonce);
}

int sliver_ping_decode_nonce(const void *data, size_t len, int32_t *nonce) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  if (data == NULL || nonce == NULL) {
    return -1;
  }
  *nonce = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *nonce = (int32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* --- Ls / Pwd (P1.1) ---------------------------------------------------- */

int sliver_request_field(const void *data, size_t len, const uint8_t **out, size_t *out_len) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL || out_len == NULL) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  if (data == NULL) {
    return 0;
  }
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 9 && wire == 2) {
      const uint8_t *p;
      size_t n;
      if (sliver_reader_bytes(&r, &p, &n) != 0) {
        return -1;
      }
      *out = p;
      *out_len = n;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_ls_req_decode(const void *data, size_t len, char *path, size_t cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (path == NULL || cap == 0) {
    return -1;
  }
  path[0] = '\0';
  if (data == NULL) {
    return 0;
  }
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, path, cap) != 0) {
        return -1;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}



int sliver_pwd_encode(sliver_buf_t *out, const char *path, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, path != NULL ? path : "") != 0) {
    return -1;
  }
  return encode_response(out, err);
}


/* --- path requests (Cd / Rm / Mkdir) ------------------------------------ */

int sliver_path_req_decode(const void *data, size_t len, sliver_path_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (data == NULL) {
    return 0;
  }
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->path, sizeof(out->path)) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->recursive = v != 0;
    } else if (field == 3 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->force = v != 0;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

static int encode_response(sliver_buf_t *out, const char *err) {
  sliver_buf_t resp;
  int rc;

  if (err == NULL || err[0] == '\0') {
    return sliver_buf_put_tag(out, 9, 2) == 0 && sliver_buf_put_varint(out, 0) == 0 ? 0 : -1;
  }
  sliver_buf_init(&resp);
  if (sliver_buf_put_string(&resp, 1, err) != 0) {
    sliver_buf_free(&resp);
    return -1;
  }
  rc = sliver_buf_put_bytes(out, 9, resp.data, resp.len);
  sliver_buf_free(&resp);
  return rc;
}

int sliver_path_resp_encode(sliver_buf_t *out, const char *path, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, path != NULL ? path : "") != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- Ps / Terminate ---------------------------------------------------- */


int sliver_terminate_req_decode(const void *data, size_t len, int32_t *pid, int *force) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (pid == NULL) {
    return -1;
  }
  *pid = 0;
  if (force != NULL) {
    *force = 0;
  }
  if (data == NULL) {
    return 0;
  }
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *pid = (int32_t)v;
    } else if (field == 2 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (force != NULL) {
        *force = v != 0;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  /* pid 0/-1 are process-group / all-process selectors for kill(2): a malformed or
   * empty TerminateReq would otherwise signal the implant's own process group. */
  if (rc != 1 || *pid <= 0) {
    return -1;
  }
  return 0;
}

int sliver_terminate_encode(sliver_buf_t *out, int32_t pid, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_int32(out, 1, pid) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- Env --------------------------------------------------------------- */

int sliver_env_encode(sliver_buf_t *out, const sliver_env_pair_t *vars, size_t count,
                      const char *err) {
  size_t i;

  if (out == NULL) {
    return -1;
  }
  for (i = 0; i < count; ++i) {
    sliver_buf_t entry;
    int rc;
    sliver_buf_init(&entry);
    if (sliver_buf_put_string(&entry, 1, vars[i].key != NULL ? vars[i].key : "") != 0 ||
        sliver_buf_put_string(&entry, 2, vars[i].value != NULL ? vars[i].value : "") != 0) {
      sliver_buf_free(&entry);
      return -1;
    }
    rc = sliver_buf_put_bytes(out, 1, entry.data, entry.len);
    sliver_buf_free(&entry);
    if (rc != 0) {
      return -1;
    }
  }
  return encode_response(out, err);
}




/* --- Download / Upload -------------------------------------------------- */

int sliver_download_req_decode(const void *data, size_t len, sliver_download_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->path, sizeof(out->path)) != 0) {
        return -1;
      }
    } else if (wire == 0 && (field == 2 || field == 3 || field == 5 || field == 6 || field == 4 || field == 7)) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2) {
        out->start = (int64_t)v;
      } else if (field == 3) {
        out->stop = (int64_t)v;
      } else if (field == 4) {
        out->recursive = v != 0;
      } else if (field == 5) {
        out->max_bytes = (int64_t)v;
      } else if (field == 6) {
        out->max_lines = (int64_t)v;
      } else {
        out->restricted_to_file = v != 0;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_download_encode(sliver_buf_t *out, const char *path, int exists, int64_t start,
                           int64_t stop, const void *data, size_t data_len, int is_dir,
                           int read_files, const char *encoder, int unreadable_files,
                           const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, path != NULL ? path : "") != 0) {
    return -1;
  }
  /* Download.Encoder(2): the Go implant always gzips and says so; the console only decompresses
   * when this is set, and a directory download must be gzip or it cannot be unpacked. */
  if (encoder != NULL && encoder[0] != '\0' && sliver_buf_put_string(out, 2, encoder) != 0) {
    return -1;
  }
  if (exists && sliver_buf_put_bool(out, 3, 1) != 0) {
    return -1;
  }
  if (start != 0 && sliver_buf_put_int64(out, 4, start) != 0) {
    return -1;
  }
  if (stop != 0 && sliver_buf_put_int64(out, 5, stop) != 0) {
    return -1;
  }
  if (data != NULL && data_len != 0 && sliver_buf_put_bytes(out, 6, data, data_len) != 0) {
    return -1;
  }
  if (is_dir && sliver_buf_put_bool(out, 7, 1) != 0) {
    return -1;
  }
  if (read_files > 0 && sliver_buf_put_int32(out, 8, read_files) != 0) {
    return -1;
  }
  if (unreadable_files > 0 && sliver_buf_put_int32(out, 10, unreadable_files) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_upload_req_decode(const void *data, size_t len, sliver_upload_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->path, sizeof(out->path)) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 2) {
      /* Encoder: "gzip" means Data is a gzip stream (the console always sets it). */
      if (sliver_reader_string(&r, out->encoder, sizeof(out->encoder)) != 0) {
        return -1;
      }
    } else if (field == 3 && wire == 2) {
      const uint8_t *p;
      size_t n;
      if (sliver_reader_bytes(&r, &p, &n) != 0) {
        return -1;
      }
      out->data = p;
      out->data_len = n;
    } else if (field == 5 && wire == 2) {
      if (sliver_reader_string(&r, out->file_name, sizeof(out->file_name)) != 0) {
        return -1;
      }
    } else if (field == 6 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->is_directory = v != 0;
    } else if (field == 8 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->append = v != 0;
    } else if (field == 7 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->overwrite = v != 0;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_upload_encode(sliver_buf_t *out, const char *path, int written, int failed,
                         const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, path != NULL ? path : "") != 0) {
    return -1;
  }
  if (sliver_buf_put_int32(out, 2, written) != 0) {
    return -1;
  }
  if (failed != 0 && sliver_buf_put_int32(out, 3, failed) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- Execute ------------------------------------------------------------ */




/* SocksData: bytes Data=1, bool CloseConn=2, uint64 Sequence=5, uint64 Ack=6,
 * uint64 Capabilities=7, uint64 TunnelID=8. */
int sliver_socks_data_encode(sliver_buf_t *out, const void *data, size_t len, int close_conn,
                             uint64_t sequence, uint64_t tunnel_id) {
  if (out == NULL) {
    return -1;
  }
  if (data != NULL && len != 0 && sliver_buf_put_bytes(out, 1, data, len) != 0) {
    return -1;
  }
  if (close_conn && sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (sequence != 0 && sliver_buf_put_uint64(out, 5, sequence) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint64(out, 8, tunnel_id) != 0) {
    return -1;
  }
  return out->failed ? -1 : 0;
}

int sliver_socks_data_encode_ack(sliver_buf_t *out, uint64_t tunnel_id, uint64_t ack) {
  if (out == NULL) {
    return -1;
  }
  if (ack != 0 && sliver_buf_put_uint64(out, 6, ack) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint64(out, 8, tunnel_id) != 0) {
    return -1;
  }
  return out->failed ? -1 : 0;
}

int sliver_socks_data_decode(const void *data, size_t len, sliver_socks_data_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &out->data_len) != 0) {
        return -1;
      }
      out->data = bytes;
    } else if (field == 3 && wire == 2) {
      if (sliver_reader_string(&r, out->username, sizeof(out->username)) != 0) {
        return -1;
      }
    } else if (field == 4 && wire == 2) {
      if (sliver_reader_string(&r, out->password, sizeof(out->password)) != 0) {
        return -1;
      }
    } else if (wire == 0 && (field == 2 || field == 5 || field == 6 || field == 7 || field == 8)) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2) {
        out->close_conn = v != 0;
      } else if (field == 5) {
        out->sequence = v;
      } else if (field == 6) {
        out->ack = v;
      } else if (field == 7) {
        out->capabilities = v;
      } else {
        out->tunnel_id = v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_execute_req_decode(const void *data, size_t len, sliver_execute_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->path, sizeof(out->path)) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 2 && out->argc < SLIVER_EXEC_MAX_ARGS) {
      if (sliver_reader_string(&r, out->args[out->argc], sizeof(out->args[0])) != 0) {
        return -1;
      }
      out->argc++;
    } else if (field == 3 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->output = v != 0;
    } else if (field == 4 && wire == 2) {
      if (sliver_reader_string(&r, out->stdout_path, sizeof(out->stdout_path)) != 0) {
        return -1;
      }
    } else if (field == 5 && wire == 2) {
      if (sliver_reader_string(&r, out->stderr_path, sizeof(out->stderr_path)) != 0) {
        return -1;
      }
    } else if (field == 7 && wire == 2 && out->env_count < SLIVER_EXEC_MAX_ENV) {
      /* Env = repeated commonpb.EnvVar{Key=1,Value=2}. */
      const uint8_t *ev_data;
      size_t ev_len;
      sliver_reader_t ev;
      uint32_t ef, ew;
      if (sliver_reader_bytes(&r, &ev_data, &ev_len) != 0) {
        return -1;
      }
      sliver_reader_init(&ev, ev_data, ev_len);
      while (sliver_reader_next(&ev, &ef, &ew) == 0) {
        if (ef == 1 && ew == 2) {
          if (sliver_reader_string(&ev, out->env[out->env_count].key,
                                   sizeof(out->env[0].key)) != 0) {
            return -1;
          }
        } else if (ef == 2 && ew == 2) {
          if (sliver_reader_string(&ev, out->env[out->env_count].value,
                                   sizeof(out->env[0].value)) != 0) {
            return -1;
          }
        } else if (sliver_reader_skip(&ev, ew) != 0) {
          return -1;
        }
      }
      out->env_count++;
    } else if (field == 6 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->env_inherit = v != 0;
    } else if (field == 8 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->background = v != 0;
    } else if (field == 10 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->ppid = (int32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_execute_encode(sliver_buf_t *out, uint32_t status, const void *stdout_data,
                          size_t stdout_len, const void *stderr_data, size_t stderr_len,
                          uint32_t pid, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 1, status) != 0) {
    return -1;
  }
  if (stdout_data != NULL && stdout_len != 0 &&
      sliver_buf_put_bytes(out, 2, stdout_data, stdout_len) != 0) {
    return -1;
  }
  if (stderr_data != NULL && stderr_len != 0 &&
      sliver_buf_put_bytes(out, 3, stderr_data, stderr_len) != 0) {
    return -1;
  }
  if (pid != 0 && sliver_buf_put_uint32(out, 4, pid) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- Shell / Tunnel ----------------------------------------------------- */

int sliver_shell_req_decode(const void *data, size_t len, sliver_shell_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->path, sizeof(out->path)) != 0) {
        return -1;
      }
    } else if (wire == 0 && (field == 2 || field == 3 || field == 4 || field == 5 || field == 8)) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2) {
        out->enable_pty = v != 0;
      } else if (field == 3) {
        out->pid = (uint32_t)v;
      } else if (field == 4) {
        out->rows = (uint32_t)v;
      } else if (field == 5) {
        out->cols = (uint32_t)v;
      } else {
        out->tunnel_id = v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_shell_resize_req_decode(const void *data, size_t len, sliver_shell_resize_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (wire == 0 && (field == 1 || field == 2 || field == 8)) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 1) {
        out->rows = (uint32_t)v;
      } else if (field == 2) {
        out->cols = (uint32_t)v;
      } else {
        out->tunnel_id = v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_shell_encode(sliver_buf_t *out, const char *path, int pty, uint32_t pid,
                        uint64_t tunnel_id, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, path != NULL ? path : "") != 0) {
    return -1;
  }
  if (pty && sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (sliver_buf_put_uint32(out, 3, pid) != 0) {
    return -1;
  }
  if (tunnel_id != 0 && sliver_buf_put_uint64(out, 8, tunnel_id) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_tunnel_data_decode(const void *data, size_t len, sliver_tunnel_data_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      const uint8_t *p;
      size_t n;
      if (sliver_reader_bytes(&r, &p, &n) != 0) {
        return -1;
      }
      out->data = p;
      out->data_len = n;
    } else if (wire == 0 &&
               (field == 2 || field == 3 || field == 4 || field == 5 || field == 6 || field == 8)) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2) {
        out->closed = v != 0;
      } else if (field == 3) {
        out->sequence = v;
      } else if (field == 4) {
        out->ack = v;
      } else if (field == 5) {
        out->resend = v != 0;
      } else if (field == 6) {
        out->create_reverse = v != 0;
      } else {
        out->tunnel_id = v;
      }
    } else if (field == 7 && wire == 2) {
      const uint8_t *p;
      size_t n;
      sliver_reader_t nr;
      uint32_t nf, nw;
      int nrc;
      if (sliver_reader_bytes(&r, &p, &n) != 0) {
        return -1;
      }
      out->has_rportfwd = 1;
      sliver_reader_init(&nr, p, n);
      while ((nrc = sliver_reader_next(&nr, &nf, &nw)) == 0) {
        if (nw == 0 && (nf == 1 || nf == 2 || nf == 8)) {
          uint64_t v;
          if (sliver_reader_varint(&nr, &v) != 0) {
            return -1;
          }
          if (nf == 1) {
            out->rportfwd.port = (uint32_t)v;
          } else if (nf == 2) {
            out->rportfwd.protocol = (int32_t)(uint32_t)v;
          } else {
            out->rportfwd.tunnel_id = v;
          }
        } else if (nf == 3 && nw == 2) {
          if (sliver_reader_string(&nr, out->rportfwd.host, sizeof(out->rportfwd.host)) != 0) {
            return -1;
          }
        } else if (nf == 4 && nw == 2) {
          if (sliver_reader_string(&nr, out->rportfwd.authorization_id,
                                   sizeof(out->rportfwd.authorization_id)) != 0) {
            return -1;
          }
        } else if (sliver_reader_skip(&nr, nw) != 0) {
          return -1;
        }
      }
      if (nrc != 1) {
        return -1;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_tunnel_data_encode(sliver_buf_t *out, const void *payload, size_t payload_len,
                              int closed, uint64_t sequence, uint64_t tunnel_id,
                              uint64_t ack) {
  if (out == NULL) {
    return -1;
  }
  if (payload != NULL && payload_len != 0 &&
      sliver_buf_put_bytes(out, 1, payload, payload_len) != 0) {
    return -1;
  }
  if (closed && sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (sequence != 0 && sliver_buf_put_uint64(out, 3, sequence) != 0) {
    return -1;
  }
  if (ack != 0 && sliver_buf_put_uint64(out, 4, ack) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel_id);
}


int sliver_tunnel_close_encode(sliver_buf_t *out, uint64_t terminal_sequence,
                               uint64_t tunnel_id) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (terminal_sequence != 0 && sliver_buf_put_uint64(out, 3, terminal_sequence) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel_id);
}

int sliver_tunnel_resend_encode(sliver_buf_t *out, uint64_t sequence, uint64_t tunnel_id,
                                uint64_t ack) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_bool(out, 5, 1) != 0) {
    return -1;
  }
  if (sequence != 0 && sliver_buf_put_uint64(out, 3, sequence) != 0) {
    return -1;
  }
  if (ack != 0 && sliver_buf_put_uint64(out, 4, ack) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel_id);
}


/* CurrentTokenOwner{Output=1, Response=9} ? Windows `whoami` asks for the token
 * owner; answering keeps the command usable on the C implant. */
int sliver_current_token_owner_encode(sliver_buf_t *out, const char *who) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, who != NULL ? who : "") != 0) {
    return -1;
  }
  return sliver_buf_put_tag(out, 9, 2) == 0 && sliver_buf_put_varint(out, 0) == 0 ? 0 : -1;
}

/* --- Cp / Mv / Chmod / Chtimes ----------------------------------------- */

int sliver_src_dst_decode(const void *data, size_t len, char *src, size_t src_cap, char *dst,
                          size_t dst_cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (src == NULL || dst == NULL || src_cap == 0 || dst_cap == 0) {
    return -1;
  }
  src[0] = 0;
  dst[0] = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, src, src_cap) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 2) {
      if (sliver_reader_string(&r, dst, dst_cap) != 0) {
        return -1;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_cp_encode(sliver_buf_t *out, const char *src, const char *dst, int64_t written,
                     const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, src != NULL ? src : "") != 0 ||
      sliver_buf_put_string(out, 2, dst != NULL ? dst : "") != 0 ||
      sliver_buf_put_int64(out, 3, written) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_mv_encode(sliver_buf_t *out, const char *src, const char *dst, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, src != NULL ? src : "") != 0 ||
      sliver_buf_put_string(out, 2, dst != NULL ? dst : "") != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_chmod_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                            char *mode, size_t mode_cap, int *recursive) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (path == NULL || mode == NULL || path_cap == 0 || mode_cap == 0) {
    return -1;
  }
  path[0] = 0;
  mode[0] = 0;
  if (recursive != NULL) {
    *recursive = 0;
  }
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, path, path_cap) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 2) {
      if (sliver_reader_string(&r, mode, mode_cap) != 0) {
        return -1;
      }
    } else if (field == 3 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (recursive != NULL) {
        *recursive = v != 0;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_chtimes_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                              int64_t *atime, int64_t *mtime) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (path == NULL || path_cap == 0) {
    return -1;
  }
  path[0] = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, path, path_cap) != 0) {
        return -1;
      }
    } else if ((field == 2 || field == 3) && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2 && atime != NULL) {
        *atime = (int64_t)v;
      }
      if (field == 3 && mtime != NULL) {
        *mtime = (int64_t)v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* --- Ifconfig ----------------------------------------------------------- */


/* --- Netstat ------------------------------------------------------------ */


/* --- Mount -------------------------------------------------------------- */



/* --- Registry ----------------------------------------------------------- */
/* RegistryReadReq/WriteReq/Create/Delete/SubKeyList/ListValues share the
 * Hive=1, Path=2, Key=3, Hostname=4 layout; the list requests only carry
 * Hive/Path/Hostname. */

/* RegistryRead{Value=1, Binary=2, Type=8, Response=9}. */
int sliver_reg_read_encode(sliver_buf_t *out, const char *value, const uint8_t *binary,
                           size_t binary_len, uint32_t type, const char *err) {
  if (sliver_buf_put_string(out, 1, value != NULL ? value : "") != 0) {
    return -1;
  }
  if (binary_len != 0 && sliver_buf_put_bytes(out, 2, binary, binary_len) != 0) {
    return -1;
  }
  if (type != 0 && sliver_buf_put_uint32(out, 8, type) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* RegistrySubKeyList{Subkeys=1 repeated}; the values list use ValueNames=1. */
int sliver_reg_names_encode(sliver_buf_t *out, char (*names)[256], int count, const char *err) {
  for (int i = 0; i < count; ++i) {
    if (sliver_buf_put_string(out, 1, names[i]) != 0) {
      return -1;
    }
  }
  return encode_response(out, err);
}




int sliver_empty_response_encode(sliver_buf_t *out, const char *err) {
  return encode_response(out, err);
}

/* --- WASM extension RPC family (wasm command) -------------------------- */
int sliver_wasm_extension_response_encode(sliver_buf_t *out, const char *err) {
  if (out == NULL) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_list_wasm_extensions_encode(sliver_buf_t *out, const char *const *names,
                                       size_t count, const char *err) {
  size_t i;
  if (out == NULL) {
    return -1;
  }
  for (i = 0; i < count; ++i) {
    if (sliver_buf_put_string(out, 1, names[i] != NULL ? names[i] : "") != 0) {
      return -1;
    }
  }
  return encode_response(out, err);
}

int sliver_exec_wasm_extension_encode(sliver_buf_t *out, const uint8_t *out_data, size_t out_len,
                                      const uint8_t *err_data, size_t err_len,
                                      uint32_t exit_code, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (out_len != 0 && sliver_buf_put_bytes(out, 1, out_data, out_len) != 0) {
    return -1;
  }
  if (err_len != 0 && sliver_buf_put_bytes(out, 2, err_data, err_len) != 0) {
    return -1;
  }
  if (sliver_buf_put_tag(out, 3, 0) != 0 || sliver_buf_put_varint(out, exit_code) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- Screenshot --------------------------------------------------------- */
int sliver_screenshot_encode(sliver_buf_t *out, const uint8_t *data, size_t len, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (len != 0 && sliver_buf_put_bytes(out, 1, data, len) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- GetPrivs ----------------------------------------------------------- */



/* --- ExecuteChildren{Children=1 repeated ExecuteChild} ------------------- */


/* --- Grep --------------------------------------------------------------- */
/* GrepReq{SearchPattern=1, Path=2, Recursive=3, LinesBefore=4, LinesAfter=5}. */
int sliver_grep_req_decode(const void *data, size_t len, char *pattern, size_t pattern_cap,
                           char *path, size_t path_cap, int *recursive, int *before, int *after) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (pattern == NULL || path == NULL) {
    return -1;
  }
  pattern[0] = 0;
  path[0] = 0;
  if (recursive != NULL) *recursive = 0;
  if (before != NULL) *before = 0;
  if (after != NULL) *after = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (wire == 2 && field == 1) {
      if (sliver_reader_string(&r, pattern, pattern_cap) != 0) return -1;
    } else if (wire == 2 && field == 2) {
      if (sliver_reader_string(&r, path, path_cap) != 0) return -1;
    } else if (wire == 0 && field == 3) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) return -1;
      if (recursive != NULL) *recursive = v != 0;
    } else if (wire == 0 && field == 4) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) return -1;
      if (before != NULL) *before = (int)v;
    } else if (wire == 0 && field == 5) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) return -1;
      if (after != NULL) *after = (int)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* GrepResult{LineNumber=1, Positions=2 repeated GrepLinePosition{Start=1,End=2}, Line=3,
 * LinesBefore=4 repeated string, LinesAfter=5 repeated string}; appends it to `per_file` as
 * field 1 of GrepResultsForFile. */
static int grep_encode_result(sliver_buf_t *per_file, const sliver_grep_hit_t *h) {
  sliver_buf_t msg;
  int i;
  int npos = 0;

  sliver_buf_init(&msg);
  if (sliver_buf_put_int64(&msg, 1, h->line_number) != 0) {
    sliver_buf_free(&msg);
    return -1;
  }
  if (h->position_count > 0 && h->positions_start != NULL && h->positions_end != NULL) {
    for (i = 0; i < h->position_count; ++i) {
      sliver_buf_t pos;
      int ok;
      sliver_buf_init(&pos);
      ok = sliver_buf_put_int64(&pos, 1, (int64_t)h->positions_start[i]) == 0 &&
           sliver_buf_put_int64(&pos, 2, (int64_t)h->positions_end[i]) == 0 &&
           sliver_buf_put_bytes(&msg, 2, pos.data, pos.len) == 0;
      sliver_buf_free(&pos);
      if (!ok) {
        sliver_buf_free(&msg);
        return -1;
      }
      npos++;
    }
  } else if (h->match_start >= 0 && h->match_end > h->match_start) {
    sliver_buf_t pos;
    int ok;
    sliver_buf_init(&pos);
    ok = sliver_buf_put_int64(&pos, 1, (int64_t)h->match_start) == 0 &&
         sliver_buf_put_int64(&pos, 2, (int64_t)h->match_end) == 0 &&
         sliver_buf_put_bytes(&msg, 2, pos.data, pos.len) == 0;
    sliver_buf_free(&pos);
    if (!ok) {
      sliver_buf_free(&msg);
      return -1;
    }
    npos++;
  }
  (void)npos;
  if (sliver_buf_put_string(&msg, 3, h->line != NULL ? h->line : "") != 0) {
    sliver_buf_free(&msg);
    return -1;
  }
  for (i = 0; i < h->before_count && i < 3; ++i) {
    if (h->before[i] != NULL && sliver_buf_put_string(&msg, 4, h->before[i]) != 0) {
      sliver_buf_free(&msg);
      return -1;
    }
  }
  for (i = 0; i < h->after_count && i < 3; ++i) {
    if (h->after[i] != NULL && sliver_buf_put_string(&msg, 5, h->after[i]) != 0) {
      sliver_buf_free(&msg);
      return -1;
    }
  }
  if (sliver_buf_put_tag(per_file, 1, 2) != 0 || sliver_buf_put_varint(per_file, msg.len) != 0 ||
      sliver_buf_append(per_file, msg.data, msg.len) != 0) {
    sliver_buf_free(&msg);
    return -1;
  }
  sliver_buf_free(&msg);
  return 0;
}

/* Grep{Results=1 map<string, GrepResultsForFile{FileResults=1, IsBinary=2}>, SearchPathAbsolute=2,
 * Response=9}. One file (kept for callers that only pass a single file path). */
int sliver_grep_encode(sliver_buf_t *out, const char *abs_path, const char *file,
                       const sliver_grep_hit_t *hits, int count, const char *err) {
  sliver_grep_file_result_t one;
  const char *files[1];

  one.hits = hits;
  one.count = count;
  one.is_binary = 0;
  files[0] = file != NULL ? file : "";
  return sliver_grep_encode_files(out, abs_path, files, &one, 1, err);
}

int sliver_grep_encode_files(sliver_buf_t *out, const char *abs_path,
                             const char *const *files, const sliver_grep_file_result_t *results,
                             size_t file_count, const char *err) {
  size_t k;

  if (out == NULL) {
    return -1;
  }
  for (k = 0; k < file_count; ++k) {
    sliver_buf_t per_file;
    sliver_buf_t entry;
    const sliver_grep_hit_t *hits = results[k].hits;
    int i;

    sliver_buf_init(&per_file);
    for (i = 0; i < results[k].count; ++i) {
      if (grep_encode_result(&per_file, &hits[i]) != 0) {
        sliver_buf_free(&per_file);
        return -1;
      }
    }
    if (results[k].is_binary) {
      /* IsBinary=2 (bool) */
      if (sliver_buf_put_tag(&per_file, 2, 0) != 0 || sliver_buf_put_varint(&per_file, 1) != 0) {
        sliver_buf_free(&per_file);
        return -1;
      }
    }
    sliver_buf_init(&entry);
    if (sliver_buf_put_string(&entry, 1, files[k] != NULL ? files[k] : "") != 0 ||
        sliver_buf_put_tag(&entry, 2, 2) != 0 || sliver_buf_put_varint(&entry, per_file.len) != 0 ||
        sliver_buf_append(&entry, per_file.data, per_file.len) != 0) {
      sliver_buf_free(&entry);
      sliver_buf_free(&per_file);
      return -1;
    }
    sliver_buf_free(&per_file);
    if (sliver_buf_put_tag(out, 1, 2) != 0 || sliver_buf_put_varint(out, entry.len) != 0 ||
        sliver_buf_append(out, entry.data, entry.len) != 0) {
      sliver_buf_free(&entry);
      return -1;
    }
    sliver_buf_free(&entry);
  }
  if (abs_path != NULL && abs_path[0] != 0 && sliver_buf_put_string(out, 2, abs_path) != 0) {
    return -1;
  }
  return encode_response(out, err);
}


/* --- services ----------------------------------------------------------- */

/* Services{Details=1 repeated ServiceDetails, Error=2, Response=9}. */

/* ServiceDetail{Detail=1 ServiceDetails, Message=2, Response=9}. */



/* ServiceInfoReq{ServiceName=1, Hostname=2} inside ServiceDetailReq/StartByName. */
int sliver_service_name_decode(const void *data, size_t len, char *name, size_t cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (name == NULL || cap == 0) {
    return -1;
  }
  name[0] = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (wire == 2 && field == 1) {
      /* ServiceInfoReq: parse the nested message for ServiceName=1. */
      const uint8_t *msg;
      size_t msg_len;
      sliver_reader_t nested;
      uint32_t nf, nw;
      int nrc;
      if (sliver_reader_bytes(&r, &msg, &msg_len) != 0) {
        return -1;
      }
      sliver_reader_init(&nested, msg, msg_len);
      while ((nrc = sliver_reader_next(&nested, &nf, &nw)) == 0) {
        if (nw == 2 && nf == 1) {
          if (sliver_reader_string(&nested, name, cap) != 0) {
            return -1;
          }
        } else if (sliver_reader_skip(&nested, nw) != 0) {
          return -1;
        }
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* RegistryReadHiveReq{RootHive=1, RequestedHive=2}. */
int sliver_reg_hive_req_decode(const void *data, size_t len, char *root, size_t root_cap,
                               char *requested, size_t req_cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (root == NULL || requested == NULL) {
    return -1;
  }
  root[0] = 0;
  requested[0] = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (wire == 2 && field == 1) {
      if (sliver_reader_string(&r, root, root_cap) != 0) return -1;
    } else if (wire == 2 && field == 2) {
      if (sliver_reader_string(&r, requested, req_cap) != 0) return -1;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* RegistryReadHive{Data=1, Encoder=2, Response=9}. */
int sliver_reg_hive_encode(sliver_buf_t *out, const uint8_t *data, size_t len, const char *encoder,
                           const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (len != 0 && sliver_buf_put_bytes(out, 1, data, len) != 0) {
    return -1;
  }
  if (encoder != NULL && encoder[0] != 0 && sliver_buf_put_string(out, 2, encoder) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

/* --- beacon (BeaconRegister / BeaconTasks) ------------------------------- */

int sliver_beacon_register_encode(sliver_buf_t *out, const char *id, int64_t interval,
                                  int64_t jitter, const sliver_register_t *reg,
                                  int64_t next_checkin) {
  sliver_buf_t reg_buf;
  int rc = -1;

  if (out == NULL || id == NULL || reg == NULL) {
    return -1;
  }
  sliver_buf_init(&reg_buf);
  if (sliver_register_encode(&reg_buf, reg) != 0) {
    goto done;
  }
  if (sliver_buf_put_string(out, 1, id) != 0 ||
      sliver_buf_put_int64(out, 2, interval) != 0 ||
      sliver_buf_put_int64(out, 3, jitter) != 0 ||
      sliver_buf_put_bytes(out, 4, reg_buf.data, reg_buf.len) != 0 ||
      sliver_buf_put_int64(out, 5, next_checkin) != 0) {
    goto done;
  }
  rc = 0;
done:
  sliver_buf_free(&reg_buf);
  return rc;
}

int sliver_beacon_tasks_encode(sliver_buf_t *out, const char *id, int64_t next_checkin,
                               const sliver_buf_t *tasks, size_t task_count) {
  size_t i;

  if (out == NULL || id == NULL) {
    return -1;
  }
  if (sliver_buf_put_string(out, 1, id) != 0) {
    return -1;
  }
  for (i = 0; i < task_count; ++i) {
    if (tasks != NULL && tasks[i].data != NULL && tasks[i].len != 0 &&
        sliver_buf_put_bytes(out, 2, tasks[i].data, tasks[i].len) != 0) {
      return -1;
    }
  }
  return sliver_buf_put_int64(out, 3, next_checkin);
}

int sliver_beacon_tasks_decode(const void *data, size_t len, char *id, size_t id_cap,
                               int64_t *next_checkin, sliver_envelope_t *tasks,
                               size_t task_cap, size_t *task_count) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  size_t count = 0;

  if (data == NULL || id == NULL || id_cap == 0 || next_checkin == NULL ||
      task_count == NULL) {
    return -1;
  }
  id[0] = '\0';
  *next_checkin = 0;
  *task_count = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, id, id_cap) != 0) {
        return -1;
      }
    } else if (field == 2 && wire == 2) {
      const uint8_t *d = NULL;
      size_t l = 0;
      if (sliver_reader_bytes(&r, &d, &l) != 0) {
        return -1;
      }
      if (tasks != NULL && count < task_cap) {
        if (sliver_envelope_decode(d, l, &tasks[count]) == 0) {
          count++;
        }
      }
    } else if (field == 3 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *next_checkin = (int64_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  *task_count = count;
  return rc == 1 ? 0 : -1;
}

/* --- SetEnv / UnsetEnv / ServiceInfoReq (P2) ---------------------------- */
/* Nested message helper: copies one length-delimited submessage into a reader. */


static int reader_submessage(sliver_reader_t *r, sliver_reader_t *inner) {
  const uint8_t *sub = NULL;
  size_t sub_len = 0;
  if (sliver_reader_bytes(r, &sub, &sub_len) != 0) {
    return -1;
  }
  sliver_reader_init(inner, sub, sub_len);
  return 0;
}

int sliver_setenv_req_decode(const void *data, size_t len, char *key, size_t key_cap,
                             char *value, size_t value_cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || key == NULL || value == NULL || key_cap == 0 || value_cap == 0) {
    return -1;
  }
  key[0] = '\0';
  value[0] = '\0';
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      sliver_reader_t inner;
      uint32_t f2, w2;
      if (reader_submessage(&r, &inner) != 0) {
        return -1;
      }
      while (sliver_reader_next(&inner, &f2, &w2) == 0) {
        if (f2 == 1 && w2 == 2) {
          if (sliver_reader_string(&inner, key, key_cap) != 0) {
            return -1;
          }
        } else if (f2 == 2 && w2 == 2) {
          if (sliver_reader_string(&inner, value, value_cap) != 0) {
            return -1;
          }
        } else if (sliver_reader_skip(&inner, w2) != 0) {
          return -1;
        }
      }
      return key[0] != '\0' ? 0 : -1;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return -1;
}

int sliver_unsetenv_req_decode(const void *data, size_t len, char *name, size_t cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || name == NULL || cap == 0) {
    return -1;
  }
  name[0] = '\0';
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      return sliver_reader_string(&r, name, cap) == 0 && name[0] != '\0' ? 0 : -1;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return -1;
}

int sliver_service_info_req_decode(const void *data, size_t len, char *name, size_t name_cap,
                                   char *hostname, size_t host_cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || name == NULL || hostname == NULL || name_cap == 0 || host_cap == 0) {
    return -1;
  }
  name[0] = '\0';
  hostname[0] = '\0';
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      sliver_reader_t inner;
      uint32_t f2, w2;
      if (reader_submessage(&r, &inner) != 0) {
        return -1;
      }
      while (sliver_reader_next(&inner, &f2, &w2) == 0) {
        if (f2 == 1 && w2 == 2) {
          if (sliver_reader_string(&inner, name, name_cap) != 0) {
            return -1;
          }
        } else if (f2 == 2 && w2 == 2) {
          if (sliver_reader_string(&inner, hostname, host_cap) != 0) {
            return -1;
          }
        } else if (sliver_reader_skip(&inner, w2) != 0) {
          return -1;
        }
      }
      return name[0] != '\0' ? 0 : -1;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return -1;
}

/* --- ProcessDump / Reconfigure (P2) ------------------------------------- */
int sliver_procdump_req_decode(const void *data, size_t len, int32_t *pid, int32_t *timeout) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || pid == NULL || timeout == NULL) {
    return -1;
  }
  *pid = 0;
  *timeout = 0;
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    uint64_t v = 0;
    if (wire != 0) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return -1;
      }
      continue;
    }
    if (sliver_reader_varint(&r, &v) != 0) {
      return -1;
    }
    if (field == 1) {
      *pid = (int32_t)v;
    } else if (field == 2) {
      *timeout = (int32_t)v;
    }
  }
  return *pid > 0 ? 0 : -1;
}

int sliver_process_dump_encode(sliver_buf_t *out, const void *data, size_t len, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (data != NULL && len != 0 && sliver_buf_put_bytes(out, 1, data, len) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_reconfigure_req_decode(const void *data, size_t len, int64_t *reconnect_ns,
                                  int64_t *beacon_interval_ns, int64_t *beacon_jitter_ns,
                                  char *c2_uri, size_t c2_uri_cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || reconnect_ns == NULL || beacon_interval_ns == NULL ||
      beacon_jitter_ns == NULL || c2_uri == NULL || c2_uri_cap == 0) {
    return -1;
  }
  *reconnect_ns = 0;
  *beacon_interval_ns = 0;
  *beacon_jitter_ns = 0;
  c2_uri[0] = '\0';
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 4 && wire == 2) {
      if (sliver_reader_string(&r, c2_uri, c2_uri_cap) != 0) {
        return -1;
      }
      continue;
    }
    if (wire != 0) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return -1;
      }
      continue;
    }
    {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 1) {
        *reconnect_ns = (int64_t)v;
      } else if (field == 2) {
        *beacon_interval_ns = (int64_t)v;
      } else if (field == 3) {
        *beacon_jitter_ns = (int64_t)v;
      }
    }
  }
  return 0;
}

/* --- ExecuteWindows / Chown (P2) ---------------------------------------- */
int sliver_execute_windows_req_decode(const void *data, size_t len, char *path, size_t path_cap,
                                      char (*args)[SLIVER_EXECW_ARG_MAX], size_t max_args,
                                      size_t *argc_out, int *capture_out, uint32_t *ppid_out) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || path == NULL || args == NULL || argc_out == NULL || capture_out == NULL ||
      ppid_out == NULL) {
    return -1;
  }
  path[0] = '\0';
  *argc_out = 0;
  *capture_out = 0;
  *ppid_out = 0;
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, path, path_cap) != 0) {
        return -1;
      }
      continue;
    }
    if (field == 2 && wire == 2) {
      if (*argc_out < max_args) {
        if (sliver_reader_string(&r, args[*argc_out], SLIVER_EXECW_ARG_MAX) != 0) {
          return -1;
        }
        (*argc_out)++;
      } else if (sliver_reader_skip(&r, wire) != 0) {
        return -1;
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 3) {
        *capture_out = v != 0;
      } else if (field == 10) {
        *ppid_out = (uint32_t)v;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return path[0] != '\0' ? 0 : -1;
}

int sliver_chown_req_decode(const void *data, size_t len, char *path, size_t path_cap, char *uid,
                            size_t uid_cap, char *gid, size_t gid_cap, int *recursive_out) {
  sliver_reader_t r;
  uint32_t field, wire;
  if (data == NULL || path == NULL || uid == NULL || gid == NULL || recursive_out == NULL) {
    return -1;
  }
  path[0] = '\0';
  uid[0] = '\0';
  gid[0] = '\0';
  *recursive_out = 0;
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2) {
      int rc;
      if (field == 1) {
        rc = sliver_reader_string(&r, path, path_cap);
      } else if (field == 2) {
        rc = sliver_reader_string(&r, uid, uid_cap);
      } else if (field == 3) {
        rc = sliver_reader_string(&r, gid, gid_cap);
      } else {
        rc = sliver_reader_skip(&r, wire);
      }
      if (rc != 0) {
        return -1;
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 4) {
        *recursive_out = v != 0;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return path[0] != '\0' ? 0 : -1;
}

int sliver_chown_encode(sliver_buf_t *out, const char *path, const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (path != NULL && path[0] != '\0' && sliver_buf_put_string(out, 1, path) != 0) {
    return -1;
  }
  return encode_response(out, err);
}



/* --- Reverse port forwarding (rportfwd) --------------------------------- */

int sliver_rportfwd_start_req_decode(const void *data, size_t len,
                                     sliver_rportfwd_start_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_string(&r, out->bind_address, sizeof(out->bind_address)) != 0) {
        return -1;
      }
    } else if (field == 4 && wire == 2) {
      if (sliver_reader_string(&r, out->forward_address, sizeof(out->forward_address)) != 0) {
        return -1;
      }
    } else if (field == 6 && wire == 2) {
      if (sliver_reader_string(&r, out->authorization_id, sizeof(out->authorization_id)) != 0) {
        return -1;
      }
    } else if (wire == 0 && (field == 2 || field == 3 || field == 5)) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 2) {
        out->bind_port = (uint32_t)v;
      } else if (field == 3) {
        out->forward_port = (uint32_t)v;
      } else {
        out->keep_alive = (int32_t)(uint32_t)v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_rportfwd_stop_req_decode(const void *data, size_t len,
                                    sliver_rportfwd_stop_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->id = (uint32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

/* Appends one RportFwdListener message body (no outer envelope). */
static int rportfwd_listener_body(sliver_buf_t *out, uint32_t id, const char *bind_address,
                                  uint32_t bind_port, const char *forward_address,
                                  uint32_t forward_port, const char *authorization_id) {
  if (id != 0 && sliver_buf_put_uint32(out, 1, id) != 0) {
    return -1;
  }
  if (bind_address != NULL && bind_address[0] != '\0' &&
      sliver_buf_put_string(out, 2, bind_address) != 0) {
    return -1;
  }
  if (bind_port != 0 && sliver_buf_put_uint32(out, 3, bind_port) != 0) {
    return -1;
  }
  if (forward_address != NULL && forward_address[0] != '\0' &&
      sliver_buf_put_string(out, 4, forward_address) != 0) {
    return -1;
  }
  if (forward_port != 0 && sliver_buf_put_uint32(out, 5, forward_port) != 0) {
    return -1;
  }
  if (authorization_id != NULL && authorization_id[0] != '\0' &&
      sliver_buf_put_string(out, 6, authorization_id) != 0) {
    return -1;
  }
  return 0;
}

int sliver_rportfwd_listener_encode(sliver_buf_t *out, uint32_t id, const char *bind_address,
                                    uint32_t bind_port, const char *forward_address,
                                    uint32_t forward_port, const char *authorization_id,
                                    const char *err) {
  if (out == NULL) {
    return -1;
  }
  if (rportfwd_listener_body(out, id, bind_address, bind_port, forward_address, forward_port,
                             authorization_id) != 0) {
    return -1;
  }
  return encode_response(out, err);
}

int sliver_rportfwd_listeners_encode(sliver_buf_t *out,
                                     const sliver_rportfwd_listener_t *listeners, size_t count,
                                     const char *err) {
  size_t i;

  if (out == NULL) {
    return -1;
  }
  for (i = 0; i < count; ++i) {
    sliver_buf_t one;
    int rc;
    sliver_buf_init(&one);
    if (rportfwd_listener_body(&one, listeners[i].id, listeners[i].bind_address,
                               listeners[i].bind_port, listeners[i].forward_address,
                               listeners[i].forward_port, listeners[i].authorization_id) != 0) {
      sliver_buf_free(&one);
      return -1;
    }
    rc = sliver_buf_put_bytes(out, 1, one.data, one.len);
    sliver_buf_free(&one);
    if (rc != 0) {
      return -1;
    }
  }
  return encode_response(out, err);
}

int sliver_tunnel_data_encode_reverse(sliver_buf_t *out, const void *payload,
                                      size_t payload_len, uint64_t sequence, uint64_t tunnel_id,
                                      const sliver_rportfwd_info_t *rportfwd) {
  sliver_buf_t rp;

  if (out == NULL || rportfwd == NULL) {
    return -1;
  }
  if (payload != NULL && payload_len != 0 &&
      sliver_buf_put_bytes(out, 1, payload, payload_len) != 0) {
    return -1;
  }
  if (sequence != 0 && sliver_buf_put_uint64(out, 3, sequence) != 0) {
    return -1;
  }
  if (sliver_buf_put_bool(out, 6, 1) != 0) {
    return -1;
  }
  sliver_buf_init(&rp);
  if (rportfwd->port != 0 && sliver_buf_put_uint32(&rp, 1, rportfwd->port) != 0) {
    goto fail;
  }
  if (rportfwd->protocol != 0 && sliver_buf_put_int32(&rp, 2, rportfwd->protocol) != 0) {
    goto fail;
  }
  if (rportfwd->host[0] != '\0' && sliver_buf_put_string(&rp, 3, rportfwd->host) != 0) {
    goto fail;
  }
  if (rportfwd->authorization_id[0] != '\0' &&
      sliver_buf_put_string(&rp, 4, rportfwd->authorization_id) != 0) {
    goto fail;
  }
  if (rportfwd->tunnel_id != 0 && sliver_buf_put_uint64(&rp, 8, rportfwd->tunnel_id) != 0) {
    goto fail;
  }
  if (sliver_buf_put_bytes(out, 7, rp.data, rp.len) != 0) {
    goto fail;
  }
  sliver_buf_free(&rp);
  if (sliver_buf_put_uint64(out, 8, tunnel_id) != 0) {
    return -1;
  }
  return 0;
fail:
  sliver_buf_free(&rp);
  return -1;
}

int sliver_tunnel_close_encode_reverse(sliver_buf_t *out, uint64_t terminal_sequence,
                                       uint64_t tunnel_id) {
  if (out == NULL) {
    return -1;
  }
  if (sliver_buf_put_bool(out, 2, 1) != 0) {
    return -1;
  }
  if (terminal_sequence != 0 && sliver_buf_put_uint64(out, 3, terminal_sequence) != 0) {
    return -1;
  }
  /* Go: terminal.Rportfwd = &RPortfwd{} marks it as a reverse tunnel terminal. */
  if (sliver_buf_put_bytes(out, 7, NULL, 0) != 0) {
    return -1;
  }
  return sliver_buf_put_uint64(out, 8, tunnel_id);
}

/* --- WireGuard port forwarders (wg-portfwd) ----------------------------- */

int sliver_wg_portfwd_start_req_decode(const void *data, size_t len,
                                       sliver_wg_portfwd_start_req_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      out->local_port = (int32_t)(uint32_t)v;
    } else if (field == 2 && wire == 2) {
      if (sliver_reader_string(&r, out->remote, sizeof(out->remote)) != 0) {
        return -1;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_wg_portfwd_stop_req_decode(const void *data, size_t len, int32_t *id) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (id == NULL) {
    return -1;
  }
  *id = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *id = (int32_t)(uint32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

static int wg_forwarder_msg_encode(sliver_buf_t *m, int32_t id, const char *local,
                                    const char *remote) {
  sliver_buf_init(m);
  if (sliver_buf_put_int32(m, 1, id) != 0 ||
      sliver_buf_put_string(m, 2, local != NULL ? local : "") != 0 ||
      sliver_buf_put_string(m, 3, remote != NULL ? remote : "") != 0) {
    sliver_buf_free(m);
    return -1;
  }
  return 0;
}

int sliver_wg_portfwd_encode(sliver_buf_t *out, int32_t id, const char *local,
                             const char *remote, const char *err) {
  sliver_buf_t m;
  if (out == NULL) {
    return -1;
  }
  if (local != NULL && local[0] != '\0') {
    if (wg_forwarder_msg_encode(&m, id, local, remote) != 0) {
      return -1;
    }
    if (sliver_buf_put_bytes(out, 1, m.data, m.len) != 0) {
      sliver_buf_free(&m);
      return -1;
    }
    sliver_buf_free(&m);
  }
  return encode_response(out, err);
}

int sliver_wg_forwarders_encode(sliver_buf_t *out, const sliver_wg_fwd_info_t *fwds,
                                size_t count, const char *err) {
  size_t i;
  if (out == NULL) {
    return -1;
  }
  for (i = 0; i < count; ++i) {
    sliver_buf_t m;
    if (wg_forwarder_msg_encode(&m, fwds[i].id, fwds[i].local, fwds[i].remote) != 0) {
      return -1;
    }
    if (sliver_buf_put_bytes(out, 1, m.data, m.len) != 0) {
      sliver_buf_free(&m);
      return -1;
    }
    sliver_buf_free(&m);
  }
  return encode_response(out, err);
}

/* --- WireGuard SOCKS servers (wg-socks) -------------------------------- */

int sliver_wg_socks_start_req_decode(const void *data, size_t len, int32_t *port) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (port == NULL) {
    return -1;
  }
  *port = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *port = (int32_t)(uint32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

int sliver_wg_socks_stop_req_decode(const void *data, size_t len, int32_t *id) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  if (id == NULL) {
    return -1;
  }
  *id = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      *id = (int32_t)(uint32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

static int wg_socks_server_msg_encode(sliver_buf_t *m, int32_t id, const char *local) {
  sliver_buf_init(m);
  if (sliver_buf_put_int32(m, 1, id) != 0 ||
      sliver_buf_put_string(m, 2, local != NULL ? local : "") != 0) {
    sliver_buf_free(m);
    return -1;
  }
  return 0;
}

int sliver_wg_socks_encode(sliver_buf_t *out, int32_t id, const char *local, const char *err) {
  sliver_buf_t m;
  if (out == NULL) {
    return -1;
  }
  if (local != NULL && local[0] != '\0') {
    if (wg_socks_server_msg_encode(&m, id, local) != 0) {
      return -1;
    }
    if (sliver_buf_put_bytes(out, 1, m.data, m.len) != 0) {
      sliver_buf_free(&m);
      return -1;
    }
    sliver_buf_free(&m);
  }
  return encode_response(out, err);
}

int sliver_wg_socks_servers_encode(sliver_buf_t *out, const sliver_wg_socks_info_t *servers,
                                   size_t count, const char *err) {
  size_t i;
  if (out == NULL) {
    return -1;
  }
  for (i = 0; i < count; ++i) {
    sliver_buf_t m;
    if (wg_socks_server_msg_encode(&m, servers[i].id, servers[i].local) != 0) {
      return -1;
    }
    if (sliver_buf_put_bytes(out, 1, m.data, m.len) != 0) {
      sliver_buf_free(&m);
      return -1;
    }
    sliver_buf_free(&m);
  }
  return encode_response(out, err);
}
