/* src/proto/dns_proto.c - dnspb.DNSMessage codec (see include/sliver/dns_proto.h). */
#include "sliver/dns_proto.h"

#include <string.h>

int sliver_dns_msg_encode(sliver_buf_t *out, const sliver_dns_msg_t *msg) {
  if (out == NULL || msg == NULL) {
    return -1;
  }
  /* proto3 omits zero scalars on the wire; the Go side parses either form, but
   * keeping zero fields out shaves bytes off a channel where every byte costs a
   * DNS label. */
  if (msg->type != 0 && sliver_buf_put_uint32(out, 1, msg->type) != 0) {
    return -1;
  }
  if (msg->id != 0 && sliver_buf_put_uint32(out, 2, msg->id) != 0) {
    return -1;
  }
  if (msg->start != 0 && sliver_buf_put_uint32(out, 3, msg->start) != 0) {
    return -1;
  }
  if (msg->stop != 0 && sliver_buf_put_uint32(out, 4, msg->stop) != 0) {
    return -1;
  }
  if (msg->size != 0 && sliver_buf_put_uint32(out, 5, msg->size) != 0) {
    return -1;
  }
  if (msg->data != NULL && msg->data_len != 0 &&
      sliver_buf_put_bytes(out, 6, msg->data, msg->data_len) != 0) {
    return -1;
  }
  return 0;
}

int sliver_dns_msg_decode(const void *data, size_t len, sliver_dns_msg_t *out) {
  sliver_reader_t r;
  uint32_t field;
  uint32_t wire;
  int rc;

  if (data == NULL || out == NULL) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    uint64_t v = 0;
    if (field == 6 && wire == 2) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return -1;
      }
      out->data = bytes;
      out->data_len = n;
      continue;
    }
    /* v0.21: repeated MissingRange Missing = 7, one embedded message per range. Older
     * servers never send it; older implants skip it. Decoding is bounded so a hostile
     * answer cannot make us write past the array. */
    if (field == 7 && wire == 2) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      sliver_reader_t sub;
      uint32_t sub_field;
      uint32_t sub_wire;
      uint32_t range_start = 0;
      uint32_t range_stop = 0;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return -1;
      }
      sliver_reader_init(&sub, bytes, n);
      while (sliver_reader_next(&sub, &sub_field, &sub_wire) == 0) {
        uint64_t sv = 0;
        if (sub_wire != 0) {
          if (sliver_reader_skip(&sub, sub_wire) != 0) {
            break;
          }
          continue;
        }
        if (sliver_reader_varint(&sub, &sv) != 0) {
          break;
        }
        if (sub_field == 1) {
          range_start = (uint32_t)sv;
        } else if (sub_field == 2) {
          range_stop = (uint32_t)sv;
        }
      }
      if (out->missing_count < SLIVER_DNS_MAX_MISSING && range_stop > range_start) {
        out->missing[out->missing_count].start = range_start;
        out->missing[out->missing_count].stop = range_stop;
        out->missing_count++;
      }
      continue;
    }
    if (wire != 0) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return -1;
      }
      continue;
    }
    if (sliver_reader_varint(&r, &v) != 0) {
      return -1;
    }
    switch (field) {
      case 1:
        out->type = (uint32_t)v;
        break;
      case 2:
        out->id = (uint32_t)v;
        break;
      case 3:
        out->start = (uint32_t)v;
        break;
      case 4:
        out->stop = (uint32_t)v;
        break;
      case 5:
        out->size = (uint32_t)v;
        break;
      default:
        break;
    }
  }
  return rc == 1 ? 0 : -1;
}
