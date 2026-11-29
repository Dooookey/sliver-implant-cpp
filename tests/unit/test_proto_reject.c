/* tests/unit/test_proto_reject.c - malformed input must be rejected, not "read as
 * something else".
 *
 * The decoder trusts length fields and field numbers that come from the peer. The two
 * failure modes that matter:
 *   1. a length that exceeds the remaining bytes (old code would read past the buffer),
 *   2. a field number or wire type that aliases onto a legitimate field (the Go side
 *      would parse it differently - a parser differential).
 * Both must fail closed: sliver_reader_* returns -1 and marks the reader failed.
 */
#include <stdio.h>
#include <string.h>

#include "sliver/proto.h"

static int failures = 0;

static void check(int cond, const char *what) {
  if (!cond) {
    printf("FAIL %s\n", what);
    failures++;
  } else {
    printf("ok   %s\n", what);
  }
}

static int next_fails(const unsigned char *data, size_t len) {
  sliver_reader_t r;
  uint32_t field = 0;
  uint32_t wire = 0;

  sliver_reader_init(&r, data, len);
  return sliver_reader_next(&r, &field, &wire) == -1 && r.failed;
}

static void test_field_key(void) {
  /* field 0 is invalid */
  {
    const unsigned char bad[] = {0x00};
    check(next_fails(bad, sizeof(bad)), "field 0 is rejected");
  }
  /* field 2^32+1 (aliases to field 1 after the old uint32 cast) */
  {
    const unsigned char bad[] = {0x88, 0x80, 0x80, 0x80, 0x80, 0x01};
    check(next_fails(bad, sizeof(bad)), "oversized field number is rejected");
  }
  /* wire types 3 (start group), 4 (end group), 6, 7 are not valid for us */
  {
    const unsigned char w3[] = {0x0b}; /* field 1, wire 3 */
    const unsigned char w4[] = {0x0c}; /* field 1, wire 4 */
    const unsigned char w6[] = {0x0e}; /* field 1, wire 6 */
    const unsigned char w7[] = {0x0f}; /* field 1, wire 7 */
    check(next_fails(w3, sizeof(w3)), "wire type 3 is rejected");
    check(next_fails(w4, sizeof(w4)), "wire type 4 is rejected");
    check(next_fails(w6, sizeof(w6)), "wire type 6 is rejected");
    check(next_fails(w7, sizeof(w7)), "wire type 7 is rejected");
  }
  /* a well-formed key still parses */
  {
    const unsigned char good[] = {0x08, 0x2a}; /* field 1, wire 0, value 42 */
    sliver_reader_t r;
    uint32_t field = 0;
    uint32_t wire = 0;
    uint64_t value = 0;
    sliver_reader_init(&r, good, sizeof(good));
    check(sliver_reader_next(&r, &field, &wire) == 0 && field == 1 && wire == 0,
          "valid key still parses");
    check(sliver_reader_varint(&r, &value) == 0 && value == 42, "valid varint still parses");
  }
}

static void test_varint(void) {
  /* truncated varint: continuation bit set, no following byte */
  {
    const unsigned char bad[] = {0x80};
    sliver_reader_t r;
    uint64_t v = 0;
    sliver_reader_init(&r, bad, sizeof(bad));
    check(sliver_reader_varint(&r, &v) == -1 && r.failed, "truncated varint is rejected");
  }
  /* 11 bytes: more than a uint64 needs */
  {
    unsigned char bad[11];
    sliver_reader_t r;
    uint64_t v = 0;
    memset(bad, 0xff, sizeof(bad));
    bad[10] = 0x00;
    sliver_reader_init(&r, bad, sizeof(bad));
    check(sliver_reader_varint(&r, &v) == -1 && r.failed, "over-long varint is rejected");
  }
  /* 10 bytes whose last byte overflows uint64 */
  {
    unsigned char bad[10];
    sliver_reader_t r;
    uint64_t v = 0;
    memset(bad, 0xff, sizeof(bad));
    bad[9] = 0x7f;
    sliver_reader_init(&r, bad, sizeof(bad));
    check(sliver_reader_varint(&r, &v) == -1 && r.failed, "out-of-range varint is rejected");
  }
}

static void test_lengths(void) {
  /* length-delimited field claiming more bytes than remain */
  {
    const unsigned char bad[] = {0x0a, 0x7f, 'a', 'b'};
    sliver_reader_t r;
    uint32_t field = 0;
    uint32_t wire = 0;
    const uint8_t *data = NULL;
    size_t len = 0;
    sliver_reader_init(&r, bad, sizeof(bad));
    check(sliver_reader_next(&r, &field, &wire) == 0, "length field key parses");
    check(sliver_reader_bytes(&r, &data, &len) == -1 && r.failed,
          "length past the end is rejected");
  }
  /* a string that does not fit the destination buffer is rejected, not truncated */
  {
    const unsigned char bad[] = {0x0a, 0x05, 'a', 'b', 'c', 'd', 'e'};
    sliver_reader_t r;
    uint32_t field = 0;
    uint32_t wire = 0;
    char out[4];
    sliver_reader_init(&r, bad, sizeof(bad));
    (void)sliver_reader_next(&r, &field, &wire);
    check(sliver_reader_string(&r, out, sizeof(out)) == -1, "string longer than the buffer");
  }
}

static void test_envelope_garbage(void) {
  sliver_envelope_t env;

  {
    const unsigned char bad[] = {0x18, 0x01}; /* field 3, wire 0: not a length field */
    check(sliver_envelope_decode(bad, sizeof(bad), &env) == -1,
          "envelope with a varint data field is rejected");
  }
  {
    const unsigned char bad[] = {0x0a, 0x7f}; /* field 1 claims 127 bytes, none follow */
    check(sliver_envelope_decode(bad, sizeof(bad), &env) == -1,
          "envelope with a truncated id field is rejected");
  }
  {
    /* well-formed minimal envelope: id=7, type=3, no data */
    const unsigned char good[] = {0x08, 0x07, 0x10, 0x03};
    check(sliver_envelope_decode(good, sizeof(good), &env) == 0 && env.id == 7 &&
              env.type == 3 && env.data_len == 0,
          "minimal valid envelope still decodes");
  }
}

int main(void) {
  test_field_key();
  test_varint();
  test_lengths();
  test_envelope_garbage();

  if (failures != 0) {
    printf("%d proto reject check(s) failed\n", failures);
    return 1;
  }
  printf("all proto reject checks passed\n");
  return 0;
}
