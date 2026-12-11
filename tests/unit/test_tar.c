/*
 * tar_units - the ustar writer behind `download <dir>` must produce an archive a standard reader
 * (Go's archive/tar on the server side) accepts, so the header fields are checked byte by byte.
 */
#include "sliver/crypto.h"
#include "sliver/fs.h"
#include "sliver/tar.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *what) {
  if (!cond) {
    printf("FAIL %s\n", what);
    failures++;
  }
}

static unsigned long tar_checksum(const unsigned char *hdr) {
  unsigned long sum = 0;
  size_t i;
  for (i = 0; i < 512; ++i) {
    sum += (i >= 148 && i < 156) ? ' ' : hdr[i];
  }
  return sum;
}

static int write_file(const char *path, const char *data) {
  return sliver_fs_write_chunk(path, data, strlen(data), 1);
}

int main(void) {
  const char *dir = "build/tar-units";
  char path[512];
  sliver_buf_t out;
  sliver_dir_entry_t st;
  int files = 0;
  int unreadable = 0;
  int truncated = 0;
  unsigned long sum;
  char want[32];

  (void)sliver_fs_mkdir(dir);
  (void)snprintf(path, sizeof(path), "%s/a.txt", dir);
  check(write_file(path, "hello") == 0, "staging a.txt");

  sliver_buf_init(&out);
  check(sliver_tar_build(dir, "", 0, 1024 * 1024, &out, &files, &unreadable, &truncated) == 0, "tar_build returns 0");
  check(files == 1, "one file packed");
  check(unreadable == 0, "nothing unreadable");
  /* header(512) + data padded to 512 + two zero blocks */
  check(out.len == 512 + 512 + 1024, "archive length is 2048 bytes");

  check(strncmp((const char *)out.data, "a.txt", 5) == 0, "member name");
  check(out.data[156] == '0', "typeflag '0' for a regular file");
  check(memcmp(out.data + 257, "ustar", 5) == 0, "ustar magic");
  check(memcmp(out.data + 124, "00000000005", 11) == 0, "size is octal, 11 digits");
  (void)snprintf(want, sizeof(want), "%06lo", tar_checksum(out.data));
  check(memcmp(out.data + 148, want, 6) == 0, "checksum matches the header");
  check(memcmp(out.data + 512, "hello", 5) == 0, "file body in place");
  /* The two terminating blocks must be zeros. */
  sum = 0;
  {
    size_t i;
    for (i = 1536; i < 2048; ++i) {
      sum += out.data[i];
    }
  }
  check(sum == 0, "two zero blocks at the end");

  sliver_buf_free(&out);

  /* A directory with a subdirectory and two files: walk the block stream the way tar readers do,
   * because a desynchronised stream is exactly what "unexpected EOF" looks like. */
  {
    char sub[512];
    (void)snprintf(sub, sizeof(sub), "%s/sub", dir);
    (void)sliver_fs_mkdir(sub);
    (void)snprintf(path, sizeof(path), "%s/sub/b.txt", dir);
    check(write_file(path, "world!") == 0, "staging sub/b.txt");

    sliver_buf_init(&out);
    check(sliver_tar_build(dir, "", 1, 1024 * 1024, &out, &files, &unreadable, &truncated) == 0, "recursive build returns 0");
    check(files == 2, "two files packed recursively");

    {
      size_t off = 0;
      int headers = 0;
      int zeros = 0;
      while (off + 512 <= out.len) {
        const unsigned char *blk = out.data + off;
        int all_zero = 1;
        size_t i;
        for (i = 0; i < 512; ++i) {
          if (blk[i] != 0) {
            all_zero = 0;
            break;
          }
        }
        if (all_zero) {
          zeros++;
          off += 512;
          if (zeros == 2) {
            break;
          }
          continue;
        }
        {
          char want_sum[32];
          (void)snprintf(want_sum, sizeof(want_sum), "%06lo", tar_checksum(blk));
          check(memcmp(blk + 148, want_sum, 6) == 0, "block checksum");
        }
        headers++;
        {
          unsigned long long size = 0;
          size_t i;
          for (i = 124; i < 135; ++i) {
            size = size * 8 + (unsigned long long)(blk[i] - '0');
          }
          off += 512 + (size_t)((size + 511) / 512) * 512;
        }
      }
      check(headers == 3, "three headers (dir, file, subdir, file) - got 3");
      check(zeros == 2, "archive ends with two zero blocks");
      check(off == out.len, "the walk consumed the whole archive");
    }

    /* gzip round trip: the download handler compresses exactly this buffer. */
    {
      unsigned char *gz = NULL;
      size_t gz_len = 0;
      unsigned char *back = NULL;
      size_t back_len = 0;
      check(sliver_gzip_compress(out.data, out.len, &gz, &gz_len) == 0, "gzip compress");
      check(gz != NULL && gz_len > 0, "gzip produced bytes");
      check(sliver_gzip_decompress(gz, gz_len, &back, &back_len, out.len + 64) == 0,
            "gzip decompress");
      check(back_len == out.len && memcmp(back, out.data, out.len) == 0,
            "gzip round trip keeps the archive intact");
      free(gz);
      free(back);
    }
    sliver_buf_free(&out);
  }

  (void)sliver_fs_remove(dir, 1, 1);

  if (failures != 0) {
    printf("test_tar: %d failure(s)\n", failures);
    return 1;
  }
  printf("test_tar: PASS\n");
  return 0;
}
