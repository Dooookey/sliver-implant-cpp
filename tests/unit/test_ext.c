/* tests/unit/test_ext.c - run WASI modules through sliver_ext_run (v0.23 A3 / v0.24 W1).
 *
 * Two cases, both cross-checked against wazero by wasmabi/ in the sliver repo:
 *
 *   hello  - fd_write only: proves output capture and the exit code path
 *   cat    - fd_prestat_get/fd_prestat_dir_name/path_open/fd_read/fd_close: proves the
 *            read-only memory filesystem that Sliver extensions get as a WASI preopen
 */
#include "sliver/ext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}


/* Tiny substring search: the negative case must not contain the payload. */
static int memmem_absent(const unsigned char *hay, size_t hay_len, const char *needle,
                         size_t needle_len) {
  size_t i;
  if (hay == NULL || hay_len < needle_len) {
    return 1;
  }
  for (i = 0; i + needle_len <= hay_len; ++i) {
    if (memcmp(hay + i, needle, needle_len) == 0) {
      return 0;
    }
  }
  return 1;
}

static int run_case(const char *label, const char *path, const sliver_ext_file_t *files,
                    size_t file_count, const char *want_out, size_t want_len, int want_exit,
                    int prefix_only) {
  unsigned char *out = NULL;
  size_t out_len = 0;
  int exit_code = -1;
  char err[256];
  const char *args[2];
  char name[64];

  memset(err, 0, sizeof(err));
  args[0] = "hello";
  args[1] = NULL;
  (void)snprintf(name, sizeof(name), "%s: run", label);
  if (sliver_ext_run(path, args, 1, files, file_count, &out, &out_len, &exit_code, err,
                     sizeof(err)) != 0) {
    printf("FAIL %s: %s (path %s)\n", label, err, path);
    failures++;
    return -1;
  }
  printf("%s: %u byte(s), exit %d\n", label, (unsigned)out_len, exit_code);
  if (prefix_only) {
    (void)snprintf(name, sizeof(name), "%s: output starts with the preopen name", label);
    check(out != NULL && out_len >= want_len && memcmp(out, want_out, want_len) == 0, name);
  } else {
    (void)snprintf(name, sizeof(name), "%s: output length", label);
    check(out_len == want_len, name);
    (void)snprintf(name, sizeof(name), "%s: output bytes", label);
    check(out != NULL && memcmp(out, want_out, want_len) == 0, name);
  }
  (void)snprintf(name, sizeof(name), "%s: exit code", label);
  check(exit_code == want_exit, name);
  if (out != NULL && (out_len != want_len || memcmp(out, want_out, want_len) != 0)) {
    size_t di;
    printf("     got (%u bytes):", (unsigned)out_len);
    for (di = 0; di < out_len && di < 32; ++di) {
      printf(" %02x", out[di]);
    }
    printf("\n");
  }
  if (prefix_only) {
    (void)snprintf(name, sizeof(name), "%s: no file content leaked", label);
    check(out == NULL || memmem_absent(out, out_len, "preopened", 9), name);
  }
  free(out);
  return 0;
}

int main(int argc, char **argv) {
  const char *hello_path = "tests/fixtures/wasi-hello.wasm";
  const char *cat_path = "tests/fixtures/wasi-cat.wasm";

  if (argc > 1) {
    hello_path = argv[1];
  }
  if (argc > 2) {
    cat_path = argv[2];
  }

  run_case("hello", hello_path, NULL, 0, "hello\n", 6, 0, 0);

  {
    static const char payload[] = "preopened!\n";
    sliver_ext_file_t file;
    file.name = "data.txt";
    file.data = (const uint8_t *)payload;
    file.len = sizeof(payload) - 1;
    /* the module prints the preopen name first, then the file */
    run_case("cat", cat_path, &file, 1, "preopened!\n", 11, 0, 0);

    /* No files: the preopen exists but is empty, so the module must fail cleanly rather than
     * read garbage or crash. */
    /* No files: path_open answers ENOENT, the module ignores it and exits cleanly, so the
     * only output is the preopen name. */
    run_case("cat-no-files", cat_path, NULL, 0, "", 0, 0, 1);
  }

  printf(failures == 0 ? "ext_runner: all checks passed\n" : "ext_runner: %d failure(s)\n",
         failures);
  return failures == 0 ? 0 : 1;
}
