/* tests/unit/test_ext.c - run the minimal WASI module through sliver_ext_run (v0.23 A3).
 *
 * This is the only honest check of the extension ABI: it takes the same 175-byte module that
 * the reference implementation would run (docs/refactor/51-wasm-abi.md), executes `_start`,
 * and asserts on what the module wrote to fd 1 and on the exit code it asked for.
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

int main(int argc, char **argv) {
  const char *path = NULL;
  unsigned char *out = NULL;
  size_t out_len = 0;
  int exit_code = -1;
  char err[256];
  const char *args[2];

  if (argc > 1) {
    path = argv[1];
  } else {
    path = "tests/fixtures/wasi-hello.wasm";
  }

  memset(err, 0, sizeof(err));
  args[0] = "hello";
  args[1] = NULL;
  if (sliver_ext_run(path, args, 1, &out, &out_len, &exit_code, err, sizeof(err)) != 0) {
    printf("FAIL ext_run returned an error: %s (path %s)\n", err, path);
    return 1;
  }
  printf("captured %u byte(s), exit %d\n", (unsigned)out_len, exit_code);
  check(out != NULL, "the runner produced a buffer");
  check(out_len == 6, "the module wrote exactly 6 bytes");
  check(out != NULL && memcmp(out, "hello\n", 6) == 0, "the output is \"hello\\n\"");
  check(exit_code == 0, "proc_exit(0) was recorded");
  free(out);
  printf(failures == 0 ? "ext_runner: all checks passed\n" : "ext_runner: %d failure(s)\n",
         failures);
  return failures == 0 ? 0 : 1;
}
