/* tests/unit/test_local_shellcode.c - TaskReq Pid == 0 (Go taskrunner.LocalTask).
 *
 * sliver_local_shellcode runs the bytes in the implant itself (Windows: CreateThread; POSIX:
 * forked child from an RX page, parent waits).  A 1-byte `ret` must succeed; on POSIX a `ud2`
 * must come back as failure (child killed by SIGILL), matching taskrunner.LocalTask's
 * "signal or non-zero exit is an error" rule.
 */
#include "sliver/inject.h"

#include <stdio.h>

int main(void) {
  static const unsigned char ret_code[] = {0xC3};
  int rc = sliver_local_shellcode(ret_code, sizeof(ret_code), 0);
  printf("ret shellcode rc=%d\n", rc);
  if (rc != 0) {
    printf("FAIL: a ret shellcode must succeed\n");
    return 1;
  }
#ifndef _WIN32
  {
    static const unsigned char ud2[] = {0x0F, 0x0B};
    int rc2 = sliver_local_shellcode(ud2, sizeof(ud2), 0);
    printf("ud2 shellcode rc=%d\n", rc2);
    if (rc2 == 0) {
      printf("FAIL: a ud2 shellcode must be reported as failure\n");
      return 1;
    }
  }
#endif
  printf("local shellcode checks passed\n");
  return 0;
}
