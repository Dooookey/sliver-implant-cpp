/* tests/unit/test_reconnect.c - reconnect backoff sequence.
 *
 * The session loop used to sleep a fixed interval and count *every* reconnect towards
 * the 1000-error limit, so an implant that reconnected once a week eventually exited on
 * its own. The counter now only advances on a run of short-lived failures, and the delay
 * doubles per failure up to a ceiling. This test pins the delay sequence.
 */
#include <stdio.h>

#include "sliver/runtime.h"

static int failures = 0;

static void expect_ms(const char *what, long long got, long long want) {
  if (got != want) {
    printf("FAIL %s: got %lld, want %lld\n", what, got, want);
    failures++;
  } else {
    printf("ok   %s = %lld\n", what, got);
  }
}

int main(void) {
  const long long base = 60000;

  /* No failure yet / first failure: the configured interval. */
  expect_ms("delay with 0 failures", sliver_runtime_reconnect_delay_ms(base, 0), base);
  expect_ms("delay with 1 failure", sliver_runtime_reconnect_delay_ms(base, 1), base);
  /* Doubling per consecutive failure. */
  expect_ms("delay with 2 failures", sliver_runtime_reconnect_delay_ms(base, 2), base * 2);
  expect_ms("delay with 3 failures", sliver_runtime_reconnect_delay_ms(base, 3), base * 4);
  expect_ms("delay with 4 failures", sliver_runtime_reconnect_delay_ms(base, 4), base * 8);
  /* 16x of one minute is 16 min, which the 15-minute ceiling clamps. */
  expect_ms("delay with 5 failures", sliver_runtime_reconnect_delay_ms(base, 5), 900000);
  /* The multiplier is capped and the ceiling bounds a long outage. */
  expect_ms("delay caps at 16x", sliver_runtime_reconnect_delay_ms(base, 50), 900000);
  /* A pathological base cannot push the delay past 15 minutes. */
  expect_ms("delay ceiling", sliver_runtime_reconnect_delay_ms(600000, 5), 900000);
  /* A zero/negative base falls back to one minute instead of spinning. */
  expect_ms("delay with zero base", sliver_runtime_reconnect_delay_ms(0, 0), 60000);

  if (failures != 0) {
    printf("%d reconnect check(s) failed\n", failures);
    return 1;
  }
  printf("all reconnect checks passed\n");
  return 0;
}
