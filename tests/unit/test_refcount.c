/* tests/unit/test_refcount.c - the reference counter used by the STREAM channel.
 *
 * These are the semantics channel_mtls.c relies on to stop a reconnect from freeing
 * state a detached worker is still using:
 *   - the creator holds one reference;
 *   - acquire fails once the object is closing, so no new user can enter teardown;
 *   - exactly one release reports "last" and it only does so once;
 *   - the counter never goes below zero, and concurrent users are all accounted for.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "sliver/platform.h"
#include "sliver/refcount.h"

static int failures = 0;

static void expect_int(const char *what, long got, long want) {
  if (got != want) {
    printf("FAIL %s: got %ld, want %ld\n", what, got, want);
    failures++;
  } else {
    printf("ok   %s = %ld\n", what, got);
  }
}

static void test_basic(void) {
  sliver_refcount_t rc;

  memset(&rc, 0, sizeof(rc));
  sliver_refcount_init(&rc);
  expect_int("init value", sliver_refcount_value(&rc), 1);
  expect_int("acquire", sliver_refcount_acquire(&rc), 1);
  expect_int("value after acquire", sliver_refcount_value(&rc), 2);
  expect_int("first release not last", sliver_refcount_release(&rc), 0);
  expect_int("last release", sliver_refcount_release(&rc), 1);
  expect_int("value after last", sliver_refcount_value(&rc), 0);
  /* A second release must not report "last" again: destroying twice is exactly the
   * double-free the counter exists to prevent. */
  expect_int("extra release is not last", sliver_refcount_release(&rc), 0);
  sliver_refcount_dispose(&rc);
}

static void test_closing_rejects_new_users(void) {
  sliver_refcount_t rc;

  memset(&rc, 0, sizeof(rc));
  sliver_refcount_init(&rc);
  sliver_refcount_mark_closing(&rc);
  expect_int("acquire while closing", sliver_refcount_acquire(&rc), 0);
  expect_int("value unchanged", sliver_refcount_value(&rc), 1);
  expect_int("creator release after closing", sliver_refcount_release(&rc), 1);
  sliver_refcount_dispose(&rc);
}

static void test_inflight_outlives_creator(void) {
  sliver_refcount_t rc;

  memset(&rc, 0, sizeof(rc));
  sliver_refcount_init(&rc);
  expect_int("worker acquire", sliver_refcount_acquire(&rc), 1);
  sliver_refcount_mark_closing(&rc);
  /* Teardown drops the creator reference first; the state must survive because the
   * worker still holds one - this is the reconnect-vs-send race. */
  expect_int("creator release with worker inside", sliver_refcount_release(&rc), 0);
  expect_int("value while worker inside", sliver_refcount_value(&rc), 1);
  expect_int("worker release destroys", sliver_refcount_release(&rc), 1);
  sliver_refcount_dispose(&rc);
}

#define THREADS 4
#define ITERATIONS 2000

static sliver_refcount_t g_shared;
static long g_acquired[THREADS];

static void worker(void *arg) {
  long idx = (long)(intptr_t)arg;
  int i;

  for (i = 0; i < ITERATIONS; ++i) {
    if (sliver_refcount_acquire(&g_shared)) {
      g_acquired[idx]++;
      (void)sliver_refcount_release(&g_shared);
    }
  }
}

static void test_concurrent(void) {
  sliver_thread_t *th[THREADS];
  long total = 0;
  int i;

  memset(&g_shared, 0, sizeof(g_shared));
  memset(g_acquired, 0, sizeof(g_acquired));
  sliver_refcount_init(&g_shared);
  for (i = 0; i < THREADS; ++i) {
    th[i] = sliver_thread_create(worker, (void *)(intptr_t)i);
    if (th[i] == NULL) {
      printf("FAIL sliver_thread_create\n");
      failures++;
      return;
    }
  }
  for (i = 0; i < THREADS; ++i) {
    (void)sliver_thread_join(th[i]);
    total += g_acquired[i];
  }
  expect_int("all concurrent acquires succeeded", total, (long)THREADS * ITERATIONS);
  expect_int("value back to 1", sliver_refcount_value(&g_shared), 1);
  expect_int("final release", sliver_refcount_release(&g_shared), 1);
  sliver_refcount_dispose(&g_shared);
}

int main(void) {
  test_basic();
  test_closing_rejects_new_users();
  test_inflight_outlives_creator();
  test_concurrent();

  if (failures != 0) {
    printf("%d refcount check(s) failed\n", failures);
    return 1;
  }
  printf("all refcount checks passed\n");
  return 0;
}
