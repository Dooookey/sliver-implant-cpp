/* src/transport/refcount.c - tiny reference counter for transport state.
 *
 * See include/sliver/refcount.h for the contract. The lock is created lazily and is
 * never destroyed: sliver_refcount_dispose() is intentionally absent because the
 * object that owns the counter is freed right after the last release, and destroying
 * a mutex that another thread might still be queued on is worse than leaking one
 * handle per process (same trade-off the session-level tx_lock already documents).
 */
#include "sliver/refcount.h"

#include "sliver/platform.h"

static sliver_mutex_t *rc_lock(sliver_refcount_t *rc) {
  if (rc == NULL) {
    return NULL;
  }
  if (rc->lock == NULL) {
    rc->lock = sliver_mutex_create();
  }
  return (sliver_mutex_t *)rc->lock;
}

void sliver_refcount_init(sliver_refcount_t *rc) {
  sliver_mutex_t *m;

  if (rc == NULL) {
    return;
  }
  rc->refs = 0;
  rc->closing = 0;
  rc->last_reported = 0;
  m = rc_lock(rc);
  if (m != NULL) {
    sliver_mutex_lock(m);
  }
  rc->refs = 1;
  if (m != NULL) {
    sliver_mutex_unlock(m);
  }
}

int sliver_refcount_acquire(sliver_refcount_t *rc) {
  sliver_mutex_t *m;
  int ok = 0;

  if (rc == NULL) {
    return 0;
  }
  m = rc_lock(rc);
  if (m != NULL) {
    sliver_mutex_lock(m);
  }
  if (!rc->closing && rc->refs > 0) {
    rc->refs++;
    ok = 1;
  }
  if (m != NULL) {
    sliver_mutex_unlock(m);
  }
  return ok;
}

int sliver_refcount_release(sliver_refcount_t *rc) {
  sliver_mutex_t *m;
  int last = 0;

  if (rc == NULL) {
    return 0;
  }
  m = rc_lock(rc);
  if (m != NULL) {
    sliver_mutex_lock(m);
  }
  if (rc->refs > 0) {
    rc->refs--;
  }
  if (rc->refs == 0 && !rc->last_reported) {
    rc->last_reported = 1;
    last = 1;
  }
  if (m != NULL) {
    sliver_mutex_unlock(m);
  }
  return last;
}

void sliver_refcount_mark_closing(sliver_refcount_t *rc) {
  sliver_mutex_t *m;

  if (rc == NULL) {
    return;
  }
  m = rc_lock(rc);
  if (m != NULL) {
    sliver_mutex_lock(m);
  }
  rc->closing = 1;
  if (m != NULL) {
    sliver_mutex_unlock(m);
  }
}

int sliver_refcount_value(const sliver_refcount_t *rc) {
  return rc == NULL ? 0 : rc->refs;
}
void sliver_refcount_dispose(sliver_refcount_t *rc) {
  if (rc == NULL || rc->lock == NULL) {
    return;
  }
  if (sliver_refcount_value(rc) != 0) {
    return; /* still referenced: leave the lock alone */
  }
  sliver_mutex_destroy((sliver_mutex_t *)rc->lock);
  rc->lock = NULL;
}
