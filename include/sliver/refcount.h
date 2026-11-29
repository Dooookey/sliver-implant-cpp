/* include/sliver/refcount.h - tiny reference counter for transport state.
 *
 * The creator holds the first reference. A worker that is about to touch the state
 * takes one with sliver_refcount_acquire() and drops it with sliver_refcount_release();
 * the state is only destroyed when release() reports that it was the last one. That is
 * what keeps a reconnect from freeing the yamux/transport state while a detached shell
 * or port-forward worker is still inside a send.
 *
 * Kept separate from the channels on purpose: it is the piece that can be unit tested
 * without a socket, and the earlier attempt to bolt counting onto the shared
 * sliver_channel_free() path is what broke the session handshake.
 */
#ifndef SLIVER_REFCOUNT_H
#define SLIVER_REFCOUNT_H

#include <stddef.h>

typedef struct {
  int refs;
  int closing;
  /* Guards the "destroy exactly once" contract: a second release after the counter
   * reached zero must not report "last" again, or the owner would free it twice. */
  int last_reported;
  void *lock;
} sliver_refcount_t;

/* Sets refs to 1 (the creator's reference) and clears `closing`. */
void sliver_refcount_init(sliver_refcount_t *rc);

/* Takes a reference. Returns 1 on success, 0 when the object is closing or the
 * counter is already exhausted (the caller must not touch the state). */
int sliver_refcount_acquire(sliver_refcount_t *rc);

/* Drops a reference. Returns 1 when this was the last one (the caller must destroy
 * the object), 0 otherwise. Never goes below zero. */
int sliver_refcount_release(sliver_refcount_t *rc);

/* Makes every later acquire fail, so no new user can enter while teardown runs. */
void sliver_refcount_mark_closing(sliver_refcount_t *rc);

/* Destroys the lock. Only legal once the counter reached zero and the caller knows no
 * thread can still be blocked inside acquire(); the production teardown path keeps the
 * lock instead (one handle per process is cheaper than a use-after-free). */
void sliver_refcount_dispose(sliver_refcount_t *rc);

/* Current count, for assertions and logging (0 means "destroyed or never inited"). */
int sliver_refcount_value(const sliver_refcount_t *rc);

#endif /* SLIVER_REFCOUNT_H */
