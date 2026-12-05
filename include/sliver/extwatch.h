/* sliver/extwatch.h - wall-clock guard for an extension call (v0.27).
 *
 * Why a flag and not a thread kill: wasm3 runs on the calling thread and is not thread-safe, so
 * nothing may touch its state from another thread. The watchdog therefore does exactly one thing -
 * flip a flag when the deadline passes - and the op hook (already called for every instruction,
 * branch and loop iteration by third_party/wasm3/VENDOR.md's patch) turns that flag into an abort
 * on the executing thread. No TerminateThread, no leaked runtime, no shared-state races.
 */
#ifndef SLIVER_EXTWATCH_H
#define SLIVER_EXTWATCH_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_ext_watchdog sliver_ext_watchdog_t;

/* Starts a watchdog that sets *flag to 1 once `timeout_ms` has elapsed. Returns NULL when the
 * watchdog could not be started (the call then simply has no time bound). */
sliver_ext_watchdog_t *sliver_ext_watchdog_start(volatile int *flag, unsigned timeout_ms);

/* Stops and joins the watchdog. Safe to call with NULL. */
void sliver_ext_watchdog_stop(sliver_ext_watchdog_t *watchdog);

#ifdef __cplusplus
}
#endif

#endif
