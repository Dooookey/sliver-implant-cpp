/* sliver/runtime.h - values an operator can change at run time (ReconfigureReq).
 *
 * The injected configuration is baked at build time; ReconfigureReq can adjust a
 * few of those knobs while the implant is online. Everything else stays constant:
 * this is deliberately a tiny, clamped surface instead of a mutable config blob.
 *
 * Order of resolution: runtime override (if set) -> injected configuration value.
 */
#ifndef SLIVER_RUNTIME_H
#define SLIVER_RUNTIME_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Seeds the overrides from the injected configuration. Idempotent. */
void sliver_runtime_init(void);

long long sliver_runtime_reconnect_interval_ns(void);
long long sliver_runtime_beacon_interval_ns(void);
long long sliver_runtime_beacon_jitter_ns(void);
/* C2 endpoint used by the next dial (the injected URL unless reconfigured). */
const char *sliver_runtime_c2_url(void);

/* 0 on success; values are clamped to what the schedulers can honour. */
int sliver_runtime_set_reconnect_interval_ns(long long ns);
int sliver_runtime_set_beacon_interval_ns(long long ns);

/* Exponential backoff for the reconnect loop: base_ms on the first failure, doubling per
 * consecutive failure, capped at 16x the base and at 15 minutes. `consecutive_failures`
 * of 0 or 1 both return the base delay. Pure function so the sequence is unit testable. */
long long sliver_runtime_reconnect_delay_ms(long long base_ms, int consecutive_failures);
int sliver_runtime_set_beacon_jitter_ns(long long ns);
int sliver_runtime_set_c2_url(const char *url);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_RUNTIME_H */
