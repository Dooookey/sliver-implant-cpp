/* sliver/unsupported.h - which RPC messages are not meaningful on this platform (v0.28 W1 step 7).
 *
 * The dispatcher answers "<command>: unsupported on this platform" instead of a generic failure when
 * a message reaches a build that cannot implement it. Which messages those are is a per-OS fact, so
 * the table lives in src/platform/<os>/unsupported.c and the RPC layer just asks.
 */
#ifndef SLIVER_UNSUPPORTED_H
#define SLIVER_UNSUPPORTED_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Returns the operator-facing command name when `msg_type` is not supported on this platform, or
 * NULL when it is (or when the dispatcher should just let the handler answer). */
const char *sliver_platform_unsupported_name(uint32_t msg_type);

#ifdef __cplusplus
}
#endif

#endif
