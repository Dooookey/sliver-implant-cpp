/* sliver/migrate.h - inject the current payload into another process (v0.28 W1).
 *
 * Returns 1 when the injection happened, 0 when the platform has no injection path (the caller
 * reports "not implemented"), and -1 on failure. Keeping the three outcomes distinct is what lets
 * the handler stay platform-neutral without lying about what happened.
 */
#ifndef SLIVER_MIGRATE_H
#define SLIVER_MIGRATE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int sliver_migrate_inject(uint32_t pid, const unsigned char *data, size_t len);

#ifdef __cplusplus
}
#endif

#endif
