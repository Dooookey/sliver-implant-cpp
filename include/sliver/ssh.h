/* sliver/ssh.h - run the system ssh client (v0.28 W1 step 5).
 *
 * The implant deliberately does not embed an SSH stack: it drives the system client, which behaves
 * exactly like the operator's own. Only the executable name differs between platforms, so that one
 * fact - and nothing else - belongs in the platform layer.
 */
#ifndef SLIVER_SSH_H
#define SLIVER_SSH_H

#include <stddef.h>
#include <stdint.h>

#include "sliver/proto.h" /* sliver_buf_t */

#ifdef __cplusplus
extern "C" {
#endif

/* Runs the platform's ssh client with the given argv (argv must be NULL-terminated).
 * Returns 0 when the client was started, -1 otherwise; captured stdout/stderr and the exit status
 * come back through the out parameters. */
int sliver_ssh_exec(const char *const argv[], size_t argc, sliver_buf_t *out, sliver_buf_t *err,
                    uint32_t *pid, uint32_t *status);

#ifdef __cplusplus
}
#endif

#endif
