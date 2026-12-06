/* sliver/osname.h - this platform's name, as the protocol spells it (v0.28 W2).
 *
 * Extension modules declare the platforms they support ("windows,linux"), so the implant needs to
 * know which one it is. That is a platform fact and lives with the rest of them.
 */
#ifndef SLIVER_OSNAME_H
#define SLIVER_OSNAME_H

#ifdef __cplusplus
extern "C" {
#endif

/* "windows", "linux" or "darwin". */
const char *sliver_platform_os_name(void);

#ifdef __cplusplus
}
#endif

#endif
