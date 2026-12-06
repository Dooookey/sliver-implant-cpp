/* sliver/shellhost.h - which PowerShell binary this platform installs (v0.28 W1). */
#ifndef SLIVER_SHELLHOST_H
#define SLIVER_SHELLHOST_H

#ifdef __cplusplus
extern "C" {
#endif

/* Returns the executable name to run for a PowerShell script ("powershell.exe" or "pwsh"). */
const char *sliver_shell_host(void);

#ifdef __cplusplus
}
#endif

#endif
