/* sliver/inject.h - remote shellcode injection (v0.22 TaskReq). */
#ifndef SLIVER_INJECT_H
#define SLIVER_INJECT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Writes `len` bytes into `pid` and starts a thread at them. `rwx_pages` selects
 * PAGE_EXECUTE_READWRITE at allocation time; otherwise the pages are allocated RW and flipped
 * to RX before the thread starts (the classic "no RWX" request in TaskReq).
 * Windows only; returns -1 on other platforms (POSIX has no equivalent primitive here). */
int sliver_inject_shellcode(uint32_t pid, const unsigned char *data, size_t len, int rwx_pages);

/* The Win32 call that made the last injection fail, plus its error code. */
unsigned long sliver_inject_last_error(void);
const char *sliver_inject_last_step(void);

#ifdef __cplusplus
}
#endif

#endif
