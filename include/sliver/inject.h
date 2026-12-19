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
 * Windows: the real remote injection. POSIX: returns 0 without doing anything, mirroring the
 * Go implant's Linux/Darwin RemoteTask (`return nil`). */
int sliver_inject_shellcode(uint32_t pid, const unsigned char *data, size_t len, int rwx_pages);

/* TaskReq with Pid == 0 (execute-shellcode without --pid, msf in-process): run the shellcode in
 * the implant itself, mirroring taskrunner.LocalTask.
 *   Windows: allocate RW/RWX, copy, flip to RX when !rwx_pages, CreateThread at the buffer.
 *   POSIX:   run in a forked child from an RX mapping; the parent waits and treats a signal or a
 *            non-zero exit as failure (same as the Go LocalTask on Linux/Darwin). Returns 0 on
 *            success, -1 on failure. */
int sliver_local_shellcode(const unsigned char *data, size_t len, int rwx_pages);

/* The Win32 call that made the last injection fail, plus its error code. */
unsigned long sliver_inject_last_error(void);
const char *sliver_inject_last_step(void);

#ifdef __cplusplus
}
#endif

#endif
