/* src/platform/win32/extwatch.c - wall-clock guard (CreateThread + WaitForSingleObject). */
#if !defined(_WIN32)
#error "src/platform/win32/extwatch.c must only be compiled for win32 targets"
#endif

#include "sliver/extwatch.h"

#include <windows.h>

#include <stdlib.h>

struct sliver_ext_watchdog {
  HANDLE thread;
  HANDLE done; /* manual-reset event: set by stop so the watchdog wakes immediately */
  volatile int *flag;
  unsigned timeout_ms;
};

static DWORD WINAPI ext_watchdog_main(LPVOID param) {
  sliver_ext_watchdog_t *wd = (sliver_ext_watchdog_t *)param;
  unsigned waited = 0;
  const unsigned slice = 5; /* wake often so stop() does not have to wait out the whole timeout */

  while (waited < wd->timeout_ms) {
    DWORD r = WaitForSingleObject(wd->done, slice);
    if (r == WAIT_OBJECT_0) {
      return 0; /* stopped before the deadline */
    }
    waited += slice;
  }
  if (wd->flag != NULL) {
    *wd->flag = 1;
  }
  return 0;
}

sliver_ext_watchdog_t *sliver_ext_watchdog_start(volatile int *flag, unsigned timeout_ms) {
  sliver_ext_watchdog_t *wd;

  if (timeout_ms == 0) {
    return NULL;
  }
  wd = (sliver_ext_watchdog_t *)calloc(1, sizeof(*wd));
  if (wd == NULL) {
    return NULL;
  }
  wd->flag = flag;
  wd->timeout_ms = timeout_ms;
  wd->done = CreateEventA(NULL, TRUE, FALSE, NULL);
  if (wd->done == NULL) {
    free(wd);
    return NULL;
  }
  wd->thread = CreateThread(NULL, 0, ext_watchdog_main, wd, 0, NULL);
  if (wd->thread == NULL) {
    (void)CloseHandle(wd->done);
    free(wd);
    return NULL;
  }
  return wd;
}

void sliver_ext_watchdog_stop(sliver_ext_watchdog_t *wd) {
  if (wd == NULL) {
    return;
  }
  (void)SetEvent(wd->done);
  (void)WaitForSingleObject(wd->thread, 5000);
  (void)CloseHandle(wd->thread);
  (void)CloseHandle(wd->done);
  free(wd);
}
