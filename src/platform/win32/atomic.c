/* src/platform/win32/atomic.c - see sliver_atomic_int_t in sliver/platform.h. */
#if !defined(_WIN32)
#error "src/platform/win32/atomic.c must only be compiled for win32 targets"
#endif

#include "sliver/platform.h"

#include <windows.h>

void sliver_atomic_init(sliver_atomic_int_t *a, int value) {
  if (a != NULL) {
    a->v = (int)value;
  }
}

int sliver_atomic_load(const sliver_atomic_int_t *a) {
  if (a == NULL) {
    return 0;
  }
  /* InterlockedCompareExchange with the same comparand as the new value is the
   * portable acquire-style read: it also keeps the compiler from caching the field. */
  return (int)InterlockedCompareExchange((volatile LONG *)(void *)&a->v, 0, 0);
}

void sliver_atomic_store(sliver_atomic_int_t *a, int value) {
  if (a != NULL) {
    (void)InterlockedExchange((volatile LONG *)(void *)&a->v, (LONG)value);
  }
}

int sliver_atomic_exchange(sliver_atomic_int_t *a, int value) {
  if (a == NULL) {
    return 0;
  }
  return (int)InterlockedExchange((volatile LONG *)(void *)&a->v, (LONG)value);
}

int sliver_atomic_cas(sliver_atomic_int_t *a, int expected, int desired) {
  if (a == NULL) {
    return 0;
  }
  return (int)InterlockedCompareExchange((volatile LONG *)(void *)&a->v, (LONG)desired, (LONG)expected) == (LONG)expected;
}
