/* src/platform/posix/atomic.c - see sliver_atomic_int_t in sliver/platform.h. */
#if defined(_WIN32)
#error "src/platform/posix/atomic.c must only be compiled for posix targets"
#endif

#include "sliver/platform.h"

void sliver_atomic_init(sliver_atomic_int_t *a, int value) {
  if (a != NULL) {
    __atomic_store_n(&a->v, value, __ATOMIC_RELEASE);
  }
}

int sliver_atomic_load(const sliver_atomic_int_t *a) {
  if (a == NULL) {
    return 0;
  }
  return __atomic_load_n(&a->v, __ATOMIC_ACQUIRE);
}

void sliver_atomic_store(sliver_atomic_int_t *a, int value) {
  if (a != NULL) {
    __atomic_store_n(&a->v, value, __ATOMIC_RELEASE);
  }
}

int sliver_atomic_exchange(sliver_atomic_int_t *a, int value) {
  if (a == NULL) {
    return 0;
  }
  return __atomic_exchange_n(&a->v, value, __ATOMIC_ACQ_REL);
}

int sliver_atomic_cas(sliver_atomic_int_t *a, int expected, int desired) {
  if (a == NULL) {
    return 0;
  }
  return __atomic_compare_exchange_n(&a->v, &expected, desired, 0, __ATOMIC_ACQ_REL,
                                     __ATOMIC_ACQUIRE);
}
