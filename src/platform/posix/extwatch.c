/* src/platform/posix/extwatch.c - wall-clock guard (pthread + condition variable). */
/* clock_gettime / CLOCK_REALTIME need this before any include when the build uses a strict
 * -std=c11 where the POSIX namespace is hidden. */
#define _POSIX_C_SOURCE 200809L

#if defined(_WIN32)
#error "src/platform/posix/extwatch.c must not be compiled for win32 targets"
#endif

#include "sliver/extwatch.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>

struct sliver_ext_watchdog {
  pthread_t thread;
  pthread_mutex_t lock;
  pthread_cond_t cond;
  int stop;
  volatile int *flag;
  unsigned timeout_ms;
};

static void *ext_watchdog_main(void *param) {
  sliver_ext_watchdog_t *wd = (sliver_ext_watchdog_t *)param;
  struct timespec deadline;
  int stopped;

  clock_gettime(CLOCK_REALTIME, &deadline);
  deadline.tv_sec += (time_t)(wd->timeout_ms / 1000u);
  deadline.tv_nsec += (long)(wd->timeout_ms % 1000u) * 1000000L;
  if (deadline.tv_nsec >= 1000000000L) {
    deadline.tv_sec += 1;
    deadline.tv_nsec -= 1000000000L;
  }

  pthread_mutex_lock(&wd->lock);
  while (!wd->stop) {
    if (pthread_cond_timedwait(&wd->cond, &wd->lock, &deadline) == ETIMEDOUT) {
      break; /* deadline reached */
    }
  }
  stopped = wd->stop;
  pthread_mutex_unlock(&wd->lock);

  if (!stopped && wd->flag != NULL) {
    *wd->flag = 1;
  }
  return NULL;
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
  if (pthread_mutex_init(&wd->lock, NULL) != 0) {
    free(wd);
    return NULL;
  }
  if (pthread_cond_init(&wd->cond, NULL) != 0) {
    pthread_mutex_destroy(&wd->lock);
    free(wd);
    return NULL;
  }
  if (pthread_create(&wd->thread, NULL, ext_watchdog_main, wd) != 0) {
    pthread_cond_destroy(&wd->cond);
    pthread_mutex_destroy(&wd->lock);
    free(wd);
    return NULL;
  }
  return wd;
}

void sliver_ext_watchdog_stop(sliver_ext_watchdog_t *wd) {
  if (wd == NULL) {
    return;
  }
  pthread_mutex_lock(&wd->lock);
  wd->stop = 1;
  pthread_cond_signal(&wd->cond);
  pthread_mutex_unlock(&wd->lock);
  (void)pthread_join(wd->thread, NULL);
  pthread_cond_destroy(&wd->cond);
  pthread_mutex_destroy(&wd->lock);
  free(wd);
}
