/* src/core/runtime.c - runtime-overridable knobs (see include/sliver/runtime.h). */
#include "sliver/runtime.h"

#include <stdio.h>
#include <string.h>

#include "sliver/config.h"
#include "sliver/log.h"

#define RUNTIME_C2_URL_MAX 1024

static int g_init = 0;
static long long g_reconnect_ns = 0;
static long long g_beacon_interval_ns = 0;
static long long g_beacon_jitter_ns = 0;
static char g_c2_url[RUNTIME_C2_URL_MAX];
static int g_c2_url_set = 0;

void sliver_runtime_init(void) {
  if (g_init) {
    return;
  }
  g_reconnect_ns = sliver_config_reconnect_interval_ns();
  g_beacon_interval_ns = sliver_config_beacon_interval_ns();
  g_beacon_jitter_ns = sliver_config_beacon_jitter_ns();
  g_init = 1;
}

long long sliver_runtime_reconnect_interval_ns(void) {
  sliver_runtime_init();
  return g_reconnect_ns;
}

long long sliver_runtime_beacon_interval_ns(void) {
  sliver_runtime_init();
  return g_beacon_interval_ns;
}

long long sliver_runtime_beacon_jitter_ns(void) {
  sliver_runtime_init();
  return g_beacon_jitter_ns;
}

const char *sliver_runtime_c2_url(void) {
  if (g_c2_url_set) {
    return g_c2_url;
  }
  /* The first configured endpoint; the schedulers dial it until reconfigured. */
  return sliver_config_c2_url(0);
}

int sliver_runtime_set_reconnect_interval_ns(long long ns) {
  sliver_runtime_init();
  if (ns < 1000000000LL || ns > 86400000000000LL) {
    return -1; /* below 1 s is a reconnect storm, above a day is meaningless */
  }
  g_reconnect_ns = ns;
  LOG_INFO("runtime: reconnect interval -> %lld ns", ns);
  return 0;
}

int sliver_runtime_set_beacon_interval_ns(long long ns) {
  sliver_runtime_init();
  if (ns < 5000000000LL || ns > 86400000000000LL) {
    return -1; /* the server rejects beacon intervals below 5 s */
  }
  g_beacon_interval_ns = ns;
  LOG_INFO("runtime: beacon interval -> %lld ns", ns);
  return 0;
}

int sliver_runtime_set_beacon_jitter_ns(long long ns) {
  sliver_runtime_init();
  if (ns < 0 || ns > 86400000000000LL) {
    return -1;
  }
  g_beacon_jitter_ns = ns;
  LOG_INFO("runtime: beacon jitter -> %lld ns", ns);
  return 0;
}

int sliver_runtime_set_c2_url(const char *url) {
  size_t len;
  if (url == NULL || url[0] == '\0') {
    return -1;
  }
  len = strlen(url);
  if (len >= sizeof(g_c2_url)) {
    return -1;
  }
  memcpy(g_c2_url, url, len + 1);
  g_c2_url_set = 1;
  LOG_INFO("runtime: C2 endpoint -> %s", g_c2_url);
  return 0;
}

long long sliver_runtime_reconnect_delay_ms(long long base_ms, int consecutive_failures) {
  long long delay;
  int shift;

  if (base_ms <= 0) {
    base_ms = 60000;
  }
  if (consecutive_failures <= 1) {
    return base_ms;
  }
  shift = consecutive_failures - 1;
  if (shift > 4) {
    shift = 4; /* cap the multiplier at 16x */
  }
  delay = base_ms << shift;
  if (delay > 900000) {
    delay = 900000; /* never sleep longer than 15 minutes */
  }
  return delay;
}
