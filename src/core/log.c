/* src/core/log.c - levelled logger writing to stderr (and optionally a file). */
#include "sliver/log.h"

#include "sliver/platform.h"
#include "implant_build_config.h" /* SLIVER_LOG_FILE_DEFAULT */

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>

static sliver_log_level_t g_level = SLIVER_LOG_INFO;
static FILE *g_file = NULL;
static sliver_mutex_t *g_lock = NULL;

/* Must be called once before any other thread starts logging. */
void sliver_log_init(void) {
  if (g_lock == NULL) {
    g_lock = sliver_mutex_create();
  }
}

static const char *level_name(sliver_log_level_t level) {
  switch (level) {
    case SLIVER_LOG_DEBUG: return "debug";
    case SLIVER_LOG_INFO:  return "info";
    case SLIVER_LOG_WARN:  return "warn";
    case SLIVER_LOG_ERROR: return "error";
    default:               return "?";
  }
}

void sliver_log_set_level(sliver_log_level_t level) { g_level = level; }

/* Runtime configuration so an injected DLL can log to a file/console without a
 * rebuild: SLIVER_LOG_LEVEL=debug|info|warn|error, SLIVER_LOG_FILE=<path>. */
void sliver_log_init_from_env(void) {
  const char *level = getenv("SLIVER_LOG_LEVEL");
  const char *path = getenv("SLIVER_LOG_FILE");

  if (level != NULL) {
    if (strcmp(level, "debug") == 0) {
      g_level = SLIVER_LOG_DEBUG;
    } else if (strcmp(level, "warn") == 0) {
      g_level = SLIVER_LOG_WARN;
    } else if (strcmp(level, "error") == 0) {
      g_level = SLIVER_LOG_ERROR;
    } else if (strcmp(level, "info") == 0) {
      g_level = SLIVER_LOG_INFO;
    }
  }
  if (path != NULL && path[0] != '\0') {
    (void)sliver_log_set_file(path);
  }
#if defined(SLIVER_LOG_FILE_DEFAULT)
  else if (SLIVER_LOG_FILE_DEFAULT[0] != '\0') {
    /* --debug-file: the operator asked for this file at generation time, so start writing without any
     * environment variable. SLIVER_LOG_FILE still wins when it is set. */
    (void)sliver_log_set_file(SLIVER_LOG_FILE_DEFAULT);
  }
#endif
}
sliver_log_level_t sliver_log_get_level(void) { return g_level; }

int sliver_log_set_file(const char *path) {
  FILE *f;
  if (path == NULL) {
    return -1;
  }
  f = fopen(path, "a");
  if (f == NULL) {
    return -1;
  }
  if (g_lock != NULL) {
    sliver_mutex_lock(g_lock);
  }
  if (g_file != NULL) {
    (void)fclose(g_file);
  }
  g_file = f;
  if (g_lock != NULL) {
    sliver_mutex_unlock(g_lock);
  }
  return 0;
}

int sliver_log_file_open(void) { return g_file != NULL; }

void sliver_log_close_file(void) {
  if (g_file != NULL) {
    (void)fclose(g_file);
    g_file = NULL;
  }
}

void sliver_log_write(sliver_log_level_t level, const char *fmt, ...) {
  char message[4096];
  va_list ap;

  if (fmt == NULL || level < g_level) {
    return;
  }
  va_start(ap, fmt);
  (void)vsnprintf(message, sizeof(message), fmt, ap);
  va_end(ap);

  /* Drop a trailing newline so callers may format either way. */
  {
    size_t len = strlen(message);
    while (len > 0 && (message[len - 1] == '\n' || message[len - 1] == '\r')) {
      message[--len] = 0;
    }
  }
  if (g_lock != NULL) {
    sliver_mutex_lock(g_lock);
  }
  (void)fprintf(stderr, "[%-5s] %s\n", level_name(level), message);
  (void)fflush(stderr);
  if (g_file != NULL) {
    (void)fprintf(g_file, "[%-5s] %s\n", level_name(level), message);
    (void)fflush(g_file);
  }
  if (g_lock != NULL) {
    sliver_mutex_unlock(g_lock);
  }
}







