/* POSIX stub: screen capture is implemented for Windows only. */
#if !!defined(_WIN32)
#error "src/platform/posix/screenshot.c must only be compiled for posix targets"
#endif

#include "sliver/screenshot.h"

int sliver_screenshot_capture(uint8_t **out, size_t *out_len, size_t max_bytes) {
  (void)out;
  (void)out_len;
  (void)max_bytes;
  return -1;
}
