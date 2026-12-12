/* sliver/screenshot.h - screen capture (Windows JPEG, POSIX unsupported). */
#ifndef SLIVER_SCREENSHOT_H
#define SLIVER_SCREENSHOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Captures the desktop into a JPEG buffer (caller frees *out). */
/* Captures the virtual screen as PNG. `max_bytes` is the per-message budget: when the archive is
 * bigger the capture is halved and re-encoded (up to 1/8) so the reply never exceeds the frame
 * limit; 0 means "no limit". */
int sliver_screenshot_capture(uint8_t **out, size_t *out_len, size_t max_bytes);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_SCREENSHOT_H */
