/* sliver/extfiles.h - load the files an extension should see (v0.24 follow-up).
 *
 * Convention: the files for extension `NAME` live in `<ext dir>/NAME.files/`. Whatever is in
 * there is handed to the module as its memory filesystem, so an operator can stage inputs with
 * the ordinary upload RPC and then call the extension.
 *
 * The directory scan lives in the platform layer (FindFirstFile vs dirent) so the RPC layer
 * stays platform-neutral.
 */
#ifndef SLIVER_EXTFILES_H
#define SLIVER_EXTFILES_H

#include <stddef.h>

#include "sliver/ext.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Loads at most `max` regular files from `dir` into `out`.
 *
 * Returns the number of files loaded (0 when the directory does not exist - that is not an
 * error), or -1 on a real failure. Contents are malloc'ed and must be released with
 * sliver_ext_files_free(). File names are stored without the directory prefix. */
int sliver_ext_files_load(const char *dir, sliver_ext_file_t *out, size_t max);

/* Writes every dirty file (created or modified by the module) into `dir`.
 *
 * Returns the number of files written, or -1 on a real failure. The caller decides where `dir`
 * points; CALL_EXTENSION uses "<ext dir>/<name>.out/". */
int sliver_ext_files_persist(const char *dir, const sliver_ext_file_t *files, size_t count);

/* Releases the names and contents produced by sliver_ext_files_load(). */
void sliver_ext_files_free(sliver_ext_file_t *files, size_t count);

#ifdef __cplusplus
}
#endif

#endif
