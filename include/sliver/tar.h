#ifndef SLIVER_TAR_H
#define SLIVER_TAR_H

#include "sliver/proto.h"

/*
 * Packs `root` into an uncompressed ustar archive (gzip it with sliver_gzip_compress).
 * `prefix` is prepended to every member name ("" for a plain directory download, i.e. the
 * members are the directory's own entries like the Go implant's readMultipleFiles).
 * `recurse` walks subdirectories. On success *files is the number of regular files written and
 * *unreadable counts the ones that could not be read, skipped or were too large.
 */
int sliver_tar_build(const char *root, const char *prefix, int recurse, size_t max_total,
                     sliver_buf_t *out, int *files, int *unreadable, int *truncated);

/* One member, for a filtered download (`download "<dir>/<pat>"`) that must not walk the whole
 * directory. Returns 0 on success, -1 when the file could not be read. */
int sliver_tar_add_file(sliver_buf_t *out, const char *disk_path, const char *member, int64_t size,
                        int64_t mtime);

/* Unpacks an ustar archive into `dest` (created when missing). Directories become
 * sliver_fs_mkdirs, regular files are written with the overwrite flag; pax/GNU long-name
 * entries are understood because the console's Go writer emits them for long names. */
int sliver_tar_extract(const void *data, size_t len, const char *dest, int overwrite, int *written,
                       int *skipped);

/* Writes the two zero blocks that terminate an archive. */
int sliver_tar_finish(sliver_buf_t *out);

#endif
