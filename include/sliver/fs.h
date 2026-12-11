/* sliver/fs.h - minimal filesystem surface used by the RPC handlers. */
#ifndef SLIVER_FS_H
#define SLIVER_FS_H

/* P2: change file ownership (ChownReq). uid/gid are account names on Windows,
 * numeric ids on POSIX. 0 on success. */
int sliver_chown(const char *path, const char *uid, const char *gid);
extern unsigned long sliver_chown_last_error; /* Win32 code / errno of the last failure */

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
  char name[256];
  int is_dir;
  int64_t size;
  int64_t mtime;    /* unix seconds */
  char mode[16];    /* "drwxrwxrwx" / "-rw-rw-rw-" style, as Go reports it */
  char link[256];   /* symlink target when available, else empty */
  /* Numeric owner, POSIX only: the Go implant fills FileInfo.Uid/Gid from Stat_t and the client
   * renders "uid:gid" as an owner column. Windows has no such number, so it stays empty there. */
  char uid[32];
  char gid[32];
} sliver_dir_entry_t;

typedef int (*sliver_dir_cb)(const sliver_dir_entry_t *entry, void *ctx);

/* Lists `path` (empty or "." = current directory). The callback is invoked once
 * per entry; "." and ".." are skipped like Go's os.ReadDir. Returns 0 on
 * success, -1 when the directory cannot be opened. */
int sliver_fs_list(const char *path, sliver_dir_cb cb, void *ctx);

int sliver_fs_exists(const char *path);
/* Metadata for one path, used for the "." entry the Go implant prepends to every listing.
 * `out->name` is left untouched; the caller sets it. */
int sliver_fs_stat(const char *path, sliver_dir_entry_t *out);
/* Wildcard match for `ls <dir>/<pattern>` (and `ls <file>`): supports * and ?, and follows the
 * platform's name comparison - case-insensitive on Windows, case-sensitive on POSIX. */
int sliver_path_match(const char *pattern, const char *name);
int sliver_fs_is_dir(const char *path);
int sliver_fs_getcwd(char *buf, size_t cap);
int sliver_fs_chdir(const char *path);
/* Creates one directory level. An existing *directory* counts as success (the Go implant
 * calls os.MkdirAll); a path that is already a file is an error, because EEXIST cannot tell
 * the two apart on its own. */
int sliver_fs_mkdir(const char *path);
/* os.MkdirAll: creates every missing component, an existing component is fine. */
int sliver_fs_mkdirs(const char *path);
/* 1 when `path` names the root of a mounted volume ("C:\\", "\\\\server\\share", "/").
 * Removing a volume root is refused without force, like the Go implant's rmHandler. */
int sliver_fs_is_volume_root(const char *path);

/* Creates one directory with owner-only permissions. Used by components that keep
 * private state, e.g. the extension registry. An existing directory is fine. */
int sliver_fs_mkdir_private(const char *path);
/* Removes a file or directory. recursive walks subdirectories; force ignores
 * read-only/permission quirks where the platform allows it. */
int sliver_fs_remove(const char *path, int recursive, int force);

/* --- chunked file IO (download/upload) ---------------------------------- */
#include "sliver/proto.h"

/* Appends up to max bytes starting at `start` to `out`. */
int sliver_fs_read_chunk(const char *path, int64_t start, int64_t max, sliver_buf_t *out);
/* Appends data to path; `overwrite` truncates the file first. */
int sliver_fs_write_chunk(const char *path, const void *data, size_t len, int overwrite);
int64_t sliver_fs_size(const char *path);

/* --- P1.2 file operations ---------------------------------------------- */
int sliver_fs_copy(const char *src, const char *dst, int64_t *written);
/* Error code (errno on POSIX, Win32 error on Windows) of the last fs failure. */
int sliver_fs_last_error(void);
/* Records the last error code (used by platform fs implementations). */
void sliver_fs_set_error(int code);
/* Formats the last fs error into a human-readable message, matching the Go
 * implant's os-package wording (Win32 FormatMessage on Windows, strerror on
 * POSIX). Returns 0 on success. */
int sliver_fs_error_message(char *buf, size_t cap);
int sliver_fs_move(const char *src, const char *dst);
int sliver_fs_chmod(const char *path, const char *mode, int recursive);
int sliver_fs_settimes(const char *path, int64_t atime, int64_t mtime);
/* Expands a possibly relative path to absolute form (best effort). */
int sliver_fs_abspath(const char *path, char *buf, size_t cap);

#ifdef __cplusplus
}
#endif

/* --- mounts -------------------------------------------------------------- */
typedef struct {
  char volume_name[128];
  char volume_type[32];
  char mount_point[260];
  char label[64];
  char file_system[32];
  uint64_t used_space;
  uint64_t free_space;
  uint64_t total_space;
} sliver_mount_t;

/* 1 when `p` is malformed in a platform-specific way (for example C:foo). */
int sliver_fs_path_looks_mangled(const char *p);

int sliver_fs_mounts(sliver_mount_t *out, int max);
int sliver_mount_encode(sliver_buf_t *out, const sliver_mount_t *mounts, int count,
                        const char *err);

#endif /* SLIVER_FS_H */
