/* src/platform/posix/fs.c - POSIX filesystem helpers. */
/* realpath() is XSI, not base POSIX: with only _POSIX_C_SOURCE a strict ANSI
 * (-std=c11) build hides it, and the implicit declaration is treated as returning
 * int. Ask for XSI 700 (which implies POSIX.1-2008) so this file works under any
 * -std setting instead of depending on the build defaulting to gnu11. */
#if !defined(_XOPEN_SOURCE) || (_XOPEN_SOURCE < 700)
#undef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif
#define _POSIX_C_SOURCE 200809L

#if !!defined(_WIN32)
#error "src/platform/posix/fs.c must only be compiled for posix targets"
#endif

#include "sliver/fs.h"
#include "sliver/platform.h"

#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <utime.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>

int sliver_fs_error_message(char *buf, size_t cap) {
  if (buf == NULL || cap == 0) {
    return -1;
  }
  (void)snprintf(buf, cap, "%s", strerror(sliver_fs_last_error()));
  return 0;
}

static void mode_string(mode_t mode, char *out, size_t cap) {
  if (cap < 11) {
    if (cap > 0) {
      out[0] = '\0';
    }
    return;
  }
  out[0] = S_ISDIR(mode) ? 'd' : (S_ISLNK(mode) ? 'l' : '-');
  out[1] = (mode & S_IRUSR) ? 'r' : '-';
  out[2] = (mode & S_IWUSR) ? 'w' : '-';
  out[3] = (mode & S_IXUSR) ? 'x' : '-';
  out[4] = (mode & S_IRGRP) ? 'r' : '-';
  out[5] = (mode & S_IWGRP) ? 'w' : '-';
  out[6] = (mode & S_IXGRP) ? 'x' : '-';
  out[7] = (mode & S_IROTH) ? 'r' : '-';
  out[8] = (mode & S_IWOTH) ? 'w' : '-';
  out[9] = (mode & S_IXOTH) ? 'x' : '-';
  out[10] = '\0';
}

int sliver_fs_list(const char *path, sliver_dir_cb cb, void *ctx) {
  DIR *dir;
  struct dirent *de;
  const char *base = (path == NULL || path[0] == '\0') ? "." : path;

  dir = opendir(base);
  if (dir == NULL) {
    return -1;
  }
  while ((de = readdir(dir)) != NULL) {
    sliver_dir_entry_t entry;
    struct stat st;
    char full[PATH_MAX];

    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
      continue;
    }
    memset(&entry, 0, sizeof(entry));
    (void)snprintf(entry.name, sizeof(entry.name), "%s", de->d_name);
    if (snprintf(full, sizeof(full), "%s/%s", base, de->d_name) < (int)sizeof(full) &&
        lstat(full, &st) == 0) {
      entry.is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
      entry.size = (int64_t)st.st_size;
      entry.mtime = (int64_t)st.st_mtime;
      mode_string(st.st_mode, entry.mode, sizeof(entry.mode));
      (void)snprintf(entry.uid, sizeof(entry.uid), "%lu", (unsigned long)st.st_uid);
      (void)snprintf(entry.gid, sizeof(entry.gid), "%lu", (unsigned long)st.st_gid);
      if (S_ISLNK(st.st_mode)) {
        ssize_t n = readlink(full, entry.link, sizeof(entry.link) - 1);
        if (n > 0) {
          entry.link[n] = '\0';
        }
      }
    }
    if (cb(&entry, ctx) != 0) {
      break;
    }
  }
  (void)closedir(dir);
  return 0;
}

int sliver_fs_stat(const char *path, sliver_dir_entry_t *out) {
  struct stat st;
  if (path == NULL || path[0] == '\0' || out == NULL) {
    return -1;
  }
  if (lstat(path, &st) != 0) {
    sliver_fs_set_error(errno);
    return -1;
  }
  memset(out, 0, sizeof(*out));
  out->is_dir = S_ISDIR(st.st_mode) ? 1 : 0;
  out->size = (int64_t)st.st_size;
  out->mtime = (int64_t)st.st_mtime;
  mode_string(st.st_mode, out->mode, sizeof(out->mode));
  (void)snprintf(out->uid, sizeof(out->uid), "%lu", (unsigned long)st.st_uid);
  (void)snprintf(out->gid, sizeof(out->gid), "%lu", (unsigned long)st.st_gid);
  return 0;
}

/* Wildcards for `ls <dir>/<pattern>`: POSIX compares names case-sensitively. */
static int match_wild(const char *pattern, const char *name) {
  while (*pattern != '\0') {
    if (*pattern == '*') {
      while (*pattern == '*') {
        ++pattern;
      }
      if (*pattern == '\0') {
        return 1;
      }
      for (; *name != '\0'; ++name) {
        if (match_wild(pattern, name) != 0) {
          return 1;
        }
      }
      return 0;
    }
    if (*name == '\0') {
      return 0;
    }
    if (*pattern != '?' && *pattern != *name) {
      return 0;
    }
    ++pattern;
    ++name;
  }
  return *name == '\0';
}

int sliver_path_match(const char *pattern, const char *name) {
  if (pattern == NULL || name == NULL) {
    return 0;
  }
  return match_wild(pattern, name);
}

const char *sliver_fs_error_tag(void) { return "errno"; }

FILE *sliver_fs_fopen(const char *path, const char *mode) {
  if (path == NULL || mode == NULL) {
    return NULL;
  }
  return fopen(path, mode);
}

int sliver_fs_exists(const char *path) {
  struct stat st;
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  return stat(path, &st) == 0;
}

int sliver_fs_getcwd(char *buf, size_t cap) {
  if (buf == NULL || cap == 0) {
    return -1;
  }
  return getcwd(buf, cap) != NULL ? 0 : -1;
}

int sliver_fs_chdir(const char *path) {
  if (chdir(path) == 0) {
    return 0;
  }
  /* Record why: "cd X: failed" without the cause cannot tell a typo from a permission
   * problem, and the sibling handlers (cp/mv/chmod) all report the platform reason. */
  sliver_fs_set_error(errno);
  return -1;
}

int sliver_fs_abspath(const char *path, char *buf, size_t cap) {
  char tmp[PATH_MAX];
  char *res;
  if (path == NULL || buf == NULL) {
    return -1;
  }
  if (path[0] == '/') {
    int n = snprintf(buf, cap, "%s", path);
    /* Report truncation instead of handing back a silently shortened path. */
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
  }
  if (getcwd(tmp, sizeof(tmp)) == NULL) {
    return -1;
  }
  res = realpath(path, NULL);
  if (res != NULL) {
    (void)snprintf(buf, cap, "%s", res);
    free(res);
    return 0;
  }
  if (snprintf(buf, cap, "%s/%s", tmp, path) >= (int)cap) {
    return -1;
  }
  return 0;
}

int sliver_fs_mkdir(const char *path) {
  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  if (mkdir(path, 0755) == 0) {
    return 0;
  }
  /* An existing directory is success (os.MkdirAll semantics in the Go implant), but an
   * existing *file* is not: mkdir(2) reports EEXIST for both, and mapping both to success
   * made `mkdir <existing file>` answer "created". */
  if (errno == EEXIST) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
      return 0;
    }
  }
  sliver_fs_set_error(errno);
  return -1;
}

/* 1 when `path` names the root of a mounted volume. Removing that without force is refused
 * (the Go implant does the same in rmHandler): a typo in `rm -r /` is unrecoverable. */
int sliver_fs_is_volume_root(const char *path) {
  size_t len;
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  /* Everything that resolves to "/" is the root; ".." from "/" stays there too. */
  len = strlen(path);
  while (len > 1 && path[len - 1] == '/') {
    len--;
  }
  return len == 1 && path[0] == '/' ? 1 : 0;
}

static int remove_tree(const char *path) {
  struct stat st;
  if (lstat(path, &st) != 0) {
    return -1;
  }
  if (!S_ISDIR(st.st_mode)) {
    return unlink(path) == 0 ? 0 : -1;
  }
  {
    DIR *dir = opendir(path);
    struct dirent *de;
    int rc = 0;
    if (dir == NULL) {
      return -1;
    }
    while ((de = readdir(dir)) != NULL) {
      char child[PATH_MAX];
      if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
        continue;
      }
      if (snprintf(child, sizeof(child), "%s/%s", path, de->d_name) >= (int)sizeof(child)) {
        continue;
      }
      if (remove_tree(child) != 0) {
        rc = -1;
      }
    }
    (void)closedir(dir);
    if (rmdir(path) != 0) {
      rc = -1;
    }
    return rc;
  }
}

int sliver_fs_remove(const char *path, int recursive, int force) {
  struct stat st;
  int rc;
  (void)force;
  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  if (lstat(path, &st) != 0) {
    sliver_fs_set_error(errno);
    return -1;
  }
  if (S_ISDIR(st.st_mode) && recursive) {
    rc = remove_tree(path);
  } else if (S_ISDIR(st.st_mode)) {
    rc = rmdir(path) == 0 ? 0 : -1;
  } else {
    rc = unlink(path) == 0 ? 0 : -1;
  }
  if (rc != 0) {
    /* The failing syscall's errno is still current; the handler turns it into text. */
    sliver_fs_set_error(errno);
  }
  return rc;
}


int sliver_fs_is_dir(const char *path) {
  struct stat st;
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  return (stat(path, &st) == 0 && S_ISDIR(st.st_mode)) ? 1 : 0;
}

int sliver_fs_move(const char *src, const char *dst) {
  if (src == NULL || dst == NULL) {
    return -1;
  }
  if (rename(src, dst) == 0) {
    return 0;
  }
  sliver_fs_set_error(errno);
  {
    int64_t written = 0;
    if (sliver_fs_copy(src, dst, &written) != 0) {
      return -1;
    }
    return sliver_fs_remove(src, 0, 1);
  }
}

int sliver_fs_chmod(const char *path, const char *mode, int recursive) {
  long parsed;
  char *end = NULL;
  (void)recursive;
  if (path == NULL || mode == NULL) {
    return -1;
  }
  /* The console sends the mode as typed ("0644"). Accept the common spellings, and never leave
   * the failure without a reason: an empty mode used to render as "No error information". */
  parsed = strtol(mode, &end, 8);
  if (end == mode || *end != '\0') {
    end = NULL;
    if (mode[0] == '0' && (mode[1] == 'o' || mode[1] == 'O')) {
      parsed = strtol(mode + 2, &end, 8);
    } else if (mode[0] == '0' && (mode[1] == 'x' || mode[1] == 'X')) {
      parsed = strtol(mode + 2, &end, 16);
    } else {
      parsed = strtol(mode, &end, 10);
    }
  }
  if (end == mode || end == NULL || parsed < 0) {
    sliver_fs_set_error(EINVAL);
    return -1;
  }
  if (chmod(path, (mode_t)parsed) != 0) {
    sliver_fs_set_error(errno);
    return -1;
  }
  return 0;
}

int sliver_fs_settimes(const char *path, int64_t atime, int64_t mtime) {
  struct utimbuf times;
  if (path == NULL) {
    return -1;
  }
  times.actime = (time_t)atime;
  times.modtime = (time_t)mtime;
  if (utime(path, &times) != 0) {
    sliver_fs_set_error(errno);
    return -1;
  }
  return 0;
}


/* --- mounts -------------------------------------------------------------- */
int sliver_fs_mounts(sliver_mount_t *out, int max) {
  FILE *f;
  char line[512];
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  f = fopen("/proc/mounts", "r");
  if (f == NULL) {
    return -1;
  }
  while (count < max && fgets(line, sizeof(line), f) != NULL) {
    char dev[128];
    char point[260];
    char type[64];
    struct statvfs vfs;
    sliver_mount_t *m;

    if (sscanf(line, "%127s %259s %63s", dev, point, type) < 3) {
      continue;
    }
    m = &out[count];
    memset(m, 0, sizeof(*m));
    (void)snprintf(m->volume_name, sizeof(m->volume_name), "%.*s",
                       (int)(sizeof(m->volume_name) - 1), dev);
    (void)snprintf(m->mount_point, sizeof(m->mount_point), "%.*s",
                       (int)(sizeof(m->mount_point) - 1), point);
    (void)snprintf(m->file_system, sizeof(m->file_system), "%.*s",
                       (int)(sizeof(m->file_system) - 1), type);
    (void)snprintf(m->volume_type, sizeof(m->volume_type), "%s", "filesystem");
    if (statvfs(point, &vfs) == 0) {
      m->total_space = (uint64_t)vfs.f_blocks * (uint64_t)vfs.f_frsize;
      m->free_space = (uint64_t)vfs.f_bfree * (uint64_t)vfs.f_frsize;
      m->used_space = m->total_space >= m->free_space ? m->total_space - m->free_space : 0;
    }
    count++;
  }
  (void)fclose(f);
  return count;
}



/* POSIX: numeric uid/gid, resolved through the passwd/group databases. */
unsigned long sliver_chown_last_error = 0;
int sliver_chown(const char *path, const char *uid, const char *gid) {
  uid_t u = (uid_t)-1;
  gid_t g = (gid_t)-1;
  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  if (uid != NULL && uid[0] != '\0') {
    struct passwd *pw = getpwnam(uid);
    if (pw != NULL) {
      u = pw->pw_uid;
    } else {
      char *end = NULL;
      unsigned long v = strtoul(uid, &end, 10);
      if (end == uid) {
        return -1;
      }
      u = (uid_t)v;
    }
  }
  if (gid != NULL && gid[0] != '\0') {
    struct group *gr = getgrnam(gid);
    if (gr != NULL) {
      g = gr->gr_gid;
    } else {
      char *end = NULL;
      unsigned long v = strtoul(gid, &end, 10);
      if (end == gid) {
        return -1;
      }
      g = (gid_t)v;
    }
  }
  if (chown(path, u, g) == 0) {
    sliver_chown_last_error = 0;
    return 0;
  }
  sliver_chown_last_error = (unsigned long)errno;
  return -1;
}

/* A path like "C:foo" is malformed on Windows and means nothing elsewhere - the rule travels with
 * the platform that has drive letters. */
int sliver_fs_path_looks_mangled(const char *p) {
#if defined(_WIN32)
  if (p != NULL && p[0] != 0 && p[1] == ':' && p[2] != 0 && p[2] != '\\' && p[2] != '/') {
    return 1;
  }
#else
  (void)p;
#endif
  return 0;
}

/* Private directory creation: the flag differs (nothing vs 0700), the intent does not. */
int sliver_fs_mkdir_private(const char *path) {
#if defined(_WIN32)
  return _mkdir(path);
#else
  return mkdir(path, 0700);
#endif
}
