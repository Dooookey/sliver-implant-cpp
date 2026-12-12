/* src/platform/win32/fs.c - Windows filesystem helpers (Win32 only). */
#if !defined(_WIN32)
#error "src/platform/win32/fs.c must only be compiled for win32 targets"
#endif

#include "sliver/fs.h"

#include <direct.h> /* _mkdir */
#include "sliver/log.h"

#include <stdio.h>
#include <string.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <aclapi.h> /* SetNamedSecurityInfo */

int sliver_fs_error_message(char *buf, size_t cap) {
  DWORD code = (DWORD)sliver_fs_last_error();
  DWORD n;
  if (buf == NULL || cap == 0) {
    return -1;
  }
  buf[0] = '\0';
  {
    WCHAR wbuf[512];
    n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, code,
                       0, wbuf, (DWORD)(sizeof(wbuf) / sizeof(wbuf[0])), NULL);
    if (n != 0) {
      /* FormatMessageA returns the message in the system ANSI code page (GBK on a
       * Chinese Windows). protobuf `string` fields must be UTF-8, so a localized
       * error text made the whole reply fail to unmarshal on the server - the
       * operator saw "string field contains invalid UTF-8" instead of the reason. */
      /* The system text ends with CR LF ("...cannot find the file specified.\r\n");
       * inside a one-line RPC error that is noise the operator has to scroll past. */
      while (n > 0 && (wbuf[n - 1] == L'\r' || wbuf[n - 1] == L'\n' || wbuf[n - 1] == L' ' ||
                       wbuf[n - 1] == L'\t')) {
        n--;
      }
      n = (DWORD)WideCharToMultiByte(CP_UTF8, 0, wbuf, (int)n, buf, (int)cap - 1, NULL, NULL);
      if (n > 0) {
        buf[n < cap ? n : cap - 1] = '\0';
        return 0;
      }
    }
    (void)snprintf(buf, cap, "error %lu", (unsigned long)code);
  }
  return 0;
}

static void mode_string(DWORD attrs, int is_dir, char *out, size_t cap) {
  /* Go reports "drwxrwxrwx" for directories and "-rw-rw-rw-" for files on
   * Windows (permission bits are synthesized). */
  if (is_dir) {
    (void)snprintf(out, cap, "drwxrwxrwx");
  } else if ((attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    (void)snprintf(out, cap, "-r--r--r--");
  } else {
    (void)snprintf(out, cap, "-rw-rw-rw-");
  }
}

static int64_t filetime_to_unix(const FILETIME *ft) {
  ULARGE_INTEGER v;
  v.LowPart = ft->dwLowDateTime;
  v.HighPart = ft->dwHighDateTime;
  /* 100ns intervals since 1601-01-01 -> seconds since 1970-01-01 */
  return (int64_t)((v.QuadPart / 10000000ULL) - 11644473600ULL);
}

/* UTF-8 <-> UTF-16 helpers for the file APIs. The ANSI variants encode names in the system code
 * page (GBK here), and a protobuf `string` field must be valid UTF-8 - a directory holding one
 * Chinese file name made the whole Ls reply fail to unmarshal ("string field contains invalid
 * UTF-8"). */
static int utf8_to_wide(const char *in, WCHAR *out, size_t cap) {
  int n;
  if (in == NULL || out == NULL || cap == 0) {
    return -1;
  }
  n = MultiByteToWideChar(CP_UTF8, 0, in, -1, out, (int)cap);
  return n > 0 ? 0 : -1;
}

static int wide_to_utf8(const WCHAR *in, char *out, size_t cap) {
  int n;
  if (in == NULL || out == NULL || cap == 0) {
    return -1;
  }
  n = WideCharToMultiByte(CP_UTF8, 0, in, -1, out, (int)cap, NULL, NULL);
  return n > 0 ? 0 : -1;
}

int sliver_fs_list(const char *path, sliver_dir_cb cb, void *ctx) {
  WCHAR wpattern[MAX_PATH * 2];
  WCHAR wbase[MAX_PATH * 2];
  WIN32_FIND_DATAW data;
  HANDLE h;
  const char *base = (path == NULL || path[0] == '\0') ? "." : path;

  if (utf8_to_wide(base, wbase, sizeof(wbase) / sizeof(wbase[0])) != 0) {
    return -1;
  }
  if (_snwprintf(wpattern, sizeof(wpattern) / sizeof(wpattern[0]), L"%s%s*", wbase,
                 (wbase[wcslen(wbase) - 1] == L'\\' || wbase[wcslen(wbase) - 1] == L'/') ? L""
                                                                                        : L"\\") >=
      (int)(sizeof(wpattern) / sizeof(wpattern[0]))) {
    return -1;
  }
  h = FindFirstFileW(wpattern, &data);
  if (h == INVALID_HANDLE_VALUE) {
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  do {
    sliver_dir_entry_t entry;
    if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) {
      continue;
    }
    memset(&entry, 0, sizeof(entry));
    if (wide_to_utf8(data.cFileName, entry.name, sizeof(entry.name)) != 0) {
      continue;
    }
    entry.is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    entry.size = ((int64_t)data.nFileSizeHigh << 32) | (int64_t)data.nFileSizeLow;
    entry.mtime = filetime_to_unix(&data.ftLastWriteTime);
    mode_string(data.dwFileAttributes, entry.is_dir, entry.mode, sizeof(entry.mode));
    if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
      (void)snprintf(entry.link, sizeof(entry.link), "%s", "");
    }
    if (cb(&entry, ctx) != 0) {
      break;
    }
  } while (FindNextFileW(h, &data));
  (void)FindClose(h);
  return 0;
}

int sliver_fs_stat(const char *path, sliver_dir_entry_t *out) {
  WIN32_FILE_ATTRIBUTE_DATA data;
  WCHAR wpath[MAX_PATH * 2];
  if (path == NULL || path[0] == '\0' || out == NULL) {
    return -1;
  }
  if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0) {
    sliver_fs_set_error(ERROR_INVALID_PARAMETER);
    return -1;
  }
  if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &data)) {
    /* Record it: sliver_fs_error_message() formats whatever the last failure stored, and a stale
     * 0 renders as "The operation completed successfully." - which is what the console showed for
     * a directory that did not exist. */
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  memset(out, 0, sizeof(*out));
  out->is_dir = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
  out->size = ((int64_t)data.nFileSizeHigh << 32) | (int64_t)data.nFileSizeLow;
  out->mtime = filetime_to_unix(&data.ftLastWriteTime);
  mode_string(data.dwFileAttributes, out->is_dir, out->mode, sizeof(out->mode));
  return 0;
}

const char *sliver_fs_error_tag(void) { return "win32"; }

FILE *sliver_fs_fopen(const char *path, const char *mode) {
  WCHAR wpath[MAX_PATH * 2];
  WCHAR wmode[16];
  if (path == NULL || mode == NULL) {
    return NULL;
  }
  if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0 ||
      utf8_to_wide(mode, wmode, sizeof(wmode) / sizeof(wmode[0])) != 0) {
    return NULL;
  }
  return _wfopen(wpath, wmode);
}

int sliver_fs_exists(const char *path) {
  DWORD attrs;
  WCHAR wpath[MAX_PATH * 2];
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0) {
    return 0;
  }
  attrs = GetFileAttributesW(wpath);
  return attrs != INVALID_FILE_ATTRIBUTES;
}

/* Wildcards for `ls <dir>/<pattern>`: Windows compares names case-insensitively. */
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
    if (*pattern != '?' && tolower((unsigned char)*pattern) != tolower((unsigned char)*name)) {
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


int sliver_fs_getcwd(char *buf, size_t cap) {
  DWORD n;
  if (buf == NULL || cap == 0) {
    return -1;
  }
  n = GetCurrentDirectoryA((DWORD)cap, buf);
  if (n == 0 || n >= cap) {
    return -1;
  }
  return 0;
}

int sliver_fs_chdir(const char *path) {
  if (SetCurrentDirectoryA(path)) {
    return 0;
  }
  /* Record why: "cd X: failed" without the cause cannot tell a typo from a permission
   * problem, and the sibling handlers (cp/mv/chmod) all report the platform reason. */
  sliver_fs_set_error((int)GetLastError());
  return -1;
}

int sliver_fs_abspath(const char *path, char *buf, size_t cap) {
  WCHAR wpath[MAX_PATH * 2];
  WCHAR wfull[MAX_PATH * 4];
  DWORD n;
  if (path == NULL || buf == NULL) {
    return -1;
  }
  /* Wide API: GetFullPathNameA turned a UTF-8 path into the ANSI code page, so an upload to a
   * Chinese directory resolved to a different (mojibake) path. */
  if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0) {
    return -1;
  }
  n = GetFullPathNameW(wpath, (DWORD)(sizeof(wfull) / sizeof(wfull[0])), wfull, NULL);
  if (n == 0 || n >= sizeof(wfull) / sizeof(wfull[0])) {
    return -1;
  }
  if (WideCharToMultiByte(CP_UTF8, 0, wfull, -1, buf, (int)cap, NULL, NULL) <= 0) {
    return -1;
  }
  return 0;
}

int sliver_fs_mkdir(const char *path) {
  WCHAR wdir[MAX_PATH * 2];
  DWORD attrs;

  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  if (utf8_to_wide(path, wdir, sizeof(wdir) / sizeof(wdir[0])) != 0) {
    return -1;
  }
  if (CreateDirectoryW(wdir, NULL)) {
    return 0;
  }
  /* An existing directory is success (os.MkdirAll semantics in the Go implant), but an existing
   * *file* is not: CreateDirectory reports ERROR_ALREADY_EXISTS for both. */
  {
    DWORD err = GetLastError();
    if (err != ERROR_ALREADY_EXISTS) {
      sliver_fs_set_error((int)err);
      return -1;
    }
    attrs = GetFileAttributesW(wdir);
    if (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
      return 0;
    }
    /* A file is in the way: keep ERROR_ALREADY_EXISTS so the answer is not a stale reason. */
    sliver_fs_set_error((int)ERROR_ALREADY_EXISTS);
    return -1;
  }
}

static int remove_tree(const char *path, int force) {
  DWORD attrs = GetFileAttributesA(path);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    return -1;
  }
  if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
    char pattern[MAX_PATH * 2];
    WIN32_FIND_DATAA data;
    HANDLE h;
    if (snprintf(pattern, sizeof(pattern), "%s\\*", path) >= (int)sizeof(pattern)) {
      return -1;
    }
    h = FindFirstFileA(pattern, &data);
    if (h != INVALID_HANDLE_VALUE) {
      do {
        char child[MAX_PATH * 2];
        if (strcmp(data.cFileName, ".") == 0 || strcmp(data.cFileName, "..") == 0) {
          continue;
        }
        if (snprintf(child, sizeof(child), "%s\\%s", path, data.cFileName) >= (int)sizeof(child)) {
          continue;
        }
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            /* Junction/symlink: delete the link itself, never recurse into the
             * target (that would wipe e.g. C:\\Users). */
            if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
              (void)RemoveDirectoryA(child);
            } else {
              (void)DeleteFileA(child);
            }
            continue;
          }
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
          (void)remove_tree(child, force);
        } else {
          if (force && (data.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0) {
            (void)SetFileAttributesA(child, FILE_ATTRIBUTE_NORMAL);
          }
          (void)DeleteFileA(child);
        }
      } while (FindNextFileA(h, &data));
      (void)FindClose(h);
    }
    return RemoveDirectoryA(path) ? 0 : -1;
  }
  if (force && (attrs & FILE_ATTRIBUTE_READONLY) != 0) {
    (void)SetFileAttributesA(path, FILE_ATTRIBUTE_NORMAL);
  }
  return DeleteFileA(path) ? 0 : -1;
}

int sliver_fs_is_volume_root(const char *path) {
  char root[MAX_PATH];
  char full[MAX_PATH];
  size_t len;

  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  if (GetFullPathNameA(path, (DWORD)sizeof(full), full, NULL) == 0) {
    return 0;
  }
  if (GetVolumePathNameA(full, root, (DWORD)sizeof(root)) == 0) {
    return 0;
  }
  len = strlen(root);
  /* GetVolumePathNameA returns the root with a trailing separator ("C:\\"); the requested
   * path normally does not ("C:" + separator, or "C:\\" copied verbatim). Compare without
   * the trailing separator, but only when what is left is the drive/share itself. */
  while (len > 0 && (root[len - 1] == '\\' || root[len - 1] == '/')) {
    root[--len] = '\0';
  }
  if (len == 0) {
    return 0;
  }
  {
    size_t full_len = strlen(full);
    while (full_len > 0 && (full[full_len - 1] == '\\' || full[full_len - 1] == '/')) {
      full[--full_len] = '\0';
    }
    return _stricmp(full, root) == 0 ? 1 : 0;
  }
}

int sliver_fs_remove(const char *path, int recursive, int force) {
  DWORD attrs;
  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  {
    WCHAR wattr[MAX_PATH * 2];
    attrs = INVALID_FILE_ATTRIBUTES;
    if (utf8_to_wide(path, wattr, sizeof(wattr) / sizeof(wattr[0])) == 0) {
      attrs = GetFileAttributesW(wattr);
    }
  }
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 && !recursive) {
    if (RemoveDirectoryA(path)) {
      return 0;
    }
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  if (remove_tree(path, force) == 0) {
    return 0;
  }
  sliver_fs_set_error((int)GetLastError());
  return -1;
}


int sliver_fs_is_dir(const char *path) {
  DWORD attrs;
  if (path == NULL || path[0] == '\0') {
    return 0;
  }
  {
    WCHAR wattr[MAX_PATH * 2];
    attrs = INVALID_FILE_ATTRIBUTES;
    if (utf8_to_wide(path, wattr, sizeof(wattr) / sizeof(wattr[0])) == 0) {
      attrs = GetFileAttributesW(wattr);
    }
  }
  return (attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) ? 1 : 0;
}

int sliver_fs_move(const char *src, const char *dst) {
  if (src == NULL || dst == NULL) {
    return -1;
  }
  if (MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
    return 0;
  }
  sliver_fs_set_error((int)GetLastError());
  {
    /* Cross-volume fallback: copy then delete. */
    int64_t written = 0;
    if (sliver_fs_copy(src, dst, &written) != 0) {
      return -1;
    }
    return sliver_fs_remove(src, 0, 1);
  }
}

int sliver_fs_chmod(const char *path, const char *mode, int recursive) {
  WCHAR wpath[MAX_PATH * 2];
  DWORD attrs;
  unsigned long value = 0;
  int writable;

  (void)recursive;
  if (path == NULL || path[0] == '\0' || mode == NULL) {
    return -1;
  }
  /* os.Chmod on Windows only maps the write bit onto FILE_ATTRIBUTE_READONLY - the POSIX
   * permission bits do not exist there. The console sends the mode as an octal string. */
  {
    const char *p = mode;
    int base = 8;
    if (p[0] == '0' && (p[1] == 'o' || p[1] == 'O')) {
      p += 2;
    } else if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
      p += 2;
      base = 16;
    } else {
      const char *q = p;
      while (*q != '\0') {
        if (*q == '8' || *q == '9') {
          base = 10; /* the console may hand us a decimal value */
          break;
        }
        ++q;
      }
    }
    while (*p != '\0') {
      int digit;
      if (*p >= '0' && *p <= '9') {
        digit = *p - '0';
      } else if (*p >= 'a' && *p <= 'f') {
        digit = 10 + (*p - 'a');
      } else if (*p >= 'A' && *p <= 'F') {
        digit = 10 + (*p - 'A');
      } else {
        sliver_fs_set_error(ERROR_INVALID_PARAMETER);
        return -1;
      }
      if (digit >= base) {
        sliver_fs_set_error(ERROR_INVALID_PARAMETER);
        return -1;
      }
      value = value * (unsigned long)base + (unsigned long)digit;
      ++p;
    }
  }
  writable = (value & 0200ul) != 0;
  if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0) {
    return -1;
  }
  attrs = GetFileAttributesW(wpath);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  if (writable) {
    attrs &= ~(DWORD)FILE_ATTRIBUTE_READONLY;
  } else {
    attrs |= (DWORD)FILE_ATTRIBUTE_READONLY;
  }
  if (!SetFileAttributesW(wpath, attrs)) {
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  return 0;
}

int sliver_fs_settimes(const char *path, int64_t atime, int64_t mtime) {
  HANDLE h;
  FILETIME ft_a;
  FILETIME ft_m;
  ULARGE_INTEGER ua;
  ULARGE_INTEGER um;

  if (path == NULL) {
    return -1;
  }
  {
    /* UTF-8 path: CreateFileA took the ANSI code page, so chtimes on a Chinese name failed. */
    WCHAR wpath[MAX_PATH * 2];
    if (utf8_to_wide(path, wpath, sizeof(wpath) / sizeof(wpath[0])) != 0) {
      sliver_fs_set_error(ERROR_INVALID_PARAMETER);
      return -1;
    }
    h = CreateFileW(wpath, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
  }
  if (h == INVALID_HANDLE_VALUE) {
    sliver_fs_set_error((int)GetLastError());
    return -1;
  }
  /* FILETIME is 100 ns ticks since 1601. A timestamp outside 1601..~year 30828 used to
   * overflow the signed multiply (undefined behaviour) and write a random date. */
  {
    const int64_t kMin = -11644473600LL;             /* 1601-01-01 */
    const int64_t kMax = 253402300799LL;             /* 9999-12-31T23:59:59Z */
    if (atime < kMin || atime > kMax || mtime < kMin || mtime > kMax) {
      LOG_WARN("settimes: timestamp out of range (atime=%lld mtime=%lld)", (long long)atime,
               (long long)mtime);
      /* Record a reason: an unset code made the console print a stale message. */
      sliver_fs_set_error(ERROR_INVALID_PARAMETER);
      (void)CloseHandle(h);
      return -1;
    }
  }
  ua.QuadPart = (uint64_t)((atime + 11644473600LL) * 10000000LL);
  um.QuadPart = (uint64_t)((mtime + 11644473600LL) * 10000000LL);
  ft_a.dwLowDateTime = ua.LowPart;
  ft_a.dwHighDateTime = ua.HighPart;
  ft_m.dwLowDateTime = um.LowPart;
  ft_m.dwHighDateTime = um.HighPart;
  if (!SetFileTime(h, NULL, &ft_a, &ft_m)) {
    sliver_fs_set_error((int)GetLastError());
    (void)CloseHandle(h);
    return -1;
  }
  (void)CloseHandle(h);
  return 0;
}

/* --- mounts -------------------------------------------------------------- */
int sliver_fs_mounts(sliver_mount_t *out, int max) {
  DWORD mask;
  int count = 0;
  char letter;

  if (out == NULL || max <= 0) {
    return -1;
  }
  mask = GetLogicalDrives();
  for (letter = 'A'; letter <= 'Z' && count < max; ++letter) {
    char root[8];
    ULARGE_INTEGER free_bytes;
    ULARGE_INTEGER total_bytes;
    ULARGE_INTEGER total_free;
    wchar_t root_w[8];
    wchar_t label_w[64];
    wchar_t fs_w[32];
    sliver_mount_t *m;

    if ((mask & (1u << (letter - 'A'))) == 0) {
      continue;
    }
    (void)snprintf(root, sizeof(root), "%c:\\", letter);
    m = &out[count];
    memset(m, 0, sizeof(*m));
    (void)snprintf(m->mount_point, sizeof(m->mount_point), "%s", root);
    (void)snprintf(m->volume_name, sizeof(m->volume_name), "%s", root);
    if (!GetDiskFreeSpaceExA(root, NULL, &total_bytes, &free_bytes)) {
      continue;
    }
    total_free.QuadPart = 0;
    m->total_space = (uint64_t)total_bytes.QuadPart;
    m->free_space = (uint64_t)free_bytes.QuadPart;
    m->used_space = m->total_space >= m->free_space ? m->total_space - m->free_space : 0;
    (void)MultiByteToWideChar(CP_ACP, 0, root, -1, root_w, 8);
    label_w[0] = 0;
    fs_w[0] = 0;
    (void)GetVolumeInformationW(root_w, label_w, 64, NULL, NULL, NULL, fs_w, 32);
    (void)WideCharToMultiByte(CP_UTF8, 0, label_w, -1, m->label, (int)sizeof(m->label), NULL, NULL);
    (void)WideCharToMultiByte(CP_UTF8, 0, fs_w, -1, m->file_system,
                              (int)sizeof(m->file_system), NULL, NULL);
    /* Sliver's client maps the numeric GetDriveType value (0..6) to a label;
     * the literal "fixed" was rendered as "Unknown" for every volume. */
    (void)snprintf(m->volume_type, sizeof(m->volume_type), "%u",
                   (unsigned)GetDriveTypeA(root));
    count++;
  }
  return count;
}





/* --- P2: chown ----------------------------------------------------------- */
/* Windows has no uid/gid: the request carries account names ("Administrators",
 * "Users", "DOMAIN\user"). They are resolved to SIDs and applied with
 * SetNamedSecurityInfo, which needs SeRestorePrivilege to take ownership of a
 * file owned by somebody else - a non-elevated implant gets a clear error. */
static PSID resolve_account_sid(const char *name, char *domain, size_t domain_cap,
                                unsigned char *sid_buf, size_t sid_cap) {
  SID_NAME_USE use;
  DWORD sid_size = (DWORD)sid_cap;
  DWORD dom_size = (DWORD)domain_cap;
  if (!LookupAccountNameA(NULL, name, (PSID)sid_buf, &sid_size, domain, &dom_size, &use)) {
    return NULL;
  }
  return (PSID)sid_buf;
}

unsigned long sliver_chown_last_error = 0;
int sliver_chown(const char *path, const char *uid, const char *gid) {
  unsigned char sid_buf[256];
  char domain[256];
  PSID owner = NULL;
  PSID group = NULL;
  SECURITY_INFORMATION info = 0;
  DWORD rc;

  if (path == NULL || path[0] == '\0') {
    return -1;
  }
  if (uid != NULL && uid[0] != '\0') {
    owner = resolve_account_sid(uid, domain, sizeof(domain), sid_buf, sizeof(sid_buf));
    if (owner == NULL) {
      sliver_chown_last_error = GetLastError(); /* 1332 = no mapping between names and SIDs */
      LOG_WARN("chown: cannot resolve account %s (%lu)", uid, sliver_chown_last_error);
      return -1;
    }
    info |= OWNER_SECURITY_INFORMATION;
  }
  if (gid != NULL && gid[0] != '\0') {
    /* A second SID buffer: owner may already point into sid_buf. Local, not static:
     * two concurrent chowns used to overwrite each other's SID and set the wrong group. */
    unsigned char group_sid[256];
    group = resolve_account_sid(gid, domain, sizeof(domain), group_sid, sizeof(group_sid));
    if (group == NULL) {
      sliver_chown_last_error = GetLastError();
      LOG_WARN("chown: cannot resolve group %s (%lu)", gid, sliver_chown_last_error);
      return -1;
    }
    info |= GROUP_SECURITY_INFORMATION;
  }
  if (info == 0) {
    return -1;
  }
  rc = SetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT, info, owner, group, NULL, NULL);
  if (rc != ERROR_SUCCESS) {
    LOG_WARN("chown: SetNamedSecurityInfo(%s) failed (%lu)", path, (unsigned long)rc);
    /* Surface the Win32 code: 5 = access denied (needs SeRestorePrivilege to take
     * ownership), 87 = bad parameter, 2 = path not found. */
    sliver_chown_last_error = rc;
    return -1;
  }
  sliver_chown_last_error = 0;
  return 0;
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
