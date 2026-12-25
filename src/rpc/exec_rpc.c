/* src/rpc/exec_rpc.c - process execution, chown, memfiles stub and kill-session
 * (v0.28 W1 migration step 3).
 *
 * These handlers used to sit inside a 321-line `#if defined(_WIN32)` block although everything they
 * touch - sliver_proc_exec, sliver_chown, sliver_thread_*, sliver_process_exit - exists on both
 * platforms (platform.h). The conditional only ever meant "the POSIX build never routed these
 * messages"; now it does, and the platform layer decides what actually happens.
 */
#include "handlers/handlers.h"

#include "sliver/fs.h"
#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/proc.h"
#include "sliver/memfiles.h"
#include "sliver/proto.h"
#include "sliver/channel.h"
#include "sliver/runtime.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The execute-windows worker hands this to its thread. */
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
                         0, 0) != 0) {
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
  if (out.len != 0) {
    int src = sliver_rpc_send_async(job->envelope_id, SLIVER_MSG_EXECUTE_WINDOWS, out.data,
                                    out.len);
    (void)src; /* only the debug log uses it, and that may compile out */
    LOG_DEBUG("execute-windows: response -> %d (%u bytes)", src, (unsigned)out.len);
  }
  sliver_buf_free(&out);
  sliver_buf_free(&so);
  sliver_buf_free(&se);
  free(job->data);
  free(job);
}

int handle_execute_windows_async_entry(const sliver_envelope_t *req,
                                                sliver_buf_t *out) {
  execw_job_t *job;
  sliver_thread_t *thread;

  (void)out; /* the reply travels on the async path, not through this buffer */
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

/* chown --recursive: apply the same owner/group to every entry below `root`. */
typedef struct {
  const char *root;
  const char *uid;
  const char *gid;
  int failed;
} chown_ctx_t;

static int chown_walk_entry(const sliver_dir_entry_t *entry, void *ctxp) {
  chown_ctx_t *ctx = (chown_ctx_t *)ctxp;
  char child[1400];
  (void)snprintf(child, sizeof(child), "%.1023s/%.255s", ctx->root, entry->name);
  if (sliver_chown(child, ctx->uid, ctx->gid) != 0) {
    ctx->failed++;
  }
  return 0;
}

static int chown_recursive(const char *root, const char *uid, const char *gid) {
  chown_ctx_t ctx;
  int failed = 0;
  ctx.root = root;
  ctx.uid = uid;
  ctx.gid = gid;
  ctx.failed = 0;
  if (sliver_chown(root, uid, gid) != 0) {
    failed++;
  }
  (void)sliver_fs_list(root, chown_walk_entry, &ctx);
  return failed + ctx.failed;
}

int handle_chown(const sliver_envelope_t *req, sliver_buf_t *out) {
  char path[1024];
  char uid[256];
  char gid[256];
  int recursive = 0;
  if (sliver_chown_req_decode(req->data, req->data_len, path, sizeof(path), uid, sizeof(uid), gid,
                              sizeof(gid), &recursive) != 0) {
    return sliver_chown_encode(out, NULL, "chown: missing path");
  }
  if (recursive) {
    int failed = chown_recursive(path, uid, gid);
    if (failed != 0) {
      char msg[700];
      (void)snprintf(msg, sizeof(msg), "chown %.400s %s: %d item(s) could not be changed (%s %lu)", path,
                     uid, failed, sliver_fs_error_tag(), sliver_chown_last_error);
      return sliver_chown_encode(out, path, msg);
    }
    return sliver_chown_encode(out, path, NULL);
  }
  if (sliver_chown(path, uid, gid) != 0) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg), "chown: cannot change the owner/group (%s %lu)",
                   sliver_fs_error_tag(), sliver_chown_last_error);
    return sliver_chown_encode(out, path, msg);
  }
  return sliver_chown_encode(out, path, NULL);
}

int handle_memfiles_unsupported(const sliver_envelope_t *req, sliver_buf_t *out) {
  (void)req;
  return sliver_empty_response_encode(out,
                                      "memfiles are not supported on this build "
                                      "(the reference implements them with memfd on Linux)");
}

int handle_memfiles_list(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_memfile_t entries[64];
  sliver_file_info_t files[64];
  int n;
  int i;

  (void)req;
  n = sliver_memfiles_list(entries, (int)(sizeof(entries) / sizeof(entries[0])));
  if (n == SLIVER_MEMFILES_UNSUPPORTED) {
    return handle_memfiles_unsupported(req, out);
  }
  if (n < 0) {
    return sliver_ls_encode(out, "/proc/self/fd/", 0, "", 0, NULL, 0,
                            "memfiles: cannot enumerate /proc/self/fd");
  }
  memset(files, 0, sizeof(files));
  for (i = 0; i < n && i < (int)(sizeof(files) / sizeof(files[0])); ++i) {
    (void)snprintf(files[i].name, sizeof(files[i].name), "%d", entries[i].fd);
    (void)snprintf(files[i].link, sizeof(files[i].link), "%s", entries[i].link);
    (void)snprintf(files[i].mode, sizeof(files[i].mode), "%s", entries[i].mode);
    files[i].size = entries[i].size;
    files[i].mtime = entries[i].mtime;
    files[i].is_dir = 0;
  }
  return sliver_ls_encode(out, "/proc/self/fd/", 1, "", 0, files, (size_t)n, NULL);
}

int handle_memfiles_add(const sliver_envelope_t *req, sliver_buf_t *out) {
  int64_t fd = -1;
  char err[256];
  int rc;

  (void)req;
  err[0] = '\0';
  rc = sliver_memfiles_add(&fd, err, sizeof(err));
  if (rc == SLIVER_MEMFILES_UNSUPPORTED) {
    return handle_memfiles_unsupported(req, out);
  }
  if (rc != 0) {
    return sliver_empty_response_encode(out, err[0] != '\0' ? err : "memfiles: add failed");
  }
  if (sliver_buf_put_int64(out, 1, fd) != 0) {
    return -1;
  }
  return sliver_empty_response_encode(out, NULL);
}

int handle_memfiles_rm(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field = 0;
  uint32_t wire = 0;
  int64_t fd = -1;
  char err[256];
  int rc;

  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) == 0) {
        fd = (int64_t)v;
      }
    } else if (sliver_reader_skip(&r, wire) != 0) {
      break;
    }
  }
  err[0] = '\0';
  rc = sliver_memfiles_rm(fd, err, sizeof(err));
  if (rc == SLIVER_MEMFILES_UNSUPPORTED) {
    return handle_memfiles_unsupported(req, out);
  }
  if (rc != 0) {
    return sliver_empty_response_encode(out, err[0] != '\0' ? err : "memfiles: rm failed");
  }
  if (sliver_buf_put_int64(out, 1, fd) != 0) {
    return -1;
  }
  return sliver_empty_response_encode(out, NULL);
}

static void kill_exit_thread(void *arg) {
  (void)arg;
  sliver_sleep_ms(1000);
  LOG_INFO("kill-session: exiting");
  /* wg: FIN on the tunnel TCP so the server's yamux sees an orderly close (otherwise it only
   * notices the vacuum when its keepalive ping times out, printing a yamux keepalive error). */
  sliver_channel_shutdown_transport();
  sliver_sleep_ms(100);
  sliver_process_exit(0);
}

int handle_kill_session(const sliver_envelope_t *req, sliver_buf_t *out) {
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
