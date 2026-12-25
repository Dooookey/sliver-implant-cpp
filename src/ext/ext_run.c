/* src/ext/ext_run.c - wasm3 host for Sliver extensions (WASI subset).
 *
 * The shim lives here rather than in third_party/wasm3 because Sliver extensions only need a
 * small slice of WASI - and because upstream's bindings write to real file descriptors and
 * need POSIX headers:
 *
 *     args_sizes_get / args_get        -> argv from CallExtensionReq.Args
 *     environ_sizes_get / environ_get  -> empty environment
 *     fd_write                         -> captured into the reply buffer (fd 1 and 2 merged)
 *     proc_exit                        -> records the exit code and unwinds
 *     fd_prestat_get / _dir_name       -> the preopened "." directory (v0.24 W1)
 *     fd_fdstat_get                    -> enough for the usual stat probes
 *     path_open / fd_read / fd_seek / fd_close -> read-only memory filesystem
 *
 * Anything else is left unlinked, so a module that needs it fails with wasm3's "function
 * signature missing" instead of silently misbehaving. See docs/refactor/51-wasm-abi.md and
 * 54-plan-v0.24.md.
 */
#if !defined(SLIVER_ENABLE_WASM_EXT) || !(SLIVER_ENABLE_WASM_EXT)
#error "src/ext/ext_run.c must only be compiled with SLIVER_ENABLE_WASM_EXT=ON"
#endif

#include "sliver/ext.h"
#include "sliver/extwatch.h"

#include "sliver/log.h"

#include "m3_env.h"
#include "m3_exception.h"
#include "wasm3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXT_OUT_MAX (256u * 1024u)
#define EXT_ARG_MAX 16
#define EXT_FD_MAX 16
#define EXT_FILE_MAX 16
/* Default wall-clock budget for one extension call. The instruction budget bounds *work*, this
 * one bounds *time*: a module that makes few but slow host calls would otherwise run long. 0 in
 * SLIVER_EXT_TIME_BUDGET_MS disables it. */
#define EXT_TIME_BUDGET_MS 5000u

/* Default instruction budget for one extension call. Generous enough for real tooling (the
 * fixtures use a few dozen ops) and small enough that a runaway module returns quickly. */
#define EXT_OP_BUDGET 40000000ull

/* Host-side limits. The op budget stops an endless loop, but it does not measure the work done
 * inside a host function: one fd_read with a huge iovec would copy as much as the module asks for.
 * These caps bound that work directly (the module sees a partial read or ENOSPC, which is normal
 * WASI behaviour). */
#define EXT_READ_MAX_PER_CALL (1024u * 1024u) /* bytes copied by a single fd_read */
#define EXT_FILE_MAX_BYTES (4u * 1024u * 1024u) /* largest single memfs entry the module can grow */

/* WASI errno values we actually return. */
#define WASI_ESUCCESS 0
#define WASI_EBADF 8
#define WASI_ENOENT 44
#define WASI_ENOSPC 51
#define WASI_ENOSYS 52
#define WASI_ESPIPE 70
#define WASI_EEXIST 20
#define WASI_EISDIR 31
#define WASI_ENOTDIR 54
#define WASI_ENOTCAPABLE 76

/* Kind values must keep 0 free: ext_fd() treats kind 0 as "slot unused". */
#define EXT_FD_NONE 0
#define EXT_FD_STDIO 1
#define EXT_FD_PREOPEN 2
#define EXT_FD_FILE 3
#define EXT_FD_DIR 4 /* opened directory (P-D1) */

typedef struct {
  int kind;
  int file_index;
  uint32_t offset;
} ext_fd_t;

typedef struct {
  const char *const *argv;
  uint32_t argc;
  sliver_ext_file_t *files;
  uint32_t file_count;
  unsigned char *out;
  size_t out_len;
  size_t out_cap;
  /* Separate stderr capture (fd 2) for the `wasm` RPC family. When split_err is 0 the legacy
   * merged stdout+stderr stream is kept (CallExtension / test_ext). */
  unsigned char *err_out;
  size_t err_len;
  size_t err_cap;
  int split_err;
  int exit_code;
  unsigned long long budget;       /* ops left; see sliver_ext_budget_tick */
  unsigned long long budget_start; /* for the error message */
  volatile int time_exceeded;      /* set by the watchdog thread */
  int time_hit;                    /* latched when the tick observes time_exceeded */
  unsigned time_budget_ms;         /* for the error message */
  int exhausted;
  ext_fd_t fds[EXT_FD_MAX];
  /* Directories the module created. The memory filesystem is a flat name -> bytes map, so a
   * directory is just a name we remember in order to list it back. */
  char *dirs[EXT_FILE_MAX];
  uint32_t dir_count;
} ext_ctx_t;

/* WASI filetype values. */
#define WASI_FILETYPE_DIRECTORY 3
#define WASI_FILETYPE_REGULAR 4

static ext_fd_t *ext_fd(ext_ctx_t *ctx, uint32_t fd) {
  if (ctx == NULL || fd >= EXT_FD_MAX) {
    return NULL;
  }
  if (ctx->fds[fd].kind == EXT_FD_NONE) {
    return NULL; /* unused slot */
  }
  return &ctx->fds[fd];
}

static int ext_find_file(ext_ctx_t *ctx, const char *name, uint32_t name_len) {
  uint32_t i;
  for (i = 0; i < ctx->file_count; ++i) {
    size_t n = strlen(ctx->files[i].name);
    if (n == name_len && memcmp(ctx->files[i].name, name, n) == 0) {
      return (int)i;
    }
  }
  return -1;
}

/* --- memfs path model (P-D1) --------------------------------------------- */
/* Paths are kept relative to the preopen "." without a leading slash. "//" and "." components
 * are collapsed; ".." is refused with ENOTCAPABLE (WASI capability model). Returns 0, -1 when
 * the path does not fit, -2 for "..". */
static int ext_path_normalize(const char *path, uint32_t path_len, char *out, size_t cap) {
  size_t o = 0;
  uint32_t i = 0;
  if (out == NULL || cap == 0 || (path == NULL && path_len != 0)) {
    return -1;
  }
  while (i < path_len && path[i] == '/') {
    i++;
  }
  while (i < path_len) {
    uint32_t start = i;
    uint32_t len;
    while (i < path_len && path[i] != '/') {
      i++;
    }
    len = i - start;
    if (len == 1 && path[start] == '.') {
      /* "." component: skip */
    } else if (len == 2 && path[start] == '.' && path[start + 1] == '.') {
      return -2;
    } else {
      if (o != 0) {
        if (o + 1 >= cap) {
          return -1;
        }
        out[o++] = '/';
      }
      if (o + len >= cap) {
        return -1;
      }
      memcpy(out + o, path + start, len);
      o += len;
    }
    while (i < path_len && path[i] == '/') {
      i++;
    }
  }
  out[o] = '\0';
  return 0;
}

static int ext_is_dir(ext_ctx_t *ctx, const char *path) {
  uint32_t i;
  for (i = 0; i < ctx->dir_count; ++i) {
    if (strcmp(ctx->dirs[i], path) == 0) {
      return 1;
    }
  }
  return 0;
}

static void ext_parent_of(const char *path, char *out, size_t cap) {
  const char *slash = strrchr(path, '/');
  size_t n;
  if (slash == NULL) {
    out[0] = '\0';
    return;
  }
  n = (size_t)(slash - path);
  if (n >= cap) {
    n = cap - 1;
  }
  memcpy(out, path, n);
  out[n] = '\0';
}

/* Parent exists: "" (root) or a directory. This is what makes the tree a real hierarchy. */
static int ext_parent_exists(ext_ctx_t *ctx, const char *path) {
  char parent[260];
  ext_parent_of(path, parent, sizeof(parent));
  return parent[0] == '\0' || ext_is_dir(ctx, parent);
}

/* True when `parent` ("": root) is the direct parent of `path`; returns the base name. */
static int ext_child_of(const char *parent, const char *path, const char **base, size_t *base_len) {
  size_t plen = strlen(parent);
  const char *rest;
  if (plen == 0) {
    if (strchr(path, '/') != NULL) {
      return 0;
    }
    *base = path;
    *base_len = strlen(path);
    return 1;
  }
  if (strncmp(path, parent, plen) != 0 || path[plen] != '/') {
    return 0;
  }
  rest = path + plen + 1;
  if (rest[0] == '\0' || strchr(rest, '/') != NULL) {
    return 0;
  }
  *base = rest;
  *base_len = strlen(rest);
  return 1;
}

/* Directory fd path: "" for root (preopen fd 3 or an fd opened on the root). */
static const char *ext_fd_dir_path(ext_ctx_t *ctx, ext_fd_t *entry) {
  if (entry->kind == EXT_FD_PREOPEN || entry->file_index == 0) {
    return "";
  }
  if (entry->file_index > ctx->dir_count) {
    return "";
  }
  return ctx->dirs[entry->file_index - 1];
}

/* Resolves `path` relative to `dirfd` into a normalised memfs path. Returns 0 or a WASI errno. */
static uint32_t ext_resolve(ext_ctx_t *ctx, uint32_t dirfd, const char *path, uint32_t path_len,
                            char *full, size_t cap) {
  ext_fd_t *dir = ext_fd(ctx, dirfd);
  char norm[260];
  const char *base;
  int nrc;
  if (ctx == NULL || dir == NULL ||
      (dir->kind != EXT_FD_PREOPEN && dir->kind != EXT_FD_DIR)) {
    return WASI_EBADF;
  }
  nrc = ext_path_normalize(path, path_len, norm, sizeof(norm));
  if (nrc == -2) {
    return WASI_ENOTCAPABLE;
  }
  if (nrc != 0) {
    return WASI_ENOENT;
  }
  base = ext_fd_dir_path(ctx, dir);
  if (base[0] == '\0') {
    if (strlen(norm) >= cap) {
      return WASI_ENOSPC;
    }
    strcpy(full, norm);
  } else if (norm[0] == '\0') {
    if (strlen(base) >= cap) {
      return WASI_ENOSPC;
    }
    strcpy(full, base);
  } else {
    if (strlen(base) + 1 + strlen(norm) >= cap) {
      return WASI_ENOSPC;
    }
    strcpy(full, base);
    strcat(full, "/");
    strcat(full, norm);
  }
  return WASI_ESUCCESS;
}

/* --- WASI imports: arguments and environment ---------------------------- */

m3ApiRawFunction(ext_args_sizes_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, argc_out)
  m3ApiGetArgMem(uint32_t *, size_out)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t total = 0;
  uint32_t i;

  if (ctx == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(argc_out, sizeof(uint32_t))
  m3ApiCheckMem(size_out, sizeof(uint32_t))
  for (i = 0; i < ctx->argc; ++i) {
    total += (uint32_t)strlen(ctx->argv[i]) + 1;
  }
  m3ApiWriteMem32(argc_out, ctx->argc)
  m3ApiWriteMem32(size_out, total)
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_args_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, argv_out)
  m3ApiGetArgMem(char *, argv_buf)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t i;

  if (ctx == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(argv_out, ctx->argc * sizeof(uint32_t))
  for (i = 0; i < ctx->argc; ++i) {
    size_t len = strlen(ctx->argv[i]);
    m3ApiWriteMem32(&argv_out[i], m3ApiPtrToOffset(argv_buf))
    m3ApiCheckMem(argv_buf, len + 1)
    memcpy(argv_buf, ctx->argv[i], len);
    argv_buf += len;
    *argv_buf++ = 0;
  }
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_environ_sizes_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, count_out)
  m3ApiGetArgMem(uint32_t *, size_out)

  m3ApiCheckMem(count_out, sizeof(uint32_t))
  m3ApiCheckMem(size_out, sizeof(uint32_t))
  m3ApiWriteMem32(count_out, 0)
  m3ApiWriteMem32(size_out, 0)
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_environ_get) {
  m3ApiReturnType(uint32_t)
  (void)_ctx;
  m3ApiReturn(WASI_ESUCCESS)
}

/* --- WASI imports: output ----------------------------------------------- */

m3ApiRawFunction(ext_fd_write) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(const uint32_t *, iovs)
  m3ApiGetArg(uint32_t, iovs_len)
  m3ApiGetArgMem(uint32_t *, nwritten)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t total = 0;
  uint32_t i;

  if (ctx == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  if (fd >= 4) {
    /* fd >= 4 is a file opened through path_open: append at its offset instead of capturing. */
    ext_fd_t *entry = ext_fd(ctx, fd);
    if (entry == NULL || entry->kind != EXT_FD_FILE) {
      m3ApiReturn(WASI_EBADF);
    }
    {
      sliver_ext_file_t *file = &ctx->files[entry->file_index];
      for (i = 0; i < iovs_len; ++i) {
        uint32_t base = iovs[i * 2];
        uint32_t len = iovs[i * 2 + 1];
        uint8_t *mem = (uint8_t *)_mem;
        size_t need = (size_t)entry->offset + len;
        if (mem == NULL) {
          break;
        }
        if (need > EXT_FILE_MAX_BYTES) {
          m3ApiReturn(WASI_ENOSPC);
        }
        if (need > file->cap) {
          size_t want = (file->cap == 0) ? 256 : file->cap;
          uint8_t *grown;
          while (want < need) {
            want *= 2;
          }
          grown = (uint8_t *)realloc(file->data, want);
          if (grown == NULL) {
            m3ApiReturn(WASI_ENOSPC);
          }
          file->data = grown;
          file->cap = want;
        }
        m3ApiCheckMem(mem + base, len)
        memcpy(file->data + entry->offset, mem + base, len);
        entry->offset += len;
        if ((size_t)entry->offset > file->len) {
          file->len = (size_t)entry->offset;
        }
        file->dirty = 1;
        total += len;
      }
    }
    m3ApiWriteMem32(nwritten, total)
    m3ApiReturn(WASI_ESUCCESS)
  }
  m3ApiCheckMem(nwritten, sizeof(uint32_t))
  for (i = 0; i < iovs_len; ++i) {
    uint32_t base = iovs[i * 2];
    uint32_t len = iovs[i * 2 + 1];
    uint8_t *mem = (uint8_t *)_mem;
    if (mem == NULL) {
      break;
    }
    {
      unsigned char **dst = &ctx->out;
      size_t *dst_len = &ctx->out_len;
      size_t cap = ctx->out_cap;
      if (ctx->split_err && fd == 2) {
        dst = &ctx->err_out;
        dst_len = &ctx->err_len;
        cap = ctx->err_cap;
      }
      if (cap <= *dst_len) {
        len = 0;
      } else if (*dst_len + len > cap) {
        len = (uint32_t)(cap - *dst_len);
      }
      if (len == 0 || *dst == NULL) {
        break;
      }
      m3ApiCheckMem(mem + base, len)
      memcpy(*dst + *dst_len, mem + base, len);
      *dst_len += len;
      total += len;
    }
  }
  m3ApiWriteMem32(nwritten, total)
  m3ApiReturn(WASI_ESUCCESS)
}

/* --- WASI imports: the preopened "." directory -------------------------- */

m3ApiRawFunction(ext_fd_prestat_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(uint32_t *, prestat)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);

  m3ApiCheckMem(prestat, 8)
  if (entry == NULL || entry->kind != EXT_FD_PREOPEN) {
    m3ApiReturn(WASI_EBADF);
  }
  /* { tag: u8 (0 = dir), name_len: u32 } laid out as two u32 for simplicity */
  m3ApiWriteMem32(&prestat[0], 0)
  m3ApiWriteMem32(&prestat[1], 1) /* "." */
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_fd_prestat_dir_name) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(char *, path)
  m3ApiGetArg(uint32_t, path_len)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);

  if (entry == NULL || entry->kind != EXT_FD_PREOPEN) {
    m3ApiReturn(WASI_EBADF);
  }
  if (path_len < 1) {
    m3ApiReturn(WASI_ESUCCESS);
  }
  m3ApiCheckMem(path, 1)
  path[0] = '.';
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_fd_fdstat_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(uint8_t *, stat)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);
  uint8_t filetype;

  if (entry == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  filetype = (entry->kind == EXT_FD_PREOPEN || entry->kind == EXT_FD_DIR)
                 ? WASI_FILETYPE_DIRECTORY
                 : WASI_FILETYPE_REGULAR;
  /* struct fdstat { u8 filetype; u8 flags; u16 pad; u64 rights_base; u64 rights_inheriting } */
  m3ApiCheckMem(stat, 24)
  memset(stat, 0, 24);
  stat[0] = filetype;
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_path_open) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, dirfd)
  m3ApiGetArg(uint32_t, dirflags)
  m3ApiGetArgMem(const char *, path)
  m3ApiGetArg(uint32_t, path_len)
  m3ApiGetArg(uint32_t, oflags)
  m3ApiGetArg(uint64_t, rights_base)
  m3ApiGetArg(uint64_t, rights_inheriting)
  m3ApiGetArg(uint32_t, fdflags)
  m3ApiGetArgMem(uint32_t *, fd_out)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  char full[520];
  uint32_t rerr;
  uint32_t slot;
  uint32_t i;
  int file_index;
  int dir_index = -1;

  (void)dirflags;
  (void)rights_base;
  (void)rights_inheriting;
  (void)fdflags;
  if (ctx == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(path, path_len)
  m3ApiCheckMem(fd_out, sizeof(uint32_t))
  rerr = ext_resolve(ctx, dirfd, path, path_len, full, sizeof(full));
  if (rerr != WASI_ESUCCESS) {
    m3ApiReturn(rerr);
  }
  /* Directory (root or one created/opened): open as a directory fd for fd_readdir. */
  if (full[0] != '\0') {
    for (i = 0; i < ctx->dir_count; ++i) {
      if (strcmp(ctx->dirs[i], full) == 0) {
        dir_index = (int)i;
        break;
      }
    }
  }
  if (full[0] == '\0' || dir_index >= 0) {
    for (slot = 4; slot < EXT_FD_MAX; ++slot) {
      if (ctx->fds[slot].kind == 0) {
        ctx->fds[slot].kind = EXT_FD_DIR;
        ctx->fds[slot].file_index = (dir_index < 0) ? 0 : (dir_index + 1);
        ctx->fds[slot].offset = 0;
        m3ApiWriteMem32(fd_out, slot)
        m3ApiReturn(WASI_ESUCCESS)
      }
    }
    m3ApiReturn(WASI_EBADF) /* fd table exhausted */
  }
  file_index = ext_find_file(ctx, full, (uint32_t)strlen(full));
  if (file_index >= 0) {
    if ((oflags & 2u) != 0) {
      m3ApiReturn(WASI_ENOTDIR)
    }
  } else {
    char *copy;
    if ((oflags & 2u) != 0) {
      m3ApiReturn(WASI_ENOENT) /* O_DIRECTORY on a path that is not a directory */
    }
    if ((oflags & 1u) == 0) {
      m3ApiReturn(WASI_ENOENT)
    }
    if (!ext_parent_exists(ctx, full)) {
      m3ApiReturn(WASI_ENOENT) /* parent directory does not exist */
    }
    if (ctx->file_count >= EXT_FILE_MAX) {
      m3ApiReturn(WASI_ENOSPC)
    }
    copy = (char *)malloc(strlen(full) + 1);
    if (copy == NULL) {
      m3ApiReturn(WASI_ENOSPC)
    }
    strcpy(copy, full);
    ctx->files[ctx->file_count].name = copy;
    ctx->files[ctx->file_count].data = NULL;
    ctx->files[ctx->file_count].len = 0;
    ctx->files[ctx->file_count].cap = 0;
    ctx->files[ctx->file_count].dirty = 1;
    file_index = (int)ctx->file_count;
    ctx->file_count++;
  }
  for (slot = 4; slot < EXT_FD_MAX; ++slot) {
    if (ctx->fds[slot].kind == 0) {
      ctx->fds[slot].kind = EXT_FD_FILE;
      ctx->fds[slot].file_index = file_index;
      ctx->fds[slot].offset = 0;
      m3ApiWriteMem32(fd_out, slot)
      m3ApiReturn(WASI_ESUCCESS)
    }
  }
  m3ApiReturn(WASI_EBADF) /* fd table exhausted */
}

m3ApiRawFunction(ext_fd_read) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(const uint32_t *, iovs)
  m3ApiGetArg(uint32_t, iovs_len)
  m3ApiGetArgMem(uint32_t *, nread)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);
  sliver_ext_file_t *file;
  uint32_t total = 0;
  uint32_t i;

  if (ctx == NULL || entry == NULL || entry->kind != EXT_FD_FILE) {
    m3ApiReturn(WASI_EBADF);
  }
  file = &ctx->files[entry->file_index];
  m3ApiCheckMem(nread, sizeof(uint32_t))
  for (i = 0; i < iovs_len; ++i) {
    uint32_t base = iovs[i * 2];
    uint32_t len = iovs[i * 2 + 1];
    uint8_t *mem = (uint8_t *)_mem;
    uint32_t remaining = (entry->offset < file->len) ? (uint32_t)(file->len - entry->offset) : 0;
    uint32_t room = (total < EXT_READ_MAX_PER_CALL) ? (EXT_READ_MAX_PER_CALL - total) : 0;
    if (len > remaining) {
      len = remaining;
    }
    if (len > room) {
      len = room; /* partial read: the module asks again if it wants more */
    }
    if (len == 0) {
      break;
    }
    m3ApiCheckMem(mem + base, len)
    memcpy(mem + base, file->data + entry->offset, len);
    entry->offset += len;
    total += len;
  }
  m3ApiWriteMem32(nread, total)
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_fd_seek) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArg(int64_t, offset)
  m3ApiGetArg(uint32_t, whence)
  m3ApiGetArgMem(uint64_t *, newoffset)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);
  int64_t base = 0;
  int64_t target;

  if (ctx == NULL || entry == NULL ||
      (entry->kind != EXT_FD_FILE && entry->kind != EXT_FD_DIR)) {
    m3ApiReturn(WASI_EBADF);
  }
  if (entry->kind == EXT_FD_DIR) {
    /* Directory fds have no byte offsets; seeking to 0 is allowed (WASI uses cookies for
     * fd_readdir, not the file offset). */
    if (whence == 0 && offset == 0) {
      entry->offset = 0;
      m3ApiCheckMem(newoffset, sizeof(uint64_t))
      *newoffset = 0;
      m3ApiReturn(WASI_ESUCCESS)
    }
    m3ApiReturn(WASI_ESPIPE);
  }
  if (whence == 0) {
    base = 0;
  } else if (whence == 1) {
    base = (int64_t)entry->offset;
  } else if (whence == 2) {
    base = (int64_t)ctx->files[entry->file_index].len;
  } else {
    m3ApiReturn(WASI_ESPIPE);
  }
  target = base + offset;
  if (target < 0 || (uint64_t)target > ctx->files[entry->file_index].len) {
    m3ApiReturn(WASI_ESPIPE);
  }
  entry->offset = (uint32_t)target;
  m3ApiCheckMem(newoffset, sizeof(uint64_t))
  *newoffset = (uint64_t)entry->offset;
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_path_create_directory) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, dirfd)
  m3ApiGetArgMem(const char *, path)
  m3ApiGetArg(uint32_t, path_len)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  char full[520];
  uint32_t rerr;
  char *copy;

  if (ctx == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(path, path_len)
  rerr = ext_resolve(ctx, dirfd, path, path_len, full, sizeof(full));
  if (rerr != WASI_ESUCCESS) {
    m3ApiReturn(rerr);
  }
  if (full[0] == '\0' || ext_is_dir(ctx, full) ||
      ext_find_file(ctx, full, (uint32_t)strlen(full)) >= 0) {
    m3ApiReturn(WASI_EEXIST)
  }
  if (!ext_parent_exists(ctx, full)) {
    m3ApiReturn(WASI_ENOENT) /* parent directory missing: the tree is enforced */
  }
  if (ctx->dir_count >= EXT_FILE_MAX) {
    m3ApiReturn(WASI_ENOSPC)
  }
  copy = (char *)malloc(strlen(full) + 1);
  if (copy == NULL) {
    m3ApiReturn(WASI_ENOSPC)
  }
  strcpy(copy, full);
  ctx->dirs[ctx->dir_count++] = copy;
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_path_unlink_file) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, dirfd)
  m3ApiGetArgMem(const char *, path)
  m3ApiGetArg(uint32_t, path_len)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *dir = ext_fd(ctx, dirfd);
  int file_index;

  if (ctx == NULL || dir == NULL ||
      (dir->kind != EXT_FD_PREOPEN && dir->kind != EXT_FD_DIR)) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(path, path_len)
  {
    char full[520];
    uint32_t rerr = ext_resolve(ctx, dirfd, path, path_len, full, sizeof(full));
    if (rerr != WASI_ESUCCESS) {
      m3ApiReturn(rerr);
    }
    file_index = ext_find_file(ctx, full, (uint32_t)strlen(full));
  }
  if (file_index < 0) {
    m3ApiReturn(WASI_ENOENT);
  }
  /* Truncate rather than remove: the slot belongs to the caller's array. A truncated file that
   * was created by the module simply persists as an empty file. */
  ctx->files[file_index].len = 0;
  ctx->files[file_index].dirty = 1;
  m3ApiReturn(WASI_ESUCCESS)
}

/* WASI dirent layout (wasi-libc __wasi_dirent_t): u64 d_next, u64 d_ino, u32 d_namlen,
 * u8 d_type, then 5 bytes of padding to reach the 8-byte alignment - 24 bytes per record, with
 * the name bytes written immediately after the record and no terminator. */
#define EXT_DIRENT_SIZE 24u

static uint32_t ext_dir_type_of(uint8_t wasi_type) {
  (void)wasi_type;
  return 0;
}

m3ApiRawFunction(ext_fd_readdir) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(uint8_t *, buf)
  m3ApiGetArg(uint32_t, buf_len)
  m3ApiGetArg(uint64_t, cookie)
  m3ApiGetArgMem(uint32_t *, bufused)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);
  const char *dpath;
  uint32_t used = 0;
  uint64_t pos = 0; /* index of the next candidate record in the cookie space */
  int no_room = 0;
  uint32_t i;

  if (ctx == NULL || entry == NULL ||
      (entry->kind != EXT_FD_PREOPEN && entry->kind != EXT_FD_DIR)) {
    m3ApiReturn(WASI_EBADF);
  }
  m3ApiCheckMem(bufused, sizeof(uint32_t))
  dpath = ext_fd_dir_path(ctx, entry);
  /* Only direct children of dpath are listed: directories first, then files. */
  for (i = 0; i < ctx->dir_count && !no_room; ++i) {
    const char *base = NULL;
    size_t blen = 0;
    if (!ext_child_of(dpath, ctx->dirs[i], &base, &blen)) {
      continue;
    }
    if (pos < cookie) {
      pos++;
      continue;
    }
    if (used + EXT_DIRENT_SIZE + blen > buf_len) {
      no_room = 1;
      break;
    }
    m3ApiCheckMem(buf + used, EXT_DIRENT_SIZE + blen)
    memset(buf + used, 0, EXT_DIRENT_SIZE);
    {
      uint64_t next = pos + 1;
      uint64_t ino = pos + 1;
      uint32_t namelen = (uint32_t)blen;
      memcpy(buf + used, &next, sizeof(uint64_t));
      memcpy(buf + used + 8, &ino, sizeof(uint64_t));
      memcpy(buf + used + 16, &namelen, sizeof(uint32_t));
      buf[used + 20] = WASI_FILETYPE_DIRECTORY;
    }
    memcpy(buf + used + EXT_DIRENT_SIZE, base, blen);
    used += EXT_DIRENT_SIZE + (uint32_t)blen;
    pos++;
  }
  for (i = 0; i < ctx->file_count && !no_room; ++i) {
    const char *base = NULL;
    size_t blen = 0;
    if (!ext_child_of(dpath, ctx->files[i].name, &base, &blen)) {
      continue;
    }
    if (pos < cookie) {
      pos++;
      continue;
    }
    if (used + EXT_DIRENT_SIZE + blen > buf_len) {
      no_room = 1;
      break;
    }
    m3ApiCheckMem(buf + used, EXT_DIRENT_SIZE + blen)
    memset(buf + used, 0, EXT_DIRENT_SIZE);
    {
      uint64_t next = pos + 1;
      uint64_t ino = pos + 1;
      uint32_t namelen = (uint32_t)blen;
      memcpy(buf + used, &next, sizeof(uint64_t));
      memcpy(buf + used + 8, &ino, sizeof(uint64_t));
      memcpy(buf + used + 16, &namelen, sizeof(uint32_t));
      buf[used + 20] = WASI_FILETYPE_REGULAR;
    }
    memcpy(buf + used + EXT_DIRENT_SIZE, base, blen);
    used += EXT_DIRENT_SIZE + (uint32_t)blen;
    pos++;
  }
  m3ApiWriteMem32(bufused, used)
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_fd_close) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  ext_fd_t *entry = ext_fd(ctx, fd);

  if (entry == NULL) {
    m3ApiReturn(WASI_EBADF);
  }
  if (entry->kind != EXT_FD_FILE && entry->kind != EXT_FD_DIR) {
    m3ApiReturn(WASI_ESUCCESS); /* closing stdio/preopen is a no-op */
  }
  memset(entry, 0, sizeof(*entry));
  m3ApiReturn(WASI_ESUCCESS)
}

m3ApiRawFunction(ext_proc_exit) {
  /* Linked as "v(i)": declaring a return type here makes wasm3 read the wrong stack slot. */
  m3ApiGetArg(uint32_t, code)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);

  if (ctx != NULL) {
    ctx->exit_code = (int)code;
  }
  m3ApiTrap(m3Err_trapExit);
}

/* --- runner ------------------------------------------------------------- */

static int read_file(const char *path, unsigned char **out, size_t *out_len) {
  FILE *f = fopen(path, "rb");
  long size;
  unsigned char *buf;

  if (f == NULL) {
    return -1;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    (void)fclose(f);
    return -1;
  }
  size = ftell(f);
  if (size <= 0 || fseek(f, 0, SEEK_SET) != 0) {
    (void)fclose(f);
    return -1;
  }
  buf = (unsigned char *)malloc((size_t)size);
  if (buf == NULL) {
    (void)fclose(f);
    return -1;
  }
  if (fread(buf, 1, (size_t)size, f) != (size_t)size) {
    free(buf);
    (void)fclose(f);
    return -1;
  }
  (void)fclose(f);
  *out = buf;
  *out_len = (size_t)size;
  return 0;
}

/* Called by wasm3's debugOp for every dispatched op (third_party/wasm3/VENDOR.md, local patch).
 * Returning 0 aborts the call with a trap, which is how a runaway module gets stopped. */
/* The budget is a compile-time default that an operator (or a harness) can raise or lower per
 * deployment: a heavy tooling extension may need more than 40M ops, and a hardened host may want
 * far fewer. 0 or an unparsable value keeps the default. */
static unsigned ext_time_budget_from_env(void) {
  const char *raw = getenv("SLIVER_EXT_TIME_BUDGET_MS");
  char *end = NULL;
  unsigned long value;

  if (raw == NULL || raw[0] == 0) {
    return EXT_TIME_BUDGET_MS;
  }
  value = strtoul(raw, &end, 10);
  if (end == raw) {
    return EXT_TIME_BUDGET_MS;
  }
  return (unsigned)value; /* 0 disables the time bound */
}

static unsigned long long ext_budget_from_env(void) {
  const char *raw = getenv("SLIVER_EXT_OP_BUDGET");
  char *end = NULL;
  unsigned long long value;

  if (raw == NULL || raw[0] == 0) {
    return EXT_OP_BUDGET;
  }
  value = strtoull(raw, &end, 10);
  if (end == raw || value == 0) {
    return EXT_OP_BUDGET;
  }
  return value;
}

int sliver_ext_budget_tick(void *i_runtime) {
  /* The hook is called from wasm3 with the *runtime*, not with its userdata: reaching the context
   * through runtime->userdata is what keeps the budget attached to the right call. Passing the
   * runtime straight into a ctx cast (the first version) yields a garbage context and the budget
   * never trips - which is exactly how the spin fixture hung the test. */
  IM3Runtime runtime = (IM3Runtime)i_runtime;
  ext_ctx_t *ctx = (runtime != NULL) ? (ext_ctx_t *)runtime->userdata : NULL;
  if (ctx == NULL) {
    return 1; /* no budget attached: never abort */
  }
  if (ctx->time_exceeded) {
    ctx->time_hit = 1;
    return 0;
  }
  if (ctx->budget == 0) {
    ctx->exhausted = 1;
    return 0;
  }
  ctx->budget--;
  return 1;
}

/* Runs a module already in memory. split_err=1 sends fd 2 to its own buffer (the `wasm` RPC
 * family: stdout and stderr are separate fields); split_err=0 keeps the legacy merged stream.
 * On success the output buffers are malloc'ed and owned by the caller. */
static int ext_run_blob(const unsigned char *blob, size_t blob_len, const char *const *argv,
                        size_t argc, sliver_ext_file_t *files, size_t *file_count,
                        int split_err, unsigned char **out, size_t *out_len,
                        unsigned char **err_out, size_t *err_out_len, int *exit_code,
                        char *err, size_t err_cap) {
  size_t wanted = (file_count != NULL) ? *file_count : 0;
  IM3Environment env = NULL;
  IM3Runtime runtime = NULL;
  IM3Module module = NULL;
  IM3Function start = NULL;
  ext_ctx_t ctx;
  M3Result result = m3Err_none;
  int rc = -1;

  if (out == NULL || out_len == NULL || exit_code == NULL || blob == NULL) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  if (err_out != NULL) {
    *err_out = NULL;
  }
  if (err_out_len != NULL) {
    *err_out_len = 0;
  }
  *exit_code = 0;
  if (err != NULL && err_cap > 0) {
    err[0] = 0;
  }
  if (argc > EXT_ARG_MAX) {
    argc = EXT_ARG_MAX;
  }
  if (wanted > EXT_FILE_MAX) {
    wanted = EXT_FILE_MAX;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.argv = argv;
  ctx.argc = (uint32_t)argc;
  ctx.files = files;
  ctx.file_count = (uint32_t)wanted;
  ctx.out_cap = EXT_OUT_MAX;
  ctx.split_err = split_err;
  ctx.budget = ext_budget_from_env();
  ctx.budget_start = ctx.budget;
  ctx.time_budget_ms = ext_time_budget_from_env();
  ctx.out = (unsigned char *)malloc(ctx.out_cap);
  if (ctx.out == NULL) {
    if (err != NULL) {
      (void)snprintf(err, err_cap, "out of memory");
    }
    return -1;
  }
  if (split_err) {
    ctx.err_cap = EXT_OUT_MAX;
    ctx.err_out = (unsigned char *)malloc(ctx.err_cap);
    if (ctx.err_out == NULL) {
      free(ctx.out);
      if (err != NULL) {
        (void)snprintf(err, err_cap, "out of memory");
      }
      return -1;
    }
  }
  ctx.fds[0].kind = EXT_FD_STDIO;
  ctx.fds[1].kind = EXT_FD_STDIO;
  ctx.fds[2].kind = EXT_FD_STDIO;
  ctx.fds[3].kind = EXT_FD_PREOPEN;

  env = m3_NewEnvironment();
  runtime = m3_NewRuntime(env, 64 * 1024, &ctx);
  if (env == NULL || runtime == NULL) {
    result = "cannot create the wasm runtime";
    goto cleanup;
  }
  result = m3_ParseModule(env, &module, blob, (uint32_t)blob_len);
  if (result != m3Err_none) {
    goto cleanup;
  }
  result = m3_LoadModule(runtime, module);
  if (result != m3Err_none) {
    goto cleanup;
  }
  /* Best-effort links: a module that does not import one of these simply ignores it. */
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "args_sizes_get", "i(**)", ext_args_sizes_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "args_get", "i(**)", ext_args_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "environ_sizes_get", "i(**)", ext_environ_sizes_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "environ_get", "i(**)", ext_environ_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_write", "i(****)", ext_fd_write, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_prestat_get", "i(*i)", ext_fd_prestat_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_prestat_dir_name", "i(*ii)", ext_fd_prestat_dir_name, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_fdstat_get", "i(i*)", ext_fd_fdstat_get, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "path_open", "i(ii*iiIIii)", ext_path_open, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "path_unlink_file", "i(i*i)", ext_path_unlink_file, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "path_create_directory", "i(i*i)", ext_path_create_directory, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_readdir", "i(iiiIi)", ext_fd_readdir, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_read", "i(i**i)", ext_fd_read, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_seek", "i(iIii)", ext_fd_seek, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "fd_close", "i(i)", ext_fd_close, &ctx);
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "proc_exit", "v(i)", ext_proc_exit, &ctx);

  result = m3_FindFunction(&start, runtime, "_start");
  if (result != m3Err_none) {
    goto cleanup;
  }
  {
    sliver_ext_watchdog_t *watchdog =
        sliver_ext_watchdog_start(&ctx.time_exceeded, ctx.time_budget_ms);
    result = m3_CallV(start);
    sliver_ext_watchdog_stop(watchdog);
  }
  if (result != m3Err_none && result != m3Err_trapExit) {
    goto cleanup;
  }
  if (file_count != NULL) {
    *file_count = (size_t)ctx.file_count;
  }
  *out = ctx.out;
  *out_len = ctx.out_len;
  ctx.out = NULL; /* ownership moves to the caller */
  if (split_err) {
    if (err_out != NULL) {
      *err_out = ctx.err_out;
      ctx.err_out = NULL;
    }
    if (err_out_len != NULL) {
      *err_out_len = ctx.err_len;
    }
  }
  *exit_code = ctx.exit_code;
  rc = 0;

cleanup:
  if (rc != 0) {
    if (err != NULL) {
      if (ctx.time_hit) {
        (void)snprintf(err, err_cap,
                       "extension exceeded its time budget (%u ms) and was stopped",
                       ctx.time_budget_ms);
      } else if (ctx.exhausted) {
        (void)snprintf(err, err_cap,
                       "extension exceeded its instruction budget (%llu ops) and was stopped",
                       (unsigned long long)ctx.budget_start);
      } else {
        (void)snprintf(err, err_cap, "extension failed: %s",
                       (result != m3Err_none) ? result : "unknown");
      }
    }
    LOG_DEBUG("ext: run failed (%s)", (result != m3Err_none) ? result : "unknown");
  }
  {
    uint32_t d;
    for (d = 0; d < ctx.dir_count; ++d) {
      free(ctx.dirs[d]);
      ctx.dirs[d] = NULL;
    }
  }
  free(ctx.out);
  free(ctx.err_out);
  if (runtime != NULL) {
    m3_FreeRuntime(runtime);
  }
  if (env != NULL) {
    m3_FreeEnvironment(env);
  }
  return rc;
}

int sliver_ext_run(const char *wasm_path, const char *const *argv, size_t argc,
                   sliver_ext_file_t *files, size_t *file_count, unsigned char **out,
                   size_t *out_len, int *exit_code, char *err, size_t err_cap) {
  unsigned char *blob = NULL;
  size_t blob_len = 0;
  int rc;

  if (out == NULL || out_len == NULL || exit_code == NULL || wasm_path == NULL) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  *exit_code = 0;
  if (read_file(wasm_path, &blob, &blob_len) != 0) {
    if (err != NULL) {
      (void)snprintf(err, err_cap, "cannot read the module");
    }
    return -1;
  }
  rc = ext_run_blob(blob, blob_len, argv, argc, files, file_count, 0, out, out_len, NULL, NULL,
                    exit_code, err, err_cap);
  free(blob);
  return rc;
}

int sliver_ext_run_mem(const unsigned char *wasm, size_t wasm_len, const char *const *argv,
                       size_t argc, sliver_ext_file_t *files, size_t *file_count,
                       unsigned char **out_stdout, size_t *stdout_len,
                       unsigned char **out_stderr, size_t *stderr_len, int *exit_code,
                       char *err, size_t err_cap) {
  if (wasm == NULL || out_stdout == NULL || stdout_len == NULL || out_stderr == NULL ||
      stderr_len == NULL || exit_code == NULL) {
    return -1;
  }
  return ext_run_blob(wasm, wasm_len, argv, argc, files, file_count, 1, out_stdout, stdout_len,
                      out_stderr, stderr_len, exit_code, err, err_cap);
}
