/* src/ext/ext_run.c - wasm3 host for Sliver extensions (WASI subset).
 *
 * The shim lives here rather than in third_party/wasm3 because Sliver extensions only need the
 * "run a tool and read its output" half of WASI - and because upstream's WASI bindings write to
 * real file descriptors and need POSIX headers:
 *
 *     args_sizes_get / args_get        -> argv from CallExtensionReq.Args
 *     environ_sizes_get / environ_get  -> empty environment
 *     fd_write                         -> captured into the reply buffer (fd 1 and 2 merged)
 *     proc_exit                        -> records the exit code and unwinds
 *
 * Anything else is left unlinked, so a module that needs it fails with wasm3's "function
 * signature missing" instead of silently misbehaving. See docs/refactor/51-wasm-abi.md.
 */
#if !defined(SLIVER_ENABLE_WASM_EXT) || !(SLIVER_ENABLE_WASM_EXT)
#error "src/ext/ext_run.c must only be compiled with SLIVER_ENABLE_WASM_EXT=ON"
#endif

#include "sliver/ext.h"

#include "sliver/log.h"

#include "m3_env.h"
#include "m3_exception.h"
#include "wasm3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EXT_OUT_MAX (256u * 1024u)
#define EXT_ARG_MAX 16

typedef struct {
  const char *const *argv;
  uint32_t argc;
  unsigned char *out;
  size_t out_len;
  size_t out_cap;
  int exit_code;
} ext_ctx_t;

/* --- WASI imports ------------------------------------------------------- */

m3ApiRawFunction(ext_args_sizes_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, argc_out)
  m3ApiGetArgMem(uint32_t *, size_out)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t total = 0;
  uint32_t i;

  if (ctx == NULL) {
    m3ApiReturn(28); /* EINVAL */
  }
  m3ApiCheckMem(argc_out, sizeof(uint32_t))
  m3ApiCheckMem(size_out, sizeof(uint32_t))
  for (i = 0; i < ctx->argc; ++i) {
    total += (uint32_t)strlen(ctx->argv[i]) + 1;
  }
  m3ApiWriteMem32(argc_out, ctx->argc)
  m3ApiWriteMem32(size_out, total)
  m3ApiReturn(0)
}

m3ApiRawFunction(ext_args_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, argv_out)
  m3ApiGetArgMem(char *, argv_buf)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t i;

  if (ctx == NULL) {
    m3ApiReturn(28);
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
  m3ApiReturn(0)
}

m3ApiRawFunction(ext_environ_sizes_get) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArgMem(uint32_t *, count_out)
  m3ApiGetArgMem(uint32_t *, size_out)

  m3ApiCheckMem(count_out, sizeof(uint32_t))
  m3ApiCheckMem(size_out, sizeof(uint32_t))
  m3ApiWriteMem32(count_out, 0)
  m3ApiWriteMem32(size_out, 0)
  m3ApiReturn(0)
}

m3ApiRawFunction(ext_environ_get) {
  m3ApiReturnType(uint32_t)
  (void)_ctx;
  /* An empty environment has nothing to write; argv/env pointers stay untouched. */
  m3ApiReturn(0)
}

m3ApiRawFunction(ext_fd_write) {
  m3ApiReturnType(uint32_t)
  m3ApiGetArg(uint32_t, fd)
  m3ApiGetArgMem(const uint32_t *, iovs)
  m3ApiGetArg(uint32_t, iovs_len)
  m3ApiGetArgMem(uint32_t *, nwritten)
  ext_ctx_t *ctx = (ext_ctx_t *)(_ctx->userdata);
  uint32_t total = 0;
  uint32_t i;

  (void)fd; /* stdout and stderr are merged: the RPC reply has a single Output field */
  if (ctx == NULL) {
    m3ApiReturn(28);
  }
  m3ApiCheckMem(nwritten, sizeof(uint32_t))
  for (i = 0; i < iovs_len; ++i) {
    uint32_t base = iovs[i * 2];
    uint32_t len = iovs[i * 2 + 1];
    uint8_t *mem = (uint8_t *)_mem; /* wasm3 hands the module memory to every raw function */
    if (mem == NULL) {
      break;
    }
    if (ctx->out_len + len > ctx->out_cap) {
      len = (uint32_t)(ctx->out_cap - ctx->out_len);
    }
    if (len == 0) {
      break;
    }
    m3ApiCheckMem(mem + base, len)
    memcpy(ctx->out + ctx->out_len, mem + base, len);
    ctx->out_len += len;
    total += len;
  }
  m3ApiWriteMem32(nwritten, total)
  m3ApiReturn(0)
}

m3ApiRawFunction(ext_proc_exit) {
  /* Linked as "v(i)": declaring a return type here would make wasm3 read the wrong stack
   * slot and report a bogus exit code. */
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

int sliver_ext_run(const char *wasm_path, const char *const *argv, size_t argc, unsigned char **out,
                   size_t *out_len, int *exit_code, char *err, size_t err_cap) {
  unsigned char *blob = NULL;
  size_t blob_len = 0;
  IM3Environment env = NULL;
  IM3Runtime runtime = NULL;
  IM3Module module = NULL;
  IM3Function start = NULL;
  ext_ctx_t ctx;
  M3Result result = m3Err_none;
  int rc = -1;

  if (out == NULL || out_len == NULL || exit_code == NULL || wasm_path == NULL) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  *exit_code = 0;
  if (err != NULL && err_cap > 0) {
    err[0] = 0;
  }
  if (argc > EXT_ARG_MAX) {
    argc = EXT_ARG_MAX;
  }
  if (read_file(wasm_path, &blob, &blob_len) != 0) {
    if (err != NULL) {
      (void)snprintf(err, err_cap, "cannot read the module");
    }
    return -1;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.argv = argv;
  ctx.argc = (uint32_t)argc;
  ctx.out_cap = EXT_OUT_MAX;
  ctx.out = (unsigned char *)malloc(ctx.out_cap);
  if (ctx.out == NULL) {
    free(blob);
    if (err != NULL) {
      (void)snprintf(err, err_cap, "out of memory");
    }
    return -1;
  }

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
  (void)m3_LinkRawFunctionEx(module, "wasi_snapshot_preview1", "proc_exit", "v(i)", ext_proc_exit, &ctx);

  result = m3_FindFunction(&start, runtime, "_start");
  if (result != m3Err_none) {
    goto cleanup;
  }
  result = m3_CallV(start);
  if (result != m3Err_none && result != m3Err_trapExit) {
    goto cleanup;
  }
  *out = ctx.out;
  *out_len = ctx.out_len;
  *exit_code = ctx.exit_code;
  ctx.out = NULL; /* ownership moves to the caller */
  rc = 0;

cleanup:
  if (rc != 0) {
    if (err != NULL) {
      (void)snprintf(err, err_cap, "extension failed: %s",
                     (result != m3Err_none) ? result : "unknown");
    }
    LOG_DEBUG("ext: run %s failed (%s)", wasm_path, (result != m3Err_none) ? result : "unknown");
  }
  free(ctx.out);
  if (runtime != NULL) {
    m3_FreeRuntime(runtime);
  }
  if (env != NULL) {
    m3_FreeEnvironment(env);
  }
  free(blob);
  return rc;
}
