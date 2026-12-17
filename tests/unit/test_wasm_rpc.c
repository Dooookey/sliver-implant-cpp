/* tests/unit/test_wasm_rpc.c - the `wasm` console command RPC family (Msg*WasmExtension*, 120..126).
 *
 * Drives the real handlers end to end: RegisterWasmExtensionReq carries the gzip'ed module,
 * ListWasmExtensionsReq answers Names, ExecWasmExtensionReq runs the WASI module through
 * sliver_ext_run_mem (separate stdout/stderr, exit code) and DeregisterWasmExtensionReq drops it.
 * Only built when SLIVER_ENABLE_WASM_EXT=ON (the runner is gate-only). */
#include "sliver/proto.h"
#include "sliver/crypto.h"
#include "sliver/ext.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* handlers.h is internal to the RPC layer; the entry points are plain C functions. */
int handle_register_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_deregister_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_list_wasm_extensions(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_exec_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}

static unsigned char *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  unsigned char *buf;
  long n;
  if (f == NULL) {
    return NULL;
  }
  (void)fseek(f, 0, SEEK_END);
  n = ftell(f);
  (void)fseek(f, 0, SEEK_SET);
  if (n <= 0) {
    (void)fclose(f);
    return NULL;
  }
  buf = (unsigned char *)malloc((size_t)n);
  if (buf != NULL && fread(buf, 1, (size_t)n, f) != (size_t)n) {
    free(buf);
    buf = NULL;
  }
  (void)fclose(f);
  if (buf != NULL) {
    *len = (size_t)n;
  }
  return buf;
}

/* Returns 1 and copies the Response.Err string into err (empty when the Response is empty). */
static int response_err(const sliver_buf_t *resp, char *err, size_t cap) {
  sliver_reader_t r;
  uint32_t field, wire;
  int found = 0;
  err[0] = 0;
  sliver_reader_init(&r, resp->data, resp->len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 9 && wire == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      sliver_reader_t rr;
      uint32_t rf, rw;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        return 0;
      }
      found = 1;
      sliver_reader_init(&rr, bytes, n);
      while (sliver_reader_next(&rr, &rf, &rw) == 0) {
        if (rf == 1 && rw == 2) {
          const uint8_t *es = NULL;
          size_t en = 0;
          if (sliver_reader_bytes(&rr, &es, &en) == 0) {
            if (en >= cap) {
              en = cap - 1;
            }
            memcpy(err, es, en);
            err[en] = 0;
          }
          continue;
        }
        if (sliver_reader_skip(&rr, rw) != 0) {
          break;
        }
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      break;
    }
  }
  return found;
}

static void do_register(const unsigned char *gz, size_t gz_len, sliver_buf_t *out) {
  sliver_buf_t req;
  sliver_envelope_t env;
  sliver_buf_init(&req);
  (void)sliver_buf_put_string(&req, 1, "hello.wasm");
  (void)sliver_buf_put_bytes(&req, 2, gz, gz_len);
  memset(&env, 0, sizeof(env));
  env.data = req.data;
  env.data_len = req.len;
  sliver_buf_init(out);
  (void)handle_register_wasm_extension(&env, out);
  sliver_buf_free(&req);
}

static void do_exec(const char *name, sliver_buf_t *out) {
  sliver_buf_t req;
  sliver_envelope_t env;
  sliver_buf_init(&req);
  (void)sliver_buf_put_string(&req, 1, name);
  memset(&env, 0, sizeof(env));
  env.data = req.data;
  env.data_len = req.len;
  sliver_buf_init(out);
  (void)handle_exec_wasm_extension(&env, out);
  sliver_buf_free(&req);
}

int main(int argc, char **argv) {
  const char *hello_path = "tests/fixtures/wasi-hello.wasm";
  unsigned char *wasm;
  size_t wasm_len = 0;
  unsigned char *gz = NULL;
  size_t gz_len = 0;
  sliver_buf_t resp;
  char err[256];

  if (argc > 1) {
    hello_path = argv[1];
  }
  wasm = slurp(hello_path, &wasm_len);
  if (wasm == NULL) {
    printf("FAIL cannot read %s\n", hello_path);
    return 1;
  }
  if (sliver_gzip_compress(wasm, wasm_len, &gz, &gz_len) != 0 || gz == NULL) {
    printf("FAIL gzip compress\n");
    free(wasm);
    return 1;
  }
  free(wasm);

  do_register(gz, gz_len, &resp);
  response_err(&resp, err, sizeof(err));
  check(err[0] == 0, "register: empty Response.Err");
  sliver_buf_free(&resp);

  {
    sliver_buf_t req;
    sliver_reader_t r;
    uint32_t field, wire;
    int found = 0;
    memset(&req, 0, sizeof(req));
    sliver_buf_init(&req);
    sliver_buf_init(&resp);
    {
      sliver_envelope_t env;
      memset(&env, 0, sizeof(env));
      env.data = NULL;
      env.data_len = 0;
      (void)handle_list_wasm_extensions(&env, &resp);
    }
    sliver_reader_init(&r, resp.data, resp.len);
    while (sliver_reader_next(&r, &field, &wire) == 0) {
      if (field == 1 && wire == 2) {
        const uint8_t *s = NULL;
        size_t n = 0;
        if (sliver_reader_bytes(&r, &s, &n) == 0 && n == 10 && memcmp(s, "hello.wasm", 10) == 0) {
          found = 1;
        }
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        break;
      }
    }
    check(found, "list: Names contains hello.wasm");
    sliver_buf_free(&req);
    sliver_buf_free(&resp);
  }

  do_exec("hello.wasm", &resp);
  {
    sliver_reader_t r;
    uint32_t field, wire;
    int got_out = 0;
    int exit_code = -1;
    sliver_reader_init(&r, resp.data, resp.len);
    while (sliver_reader_next(&r, &field, &wire) == 0) {
      if (field == 1 && wire == 2) {
        const uint8_t *s = NULL;
        size_t n = 0;
        if (sliver_reader_bytes(&r, &s, &n) == 0 && n == 6 && memcmp(s, "hello\n", 6) == 0) {
          got_out = 1;
        }
        continue;
      }
      if (field == 3 && wire == 0) {
        uint64_t v = 0;
        if (sliver_reader_varint(&r, &v) == 0) {
          exit_code = (int)v;
        }
        continue;
      }
      if (sliver_reader_skip(&r, wire) != 0) {
        break;
      }
    }
    check(got_out, "exec: Stdout == \"hello\\n\"");
    check(exit_code == 0, "exec: ExitCode == 0");
    response_err(&resp, err, sizeof(err));
    check(err[0] == 0, "exec: empty Response.Err");
  }
  sliver_buf_free(&resp);

  do_exec("missing.wasm", &resp);
  response_err(&resp, err, sizeof(err));
  check(strstr(err, "not found") != NULL, "exec: missing module reported in Response.Err");
  sliver_buf_free(&resp);

  {
    sliver_buf_t req;
    sliver_envelope_t env;
    sliver_buf_init(&req);
    (void)sliver_buf_put_string(&req, 1, "hello.wasm");
    memset(&env, 0, sizeof(env));
    env.data = req.data;
    env.data_len = req.len;
    sliver_buf_init(&resp);
    (void)handle_deregister_wasm_extension(&env, &resp);
    response_err(&resp, err, sizeof(err));
    check(err[0] == 0, "deregister: empty Response.Err");
    sliver_buf_free(&resp);
    sliver_buf_init(&resp);
    (void)handle_deregister_wasm_extension(&env, &resp);
    response_err(&resp, err, sizeof(err));
    check(strcmp(err, "Wasm extension not registered") == 0,
          "deregister: second call reports 'Wasm extension not registered'");
    sliver_buf_free(&resp);
    sliver_buf_free(&req);
  }

  free(gz);
  if (failures != 0) {
    printf("%d failure(s)\n", failures);
    return 1;
  }
  printf("all wasm rpc checks passed\n");
  return 0;
}
