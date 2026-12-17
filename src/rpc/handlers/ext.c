/* src/rpc/handlers/ext.c - ext domain (v0.28 W1).
 *
 * Moved verbatim out of dispatch.c; entry points lose `static` so the routing table can reach
 * them, and the helpers they use travel with them. Nothing here was rewritten - if a line looks
 * odd it was odd before the move.
 */
/* Largest argument blob a caller may hand an extension (travels with the code). */
#define EXT_ARGS_MAX (64u * 1024u)
/* Most argv entries CallExtension can hand a WASI module (argv[0] = "wasi"). */
#define EXT_WASM_ARGV_MAX 64u

#include "handlers.h"

#include "sliver/runtime.h"
#include "sliver/fs.h"
#include "sliver/tempfile.h"
#include "sliver/log.h"
#include "sliver/platform.h"
#include "sliver/privs.h"
#include "sliver/services.h"
#include "sliver/token.h"
#include "sliver/runas.h"
#include "sliver/inject.h"
#include "sliver/proc.h"
#include "sliver/registry.h"
#include "sliver/screenshot.h"
#include "sliver/dllload.h"
#include "sliver/crypto.h"
#include "sliver/ext.h"
#include "sliver/extfiles.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/os.h"
#include "sliver/osname.h" /* per-OS standard headers */

/* --- v0.22 W5: extension registry (G4.1) and call stub (G4.2) -----------
 *
 * The registry is deliberately boring: one file per extension plus a plain-text index, both
 * under a directory next to the temp files. That keeps it portable (stdio only - no opendir
 * vs FindFirstFile split) and lets the operator see what is installed. Executing an
 * extension needs the WASM runtime, which is the SLIVER_ENABLE_WASM_EXT build (W5b); with
 * the gate off the call is answered with a clear "not enabled" instead of hanging.
 */
static int ext_dir(char *out, size_t cap) {
  /* Where temp files live is a platform policy (src/platform/<os>/tempfile.c); this function only
   * adds "the registry lives in <temp>/sliver-ext" and the SLIVER_EXT_DIR override. Candidates are
   * tried in order and the first one that accepts a probe file wins - a harness can point TEMP at a
   * directory that does not exist yet, and a locked-down host may deny it entirely. */
  char platform_temp[512];
  const char *override = getenv("SLIVER_EXT_DIR");
  char base[512];
  char candidates[2][512];
  size_t i;

  if (override != NULL && override[0] != 0) {
    if (snprintf(candidates[0], sizeof(candidates[0]), "%s", override) < 0) {
      return -1;
    }
    candidates[1][0] = 0;
  } else {
    if (!sliver_temp_dir(platform_temp, sizeof(platform_temp))) {
      return -1;
    }
    if (snprintf(candidates[0], sizeof(candidates[0]), "%s/sliver-ext", platform_temp) < 0) {
      return -1;
    }
    /* the working directory remains the last resort it always was */
    if (snprintf(candidates[1], sizeof(candidates[1]), ".%ssliver-ext", "") < 0) {
      return -1;
    }
  }

  for (i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
    char probe[640];
    FILE *f;
    if (candidates[i][0] == 0) {
      continue;
    }
    (void)snprintf(base, sizeof(base), "%s", candidates[i]);
    if (snprintf(out, cap, "%s", base) >= (int)cap) {
      continue;
    }
    (void)sliver_fs_mkdir_private(out); /* already exists is fine */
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
/* The OS field is a list ("windows,linux"). Matching is case-insensitive and accepts commas or
 * spaces as separators, which is how the reference implementation fills it in. */
static int ext_os_matches(const char *declared) {
  const char *want = sliver_platform_os_name();
  size_t want_len = strlen(want);
  const char *p = declared;

  while (*p != 0) {
    const char *start;
    size_t len;
    while (*p == ',' || *p == ' ' || *p == ';') {
      p++;
    }
    start = p;
    while (*p != 0 && *p != ',' && *p != ' ' && *p != ';') {
      p++;
    }
    len = (size_t)(p - start);
    if (len == want_len) {
      size_t i;
      int same = 1;
      for (i = 0; i < len; ++i) {
        char a = start[i];
        char b = want[i];
        if (a >= 'A' && a <= 'Z') {
          a = (char)(a - 'A' + 'a');
        }
        if (a != b) {
          same = 0;
          break;
        }
      }
      if (same) {
        return 1;
      }
    }
  }
  return 0;
}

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

int handle_register_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[128];
  char declared_os[128];
  char init_name[128];
  const unsigned char *data = NULL;
  size_t data_len = 0;
  char dir[512];
  char path[640];
  char index_path[640];

  name[0] = 0;
  declared_os[0] = 0;
  init_name[0] = 0;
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
    {
      /* OS(3) and Init(4) are strings. */
      char *dst = (field == 3) ? declared_os : ((field == 4) ? init_name : NULL);
      size_t cap = (field == 3) ? sizeof(declared_os) : sizeof(init_name);
      if (dst != NULL && wire == 2) {
        size_t n = 0;
        const uint8_t *bytes = NULL;
        if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
          return sliver_empty_response_encode(out, "register-extension: malformed request");
        }
        if (n >= cap) {
          n = cap - 1;
        }
        memcpy(dst, bytes, n);
        dst[n] = 0;
        continue;
      }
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
  if (init_name[0] != 0) {
    /* The WASI runner calls the module's `_start`; a separate init export is not a concept it has.
     * Registering anyway would leave the operator believing an init ran. */
    return sliver_empty_response_encode(
        out, "register-extension: Init entry points are not supported by the WASI runtime");
  }
  if (declared_os[0] != 0 && !ext_os_matches(declared_os)) {
    char err[256];
    (void)snprintf(err, sizeof(err),
                   "register-extension: module declares OS \"%s\" but this implant runs on %s",
                   declared_os, sliver_platform_os_name());
    return sliver_empty_response_encode(out, err);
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

int handle_list_extensions(const sliver_envelope_t *req, sliver_buf_t *out) {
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

int handle_call_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[128];
  const uint8_t *args_bytes = NULL;
  size_t args_len = 0;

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
    /* Args (field 3): the argv tail of the WASI module (docs/refactor/51-wasm-abi.md, "Args
     * becomes argv"). Bounded before it is ever copied. */
    if (field == 3 && wire == 2) {
      if (sliver_reader_bytes(&r, &args_bytes, &args_len) != 0) {
        return sliver_empty_response_encode(out, "call-extension: malformed Args");
      }
      if (args_len > EXT_ARGS_MAX) {
        char msg[160];
        (void)snprintf(msg, sizeof(msg),
                       "call-extension: args too large (%u bytes, limit %u)",
                       (unsigned)args_len, (unsigned)EXT_ARGS_MAX);
        return sliver_empty_response_encode(out, msg);
      }
      continue;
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
    const char *argv[EXT_WASM_ARGV_MAX + 1];
    char *argbuf = NULL;
    size_t argc = 1;

    if (ext_dir(dir, sizeof(dir)) != 0 ||
        snprintf(path, sizeof(path), "%s/%s.wasm", dir, name) >= (int)sizeof(path)) {
      return sliver_empty_response_encode(out, "call-extension: no usable temp directory");
    }
    argv[0] = "wasi"; /* reference: args = append([]string{"wasi"}, args...) (extension/wasm.go:74) */
    if (args_len != 0) {
      char *p0;
      argbuf = (char *)malloc(args_len + 1);
      if (argbuf == NULL) {
        return sliver_empty_response_encode(out, "call-extension: out of memory");
      }
      memcpy(argbuf, args_bytes, args_len);
      argbuf[args_len] = 0;
      /* The client joins extension arguments with spaces (runExtensionCmd native path);
       * split on ASCII whitespace to get them back. */
      p0 = argbuf;
      while (*p0 != 0 && argc <= EXT_WASM_ARGV_MAX) {
        while (*p0 == ' ' || *p0 == '\t' || *p0 == '\r' || *p0 == '\n') {
          p0++;
        }
        if (*p0 == 0) {
          break;
        }
        argv[argc++] = p0;
        while (*p0 != 0 && *p0 != ' ' && *p0 != '\t' && *p0 != '\r' && *p0 != '\n') {
          p0++;
        }
        if (*p0 != 0) {
          *p0 = 0;
          p0++;
        }
      }
    }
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
      run_rc = sliver_ext_run(path, argv, argc, files, &file_count, &output, &output_len,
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
        free(argbuf);
        return sliver_empty_response_encode(out, msg);
      }
    }
    LOG_DEBUG("rpc: call-extension %s exit %d (%u bytes)", name, exit_code,
              (unsigned)output_len);
    if (output_len > 0) {
      (void)sliver_buf_put_bytes(out, 1, output, output_len);
    }
    free(output);
    free(argbuf);
    return 0;
  }
#else
  (void)name;
  return sliver_empty_response_encode(
      out, "call-extension: this build has no extension runtime (SLIVER_ENABLE_WASM_EXT=OFF)");
#endif
}

/* --- v0.29: `wasm` console command RPC family (Msg*WasmExtension*, 120..126) ----------------
 * Mirrors implant/sliver/handlers/tunnel_handlers/wasm_handler.go + extensions-wasm.go:
 *   RegisterWasmExtensionReq{Name=1, WasmGz=2}  -> cache the gzip'ed module in memory by name
 *   DeregisterWasmExtensionReq{Name=1}          -> drop it ("Wasm extension not registered" if absent)
 *   ListWasmExtensionsReq                       -> Names (repeated field 1)
 *   ExecWasmExtensionReq{Name=1, Args=2[], Interactive=3, MemFS=4 map, TunnelID=8}
 *       -> gunzip, run the WASI module with argv ["wasi", args...] and MemFS as the preopen ".",
 *          reply ExecWasmExtension{Stdout=1, Stderr=2, ExitCode=3, Response=9}.
 * `--pipe` (Interactive or TunnelID != 0) would need a tunnel relay; refused with an explicit
 * error. The Go handler for a missing module sends nothing (the RPC then hangs) - here the
 * request is answered with Response.Err so the console can report it. */
#define WASM_EXT_MAX 16
#define WASM_EXT_NAME_MAX 128
#define WASM_EXT_GZ_MAX (32u * 1024u * 1024u)
#define WASM_EXT_BIN_MAX (128u * 1024u * 1024u)
#define WASM_EXT_TOTAL_MAX (64u * 1024u * 1024u)
#define WASM_ARGS_MAX 64
#define WASM_ARGS_BYTES_MAX (64u * 1024u)
#define WASM_MEMFS_MAX 16
#define WASM_MEMFS_BYTES_MAX (64u * 1024u * 1024u)

typedef struct {
  int used;
  char name[WASM_EXT_NAME_MAX];
  unsigned char *gz;
  size_t gz_len;
} wasm_ext_slot_t;

static wasm_ext_slot_t g_wasm_exts[WASM_EXT_MAX];
static size_t g_wasm_ext_total;

static wasm_ext_slot_t *wasm_ext_find(const char *name) {
  size_t i;
  for (i = 0; i < WASM_EXT_MAX; ++i) {
    if (g_wasm_exts[i].used && strcmp(g_wasm_exts[i].name, name) == 0) {
      return &g_wasm_exts[i];
    }
  }
  return NULL;
}

static void wasm_ext_clear(wasm_ext_slot_t *slot) {
  if (slot == NULL) {
    return;
  }
  if (slot->gz != NULL) {
    g_wasm_ext_total = (g_wasm_ext_total >= slot->gz_len) ? g_wasm_ext_total - slot->gz_len : 0;
    free(slot->gz);
  }
  memset(slot, 0, sizeof(*slot));
}

/* Reads a length-delimited string field into a NUL-terminated copy. */
static int wasm_parse_string(sliver_reader_t *r, char *dst, size_t cap, size_t *out_len) {
  size_t n = 0;
  const uint8_t *bytes = NULL;
  if (sliver_reader_bytes(r, &bytes, &n) != 0) {
    return -1;
  }
  if (n >= cap) {
    n = cap - 1;
  }
  memcpy(dst, bytes, n);
  dst[n] = 0;
  if (out_len != NULL) {
    *out_len = n;
  }
  return 0;
}

int handle_register_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[WASM_EXT_NAME_MAX];
  const unsigned char *gz = NULL;
  size_t gz_len = 0;
  wasm_ext_slot_t *slot;

  name[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2 && field == 1) {
      if (wasm_parse_string(&r, name, sizeof(name), NULL) != 0) {
        return sliver_wasm_extension_response_encode(out, "register-wasm: malformed Name");
      }
      continue;
    }
    if (wire == 2 && field == 2) {
      if (sliver_reader_bytes(&r, &gz, &gz_len) != 0) {
        return sliver_wasm_extension_response_encode(out, "register-wasm: malformed WasmGz");
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_wasm_extension_response_encode(out, "register-wasm: malformed request");
    }
  }
  if (name[0] == 0) {
    return sliver_wasm_extension_response_encode(out, "register-wasm: Name is required");
  }
  if (gz == NULL || gz_len == 0) {
    return sliver_wasm_extension_response_encode(out, "register-wasm: WasmGz is required");
  }
  if (gz_len > WASM_EXT_GZ_MAX) {
    return sliver_wasm_extension_response_encode(
        out, "register-wasm: module too large (compressed size limit exceeded)");
  }
  slot = wasm_ext_find(name);
  if (slot == NULL) {
    size_t i;
    for (i = 0; i < WASM_EXT_MAX; ++i) {
      if (!g_wasm_exts[i].used) {
        slot = &g_wasm_exts[i];
        break;
      }
    }
  }
  if (slot == NULL) {
    return sliver_wasm_extension_response_encode(out, "register-wasm: extension table full");
  }
  if (g_wasm_ext_total + gz_len > WASM_EXT_TOTAL_MAX) {
    return sliver_wasm_extension_response_encode(out, "register-wasm: wasm cache full");
  }
  {
    unsigned char *copy = (unsigned char *)malloc(gz_len);
    if (copy == NULL) {
      return sliver_wasm_extension_response_encode(out, "register-wasm: out of memory");
    }
    memcpy(copy, gz, gz_len);
    wasm_ext_clear(slot); /* replaces a same-name registration */
    slot->used = 1;
    (void)snprintf(slot->name, sizeof(slot->name), "%s", name);
    slot->gz = copy;
    slot->gz_len = gz_len;
    g_wasm_ext_total += gz_len;
  }
  LOG_DEBUG("rpc: register-wasm %s (%u gz bytes)", name, (unsigned)gz_len);
  return sliver_wasm_extension_response_encode(out, NULL);
}

int handle_deregister_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[WASM_EXT_NAME_MAX];
  wasm_ext_slot_t *slot;

  name[0] = 0;
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2 && field == 1) {
      if (wasm_parse_string(&r, name, sizeof(name), NULL) != 0) {
        return sliver_wasm_extension_response_encode(out, "deregister-wasm: malformed Name");
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      return sliver_wasm_extension_response_encode(out, "deregister-wasm: malformed request");
    }
  }
  if (name[0] == 0) {
    return sliver_wasm_extension_response_encode(out, "deregister-wasm: Name is required");
  }
  slot = wasm_ext_find(name);
  if (slot == NULL) {
    return sliver_wasm_extension_response_encode(out, "Wasm extension not registered");
  }
  wasm_ext_clear(slot);
  LOG_DEBUG("rpc: deregister-wasm %s", name);
  return sliver_wasm_extension_response_encode(out, NULL);
}

int handle_list_wasm_extensions(const sliver_envelope_t *req, sliver_buf_t *out) {
  const char *names[WASM_EXT_MAX];
  size_t count = 0;
  size_t i;

  (void)req;
  for (i = 0; i < WASM_EXT_MAX; ++i) {
    if (g_wasm_exts[i].used) {
      names[count++] = g_wasm_exts[i].name;
    }
  }
  return sliver_list_wasm_extensions_encode(out, names, count, NULL);
}

static int wasm_grow_buf(unsigned char **buf, size_t *len, const void *data, size_t add) {
  unsigned char *grown;
  if (add == 0) {
    return 0;
  }
  grown = (unsigned char *)realloc(*buf, *len + add);
  if (grown == NULL) {
    return -1;
  }
  memcpy(grown + *len, data, add);
  *buf = grown;
  *len += add;
  return 0;
}

int handle_exec_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out) {
  sliver_reader_t r;
  uint32_t field, wire;
  char name[WASM_EXT_NAME_MAX];
  char *args[WASM_ARGS_MAX];
  size_t argc = 0;
  size_t args_bytes = 0;
  int interactive = 0;
  uint64_t tunnel_id = 0;
  sliver_ext_file_t files[WASM_MEMFS_MAX];
  size_t file_count = 0;
  size_t files_bytes = 0;
  wasm_ext_slot_t *slot;
  unsigned char *bin = NULL;
  size_t bin_len = 0;
  unsigned char *so = NULL;
  size_t so_len = 0;
  unsigned char *se = NULL;
  size_t se_len = 0;
  const char *argv[WASM_ARGS_MAX + 1];
  int exit_code = 0;
  char err[256];
  int rc;
  size_t i;
  int ret;

  name[0] = 0;
  memset(files, 0, sizeof(files));
  sliver_reader_init(&r, req->data, req->data_len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (wire == 2 && field == 1) {
      if (wasm_parse_string(&r, name, sizeof(name), NULL) != 0) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed Name");
        goto out_free;
      }
      continue;
    }
    if (wire == 2 && field == 2) {
      const uint8_t *bytes = NULL;
      size_t n = 0;
      char *copy;
      if (sliver_reader_bytes(&r, &bytes, &n) != 0) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed Args");
        goto out_free;
      }
      if (argc >= WASM_ARGS_MAX || args_bytes + n > WASM_ARGS_BYTES_MAX) {
        continue; /* over the limit: the extra argument is dropped, not the call */
      }
      copy = (char *)malloc(n + 1);
      if (copy == NULL) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: out of memory");
        goto out_free;
      }
      memcpy(copy, bytes, n);
      copy[n] = 0;
      args[argc++] = copy;
      args_bytes += n;
      continue;
    }
    if (wire == 0 && field == 3) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed Interactive");
        goto out_free;
      }
      interactive = v != 0;
      continue;
    }
    if (wire == 0 && field == 8) {
      if (sliver_reader_varint(&r, &tunnel_id) != 0) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed TunnelID");
        goto out_free;
      }
      continue;
    }
    if (wire == 2 && field == 4) {
      const uint8_t *ent = NULL;
      size_t ent_len = 0;
      sliver_reader_t er;
      uint32_t ef, ew;
      char key[256];
      const uint8_t *val = NULL;
      size_t val_len = 0;
      int have_key = 0;
      if (sliver_reader_bytes(&r, &ent, &ent_len) != 0) {
        ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed MemFS");
        goto out_free;
      }
      key[0] = 0;
      sliver_reader_init(&er, ent, ent_len);
      while (sliver_reader_next(&er, &ef, &ew) == 0) {
        if (ew == 2 && ef == 1) {
          if (wasm_parse_string(&er, key, sizeof(key), NULL) != 0) {
            ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed MemFS key");
            goto out_free;
          }
          have_key = 1;
          continue;
        }
        if (ew == 2 && ef == 2) {
          if (sliver_reader_bytes(&er, &val, &val_len) != 0) {
            ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed MemFS value");
            goto out_free;
          }
          continue;
        }
        if (sliver_reader_skip(&er, ew) != 0) {
          ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed MemFS entry");
          goto out_free;
        }
      }
      if (have_key && key[0] != 0 && file_count < WASM_MEMFS_MAX &&
          files_bytes + val_len <= WASM_MEMFS_BYTES_MAX) {
        sliver_ext_file_t *f = &files[file_count];
        f->name = (const char *)malloc(strlen(key) + 1);
        if (f->name == NULL) {
          ret = sliver_wasm_extension_response_encode(out, "exec-wasm: out of memory");
          goto out_free;
        }
        memcpy((void *)f->name, key, strlen(key) + 1);
        if (val_len != 0) {
          f->data = (uint8_t *)malloc(val_len);
          if (f->data == NULL) {
            free((void *)f->name);
            f->name = NULL;
            ret = sliver_wasm_extension_response_encode(out, "exec-wasm: out of memory");
            goto out_free;
          }
          memcpy(f->data, val, val_len);
        }
        f->len = val_len;
        f->cap = val_len;
        f->dirty = 0;
        file_count++;
        files_bytes += val_len;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) {
      ret = sliver_wasm_extension_response_encode(out, "exec-wasm: malformed request");
      goto out_free;
    }
  }
  if (name[0] == 0) {
    ret = sliver_wasm_extension_response_encode(out, "exec-wasm: Name is required");
    goto out_free;
  }
  if (interactive || tunnel_id != 0) {
    ret = sliver_wasm_extension_response_encode(
        out, "exec-wasm: interactive (--pipe) mode is not supported by this implant");
    goto out_free;
  }
  slot = wasm_ext_find(name);
  if (slot == NULL) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg), "Wasm extension '%s' not found", name);
    ret = sliver_wasm_extension_response_encode(out, msg);
    goto out_free;
  }
  if (sliver_gzip_decompress(slot->gz, slot->gz_len, &bin, &bin_len, WASM_EXT_BIN_MAX) != 0 ||
      bin == NULL) {
    ret = sliver_wasm_extension_response_encode(
        out, "exec-wasm: cannot decompress the module (invalid gzip)");
    goto out_free;
  }
  argv[0] = "wasi"; /* the reference prepends "wasi" to the module args (extension/wasm.go:74) */
  for (i = 0; i < argc; ++i) {
    argv[i + 1] = args[i];
  }
#if defined(SLIVER_ENABLE_WASM_EXT) && (SLIVER_ENABLE_WASM_EXT)
  err[0] = 0;
  rc = sliver_ext_run_mem(bin, bin_len, argv, argc + 1, files, &file_count, &so, &so_len, &se,
                          &se_len, &exit_code, err, sizeof(err));
  if (rc != 0) {
    char msg[320];
    (void)snprintf(msg, sizeof(msg), "exec-wasm: %s", err[0] != 0 ? err : "runtime failure");
    ret = sliver_wasm_extension_response_encode(out, msg);
    goto out_free;
  }
#else
  ret = sliver_wasm_extension_response_encode(
      out, "exec-wasm: this build has no extension runtime (SLIVER_ENABLE_WASM_EXT=OFF)");
  goto out_free;
#endif
  if (exit_code != 0) {
    /* The reference writes "exit_code: N\n" to stderr for a non-zero exit (extension/wasm.go:80). */
    char msg[48];
    int mlen = snprintf(msg, sizeof(msg), "exit_code: %d\n", exit_code);
    if (mlen > 0 && wasm_grow_buf(&se, &se_len, msg, (size_t)mlen) != 0) {
      ret = sliver_wasm_extension_response_encode(out, "exec-wasm: out of memory");
      goto out_free;
    }
  }
  LOG_DEBUG("rpc: exec-wasm %s exit %d (stdout=%u stderr=%u)", name, exit_code, (unsigned)so_len,
            (unsigned)se_len);
  ret = sliver_exec_wasm_extension_encode(out, so, so_len, se, se_len, (uint32_t)exit_code, NULL);

out_free:
  for (i = 0; i < argc; ++i) {
    free(args[i]);
  }
  sliver_ext_files_free(files, file_count);
  free(bin);
  free(so);
  free(se);
  return ret;
}
