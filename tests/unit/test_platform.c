/* tests/unit/test_platform.c - unit tests for the platform layer's pure helpers.
 *
 * Everything below is testable without networking or spawning a process:
 *  - sliver_resolve_exe        : forward-slash normalisation + PATH lookup
 *  - sliver_build_env_block    : Windows "K=V\0...\0" block with overrides
 *  - sliver_dns_parse_resolvers: dns:// resolver list syntax
 *
 * These used to be reachable only through the integration harnesses, which is why
 * the platform layer had no unit coverage at all.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sliver/channel.h"
#include "sliver/fs.h"
#include "sliver/registry.h"
#include "sliver/unsupported.h"
#include "sliver/platform.h"
#include "sliver/proc.h"

static int failures = 0;

static void expect_str(const char *what, const char *got, const char *want) {
  if (want == NULL ? got != NULL : (got == NULL || strcmp(got, want) != 0)) {
    printf("FAIL %s: got '%s', want '%s'\n", what, got != NULL ? got : "(null)",
           want != NULL ? want : "(null)");
    failures++;
  } else {
    printf("ok   %s = '%s'\n", what, got);
  }
}

static void expect_int(const char *what, long got, long want) {
  if (got != want) {
    printf("FAIL %s: got %ld, want %ld\n", what, got, want);
    failures++;
  } else {
    printf("ok   %s = %ld\n", what, got);
  }
}

/* --- sliver_resolve_exe -------------------------------------------------- */
/* Windows normalises separators and searches PATH; POSIX copies the string
 * verbatim (execvp does the lookup), so the expectations differ per platform. */
static void test_resolve_exe(void) {
  char out[512];

#if defined(_WIN32)
  sliver_resolve_exe("C:/Windows/System32/PING.EXE", out, sizeof(out));
  expect_str("resolve forward slashes", out, "C:\\Windows\\System32\\PING.EXE");

  sliver_resolve_exe("C:\\Windows\\notepad.exe", out, sizeof(out));
  expect_str("resolve keeps backslashes", out, "C:\\Windows\\notepad.exe");

  sliver_resolve_exe("cmd", out, sizeof(out));
  if (out[0] == '\0' || strchr(out, '\\') == NULL) {
    printf("FAIL resolve bare name: '%s' is not an absolute path\n", out);
    failures++;
  } else {
    printf("ok   resolve bare name = '%s'\n", out);
  }
#else
  sliver_resolve_exe("/usr/bin/env", out, sizeof(out));
  expect_str("resolve keeps absolute path", out, "/usr/bin/env");

  sliver_resolve_exe("cmd", out, sizeof(out));
  expect_str("resolve bare name is passed through", out, "cmd");
#endif

  sliver_resolve_exe(NULL, out, sizeof(out));
  expect_str("resolve NULL", out, "");
}

/* --- sliver_build_env_block (Windows only) ------------------------------- */
#if defined(_WIN32)
static void test_env_block(void) {
  sliver_exec_env_t env[2];
  char *block;

  memset(env, 0, sizeof(env));

  /* No overrides: inherit means "pass NULL to CreateProcess". */
  block = sliver_build_env_block(env, 0, 1);
  if (block != NULL) {
    printf("FAIL env block: env_count=0 must return NULL\n");
    failures++;
  } else {
    printf("ok   env block: 0 overrides -> NULL (inherit)\n");
  }

  (void)snprintf(env[0].key, sizeof(env[0].key), "%s", "SLIVER_UNIT_A");
  (void)snprintf(env[0].value, sizeof(env[0].value), "%s", "one");
  (void)snprintf(env[1].key, sizeof(env[1].key), "%s", "SLIVER_UNIT_B");
  (void)snprintf(env[1].value, sizeof(env[1].value), "%s", "two");
  /* env_inherit=0 is the "only these variables" semantics (issue #111): the block
   * must then hold exactly the two overrides, with nothing inherited around them. */
  block = sliver_build_env_block(env, 2, 0);
  if (block == NULL) {
    printf("FAIL env block: got NULL for two overrides\n");
    failures++;
  } else {
    /* The block is a sequence of NUL terminated K=V strings, ending with an extra
     * NUL; walk it and look for both overrides. */
    int seen_a = 0;
    int seen_b = 0;
    int count = 0;
    const char *p = block;
    while (*p != '\0') {
      if (strcmp(p, "SLIVER_UNIT_A=one") == 0) {
        seen_a = 1;
      }
      if (strcmp(p, "SLIVER_UNIT_B=two") == 0) {
        seen_b = 1;
      }
      p += strlen(p) + 1;
      count++;
    }
    expect_int("env block: A present", seen_a, 1);
    expect_int("env block: B present", seen_b, 1);
    expect_int("env block: only the two overrides", count, 2);
    free(block);
  }
}
#endif

/* --- sliver_dns_parse_resolvers ------------------------------------------ */
static void test_dns_resolvers(void) {
  char hosts[4][128];
  uint16_t ports[4];
  int n;

  n = sliver_dns_parse_resolvers("1.2.3.4", 7, hosts, ports, 4);
  expect_int("resolvers single", n, 1);
  if (n == 1) {
    expect_str("resolvers single host", hosts[0], "1.2.3.4");
    expect_int("resolvers default port", ports[0], 53);
  }

  n = sliver_dns_parse_resolvers("1.2.3.4:5353", 12, hosts, ports, 4);
  expect_int("resolvers explicit port", n, 1);
  if (n == 1) {
    expect_int("resolvers port value", ports[0], 5353);
  }

  n = sliver_dns_parse_resolvers("10.0.0.1:53,10.0.0.2:5353",
                                        sizeof("10.0.0.1:53,10.0.0.2:5353") - 1, hosts, ports, 4);
  expect_int("resolvers list", n, 2);
  if (n == 2) {
    expect_str("resolvers list host 0", hosts[0], "10.0.0.1");
    expect_str("resolvers list host 1", hosts[1], "10.0.0.2");
    expect_int("resolvers list port 1", ports[1], 5353);
  }

  /* More entries than slots: the parser stops at max instead of overflowing. */
  n = sliver_dns_parse_resolvers("a,b,c,d,e", 9, hosts, ports, 4);
  expect_int("resolvers capped at max", n, 4);

  /* IPv6 literals keep the brackets off the host and the port after the bracket. */
  n = sliver_dns_parse_resolvers("[2001:db8::1]:53", 16, hosts, ports, 4);
  expect_int("resolvers ipv6", n, 1);
  if (n == 1) {
    expect_str("resolvers ipv6 host", hosts[0], "2001:db8::1");
    expect_int("resolvers ipv6 port", ports[0], 53);
  }

  /* Malformed: an empty entry must be rejected, not silently skipped. */
  n = sliver_dns_parse_resolvers("a,,b", 4, hosts, ports, 4);
  expect_int("resolvers empty entry rejected", n, -1);

  n = sliver_dns_parse_resolvers("", 0, hosts, ports, 4);
  expect_int("resolvers empty text", n, 0);
}

#if defined(_WIN32)
/* The command line must fail loudly when it does not fit: silently dropping arguments
 * made the implant run a different command than the operator typed. */
static void test_build_cmdline(void) {
  char out[128];
  const char *args1[] = {"-c", "echo hi"};
  const char *args2[] = {"aaaa", "bbbb", "cccc", "dddd", "eeee", "ffff", "gggg"};

  expect_int("cmdline path only",
            sliver_build_cmdline(out, sizeof(out), "C:\\Windows\\notepad.exe", NULL, 0), 0);
  expect_str("cmdline path only text", out, "C:\\Windows\\notepad.exe");
  expect_int("cmdline with args",
            sliver_build_cmdline(out, sizeof(out), "cmd.exe", args1, 2), 0);
  expect_str("cmdline quotes the arg with a space", out, "cmd.exe -c \"echo hi\"");
  /* A 24-byte buffer cannot hold cmd.exe + 7 args: must be rejected, not truncated. */
  {
    char small[24];
    expect_int("cmdline too long",
               sliver_build_cmdline(small, sizeof(small), "cmd.exe", args2, 7), -1);
  }
  expect_int("cmdline NULL path", sliver_build_cmdline(out, sizeof(out), NULL, NULL, 0), -1);
}
#endif
#if !defined(_WIN32)
#include <dirent.h>

static int count_open_fds(void) {
  DIR *d = opendir("/proc/self/fd");
  int n = 0;
  struct dirent *e;
  if (d == NULL) {
    return -1;
  }
  while ((e = readdir(d)) != NULL) {
    if (e->d_name[0] != '.') {
      n++;
    }
  }
  closedir(d);
  return n;
}

/* Spawning and freeing a child must not leak descriptors: the previous pipe/fork
 * failure paths returned without closing what they had already opened. */
static void test_child_fd_hygiene(void) {
  const char *argv[] = {"-c", "true"};
  int before = count_open_fds();
  int after;
  int i;

  if (before < 0) {
    printf("skip fd hygiene (no /proc)\n");
    return;
  }
  for (i = 0; i < 100; ++i) {
    sliver_child_t *child = NULL;
    uint32_t pid = 0;
    if (sliver_child_spawn("/bin/sh", argv, 2, &child, &pid) == 0 && child != NULL) {
      sliver_child_terminate(child);
      sliver_child_free(child);
    }
  }
  after = count_open_fds();
  expect_int("child spawn/free keeps the fd count", after, before);
}
#endif
/* --- file-system semantics ---------------------------------------------- */
/* Three defects the v0.33 command assertions exposed, turned into checks that run in ctest on
 * both platforms instead of only inside the injected-implant harness:
 *  - mkdir over an existing *file* must fail: CreateDirectory/mkdir report "already exists"
 *    for a file and for a directory, and both used to be mapped to success;
 *  - a volume root must be recognisable, because removing one without Force is refused;
 *  - copying a directory must fail instead of "succeeding" with zero bytes: fread reports EOF
 *    and a read error the same way on POSIX, so a directory copy wrote an empty file. */
static void test_fs_semantics(void) {
  const char *dir = "unit-fs-dir";
  const char *file = "unit-fs-dir/child.txt";
  const char *payload = "unit";
  int64_t written = 0;

  (void)sliver_fs_remove(dir, 1, 1);
  (void)sliver_fs_remove("unit-fs-copy.bin", 0, 1);
  expect_int("mkdir creates a directory", sliver_fs_mkdir(dir), 0);
  expect_int("mkdir of an existing directory is success", sliver_fs_mkdir(dir), 0);
  expect_int("write the colliding file", sliver_fs_write_chunk(file, payload, 4, 1), 0);
  expect_int("mkdir over an existing file fails", sliver_fs_mkdir(file), -1);
  /* mkdir (console) is os.MkdirAll: a missing parent chain is created in one call. */
  expect_int("mkdirs creates the whole missing chain", sliver_fs_mkdirs("unit-fs-dir/a/b/c"), 0);
  expect_int("mkdirs: middle component is a directory", sliver_fs_is_dir("unit-fs-dir/a/b"), 1);
  expect_int("mkdirs: deepest component is a directory", sliver_fs_is_dir("unit-fs-dir/a/b/c"), 1);
  expect_int("mkdirs over an existing directory chain is success", sliver_fs_mkdirs("unit-fs-dir/a/b/c"), 0);
  expect_int("mkdirs under an existing file fails", sliver_fs_mkdirs("unit-fs-dir/child.txt/x"), -1);
  (void)sliver_fs_remove("unit-fs-dir/a", 1, 1);
  expect_int("copying a directory fails", sliver_fs_copy(dir, "unit-fs-copy.bin", &written), -1);

  {
    char cwd[512];
    if (sliver_fs_getcwd(cwd, sizeof(cwd)) == 0) {
#if defined(_WIN32)
      char root[8];
      char sub[600];
      (void)snprintf(root, sizeof(root), "%c:\\", cwd[0]);
      expect_int("volume root of the current drive", sliver_fs_is_volume_root(root), 1);
      (void)snprintf(sub, sizeof(sub), "%s\\sub", cwd);
      expect_int("a directory under the root is not a root", sliver_fs_is_volume_root(sub), 0);
#else
      expect_int("volume root /", sliver_fs_is_volume_root("/"), 1);
      expect_int("a directory under / is not a root", sliver_fs_is_volume_root("/tmp"), 0);
#endif
    }
  }

  (void)sliver_fs_remove("unit-fs-copy.bin", 0, 1);
  expect_int("cleanup removes the tree", sliver_fs_remove(dir, 1, 1), 0);
  /* `env <name>` has to answer like os.Getenv: the lookup is case-insensitive on Windows and
   * case-sensitive on POSIX, so the helper is a platform fact worth pinning on both. */
  expect_int("env key compare: identical names", sliver_env_key_equal("PATH", "PATH"), 1);
#if defined(_WIN32)
  expect_int("env key compare is case-insensitive on Windows", sliver_env_key_equal("PATH", "path"), 1);
#else
  expect_int("env key compare is case-sensitive on POSIX", sliver_env_key_equal("PATH", "path"), 0);
#endif
  expect_int("env key compare: NULL is not equal", sliver_env_key_equal(NULL, "PATH"), 0);
}

/* --- registry ------------------------------------------------------------ */
/* Batch 2 of the command plan needs one assertion per registry command. ctest has to state the
 * same facts the peer asserts through RPC, and on POSIX it has to state that the RPC layer
 * refuses these messages *by name* - a silent success or a generic "could not read" would both
 * read as an implant bug.
 *
 * A normal host lets the process write HKCU\\Software. This build host runs children at Low
 * integrity, where the mandatory label on HKCU\\Software turns writes into ACCESS_DENIED while
 * reads keep working - exactly what the registry commands showed in the peer harness. Windows
 * labels HKCU\\Software\\Microsoft\\Internet Explorer\\LowRegistry Low for that very case, so the
 * round-trip runs there first and falls back to Software. The chosen root is printed, because a
 * green run must not be read as coverage it did not have. */
static void test_registry(void) {
#if defined(_WIN32)
  static const char *candidates[] = {
      "Software\\Microsoft\\Internet Explorer\\LowRegistry",
      "Software",
  };
  const char *hive = "HKCU";
  const char *path = NULL;
  const char *subkey = "SliverUnitCheck";
  const char *value_name = "SliverUnitValue";
  const char *want = "unit-value";
  char value[128];
  uint8_t binary[64];
  size_t binary_len = 0;
  uint32_t type = 0;
  char names[256][256];
  int n;
  int i;
  int found_value;
  int found_subkey;
  size_t ci;

  expect_int("registry: no message is unsupported on Windows",
             sliver_platform_unsupported_name(SLIVER_MSG_REGISTRY_READ_REQ) == NULL, 1);

  for (ci = 0; ci < sizeof(candidates) / sizeof(candidates[0]) && path == NULL; ++ci) {
    if (sliver_reg_create(hive, candidates[ci], "SliverUnitProbe") == 0) {
      (void)sliver_reg_delete(hive, candidates[ci], "SliverUnitProbe");
      path = candidates[ci];
    }
  }
  if (path == NULL) {
    printf("skip registry round-trip: this host refuses writes under both HKCU roots\n");
    return;
  }
  printf("ok   registry: round-trip root HKCU\\\\%s\n", path);

  (void)sliver_reg_delete(hive, path, value_name);
  (void)sliver_reg_delete(hive, path, subkey);

  expect_int("registry: create key", sliver_reg_create(hive, path, subkey), 0);
  expect_int("registry: write string",
             sliver_reg_write(hive, path, value_name, SLIVER_REG_STRING, want, NULL, 0, 0, 0), 0);

  value[0] = 0;
  expect_int("registry: read string",
             sliver_reg_read(hive, path, value_name, value, sizeof(value), binary, sizeof(binary),
                             &binary_len, &type),
             0);
  expect_str("registry: value round-trips", value, want);
  expect_int("registry: type is STRING", (long)type, SLIVER_REG_STRING);

  found_value = 0;
  n = sliver_reg_values(hive, path, names, 256);
  for (i = 0; i < n; ++i) {
    if (strcmp(names[i], value_name) == 0) {
      found_value = 1;
    }
  }
  expect_int("registry: list-values contains the value", found_value, 1);

  found_subkey = 0;
  n = sliver_reg_subkeys(hive, path, names, 256);
  for (i = 0; i < n; ++i) {
    if (strcmp(names[i], subkey) == 0) {
      found_subkey = 1;
    }
  }
  expect_int("registry: list-subkeys contains the key", found_subkey, 1);

  expect_int("registry: delete value", sliver_reg_delete(hive, path, value_name), 0);
  expect_int("registry: reading the deleted value fails",
             sliver_reg_read(hive, path, value_name, value, sizeof(value), binary, sizeof(binary),
                             &binary_len, &type),
             -1);

  expect_int("registry: delete key", sliver_reg_delete(hive, path, subkey), 0);
  found_subkey = 0;
  n = sliver_reg_subkeys(hive, path, names, 256);
  for (i = 0; i < n; ++i) {
    if (strcmp(names[i], subkey) == 0) {
      found_subkey = 1;
    }
  }
  expect_int("registry: the deleted key is gone", found_subkey, 0);
#else
  static const uint32_t ids[] = {
      SLIVER_MSG_REGISTRY_READ_REQ,        SLIVER_MSG_REGISTRY_WRITE_REQ,
      SLIVER_MSG_REGISTRY_CREATE_KEY_REQ,  SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ,
      SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, SLIVER_MSG_REGISTRY_DELETE_KEY_REQ,
      SLIVER_MSG_REGISTRY_READ_HIVE_REQ};
  size_t i;
  for (i = 0; i < sizeof(ids) / sizeof(ids[0]); ++i) {
    const char *name = sliver_platform_unsupported_name(ids[i]);
    if (name == NULL || name[0] == 0) {
      printf("FAIL registry: message %u is not named as unsupported\n", ids[i]);
      failures++;
    } else {
      printf("ok   registry: %u -> \"%s: unsupported on this platform\"\n", ids[i], name);
    }
  }
#endif
}

int main(void) {
  printf("== platform units ==\n");
  test_resolve_exe();
  test_fs_semantics();
  test_registry();
#if defined(_WIN32)
  test_env_block();
#endif
  test_dns_resolvers();
#if !defined(_WIN32)
  test_child_fd_hygiene();
#endif
#if defined(_WIN32)
  test_build_cmdline();
#endif
  if (failures != 0) {
    printf("\n%d failure(s)\n", failures);
    return 1;
  }
  printf("\nall platform unit checks passed\n");
  return 0;
}
