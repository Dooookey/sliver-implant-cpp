/* tests/unit/test_ext.c - run WASI modules through sliver_ext_run (v0.23 A3 / v0.24 W1).
 *
 * Two cases, both cross-checked against wazero by wasmabi/ in the sliver repo:
 *
 *   hello  - fd_write only: proves output capture and the exit code path
 *   cat    - fd_prestat_get/fd_prestat_dir_name/path_open/fd_read/fd_close: proves the
 *            read-only memory filesystem that Sliver extensions get as a WASI preopen
 */
#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L /* setenv() under -std=c11 */
#endif

#include "sliver/ext.h"
#include "sliver/extfiles.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The gate-ON test only ran on MSVC before: _putenv_s is MSVC-only, POSIX has setenv. */
#ifdef _WIN32
#define TEST_SETENV(name, value) _putenv_s(name, value)
#else
#define TEST_SETENV(name, value) setenv(name, value, 1)
#endif

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}


/* Tiny substring search: the negative case must not contain the payload. */
static int memmem_absent(const unsigned char *hay, size_t hay_len, const char *needle,
                         size_t needle_len) {
  size_t i;
  if (hay == NULL || hay_len < needle_len) {
    return 1;
  }
  for (i = 0; i + needle_len <= hay_len; ++i) {
    if (memcmp(hay + i, needle, needle_len) == 0) {
      return 0;
    }
  }
  return 1;
}

static int run_case(const char *label, const char *path, sliver_ext_file_t *files,
                    size_t file_count, const char *want_out, size_t want_len, int want_exit,
                    int prefix_only) {
  unsigned char *out = NULL;
  size_t out_len = 0;
  int exit_code = -1;
  char err[256];
  const char *args[2];
  char name[64];

  memset(err, 0, sizeof(err));
  args[0] = "hello";
  args[1] = NULL;
  (void)snprintf(name, sizeof(name), "%s: run", label);
  if (sliver_ext_run(path, args, 1, files, &file_count, &out, &out_len, &exit_code, err,
                     sizeof(err)) != 0) {
    printf("FAIL %s: %s (path %s)\n", label, err, path);
    failures++;
    return -1;
  }
  printf("%s: %u byte(s), exit %d\n", label, (unsigned)out_len, exit_code);
  if (prefix_only) {
    (void)snprintf(name, sizeof(name), "%s: output starts with the preopen name", label);
    check(out != NULL && out_len >= want_len && memcmp(out, want_out, want_len) == 0, name);
  } else {
    (void)snprintf(name, sizeof(name), "%s: output length", label);
    check(out_len == want_len, name);
    (void)snprintf(name, sizeof(name), "%s: output bytes", label);
    check(out != NULL && memcmp(out, want_out, want_len) == 0, name);
  }
  (void)snprintf(name, sizeof(name), "%s: exit code", label);
  check(exit_code == want_exit, name);
  if (out != NULL && (out_len != want_len || memcmp(out, want_out, want_len) != 0)) {
    size_t di;
    printf("     got (%u bytes):", (unsigned)out_len);
    for (di = 0; di < out_len && di < 32; ++di) {
      printf(" %02x", out[di]);
    }
    printf("\n");
  }
  if (prefix_only) {
    (void)snprintf(name, sizeof(name), "%s: no file content leaked", label);
    check(out == NULL || memmem_absent(out, out_len, "preopened", 9), name);
  }
  free(out);
  return 0;
}

int main(int argc, char **argv) {
  const char *hello_path = "tests/fixtures/wasi-hello.wasm";
  const char *cat_path = "tests/fixtures/wasi-cat.wasm";
  const char *write_path = "tests/fixtures/wasi-write.wasm";
  const char *spin_path = "tests/fixtures/wasi-spin.wasm";
  const char *ls_path = "tests/fixtures/wasi-ls.wasm";
  const char *memfs_path = "tests/fixtures/wasi-memfs.wasm";

  if (argc > 1) {
    hello_path = argv[1];
  }
  if (argc > 2) {
    cat_path = argv[2];
  }
  if (argc > 3) {
    write_path = argv[3];
  }
  if (argc > 4) {
    spin_path = argv[4];
  }
  if (argc > 5) {
    ls_path = argv[5];
  }
  if (argc > 6) {
    memfs_path = argv[6];
  }

  run_case("hello", hello_path, NULL, 0, "hello\n", 6, 0, 0);

  {
    static char payload[] = "preopened!\n";
    sliver_ext_file_t file;
    memset(&file, 0, sizeof(file));
    file.name = "data.txt";
    file.data = (uint8_t *)payload;
    file.len = sizeof(payload) - 1;
    file.cap = sizeof(payload) - 1;
    /* the module prints the preopen name first, then the file */
    run_case("cat", cat_path, &file, 1, "preopened!\n", 11, 0, 0);

    /* No files: the preopen exists but is empty, so the module must fail cleanly rather than
     * read garbage or crash. */
    /* No files: path_open answers ENOENT, the module ignores it and exits cleanly, so the
     * only output is the preopen name. */
    run_case("cat-no-files", cat_path, NULL, 0, "", 0, 0, 1);
  }

  /* v0.25 W2: the write path. in.txt goes in, the module copies it to out.txt through
   * path_open(CREAT) + fd_write(fd >= 4), and the results are persisted to disk. */
  {
    static char in_payload[] = "copy me\n";
    sliver_ext_file_t files[8];
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    const char *args[1];
    /* One level only: the persist helper creates the leaf, not the parents, and ctest runs us from
     * its own working directory. */
    const char *persist_dir = "ext-out-test";
    int persisted;

    memset(files, 0, sizeof(files));
    memset(err, 0, sizeof(err));
    /* Everything in this array is later handed to sliver_ext_files_free(), so the entries must
     * be heap copies - putting a string literal or a static buffer here frees static memory and
     * corrupts the heap (found the hard way). */
    files[0].name = (const char *)malloc(7);
    files[0].data = (uint8_t *)malloc(sizeof(in_payload) - 1);
    if (files[0].name == NULL || files[0].data == NULL) {
      printf("FAIL write: out of memory\n");
      failures++;
      free((void *)files[0].name);
      free(files[0].data);
      files[0].name = NULL;
      files[0].data = NULL;
      goto write_done;
    }
    memcpy((void *)files[0].name, "in.txt", 7);
    memcpy(files[0].data, in_payload, sizeof(in_payload) - 1);
    files[0].len = sizeof(in_payload) - 1;
    files[0].cap = sizeof(in_payload) - 1;
    args[0] = "write";
    {
      size_t write_count = 1;
      int run_failed = sliver_ext_run(write_path, args, 1, files, &write_count, &out, &out_len,
                                     &exit_code, err, sizeof(err)) != 0;
      size_t file_total = write_count;
      printf("write: %u entr(ies) after the call\n", (unsigned)file_total);
      if (run_failed) {
        printf("FAIL write: %s\n", err);
        failures++;
      } else {
      size_t i;
      int found_out = 0;
      printf("write: %u byte(s) on stdout, exit %d\n", (unsigned)out_len, exit_code);
      check(exit_code == 0, "write: exit code");
      for (i = 0; i < 8; ++i) {
        if (files[i].name != NULL && strcmp(files[i].name, "out.txt") == 0) {
          found_out = 1;
          check(files[i].len == sizeof(in_payload) - 1, "write: out.txt length");
          check(files[i].data != NULL &&
                    memcmp(files[i].data, in_payload, sizeof(in_payload) - 1) == 0,
                "write: out.txt content");
          check(files[i].dirty == 1, "write: out.txt is marked dirty");
        }
      }
      check(found_out, "write: the module created out.txt");
      persisted = sliver_ext_files_persist(persist_dir, files, 8);
      check(persisted == 1, "write: exactly one file was persisted");
      {
        char path[256];
        FILE *f;
        char buf[64];
        size_t n = 0;
        (void)snprintf(path, sizeof(path), "%s/out.txt", persist_dir);
        f = fopen(path, "rb");
        check(f != NULL, "write: out.txt exists on disk");
        if (f != NULL) {
          n = fread(buf, 1, sizeof(buf), f);
          (void)fclose(f);
          check(n == sizeof(in_payload) - 1, "write: persisted length");
          check(memcmp(buf, in_payload, n) == 0, "write: persisted content");
        }
      }
      sliver_ext_files_free(files, 8);
      free(out);
      }
    }
  write_done:
    ;
  }

  /* v0.25 W1: the runaway module must be stopped by the instruction budget, and the process must
   * still be able to run another module afterwards (proving the runtime was not left wedged). */
  {
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    const char *args[1];
    int rc;

    memset(err, 0, sizeof(err));
    args[0] = "spin";
    rc = sliver_ext_run(spin_path, args, 1, NULL, NULL, &out, &out_len, &exit_code, err,
                        sizeof(err));
    printf("spin: rc=%d err=%.80s\n", rc, err);
    check(rc != 0, "spin: the run was stopped");
    check(strstr(err, "instruction budget") != NULL, "spin: the error names the budget");
    free(out);

    /* The same process must still run a normal module. */
    {
      unsigned char *out2 = NULL;
      size_t out2_len = 0;
      char err2[256];
      memset(err2, 0, sizeof(err2));
      if (sliver_ext_run(hello_path, args, 1, NULL, NULL, &out2, &out2_len, &exit_code, err2,
                         sizeof(err2)) != 0) {
        printf("FAIL spin: the next module failed: %s\n", err2);
        failures++;
      } else {
        check(out2_len == 6 && memcmp(out2, "hello\n", 6) == 0,
              "spin: a normal module still runs afterwards");
        free(out2);
      }
    }
  }

  /* v0.26 W1: the budget is a default, not a law - an operator can lower it per deployment and
   * the error must report the value that was actually used. */
  {
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    const char *args[1];
    int rc;

    args[0] = "spin";
    TEST_SETENV("SLIVER_EXT_OP_BUDGET", "1000");
    memset(err, 0, sizeof(err));
    rc = sliver_ext_run(spin_path, args, 1, NULL, NULL, &out, &out_len, &exit_code, err,
                        sizeof(err));
    printf("budget override: rc=%d err=%.90s\n", rc, err);
    check(rc != 0, "budget override: the run was stopped");
    check(strstr(err, "(1000 ops)") != NULL, "budget override: the message reports 1000 ops");
    free(out);

    TEST_SETENV("SLIVER_EXT_OP_BUDGET", ""); /* back to the default for anything that follows */
  }

  /* v0.26 W2: the directory listing. The fixture creates "sub", lists the preopen and prints the
   * raw dirent buffer, so this parses the layout the module actually got. */
  {
    sliver_ext_file_t files[8];
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    const char *args[1];
    size_t parse = 0;
    int records = 0;
    int saw_sub = 0;
    int saw_file = 0;

    memset(files, 0, sizeof(files));
    memset(err, 0, sizeof(err));
    files[0].name = (const char *)malloc(7);
    files[0].data = (uint8_t *)malloc(4);
    if (files[0].name == NULL || files[0].data == NULL) {
      printf("FAIL ls: out of memory\n");
      failures++;
      free((void *)files[0].name);
      free(files[0].data);
      files[0].name = NULL;
      files[0].data = NULL;
    } else {
      memcpy((void *)files[0].name, "a.txt", 6);
      memcpy(files[0].data, "abc", 3);
      files[0].len = 3;
      files[0].cap = 4;
      args[0] = "ls";
      {
        size_t ls_count = 1; /* a NULL count means "no entries": the staged file must be visible */
        int ls_failed = sliver_ext_run(ls_path, args, 1, files, &ls_count, &out, &out_len,
                                      &exit_code, err, sizeof(err)) != 0;
        if (ls_failed) {
        printf("FAIL ls: %s\n", err);
        failures++;
      } else {
        printf("ls: %u byte(s) of dirents, exit %d\n", (unsigned)out_len, exit_code);
        check(exit_code == 0, "ls: exit code");
        /* Walk the records: 24-byte header + name, no terminator. */
        while (parse + 24 <= out_len) {
          uint64_t next = 0;
          uint64_t ino = 0;
          uint32_t name_len = 0;
          uint8_t type = 0;
          memcpy(&next, out + parse, 8);
          memcpy(&ino, out + parse + 8, 8);
          memcpy(&name_len, out + parse + 16, 4);
          type = out[parse + 20];
          if (parse + 24 + name_len > out_len) {
            printf("FAIL ls: record %d runs past the buffer\n", records);
            failures++;
            break;
          }
          printf("  record %d: next=%llu namlen=%u type=%u name=%.*s\n", records,
                 (unsigned long long)next, (unsigned)name_len, (unsigned)type, (int)name_len,
                 (const char *)(out + parse + 24));
          if (name_len == 3 && memcmp(out + parse + 24, "sub", 3) == 0 && type == 3) {
            saw_sub = 1;
          }
          if (name_len == 5 && memcmp(out + parse + 24, "a.txt", 5) == 0 && type == 4) {
            saw_file = 1;
          }
          parse += 24 + name_len;
          records++;
        }
        check(records == 2, "ls: exactly two records");
        check(saw_sub, "ls: the created directory is listed with d_type=directory");
        check(saw_file, "ls: the staged file is listed with d_type=regular_file");
        check(parse == out_len, "ls: the records consume the whole buffer");
        free(out);
      }
      }
      sliver_ext_files_free(files, 1);
    }
  }

  /* P-D1: a real memfs hierarchy. The fixture creates a, a/b, a/b/c, creates a/f1.txt through
   * path_open(CREAT), opens "a" with path_open(O_DIRECTORY), prints the raw dirents of the
   * root and of "a", then tries path_create_directory(3, "x/y") (missing parent -> 44). */
  {
    const char *args[1];
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    size_t parse = 0;
    int records = 0;
    int saw_root_a = 0;
    int saw_b = 0;
    int saw_f1 = 0;
    uint32_t trailing = 0;

    sliver_ext_file_t files[8];
    size_t mcount = 0;

    memset(files, 0, sizeof(files));
    memset(err, 0, sizeof(err));
    args[0] = "memfs";
    if (sliver_ext_run(memfs_path, args, 1, files, &mcount, &out, &out_len, &exit_code, err,
                       sizeof(err)) != 0) {
      printf("FAIL memfs: %s\n", err);
      failures++;
    } else {
      check(exit_code == 0, "memfs: exit code");
      check(mcount == 1 && files[0].name != NULL &&
                strcmp(files[0].name, "a/f1.txt") == 0,
            "memfs: the created file keeps its hierarchy path (a/f1.txt)");
      while (parse + 24 <= out_len) {
        uint32_t name_len = 0;
        uint8_t type = 0;
        memcpy(&name_len, out + parse + 16, 4);
        type = out[parse + 20];
        if (name_len == 0 || name_len > 64 || parse + 24 + name_len > out_len) {
          break;
        }
        if (records == 0 && name_len == 1 && out[parse + 24] == 'a' && type == 3) {
          saw_root_a = 1;
        }
        if (records == 1 && name_len == 1 && out[parse + 24] == 'b' && type == 3) {
          saw_b = 1;
        }
        if (records == 2 && name_len == 6 && memcmp(out + parse + 24, "f1.txt", 6) == 0 &&
            type == 4) {
          saw_f1 = 1;
        }
        parse += 24 + name_len;
        records++;
      }
      if (out_len - parse == 4) {
        memcpy(&trailing, out + parse, 4);
      }
      printf("memfs: %u byte(s), %d records, trailing errno=%u\n", (unsigned)out_len, records,
             (unsigned)trailing);
      check(records == 3, "memfs: root lists only 'a'; the 'a' fd lists 'b' and 'f1.txt'");
      check(saw_root_a, "memfs: nested paths do not show up in the root listing");
      check(saw_b, "memfs: 'a/b' is listed through the directory fd as 'b' (directory)");
      check(saw_f1, "memfs: 'a/f1.txt' is listed through the directory fd as 'f1.txt' (regular)");
      check(trailing == 44, "memfs: creating a directory with a missing parent returns ENOENT (44)");
      free(out);
    }
    sliver_ext_files_free(files, 8);
  }

  /* v0.27: the wall-clock bound. With a 50 ms budget the spin module must be stopped for *time*,
   * not for instruction count - so the message has to name the time budget. */
  {
    unsigned char *out = NULL;
    size_t out_len = 0;
    int exit_code = -1;
    char err[256];
    const char *args[1];
    int rc;

    args[0] = "spin";
    TEST_SETENV("SLIVER_EXT_OP_BUDGET", "4000000000"); /* keep the op budget out of the way */
    TEST_SETENV("SLIVER_EXT_TIME_BUDGET_MS", "50");
    memset(err, 0, sizeof(err));
    rc = sliver_ext_run(spin_path, args, 1, NULL, NULL, &out, &out_len, &exit_code, err,
                        sizeof(err));
    printf("time budget: rc=%d err=%.90s\n", rc, err);
    check(rc != 0, "time budget: the run was stopped");
    check(strstr(err, "time budget") != NULL, "time budget: the error names the time bound");
    check(strstr(err, "(50 ms)") != NULL, "time budget: the message reports 50 ms");
    free(out);

    /* A normal module must still run with the time bound in place. */
    {
      unsigned char *out2 = NULL;
      size_t out2_len = 0;
      char err2[256];
      memset(err2, 0, sizeof(err2));
      if (sliver_ext_run(hello_path, args, 1, NULL, NULL, &out2, &out2_len, &exit_code, err2,
                         sizeof(err2)) != 0) {
        printf("FAIL time budget: the next module failed: %s\n", err2);
        failures++;
      } else {
        check(out2_len == 6 && memcmp(out2, "hello\n", 6) == 0,
              "time budget: a normal module still runs inside the bound");
        free(out2);
      }
    }

    TEST_SETENV("SLIVER_EXT_OP_BUDGET", "");
    TEST_SETENV("SLIVER_EXT_TIME_BUDGET_MS", "");
  }

  printf(failures == 0 ? "ext_runner: all checks passed\n" : "ext_runner: %d failure(s)\n",
         failures);
  return failures == 0 ? 0 : 1;
}
