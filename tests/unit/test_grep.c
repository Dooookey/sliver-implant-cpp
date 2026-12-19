/* tests/unit/test_grep.c - the grep RPC (MsgGrepReq -> MsgGrepReq) end to end.
 *
 * Covers what the console actually sends:
 *   - plain substring / regex match on one file (positions per line, LineNumber/Line),
 *   - `-i` -> Go regexp `(?i)` prefix,
 *   - `-e` -> Go regexp `(^|\s)hello(\s|$)`,
 *   - before/after context lines,
 *   - directory search without and with Recursive (nested subdirectory),
 *   - invalid regex -> Response.Err "There was a problem with the supplied search pattern: ...",
 *   - no match -> zero FileResults, no error.
 */
#include "sliver/proto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <direct.h>
#define TEST_MKDIR(p) _mkdir(p)
#define TEST_RMDIR(p) _rmdir(p)
#else
#include <unistd.h>
#define TEST_MKDIR(p) mkdir((p), 0755)
#define TEST_RMDIR(p) rmdir(p)
#endif

int handle_grep_v2(const sliver_envelope_t *req, sliver_buf_t *out);

static int failures = 0;

static void check(int cond, const char *what) {
  if (cond) {
    printf("ok   %s\n", what);
  } else {
    printf("FAIL %s\n", what);
    failures++;
  }
}

static int write_file(const char *path, const char *content) {
  FILE *f = fopen(path, "wb");
  if (f == NULL) {
    return -1;
  }
  (void)fwrite(content, 1, strlen(content), f);
  (void)fclose(f);
  return 0;
}

typedef struct {
  int files;
  int hits;
  int positions;
  int lines[64];
  int line_count;
  int before_count;
  int after_count;
  char keys[8][256];
  int key_count;
  char err[256];
} grep_summary_t;

static void summary_reset(grep_summary_t *s) {
  memset(s, 0, sizeof(*s));
}

static void parse_result_msg(const uint8_t *data, size_t len, grep_summary_t *s) {
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 0) {
      uint64_t v = 0;
      if (sliver_reader_varint(&r, &v) != 0) break;
      s->hits++;
      if (s->line_count < 64) {
        s->lines[s->line_count++] = (int)v;
      }
      continue;
    }
    if (field == 2 && wire == 2) {
      const uint8_t *p = NULL;
      size_t n = 0;
      if (sliver_reader_bytes(&r, &p, &n) != 0) break;
      s->positions++;
      continue;
    }
    if (field == 4 && wire == 2) {
      s->before_count++;
      if (sliver_reader_skip(&r, wire) != 0) break;
      continue;
    }
    if (field == 5 && wire == 2) {
      s->after_count++;
      if (sliver_reader_skip(&r, wire) != 0) break;
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) break;
  }
}

static void parse_file_value(const uint8_t *data, size_t len, grep_summary_t *s) {
  sliver_reader_t r;
  uint32_t field, wire;
  sliver_reader_init(&r, data, len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      const uint8_t *p = NULL;
      size_t n = 0;
      if (sliver_reader_bytes(&r, &p, &n) != 0) break;
      parse_result_msg(p, n, s);
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) break;
  }
}

static void parse_grep_resp(const sliver_buf_t *resp, grep_summary_t *s) {
  sliver_reader_t r;
  uint32_t field, wire;
  summary_reset(s);
  sliver_reader_init(&r, resp->data, resp->len);
  while (sliver_reader_next(&r, &field, &wire) == 0) {
    if (field == 1 && wire == 2) {
      const uint8_t *ep = NULL;
      size_t en = 0;
      sliver_reader_t e;
      uint32_t ef, ew;
      int have_key = 0;
      if (sliver_reader_bytes(&r, &ep, &en) != 0) break;
      s->files++;
      sliver_reader_init(&e, ep, en);
      while (sliver_reader_next(&e, &ef, &ew) == 0) {
        if (ef == 1 && ew == 2) {
          const uint8_t *kp = NULL;
          size_t kn = 0;
          if (sliver_reader_bytes(&e, &kp, &kn) != 0) break;
          if (s->key_count < 8) {
            size_t c = kn < 255 ? kn : 255;
            memcpy(s->keys[s->key_count], kp, c);
            s->keys[s->key_count][c] = 0;
            s->key_count++;
          }
          have_key = 1;
          continue;
        }
        if (ef == 2 && ew == 2) {
          const uint8_t *vp = NULL;
          size_t vn = 0;
          if (sliver_reader_bytes(&e, &vp, &vn) != 0) break;
          (void)have_key;
          parse_file_value(vp, vn, s);
          continue;
        }
        if (sliver_reader_skip(&e, ew) != 0) break;
      }
      continue;
    }
    if (field == 9 && wire == 2) {
      const uint8_t *rp = NULL;
      size_t rn = 0;
      sliver_reader_t rr;
      uint32_t rf, rw;
      if (sliver_reader_bytes(&r, &rp, &rn) != 0) break;
      sliver_reader_init(&rr, rp, rn);
      while (sliver_reader_next(&rr, &rf, &rw) == 0) {
        if (rf == 1 && rw == 2) {
          const uint8_t *tp = NULL;
          size_t tn = 0;
          if (sliver_reader_bytes(&rr, &tp, &tn) == 0) {
            size_t c = tn < sizeof(s->err) - 1 ? tn : sizeof(s->err) - 1;
            memcpy(s->err, tp, c);
            s->err[c] = 0;
          }
          continue;
        }
        if (sliver_reader_skip(&rr, rw) != 0) break;
      }
      continue;
    }
    if (sliver_reader_skip(&r, wire) != 0) break;
  }
}

static void do_grep(const char *pattern, const char *path, int recursive, int before, int after,
                    grep_summary_t *s) {
  sliver_buf_t req;
  sliver_buf_t out;
  sliver_envelope_t env;

  sliver_buf_init(&req);
  (void)sliver_buf_put_string(&req, 1, pattern);
  (void)sliver_buf_put_string(&req, 2, path);
  if (recursive) {
    (void)sliver_buf_put_tag(&req, 3, 0);
    (void)sliver_buf_put_varint(&req, 1);
  }
  if (before) {
    (void)sliver_buf_put_tag(&req, 4, 0);
    (void)sliver_buf_put_varint(&req, (uint64_t)before);
  }
  if (after) {
    (void)sliver_buf_put_tag(&req, 5, 0);
    (void)sliver_buf_put_varint(&req, (uint64_t)after);
  }
  memset(&env, 0, sizeof(env));
  env.data = req.data;
  env.data_len = req.len;
  sliver_buf_init(&out);
  (void)handle_grep_v2(&env, &out);
  parse_grep_resp(&out, s);
  sliver_buf_free(&req);
  sliver_buf_free(&out);
}

static int has_line(const grep_summary_t *s, int line) {
  int i;
  for (i = 0; i < s->line_count; ++i) {
    if (s->lines[i] == line) {
      return 1;
    }
  }
  return 0;
}

int main(void) {
  const char *dir = "sliver_grep_test";
  const char *afile = "sliver_grep_test/a.txt";
  const char *sub = "sliver_grep_test/sub";
  const char *bfile = "sliver_grep_test/sub/b.txt";
  grep_summary_t s;

  (void)TEST_RMDIR(afile);
  (void)TEST_RMDIR(bfile);
  (void)TEST_RMDIR(sub);
  (void)TEST_RMDIR(dir);
  if (TEST_MKDIR(dir) != 0 || write_file(afile, "line1 alpha\nline2 HELLO world\nline3 beta\nline4 hello\nline5 gamma\n") != 0) {
    printf("FAIL setup base dir\n");
    return 1;
  }
  if (TEST_MKDIR(sub) != 0 || write_file(bfile, "top\nhello sub\nend\n") != 0) {
    printf("FAIL setup sub dir\n");
    return 1;
  }

  /* 1. plain pattern, single file: one hit on line 4, one position span */
  do_grep("hello", afile, 0, 0, 0, &s);
  check(s.err[0] == 0, "plain: no error");
  check(s.files == 1 && s.hits == 1 && has_line(&s, 4), "plain: 1 file, 1 hit on line 4");
  check(s.positions == 1, "plain: one position span for the match");

  /* 2. -i -> Go regexp prefix (?i): both HELLO (line 2) and hello (line 4) */
  do_grep("(?i)hello", afile, 0, 0, 0, &s);
  check(s.err[0] == 0 && s.hits == 2 && has_line(&s, 2) && has_line(&s, 4),
        "(?i): HELLO line 2 + hello line 4");

  /* 3. context lines: before 1 = line3, after 1 = line5 */
  do_grep("hello", afile, 0, 1, 1, &s);
  check(s.hits == 1 && s.before_count == 1 && s.after_count == 1, "context: before 1 + after 1");

  /* 4. -e style pattern from the client: (^|\s)hello(\s|$) */
  do_grep("(^|\\s)hello(\\s|$)", afile, 0, 0, 0, &s);
  check(s.err[0] == 0 && s.hits == 1 && has_line(&s, 4), "exact: line 4 matched");

  /* 5. directory without recursion: only a.txt (sub/b.txt must not be found) */
  do_grep("hello", dir, 0, 0, 0, &s);
  check(s.err[0] == 0 && s.files >= 1 && s.hits == 1 && has_line(&s, 4),
        "dir non-recursive: only a.txt line 4");

  /* 6. directory recursive: a.txt line 4 and sub/b.txt line 2 */
  do_grep("hello", dir, 1, 0, 0, &s);
  check(s.err[0] == 0 && s.files >= 2 && s.hits == 2 && has_line(&s, 4) && has_line(&s, 2),
        "dir recursive: a.txt line 4 + sub/b.txt line 2");

  /* 7. invalid regex -> Go wording in Response.Err */
  do_grep("(", afile, 0, 0, 0, &s);
  check(strstr(s.err, "There was a problem with the supplied search pattern") != NULL,
        "invalid regex: error message");

  /* 8. no match: empty results, no error */
  do_grep("zzz_no_such_text", afile, 0, 0, 0, &s);
  check(s.err[0] == 0 && s.hits == 0 && s.positions == 0, "no match: zero hits, no error");

  /* 9. digit + word class escapes */
  do_grep("line[0-9] (beta|gamma)", afile, 0, 0, 0, &s);
  check(s.err[0] == 0 && s.hits == 2, "class+alt: line3 beta + line5 gamma");

  (void)remove(afile);
  (void)remove(bfile);
  (void)TEST_RMDIR(sub);
  (void)TEST_RMDIR(dir);

  if (failures == 0) {
    printf("grep checks passed\n");
    return 0;
  }
  printf("%d grep check(s) failed\n", failures);
  return 1;
}
