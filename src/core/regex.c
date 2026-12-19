/* src/core/regex.c - small self-contained Go-regexp subset for the grep RPC.
 *
 * Why not POSIX regcomp: MSVC has no <regex.h>; glibc/musl/mingw differ in flags and in
 * whether they even have the header. The grep handler only needs line matching with the
 * constructs the console actually produces (`(?i)` for -i, `(^|\s)`/`(\s|$)` for -e, plain
 * regexps), so a tiny AST + bytecode VM is enough and is identical on every toolchain.
 */
#include "sliver/regex.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* AST                                                                       */
/* ------------------------------------------------------------------------- */

typedef enum {
  RX_EMPTY = 0,
  RX_CHAR,
  RX_ANY,
  RX_CLASS,
  RX_BOL,
  RX_EOL,
  RX_WORDB,
  RX_NWORDB,
  RX_SEQ,
  RX_ALT,
  RX_REP
} rx_type_t;

typedef struct rx_node rx_node_t;
struct rx_node {
  rx_type_t type;
  unsigned char ch;
  int icase;
  unsigned char set[32];
  rx_node_t **kids;
  int nkids;
  rx_node_t *child;
  int min;
  int max; /* -1 = unbounded */
};

static void rx_class_add(unsigned char set[32], int c, int icase) {
  if (c < 0 || c > 255) {
    return;
  }
  set[c >> 3] |= (unsigned char)(1u << (c & 7));
  if (icase) {
    int lo = tolower(c);
    int up = toupper(c);
    set[lo >> 3] |= (unsigned char)(1u << (lo & 7));
    set[up >> 3] |= (unsigned char)(1u << (up & 7));
  }
}

static int rx_is_word(int c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

static void rx_free(rx_node_t *n) {
  int i;
  if (n == NULL) {
    return;
  }
  for (i = 0; i < n->nkids; ++i) {
    rx_free(n->kids[i]);
  }
  free(n->kids);
  rx_free(n->child);
  free(n);
}

static rx_node_t *rx_new(rx_type_t type) {
  rx_node_t *n = (rx_node_t *)calloc(1, sizeof(rx_node_t));
  if (n != NULL) {
    n->type = type;
    n->max = 1;
    n->min = 1;
  }
  return n;
}

/* ------------------------------------------------------------------------- */
/* Parser                                                                    */
/* ------------------------------------------------------------------------- */

typedef struct {
  const char *p;
  size_t i;
  size_t n;
  int icase;
  char *err;
  size_t err_cap;
  int failed;
} rx_parse_t;

static void rx_error(rx_parse_t *ps, const char *msg) {
  if (!ps->failed && ps->err != NULL && ps->err_cap > 0) {
    (void)snprintf(ps->err, ps->err_cap, "%s", msg);
  }
  ps->failed = 1;
}

static rx_node_t *rx_parse_alt(rx_parse_t *ps);

static int rx_append(rx_node_t *parent, rx_node_t *kid) {
  rx_node_t **nk;
  nk = (rx_node_t **)realloc(parent->kids, sizeof(rx_node_t *) * (size_t)(parent->nkids + 1));
  if (nk == NULL) {
    rx_free(kid);
    return -1;
  }
  parent->kids = nk;
  parent->kids[parent->nkids++] = kid;
  return 0;
}

static int rx_hexval(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

/* Parses one escape sequence (ps->i points at the character after '\'). Returns the literal
 * character. For the built-in classes (\d, \s, ...) returns -1 and sets *class_out to a
 * pre-filled set. */
static int rx_parse_escape(rx_parse_t *ps, unsigned char set[32], int *is_class) {
  int c;
  *is_class = 0;
  if (ps->i >= ps->n) {
    rx_error(ps, "trailing backslash");
    return 0;
  }
  c = (unsigned char)ps->p[ps->i++];
  switch (c) {
    case 'd':
      *is_class = 1;
      rx_class_add(set, '0', 0);
      for (c = '0'; c <= '9'; ++c) rx_class_add(set, c, 0);
      rx_class_add(set, '0', 0);
      memset(set, 0, 32);
      for (c = '0'; c <= '9'; ++c) rx_class_add(set, c, 0);
      return 0;
    case 'D':
      memset(set, 0, 32);
      for (c = 0; c < 256; ++c) {
        if (c < '0' || c > '9') rx_class_add(set, c, 0);
      }
      *is_class = 1;
      return 0;
    case 'w':
      memset(set, 0, 32);
      for (c = 0; c < 256; ++c) {
        if (rx_is_word(c)) rx_class_add(set, c, 0);
      }
      *is_class = 1;
      return 0;
    case 'W':
      memset(set, 0, 32);
      for (c = 0; c < 256; ++c) {
        if (!rx_is_word(c)) rx_class_add(set, c, 0);
      }
      *is_class = 1;
      return 0;
    case 's':
      memset(set, 0, 32);
      rx_class_add(set, ' ', 0);
      rx_class_add(set, '\t', 0);
      rx_class_add(set, '\r', 0);
      rx_class_add(set, '\n', 0);
      rx_class_add(set, '\f', 0);
      rx_class_add(set, '\v', 0);
      *is_class = 1;
      return 0;
    case 'S':
      memset(set, 0, 32);
      for (c = 0; c < 256; ++c) {
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\f' && c != '\v') {
          rx_class_add(set, c, 0);
        }
      }
      *is_class = 1;
      return 0;
    case 'n': return '\n';
    case 'r': return '\r';
    case 't': return '\t';
    case 'f': return '\f';
    case 'v': return '\v';
    case 'x': {
      int h1, h2;
      if (ps->i + 1 < ps->n && (h1 = rx_hexval((unsigned char)ps->p[ps->i])) >= 0 &&
          (h2 = rx_hexval((unsigned char)ps->p[ps->i + 1])) >= 0) {
        ps->i += 2;
        return (h1 << 4) | h2;
      }
      return 'x';
    }
    default:
      return c;
  }
}

/* Parses a [...] class. ps->i points at '['. */
static rx_node_t *rx_parse_class(rx_parse_t *ps) {
  rx_node_t *n;
  int negate = 0;
  int first;

  ps->i++; /* '[' */
  if (ps->i < ps->n && ps->p[ps->i] == '^') {
    negate = 1;
    ps->i++;
  }
  n = rx_new(RX_CLASS);
  if (n == NULL) {
    rx_error(ps, "out of memory");
    return NULL;
  }
  first = 1;
  while (ps->i < ps->n) {
    int c = (unsigned char)ps->p[ps->i];
    if (c == ']' && !first) {
      ps->i++;
      break;
    }
    first = 0;
    if (c == '\\') {
      unsigned char esc[32];
      int is_class = 0;
      int i;
      ps->i++;
      memset(esc, 0, sizeof(esc));
      c = rx_parse_escape(ps, esc, &is_class);
      if (ps->failed) {
        rx_free(n);
        return NULL;
      }
      if (is_class) {
        for (i = 0; i < 256; ++i) {
          if (esc[i >> 3] & (1u << (i & 7))) {
            rx_class_add(n->set, i, ps->icase);
          }
        }
        continue;
      }
    }
    /* range? */
    if (ps->i + 1 < ps->n && ps->p[ps->i] == '-' && ps->p[ps->i + 1] != ']') {
      int hi = (unsigned char)ps->p[ps->i + 1];
      int k;
      ps->i += 2;
      if (hi == '\\' && ps->i < ps->n) {
        unsigned char esc[32];
        int is_class = 0;
        int hv;
        ps->i++;
        memset(esc, 0, sizeof(esc));
        hv = rx_parse_escape(ps, esc, &is_class);
        if (ps->failed) {
          rx_free(n);
          return NULL;
        }
        if (!is_class) {
          hi = hv;
        }
      }
      if (hi < c) {
        rx_error(ps, "invalid character class range");
        rx_free(n);
        return NULL;
      }
      for (k = c; k <= hi; ++k) {
        rx_class_add(n->set, k, ps->icase);
      }
      continue;
    }
    rx_class_add(n->set, c, ps->icase);
    ps->i++;
  }
  if (negate) {
    int i;
    for (i = 0; i < 32; ++i) {
      n->set[i] = (unsigned char)~n->set[i];
    }
    /* `[^...]` should not match newlines in Go unless (?s); lines here have no newlines. */
  }
  return n;
}

/* Parses a quantifier at ps->i if present; returns 0 when none. */
static int rx_parse_quant(rx_parse_t *ps, int *min, int *max) {
  int c;
  if (ps->i >= ps->n) {
    return 0;
  }
  c = (unsigned char)ps->p[ps->i];
  if (c == '*') {
    ps->i++;
    *min = 0;
    *max = -1;
    return 1;
  }
  if (c == '+') {
    ps->i++;
    *min = 1;
    *max = -1;
    return 1;
  }
  if (c == '?') {
    ps->i++;
    *min = 0;
    *max = 1;
    return 1;
  }
  if (c == '{') {
    size_t save = ps->i;
    int a = 0;
    int b = 0;
    int has_a = 0;
    int has_b = 0;
    ps->i++;
    while (ps->i < ps->n && ps->p[ps->i] >= '0' && ps->p[ps->i] <= '9') {
      a = a * 10 + (ps->p[ps->i] - '0');
      has_a = 1;
      ps->i++;
    }
    if (ps->i < ps->n && ps->p[ps->i] == ',') {
      ps->i++;
      while (ps->i < ps->n && ps->p[ps->i] >= '0' && ps->p[ps->i] <= '9') {
        b = b * 10 + (ps->p[ps->i] - '0');
        has_b = 1;
        ps->i++;
      }
    }
    if (ps->i < ps->n && ps->p[ps->i] == '}' && has_a) {
      ps->i++;
      *min = a;
      *max = has_b ? b : (ps->p[ps->i - 2] == ',' ? -1 : a);
      return 1;
    }
    ps->i = save;
  }
  return 0;
}

static rx_node_t *rx_parse_atom(rx_parse_t *ps) {
  int c;
  rx_node_t *n;

  if (ps->i >= ps->n) {
    return rx_new(RX_EMPTY);
  }
  c = (unsigned char)ps->p[ps->i];
  if (c == '(') {
    ps->i++;
    if (ps->i < ps->n && ps->p[ps->i] == '?') {
      /* flags group (?imsU) or non-capturing (?flags:...) */
      size_t j = ps->i + 1;
      int new_icase = ps->icase;
      int on = 1;
      int colon = 0;
      int closed = 0;
      while (j < ps->n) {
        int f = (unsigned char)ps->p[j];
        if (f == '-') {
          on = 0;
          j++;
          continue;
        }
        if (f == 'i') {
          new_icase = on ? 1 : 0;
          j++;
          continue;
        }
        if (f == 'm' || f == 's' || f == 'U') {
          j++;
          continue;
        }
        if (f == ':') {
          colon = 1;
          j++;
          break;
        }
        if (f == ')') {
          closed = 1;
          j++;
          break;
        }
        break;
      }
      if (closed && j <= ps->n) {
        /* standalone flags: applies to the remainder of the enclosing group */
        ps->icase = new_icase;
        ps->i = j;
        return rx_new(RX_EMPTY);
      }
      if (!colon) {
        /* not a flag group: treat '?' as a literal inside the group (unusual in practice) */
        ps->failed = 1;
        if (ps->err != NULL && ps->err_cap > 0) {
          (void)snprintf(ps->err, ps->err_cap, "unsupported group syntax");
        }
        return NULL;
      }
      /* scoped flags: (?i:...) */
      ps->i = j;
      {
        int save = ps->icase;
        rx_node_t *g;
        ps->icase = new_icase;
        g = rx_parse_alt(ps);
        ps->icase = save;
        if (g == NULL || ps->failed) {
          rx_free(g);
          return NULL;
        }
        if (ps->i < ps->n && ps->p[ps->i] == ')') {
          ps->i++;
        } else {
          rx_free(g);
          rx_error(ps, "missing )");
          return NULL;
        }
        return g;
      }
    }
    {
      rx_node_t *g = rx_parse_alt(ps);
      if (g == NULL || ps->failed) {
        rx_free(g);
        return NULL;
      }
      if (ps->i < ps->n && ps->p[ps->i] == ')') {
        ps->i++;
      } else {
        rx_free(g);
        rx_error(ps, "missing )");
        return NULL;
      }
      return g;
    }
  }
  if (c == '[') {
    return rx_parse_class(ps);
  }
  if (c == '.') {
    ps->i++;
    return rx_new(RX_ANY);
  }
  if (c == '^') {
    ps->i++;
    return rx_new(RX_BOL);
  }
  if (c == '$') {
    ps->i++;
    return rx_new(RX_EOL);
  }
  if (c == '\\') {
    unsigned char esc[32];
    int is_class = 0;
    int e;
    ps->i++;
    memset(esc, 0, sizeof(esc));
    e = rx_parse_escape(ps, esc, &is_class);
    if (ps->failed) {
      return NULL;
    }
    if (is_class) {
      int i;
      n = rx_new(RX_CLASS);
      if (n == NULL) {
        rx_error(ps, "out of memory");
        return NULL;
      }
      for (i = 0; i < 256; ++i) {
        if (esc[i >> 3] & (1u << (i & 7))) {
          rx_class_add(n->set, i, ps->icase);
        }
      }
      return n;
    }
    if (e == 'b' && ps->p[ps->i - 1] == 'b') {
      return rx_new(RX_WORDB);
    }
    if (e == 'B' && ps->p[ps->i - 1] == 'B') {
      return rx_new(RX_NWORDB);
    }
    n = rx_new(RX_CHAR);
    if (n == NULL) {
      rx_error(ps, "out of memory");
      return NULL;
    }
    n->ch = (unsigned char)e;
    n->icase = ps->icase;
    return n;
  }
  ps->i++;
  n = rx_new(RX_CHAR);
  if (n == NULL) {
    rx_error(ps, "out of memory");
    return NULL;
  }
  n->ch = (unsigned char)c;
  n->icase = ps->icase;
  return n;
}

/* Parses one term (atom + optional quantifier). */
static rx_node_t *rx_parse_rep(rx_parse_t *ps) {
  rx_node_t *atom = rx_parse_atom(ps);
  int min = 0, max = 0;
  if (atom == NULL || ps->failed) {
    return NULL;
  }
  if (rx_parse_quant(ps, &min, &max)) {
    rx_node_t *r = rx_new(RX_REP);
    if (r == NULL) {
      rx_free(atom);
      rx_error(ps, "out of memory");
      return NULL;
    }
    r->child = atom;
    r->min = min;
    r->max = max;
    /* lazy quantifier suffix: accepted, treated as greedy (grep only needs a match) */
    if (ps->i < ps->n && ps->p[ps->i] == '?') {
      ps->i++;
    }
    return r;
  }
  return atom;
}

/* concat := rep* until '|' ')' or end */
static rx_node_t *rx_parse_seq(rx_parse_t *ps) {
  rx_node_t *seq = rx_new(RX_SEQ);
  if (seq == NULL) {
    rx_error(ps, "out of memory");
    return NULL;
  }
  while (ps->i < ps->n && ps->p[ps->i] != '|' && ps->p[ps->i] != ')') {
    rx_node_t *t = rx_parse_rep(ps);
    if (t == NULL || ps->failed) {
      rx_free(t);
      rx_free(seq);
      return NULL;
    }
    if (rx_append(seq, t) != 0) {
      rx_free(seq);
      rx_error(ps, "out of memory");
      return NULL;
    }
  }
  return seq;
}

/* alt := seq ('|' seq)* */
static rx_node_t *rx_parse_alt(rx_parse_t *ps) {
  rx_node_t *alt = rx_new(RX_ALT);
  rx_node_t *first;
  if (alt == NULL) {
    rx_error(ps, "out of memory");
    return NULL;
  }
  first = rx_parse_seq(ps);
  if (first == NULL || ps->failed) {
    rx_free(first);
    rx_free(alt);
    return NULL;
  }
  if (rx_append(alt, first) != 0) {
    rx_free(alt);
    rx_error(ps, "out of memory");
    return NULL;
  }
  while (ps->i < ps->n && ps->p[ps->i] == '|') {
    rx_node_t *s;
    ps->i++;
    s = rx_parse_seq(ps);
    if (s == NULL || ps->failed) {
      rx_free(s);
      rx_free(alt);
      return NULL;
    }
    if (rx_append(alt, s) != 0) {
      rx_free(alt);
      rx_error(ps, "out of memory");
      return NULL;
    }
  }
  return alt;
}

/* ------------------------------------------------------------------------- */
/* Bytecode                                                                  */
/* ------------------------------------------------------------------------- */

typedef enum {
  OP_CHAR = 0,
  OP_ANY,
  OP_CLASS,
  OP_BOL,
  OP_EOL,
  OP_WORDB,
  OP_NWORDB,
  OP_SPLIT,
  OP_JMP,
  OP_MATCH
} rx_op_t;

typedef struct {
  unsigned char op;
  unsigned char ch;
  unsigned char icase;
  unsigned char set[32];
  int x;
  int y;
} rx_inst_t;

struct sliver_regex {
  rx_inst_t *code;
  int len;
  int cap;
};

static int rx_emit(sliver_regex_t *re, const rx_inst_t *inst) {
  if (re->len >= re->cap) {
    int ncap = re->cap == 0 ? 64 : re->cap * 2;
    rx_inst_t *nc = (rx_inst_t *)realloc(re->code, sizeof(rx_inst_t) * (size_t)ncap);
    if (nc == NULL) {
      return -1;
    }
    re->code = nc;
    re->cap = ncap;
  }
  re->code[re->len] = *inst;
  return re->len++;
}

static int rx_compile_node(sliver_regex_t *re, const rx_node_t *n) {
  rx_inst_t inst;
  int i;
  memset(&inst, 0, sizeof(inst));
  switch (n->type) {
    case RX_EMPTY:
      return 0;
    case RX_CHAR:
      inst.op = OP_CHAR;
      inst.ch = n->ch;
      inst.icase = (unsigned char)(n->icase ? 1 : 0);
      rx_emit(re, &inst);
      return 0;
    case RX_ANY:
      inst.op = OP_ANY;
      rx_emit(re, &inst);
      return 0;
    case RX_CLASS:
      inst.op = OP_CLASS;
      memcpy(inst.set, n->set, sizeof(inst.set));
      rx_emit(re, &inst);
      return 0;
    case RX_BOL:
      inst.op = OP_BOL;
      rx_emit(re, &inst);
      return 0;
    case RX_EOL:
      inst.op = OP_EOL;
      rx_emit(re, &inst);
      return 0;
    case RX_WORDB:
      inst.op = OP_WORDB;
      rx_emit(re, &inst);
      return 0;
    case RX_NWORDB:
      inst.op = OP_NWORDB;
      rx_emit(re, &inst);
      return 0;
    case RX_SEQ:
      for (i = 0; i < n->nkids; ++i) {
        if (rx_compile_node(re, n->kids[i]) != 0) {
          return -1;
        }
      }
      return 0;
    case RX_ALT: {
      int nk = n->nkids;
      int *jmps = NULL;
      int nj = 0;
      if (nk == 0) {
        return 0;
      }
      jmps = (int *)malloc(sizeof(int) * (size_t)nk);
      if (jmps == NULL) {
        return -1;
      }
      for (i = 0; i < nk; ++i) {
        if (i < nk - 1) {
          int sp;
          inst.op = OP_SPLIT;
          sp = rx_emit(re, &inst);
          re->code[sp].x = re->len;
          if (rx_compile_node(re, n->kids[i]) != 0) {
            free(jmps);
            return -1;
          }
          inst.op = OP_JMP;
          inst.x = 0;
          jmps[nj++] = rx_emit(re, &inst);
          re->code[sp].y = re->len;
        } else {
          if (rx_compile_node(re, n->kids[i]) != 0) {
            free(jmps);
            return -1;
          }
        }
      }
      for (i = 0; i < nj; ++i) {
        re->code[jmps[i]].x = re->len;
      }
      free(jmps);
      return 0;
    }
    case RX_REP: {
      int k;
      for (k = 0; k < n->min; ++k) {
        if (rx_compile_node(re, n->child) != 0) {
          return -1;
        }
      }
      if (n->max < 0) {
        int sp;
        inst.op = OP_SPLIT;
        sp = rx_emit(re, &inst);
        re->code[sp].x = re->len;
        if (rx_compile_node(re, n->child) != 0) {
          return -1;
        }
        inst.op = OP_JMP;
        inst.x = sp;
        rx_emit(re, &inst);
        re->code[sp].y = re->len;
      } else {
        for (k = n->min; k < n->max; ++k) {
          int sp;
          inst.op = OP_SPLIT;
          sp = rx_emit(re, &inst);
          re->code[sp].x = re->len;
          if (rx_compile_node(re, n->child) != 0) {
            return -1;
          }
          re->code[sp].y = re->len;
        }
      }
      return 0;
    }
    default:
      return 0;
  }
}

sliver_regex_t *sliver_regex_compile(const char *pattern, char *err, size_t err_cap) {
  rx_parse_t ps;
  rx_node_t *ast;
  sliver_regex_t *re;

  if (err != NULL && err_cap > 0) {
    err[0] = 0;
  }
  if (pattern == NULL) {
    return NULL;
  }
  memset(&ps, 0, sizeof(ps));
  ps.p = pattern;
  ps.n = strlen(pattern);
  ps.err = err;
  ps.err_cap = err_cap;
  ast = rx_parse_alt(&ps);
  if (ast == NULL || ps.failed) {
    rx_free(ast);
    if (err != NULL && err_cap > 0 && err[0] == 0) {
      (void)snprintf(err, err_cap, "invalid pattern");
    }
    return NULL;
  }
  if (ps.i != ps.n) {
    rx_free(ast);
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "unexpected character at offset %u", (unsigned)ps.i);
    }
    return NULL;
  }
  re = (sliver_regex_t *)calloc(1, sizeof(sliver_regex_t));
  if (re == NULL) {
    rx_free(ast);
    if (err != NULL && err_cap > 0) {
      (void)snprintf(err, err_cap, "out of memory");
    }
    return NULL;
  }
  if (rx_compile_node(re, ast) != 0) {
    rx_free(ast);
    sliver_regex_free(re);
    return NULL;
  }
  {
    rx_inst_t inst;
    memset(&inst, 0, sizeof(inst));
    inst.op = OP_MATCH;
    rx_emit(re, &inst);
  }
  rx_free(ast);
  return re;
}

void sliver_regex_free(sliver_regex_t *re) {
  if (re == NULL) {
    return;
  }
  free(re->code);
  free(re);
}

/* VM: DFS with an explicit backtrack stack. Split(x, y): try x first (greedy), push y. */
#define RX_STACK 512

static int rx_exec(const sliver_regex_t *re, const char *s, size_t len, size_t start,
                   size_t *end) {
  struct {
    int pc;
    size_t pos;
  } stack[RX_STACK];
  int sp = 0;
  int pc = 0;
  size_t pos = start;
  long steps = 0;

  for (;;) {
    const rx_inst_t *inst;
    int backtrack = 0;

    if (pc < 0 || pc >= re->len) {
      backtrack = 1;
    } else if (++steps > 4000000L) {
      return -1;
    } else {
      inst = &re->code[pc];
      switch ((rx_op_t)inst->op) {
        case OP_CHAR:
          if (pos < len &&
              (inst->icase ? tolower((unsigned char)s[pos]) == tolower(inst->ch)
                           : (unsigned char)s[pos] == inst->ch)) {
            pos++;
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        case OP_ANY:
          if (pos < len) {
            pos++;
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        case OP_CLASS:
          if (pos < len && (inst->set[(unsigned char)s[pos] >> 3] &
                            (1u << ((unsigned char)s[pos] & 7)))) {
            pos++;
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        case OP_BOL:
          if (pos == 0) {
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        case OP_EOL:
          if (pos == len) {
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        case OP_WORDB:
        case OP_NWORDB: {
          int before = pos > 0 ? rx_is_word((unsigned char)s[pos - 1]) : 0;
          int after = pos < len ? rx_is_word((unsigned char)s[pos]) : 0;
          int isb = before != after;
          if ((inst->op == OP_WORDB && isb) || (inst->op == OP_NWORDB && !isb)) {
            pc++;
          } else {
            backtrack = 1;
          }
          break;
        }
        case OP_SPLIT:
          if (sp < RX_STACK) {
            stack[sp].pc = inst->y;
            stack[sp].pos = pos;
            sp++;
            pc = inst->x;
          } else {
            backtrack = 1;
          }
          break;
        case OP_JMP:
          pc = inst->x;
          break;
        case OP_MATCH:
          *end = pos;
          return 1;
        default:
          backtrack = 1;
          break;
      }
    }
    if (backtrack) {
      if (sp == 0) {
        return 0;
      }
      sp--;
      pc = stack[sp].pc;
      pos = stack[sp].pos;
    }
  }
}

int sliver_regex_search(const sliver_regex_t *re, const char *line, size_t len, size_t start,
                        size_t *mstart, size_t *mend) {
  size_t s;
  if (re == NULL || line == NULL) {
    return -1;
  }
  if (start > len) {
    return 0;
  }
  for (s = start; s <= len; ++s) {
    size_t e = 0;
    int r = rx_exec(re, line, len, s, &e);
    if (r < 0) {
      return -1;
    }
    if (r == 1) {
      if (mstart != NULL) *mstart = s;
      if (mend != NULL) *mend = e;
      return 1;
    }
  }
  return 0;
}
