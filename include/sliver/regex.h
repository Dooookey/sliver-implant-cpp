/* sliver/regex.h - small Go-regexp subset used by the grep RPC (v0.30).
 *
 * The console sends grep patterns pre-processed as Go regexps: `-i` becomes a leading `(?i)`
 * (or `(?mi)` ...), `-e` wraps the pattern in `(^|\s)` ... `(\s|$)`. The Windows C runtime has
 * no POSIX regex at all and the POSIX one differs per libc, so a small self-contained engine is
 * used on every platform.
 *
 * Supported: literals, `.`, `^`, `$`, `[...]` classes (ranges, negation, \d \w \s inside),
 * `\d \D \s \S \w \W \b \B`, escapes, quantifiers `* + ? {m} {m,} {m,n}` (greedy),
 * groups `( )` / `(?: )`, alternation `|`, inline flags `(?i)` / `(?i:...)` / `(?m)` / `(?s)`.
 * Matching is line-based (the grep handler strips CR/LF), so `^`/`$` mean line start/end.
 */
#ifndef SLIVER_REGEX_H
#define SLIVER_REGEX_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct sliver_regex sliver_regex_t;

/* Compiles `pattern`. Returns NULL and fills `err` on a syntax error. */
sliver_regex_t *sliver_regex_compile(const char *pattern, char *err, size_t err_cap);
void sliver_regex_free(sliver_regex_t *re);

/* Finds the leftmost match in `line` (length `len`) at or after `start`.
 * Returns 1 (byte offsets *mstart/*mend), 0 when there is no match, -1 on error. */
int sliver_regex_search(const sliver_regex_t *re, const char *line, size_t len, size_t start,
                        size_t *mstart, size_t *mend);

#ifdef __cplusplus
}
#endif

#endif /* SLIVER_REGEX_H */
