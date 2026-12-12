/* sliver/token.h - token impersonation (make-token / getsystem / rev2self). */
#ifndef SLIVER_TOKEN_H
#define SLIVER_TOKEN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

int sliver_make_token(const char *username, const char *password, const char *domain,
                      uint32_t logon_type);
int sliver_get_system(void);
/* Win32 error of the last make-token failure (1326 = bad credentials). */
unsigned long sliver_token_last_error(void);
/* Records why a token operation failed (make-token, impersonate, rev2self). */
void sliver_token_set_error(unsigned long code);
/* v0.22: re-activate a token cached by make-token, matched by user name (Windows only;
 * POSIX has no equivalent and returns -1). 0 on success. */
int sliver_impersonate_cached(const char *username);
/* Writes "DOMAIN\user" for the token in effect on this thread (Windows). */
int sliver_token_owner(char *out, size_t cap);

#endif


