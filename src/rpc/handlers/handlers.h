/* handlers.h - the RPC handlers that live in src/rpc/handlers/*.c (v0.28 W1).
 *
 * dispatch.c keeps the routing table (g_handlers[]) and the envelope plumbing; the handlers
 * themselves live next to each other by domain, so touching one command no longer means editing a
 * 3000-line file. Declarations only - no logic belongs here.
 */
#ifndef SLIVER_RPC_HANDLERS_H
#define SLIVER_RPC_HANDLERS_H

#include "sliver/rpc.h"

/* --- ext (src/rpc/handlers/ext.c) --- */
int handle_register_extension(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_list_extensions(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_call_extension(const sliver_envelope_t *req, sliver_buf_t *out);

/* --- token (src/rpc/handlers/token.c) --- */
int handle_getprivs(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_rev2self(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_make_token(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_impersonate(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_getsystem(const sliver_envelope_t *req, sliver_buf_t *out);

/* --- registry (src/rpc/registry_rpc.c) --- */
int handle_reg_read(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reg_write(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reg_create(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reg_delete(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reg_subkeys(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reg_values(const sliver_envelope_t *req, sliver_buf_t *out);

#endif
