/* handlers.h - the RPC handlers that live in the files in this directory (v0.28 W1).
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
int handle_register_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_deregister_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_list_wasm_extensions(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_exec_wasm_extension(const sliver_envelope_t *req, sliver_buf_t *out);

/* grep RPC (exported for tests/unit/test_grep.c). */
int handle_grep_v2(const sliver_envelope_t *req, sliver_buf_t *out);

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

/* --- services + env (src/rpc/services_rpc.c) --- */
int handle_services(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_service_detail(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_service_start(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_service_stop(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_service_remove(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_setenv(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_unsetenv(const sliver_envelope_t *req, sliver_buf_t *out);

/* --- service start (dispatch.c, neutralised in v0.28 W1) --- */
int handle_start_service(const sliver_envelope_t *req, sliver_buf_t *out);

/* --- exec / chown / memfiles / kill (src/rpc/exec_rpc.c) --- */
int handle_execute_windows_async_entry(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_chown(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_memfiles_unsupported(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_memfiles_list(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_memfiles_add(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_memfiles_rm(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_kill_session(const sliver_envelope_t *req, sliver_buf_t *out);

/* Async replies (worker threads) go through this instead of reaching for dispatch.c's static
 * sender: a handler that finishes on another thread must not link against internal state. */
int sliver_rpc_send_async(uint64_t envelope_id, uint32_t msg_type, const void *data, size_t len);

/* --- procdump + reconfigure (src/rpc/misc_rpc.c) --- */
int handle_procdump(const sliver_envelope_t *req, sliver_buf_t *out);
int handle_reconfigure(const sliver_envelope_t *req, sliver_buf_t *out);

int handle_reg_read_hive(const sliver_envelope_t *req, sliver_buf_t *out);

int handle_spawn_dll(const sliver_envelope_t *req, sliver_buf_t *out);

#endif
