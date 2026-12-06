/* src/platform/posix/unsupported.c - the Windows-only messages, as seen from POSIX
 * (v0.28 W1 step 7; moved out of dispatch.c unchanged). */
#if defined(_WIN32)
#error "src/platform/posix/unsupported.c must not be compiled for win32 targets"
#endif

#include "sliver/unsupported.h"
#include "sliver/proto.h" /* SLIVER_MSG_* constants */

/* The platform stubs (registry/services/token/screenshot/privs/dllload) return a
 * bare -1, which surfaced as a generic "cannot ..." message. Name the real reason
 * instead: these features are Windows concepts, not implant bugs. The whole block
 * compiles out on Windows, so the verified build is untouched. */
static const struct {
  uint32_t type;
  const char *name;
} g_windows_only[] = {
    {SLIVER_MSG_REGISTRY_READ_REQ, "registry read"},
    {SLIVER_MSG_REGISTRY_WRITE_REQ, "registry write"},
    {SLIVER_MSG_REGISTRY_CREATE_KEY_REQ, "registry create-key"},
    {SLIVER_MSG_REGISTRY_SUBKEYS_LIST_REQ, "registry subkeys"},
    {SLIVER_MSG_REGISTRY_LIST_VALUES_REQ, "registry values"},
    {SLIVER_MSG_REGISTRY_DELETE_KEY_REQ, "registry delete-key"},
    {SLIVER_MSG_REGISTRY_READ_HIVE_REQ, "registry read-hive"},
    {SLIVER_MSG_SERVICES_REQ, "services"},
    {SLIVER_MSG_SERVICE_DETAIL_REQ, "services info"},
    {SLIVER_MSG_STOP_SERVICE_REQ, "services stop"},
    {SLIVER_MSG_REMOVE_SERVICE_REQ, "services remove"},
    {SLIVER_MSG_START_SERVICE_BY_NAME_REQ, "services start"},
    {SLIVER_MSG_MAKE_TOKEN_REQ, "make-token"},
    {SLIVER_MSG_REV_TO_SELF_REQ, "rev2self"},
    {SLIVER_MSG_INVOKE_GETSYSTEM_REQ, "getsystem"},
    {SLIVER_MSG_CURRENT_TOKEN_OWNER_REQ, "whoami"},
    {SLIVER_MSG_SCREENSHOT_REQ, "screenshot"},
    {SLIVER_MSG_SPAWN_DLL_REQ, "spawn-dll"},
    {SLIVER_MSG_GETPRIVS_REQ, "getprivs"},
    {SLIVER_MSG_MOUNT_REQ, "mount"},
};

const char *sliver_platform_unsupported_name(uint32_t type) {
  size_t i;
  for (i = 0; i < sizeof(g_windows_only) / sizeof(g_windows_only[0]); ++i) {
    if (g_windows_only[i].type == type) {
      return g_windows_only[i].name;
    }
  }
  return NULL;
}
