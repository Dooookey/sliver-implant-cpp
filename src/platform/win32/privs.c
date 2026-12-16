/* src/platform/win32/privs.c - token privileges and integrity level. */
#if !defined(_WIN32)
#error "src/platform/win32/privs.c must only be compiled for win32 targets"
#endif

#include "sliver/privs.h"

#include <windows.h>

#include "sliver/log.h"
#include "sliver/token.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Built-in descriptions: LookupPrivilegeDisplayName crashes on this host, so the
 * well-known privileges are mapped locally (English text, same meaning). */
static const struct {
  const char *name;
  const char *desc;
} kPrivDesc[] = {
    {"SeShutdownPrivilege", "Shut down the system"},
    {"SeChangeNotifyPrivilege", "Bypass traverse checking"},
    {"SeUndockPrivilege", "Remove computer from docking station"},
    {"SeIncreaseWorkingSetPrivilege", "Increase a process working set"},
    {"SeTimeZonePrivilege", "Change the time zone"},
    {"SeDebugPrivilege", "Debug programs"},
    {"SeImpersonatePrivilege", "Impersonate a client after authentication"},
    {"SeAssignPrimaryTokenPrivilege", "Replace a process level token"},
    {"SeBackupPrivilege", "Back up files and directories"},
    {"SeRestorePrivilege", "Restore files and directories"},
    {"SeTakeOwnershipPrivilege", "Take ownership of files or other objects"},
    {"SeLoadDriverPrivilege", "Load and unload device drivers"},
    {"SeCreateTokenPrivilege", "Create a token object"},
    {"SeTcbPrivilege", "Act as part of the operating system"},
    {"SeSecurityPrivilege", "Manage auditing and security log"},
    {"SeSystemtimePrivilege", "Change the system time"},
    {"SeCreateGlobalPrivilege", "Create global objects"},
    {"SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process"},
    {"SeLockMemoryPrivilege", "Lock pages in memory"},
    {"SeSystemProfilePrivilege", "Profile system performance"},
    {"SeProfileSingleProcessPrivilege", "Profile single process"},
    {"SeCreatePagefilePrivilege", "Create a pagefile"},
    {"SeRemoteShutdownPrivilege", "Force shutdown from a remote system"},
    {"SeManageVolumePrivilege", "Perform volume maintenance tasks"},
    {"SeCreateSymbolicLinkPrivilege", "Create symbolic links"},
    {"SeRelabelPrivilege", "Modify an object label"},
    {"SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user"},
    {"SeAuditPrivilege", "Generate security audits"},
    {"SeSystemEnvironmentPrivilege", "Modify firmware environment values"},
    {"SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation"},
};

/* Well-known LUIDs: LookupPrivilegeNameA fails for some impersonation tokens, so
 * the numeric id is mapped locally. */
static const struct {
  unsigned long low;
  const char *name;
} kLuidName[] = {
    {2, "SeCreateTokenPrivilege"},      {3, "SeAssignPrimaryTokenPrivilege"},
    {4, "SeLockMemoryPrivilege"},       {5, "SeIncreaseQuotaPrivilege"},
    {6, "SeMachineAccountPrivilege"},   {7, "SeTcbPrivilege"},
    {8, "SeSecurityPrivilege"},         {9, "SeTakeOwnershipPrivilege"},
    {10, "SeLoadDriverPrivilege"},      {11, "SeSystemProfilePrivilege"},
    {12, "SeSystemtimePrivilege"},      {13, "SeProfileSingleProcessPrivilege"},
    {14, "SeIncreaseBasePriorityPrivilege"}, {15, "SeCreatePagefilePrivilege"},
    {16, "SeCreatePermanentPrivilege"}, {17, "SeBackupPrivilege"},
    {18, "SeRestorePrivilege"},         {19, "SeShutdownPrivilege"},
    {20, "SeDebugPrivilege"},           {21, "SeAuditPrivilege"},
    {22, "SeSystemEnvironmentPrivilege"}, {23, "SeChangeNotifyPrivilege"},
    {24, "SeRemoteShutdownPrivilege"},  {25, "SeUndockPrivilege"},
    {26, "SeSyncAgentPrivilege"},       {27, "SeEnableDelegationPrivilege"},
    {28, "SeManageVolumePrivilege"},    {29, "SeImpersonatePrivilege"},
    {30, "SeCreateGlobalPrivilege"},    {31, "SeTrustedCredManAccessPrivilege"},
    {32, "SeRelabelPrivilege"},         {33, "SeIncreaseWorkingSetPrivilege"},
    {34, "SeTimeZonePrivilege"},        {35, "SeCreateSymbolicLinkPrivilege"},
};

static const char *luid_name(unsigned long low) {
  size_t i;
  for (i = 0; i < sizeof(kLuidName) / sizeof(kLuidName[0]); ++i) {
    if (kLuidName[i].low == low) {
      return kLuidName[i].name;
    }
  }
  return NULL;
}

static const char *priv_description(const char *name) {
  size_t i;
  for (i = 0; i < sizeof(kPrivDesc) / sizeof(kPrivDesc[0]); ++i) {
    if (strcmp(kPrivDesc[i].name, name) == 0) {
      return kPrivDesc[i].desc;
    }
  }
  return name;
}

/* The Go implant describes a privilege with LookupPrivilegeDisplayNameW, which is localised by the
 * system locale (Chinese names on a Chinese Windows). The built-in table is only a fallback: it is
 * English and was the whole answer before. */
static int priv_display_name(const char *name, char *out, size_t cap) {
  WCHAR wname[256];
  WCHAR wdisplay[512];
  DWORD len = (DWORD)(sizeof(wdisplay) / sizeof(wdisplay[0]));
  /* LPDWORD, not LANGID*: the API writes a DWORD and a 2-byte variable corrupted the stack. */
  DWORD lang = 0;

  if (out == NULL || cap == 0) {
    return -1;
  }
  if (MultiByteToWideChar(CP_UTF8, 0, name, -1, wname, (int)(sizeof(wname) / sizeof(wname[0]))) <= 0) {
    return -1;
  }
  LOG_DEBUG("privs: display lookup for %s", name);
  /* This call faulted on a host where the same code worked under a low-integrity token; until the
   * reason is known it must not be able to take the implant down. SEH keeps the built-in table as
   * the fallback. */
#if defined(_MSC_VER)
  __try {
    if (!LookupPrivilegeDisplayNameW(NULL, wname, wdisplay, &len, &lang)) {
      return -1;
    }
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    LOG_WARN("privs: LookupPrivilegeDisplayNameW faulted for %s", name);
    return -1;
  }
#else
  /* MinGW has no SEH __try/__except: call directly (no fault protection on this toolchain). */
  if (!LookupPrivilegeDisplayNameW(NULL, wname, wdisplay, &len, &lang)) {
    return -1;
  }
#endif
  wdisplay[len < (DWORD)(sizeof(wdisplay) / sizeof(wdisplay[0])) ? len : 0] = L'\0';
  if (WideCharToMultiByte(CP_UTF8, 0, wdisplay, -1, out, (int)cap, NULL, NULL) <= 0) {
    return -1;
  }
  return 0;
}

static const char *integrity_name(DWORD rid) {
  if (rid >= SECURITY_MANDATORY_SYSTEM_RID) return "System";
  if (rid >= SECURITY_MANDATORY_HIGH_RID) return "High";
  if (rid >= SECURITY_MANDATORY_MEDIUM_RID) return "Medium";
  if (rid >= SECURITY_MANDATORY_LOW_RID) return "Low";
  return "Untrusted";
}

/* Base name of this executable, for the `getprivs` header. */
static void privs_process_name(char *out, size_t cap) {
  char path[MAX_PATH];
  DWORD n;
  const char *base = path;
  DWORD i;

  if (out == NULL || cap == 0) {
    return;
  }
  n = GetModuleFileNameA(NULL, path, sizeof(path));
  for (i = 0; i < n; ++i) {
    if (path[i] == '\\') {
      base = path + i + 1;
    }
  }
  (void)snprintf(out, cap, "%s", base);
}

/* One privilege table row: name (falling back to a known-LUID table), description
 * and the three SE_PRIVILEGE_* attribute flags. */
static void privs_fill_row(sliver_priv_t *row, LUID luid, DWORD attributes) {
  char name[128] = {0};
  DWORD len = sizeof(name);

  if (!LookupPrivilegeNameA(NULL, &luid, name, &len)) {
    /* Impersonated tokens can carry LUIs this process cannot resolve; keep the row
     * so the client still renders the table. */
    const char *known = luid_name((unsigned long)luid.LowPart);
    if (known != NULL) {
      (void)snprintf(name, sizeof(name), "%s", known);
    } else {
      (void)snprintf(name, sizeof(name), "LUID-0x%08lx%08lx", (unsigned long)luid.HighPart,
                     (unsigned long)luid.LowPart);
    }
  }
  (void)snprintf(row->name, sizeof(row->name), "%s", name);
  LOG_DEBUG("privs: row name=%s attrs=0x%x", row->name, (unsigned)attributes);
  if (priv_display_name(name, row->description, sizeof(row->description)) != 0) {
    (void)snprintf(row->description, sizeof(row->description), "%s", priv_description(name));
    LOG_DEBUG("privs: display lookup failed for %s, used the built-in table", row->name);
  } else {
    LOG_DEBUG("privs: display '%s'", row->description);
  }
  row->enabled = (attributes & SE_PRIVILEGE_ENABLED) != 0;
  row->enabled_by_default = (attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0;
  row->removed = (attributes & SE_PRIVILEGE_REMOVED) != 0;
}

/* Copies up to `max` privileges out of `privs`; returns the number written. */
static int privs_write_rows(const TOKEN_PRIVILEGES *privs, sliver_priv_t *out, int max) {
  int count = 0;
  DWORD i;
  for (i = 0; i < privs->PrivilegeCount && count < max; ++i) {
    privs_fill_row(&out[count], privs->Privileges[i].Luid, privs->Privileges[i].Attributes);
    count++;
  }
  return count;
}

/* Reads TokenPrivileges into a fresh buffer sized by the API. NULL on failure. */
static TOKEN_PRIVILEGES *privs_query(HANDLE token) {
  DWORD size = 0;
  TOKEN_PRIVILEGES *privs;

  (void)GetTokenInformation(token, TokenPrivileges, NULL, 0, &size);
  if (size < sizeof(TOKEN_PRIVILEGES)) {
    /* The size query failed: passing 4096 as the length into a small allocation made
     * GetTokenInformation write past the buffer (heap corruption, no log, instant death). */
    return NULL;
  }
  privs = (TOKEN_PRIVILEGES *)calloc(1, (size_t)size + 64);
  if (privs == NULL) {
    return NULL;
  }
  if (!GetTokenInformation(token, TokenPrivileges, privs, size, &size)) {
    free(privs);
    return NULL;
  }
  /* Never trust the count more than the buffer we got back. */
  {
    size_t room = (size > sizeof(DWORD)) ? ((size_t)size - sizeof(DWORD)) / sizeof(LUID_AND_ATTRIBUTES)
                                         : 0;
    if ((size_t)privs->PrivilegeCount > room) {
      privs->PrivilegeCount = (DWORD)room;
    }
  }
  return privs;
}

/* TokenIntegrityLevel -> human name ("High", "System", ...). */
static void privs_integrity(HANDLE token, char *integrity, size_t integrity_cap) {
  DWORD isize = 0;
  TOKEN_MANDATORY_LABEL *label;

  if (integrity == NULL || integrity_cap == 0) {
    return;
  }
  (void)GetTokenInformation(token, TokenIntegrityLevel, NULL, 0, &isize);
  if (isize == 0) {
    return;
  }
  label = (TOKEN_MANDATORY_LABEL *)malloc(isize);
  if (label == NULL) {
    return;
  }
  if (GetTokenInformation(token, TokenIntegrityLevel, label, isize, &isize) &&
      label->Label.Sid != NULL && IsValidSid(label->Label.Sid)) {
    DWORD subauth_count = (DWORD)*GetSidSubAuthorityCount(label->Label.Sid);
    if (subauth_count > 0) {
      DWORD rid = *GetSidSubAuthority(label->Label.Sid, subauth_count - 1);
      (void)snprintf(integrity, integrity_cap, "%s", integrity_name(rid));
    }
  }
  free(label);
}

int sliver_getprivs(sliver_priv_t *out, int max, char *integrity, size_t integrity_cap,
                    char *process_name, size_t process_name_cap) {
  HANDLE token = NULL;
  TOKEN_PRIVILEGES *privs;
  int count;

  if (out == NULL || max <= 0) {
    return -1;
  }
  privs_process_name(process_name, process_name_cap);

  /* While impersonating, the effective identity is the THREAD token; the process
   * token is not even openable by the impersonated user (that made getprivs fail
   * right after make-token). */
  if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token) &&
      !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
    LOG_DEBUG("privs: no thread/process token (%lu)", (unsigned long)GetLastError());
    return -1;
  }

  privs = privs_query(token);
  if (privs == NULL) {
    /* An identification-level impersonation token refuses TokenPrivileges: retry
     * with the process token so getprivs still answers after make-token. */
    (void)CloseHandle(token);
    token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      return -1;
    }
    privs = privs_query(token);
    if (privs == NULL) {
      (void)CloseHandle(token);
      return -1;
    }
  }
  if (privs->PrivilegeCount > 128) {
    free(privs);
    (void)CloseHandle(token);
    return -1;
  }
  LOG_DEBUG("privs: token holds %u privilege(s), writing up to %d", (unsigned)privs->PrivilegeCount,
            max);
  count = privs_write_rows(privs, out, max);
  LOG_DEBUG("privs: wrote %d row(s)", count);
  free(privs);

  if (count == 0) {
    /* An impersonation token can be an identification-level token whose privilege
     * list is empty (and which carries no integrity SID). Fall back to the process
     * token so the client still shows a meaningful table. */
    LOG_DEBUG("privs: thread token exposed no privileges, falling back to process token");
    (void)CloseHandle(token);
    token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
      return -1;
    }
    privs = privs_query(token);
    if (privs != NULL) {
      count = privs_write_rows(privs, out, max);
      free(privs);
    }
  }

  LOG_DEBUG("privs: reading integrity");
  privs_integrity(token, integrity, integrity_cap);
  LOG_DEBUG("privs: integrity '%s'", integrity);
  (void)CloseHandle(token);
  return count;
}
/* Enables one token privilege. RegSaveKeyEx (registry read-hive) requires SeBackupPrivilege, and
 * the Go implant enables it before saving a hive (priv.SePrivEnable). Return 0 only when the
 * privilege is really held: AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED when the
 * token never had it, which is the normal case for a non-elevated implant. */
int sliver_priv_enable(const char *name) {
  HANDLE token = NULL;
  TOKEN_PRIVILEGES tp;
  LUID luid;
  DWORD err;

  if (name == NULL || name[0] == 0) {
    return -1;
  }
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
    sliver_token_set_error((unsigned long)GetLastError());
    return -1;
  }
  if (!LookupPrivilegeValueA(NULL, name, &luid)) {
    sliver_token_set_error((unsigned long)GetLastError());
    (void)CloseHandle(token);
    return -1;
  }
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  if (!AdjustTokenPrivileges(token, FALSE, &tp, 0, NULL, NULL)) {
    sliver_token_set_error((unsigned long)GetLastError());
    (void)CloseHandle(token);
    return -1;
  }
  /* AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED (1300) when the token never held
   * the privilege - the normal case for a UAC-filtered administrator token. Reporting error 0 here
   * made getsystem say "SeDebugPrivilege unavailable (win32 0)". */
  err = GetLastError();
  (void)CloseHandle(token);
  if (err != ERROR_SUCCESS) {
    sliver_token_set_error((unsigned long)err);
    return -1;
  }
  return 0;
}
