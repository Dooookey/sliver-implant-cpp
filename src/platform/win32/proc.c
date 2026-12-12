/* src/platform/win32/proc.c - process list/terminate and environment (Win32). */
#if !defined(_WIN32)
#error "src/platform/win32/proc.c must only be compiled for win32 targets"
#endif

#include "sliver/proc.h"
#include "sliver/log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <dbghelp.h>
#include <tlhelp32.h>

#define SLIVER_MAX_PROCS 4096
#define SLIVER_MAX_ENV 1024

/* --- per-process fields --------------------------------------------------- */

/* Token user of a process as "DOMAIN\user". An unreadable token is normal (protected processes,
 * lower integrity), so this returns 0 and leaves `out` untouched instead of failing the whole call. */
static int proc_owner(DWORD pid, char *out, size_t cap) {
  HANDLE proc;
  HANDLE token;
  TOKEN_USER *user = NULL;
  DWORD size = 0;
  char domain[256];
  char name[256];
  DWORD domain_len = sizeof(domain);
  DWORD name_len = sizeof(name);
  SID_NAME_USE use;
  int ok = 0;

  proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (proc == NULL) {
    return 0;
  }
  if (!OpenProcessToken(proc, TOKEN_QUERY, &token)) {
    (void)CloseHandle(proc);
    return 0;
  }
  (void)GetTokenInformation(token, TokenUser, NULL, 0, &size);
  if (size > 0) {
    user = (TOKEN_USER *)malloc(size);
  }
  if (user != NULL && GetTokenInformation(token, TokenUser, user, size, &size)) {
    if (LookupAccountSidA(NULL, user->User.Sid, name, &name_len, domain, &domain_len, &use)) {
      if (domain[0] != 0) {
        (void)snprintf(out, cap, "%s\\%s", domain, name);
      } else {
        (void)snprintf(out, cap, "%s", name);
      }
      ok = 1;
    }
  }
  free(user);
  (void)CloseHandle(token);
  (void)CloseHandle(proc);
  return ok;
}

/* "x86" / "x64" for that process. A WOW64 process on a 64-bit host is 32-bit; on a 32-bit host
 * everything is. An unreadable process answers "?" rather than the implant's own architecture. */
static const char *proc_arch(DWORD pid) {
  HANDLE proc;
  BOOL wow64 = FALSE;
  SYSTEM_INFO si;

  proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (proc == NULL) {
    return "?";
  }
  if (!IsWow64Process(proc, &wow64)) {
    (void)CloseHandle(proc);
    return "?";
  }
  (void)CloseHandle(proc);
  if (wow64) {
    return "x86";
  }
  GetNativeSystemInfo(&si);
  return si.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64 ? "x64" : "x86";
}

/* Command line from the target's PEB. NtQueryInformationProcess is used because it needs no symbol
 * lookups and has been stable for two decades; failure is expected for protected processes. */
typedef struct {
  LONG ExitStatus;
  PVOID PebBaseAddress;
  ULONG_PTR AffinityMask;
  LONG BasePriority;
  ULONG_PTR UniqueProcessId;
  ULONG_PTR InheritedFromUniqueProcessId;
} proc_basic_info_t;

typedef long(NTAPI *nt_query_info_fn)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void proc_cmdline(DWORD pid, char *out, size_t cap) {
  static nt_query_info_fn query = NULL;
  static int resolved = 0;
  HANDLE proc;
  proc_basic_info_t info;
  ULONG got = 0;
  ULONG_PTR params_ptr = 0;
  USHORT len = 0;
  ULONG_PTR buf_ptr = 0;
  size_t bytes;

  if (!resolved) {
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll != NULL) {
      query = (nt_query_info_fn)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    }
    resolved = 1;
  }
  if (query == NULL) {
    return;
  }
  proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (proc == NULL) {
    return;
  }
  memset(&info, 0, sizeof(info));
  if (query(proc, 0 /* ProcessBasicInformation */, &info, sizeof(info), &got) == 0 &&
      info.PebBaseAddress != NULL) {
    /* PEB->ProcessParameters is the 4th pointer-sized field after the PEB header */
    if (ReadProcessMemory(proc, (PBYTE)info.PebBaseAddress + 0x20, &params_ptr, sizeof(params_ptr),
                          NULL) &&
        params_ptr != 0) {
      /* RTL_USER_PROCESS_PARAMETERS: CommandLine is UNICODE_STRING at offset 0x70 */
      if (ReadProcessMemory(proc, (PBYTE)params_ptr + 0x70, &len, sizeof(len), NULL) &&
          ReadProcessMemory(proc, (PBYTE)params_ptr + 0x78, &buf_ptr, sizeof(buf_ptr), NULL) &&
          len > 0 && buf_ptr != 0) {
        bytes = len < (cap - 1) * sizeof(WCHAR) ? len : (cap - 1) * sizeof(WCHAR);
        if (ReadProcessMemory(proc, (PVOID)buf_ptr, out, bytes, NULL)) {
          out[bytes] = 0;
        }
      }
    }
  }
  (void)CloseHandle(proc);
}

int sliver_proc_list(int full, sliver_proc_t **out, size_t *count) {
  HANDLE snap;
  PROCESSENTRY32 pe;
  sliver_proc_t *procs;
  size_t n = 0;

  if (out == NULL || count == NULL) {
    return -1;
  }
  *out = NULL;
  *count = 0;

  procs = (sliver_proc_t *)calloc(SLIVER_MAX_PROCS, sizeof(sliver_proc_t));
  if (procs == NULL) {
    return -1;
  }
  snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) {
    free(procs);
    return -1;
  }
  pe.dwSize = sizeof(pe);
  if (Process32First(snap, &pe)) {
    do {
      if (n >= SLIVER_MAX_PROCS) {
        break;
      }
      procs[n].pid = (int32_t)pe.th32ProcessID;
      procs[n].ppid = (int32_t)pe.th32ParentProcessID;
      (void)snprintf(procs[n].exe, sizeof(procs[n].exe), "%s", pe.szExeFile);
      {
        DWORD session = 0;
        if (ProcessIdToSessionId((DWORD)pe.th32ProcessID, &session)) {
          procs[n].session_id = (int32_t)session;
        }
      }
      if (full) {
        /* Each of these opens the target process (token query / PEB read); `ps` without
         * --full must not pay for them. */
        (void)snprintf(procs[n].arch, sizeof(procs[n].arch), "%s",
                       proc_arch((DWORD)pe.th32ProcessID));
        (void)proc_owner((DWORD)pe.th32ProcessID, procs[n].owner, sizeof(procs[n].owner));
        proc_cmdline((DWORD)pe.th32ProcessID, procs[n].cmdline, sizeof(procs[n].cmdline));
      }
      n++;
    } while (Process32Next(snap, &pe));
  }
  (void)CloseHandle(snap);

  *out = procs;
  *count = n;
  return 0;
}

void sliver_proc_free(sliver_proc_t *procs) { free(procs); }

int sliver_proc_terminate(int32_t pid, int force) {
  HANDLE h;
  BOOL ok;
  (void)force;
  h = OpenProcess(PROCESS_TERMINATE, FALSE, (DWORD)pid);
  if (h == NULL) {
    return -1;
  }
  ok = TerminateProcess(h, 1);
  (void)CloseHandle(h);
  return ok ? 0 : -1;
}

int sliver_env_list(sliver_env_t **out, size_t *count) {
  WCHAR *block;
  WCHAR *cursor;
  sliver_env_t *vars;
  size_t n = 0;

  if (out == NULL || count == NULL) {
    return -1;
  }
  *out = NULL;
  *count = 0;

  vars = (sliver_env_t *)calloc(SLIVER_MAX_ENV, sizeof(sliver_env_t));
  if (vars == NULL) {
    return -1;
  }
  /* The W API: environment values are localised (GBK on Chinese Windows) and a protobuf
   * `string` field must be valid UTF-8, otherwise the Go server rejects the whole message. */
  block = GetEnvironmentStringsW();
  if (block == NULL) {
    free(vars);
    return -1;
  }
  for (cursor = block; *cursor != L'\0' && n < SLIVER_MAX_ENV; cursor += wcslen(cursor) + 1) {
    const WCHAR *eq;
    size_t klen;
    int kbytes;
    int vbytes;
    char *key;
    char *value;

    if (cursor[0] == L'=') {
      continue; /* hidden drive-current-directory variables */
    }
    eq = wcschr(cursor, L'=');
    if (eq == NULL) {
      continue;
    }
    klen = (size_t)(eq - cursor);
    kbytes = WideCharToMultiByte(CP_UTF8, 0, cursor, (int)klen, NULL, 0, NULL, NULL);
    if (kbytes <= 0) {
      continue;
    }
    vbytes = WideCharToMultiByte(CP_UTF8, 0, eq + 1, -1, NULL, 0, NULL, NULL);
    key = (char *)malloc((size_t)kbytes + 1);
    value = (char *)malloc((size_t)(vbytes > 0 ? vbytes : 1));
    if (key == NULL || value == NULL) {
      free(key);
      free(value);
      break;
    }
    (void)WideCharToMultiByte(CP_UTF8, 0, cursor, (int)klen, key, kbytes, NULL, NULL);
    key[kbytes] = '\0';
    if (vbytes > 0) {
      (void)WideCharToMultiByte(CP_UTF8, 0, eq + 1, -1, value, vbytes, NULL, NULL);
    } else {
      value[0] = '\0';
    }
    vars[n].key = key;
    vars[n].value = value;
    n++;
  }
  (void)FreeEnvironmentStringsW(block);
  *out = vars;
  *count = n;
  return 0;
}

void sliver_env_free(sliver_env_t *vars) {
  size_t i;
  if (vars == NULL) {
    return;
  }
  for (i = 0; i < SLIVER_MAX_ENV; ++i) {
    free(vars[i].key);
    free(vars[i].value);
  }
  free(vars);
}

int sliver_utf8_from_acp(const char *in, char *out, size_t out_cap) {
  int wide_total;
  int wide_len;
  WCHAR *wide;
  int written;

  if (in == NULL || out == NULL || out_cap == 0) {
    return -1;
  }
  wide_total = MultiByteToWideChar(CP_ACP, 0, in, -1, NULL, 0);
  if (wide_total <= 0) {
    out[0] = '\0';
    return 0;
  }
  wide = (WCHAR *)malloc(sizeof(WCHAR) * (size_t)wide_total);
  if (wide == NULL) {
    return -1;
  }
  if (MultiByteToWideChar(CP_ACP, 0, in, -1, wide, wide_total) != wide_total) {
    free(wide);
    return -1;
  }
  wide_len = wide_total - 1; /* characters, without the terminator */
  /* Shrink the wide string until the UTF-8 form fits, so a truncation never
   * splits a multi-byte sequence. */
  for (;;) {
    written = WideCharToMultiByte(CP_UTF8, 0, wide, wide_len, out, (int)(out_cap - 1), NULL,
                                  NULL);
    if (written > 0) {
      out[written] = '\0';
      free(wide);
      return 0;
    }
    if (wide_len == 0) {
      out[0] = '\0';
      free(wide);
      return 0;
    }
    wide_len--;
  }
}




int sliver_acp_from_utf8(const char *in, size_t in_len, char *out, size_t out_cap,
                         size_t *out_len) {
  int wide_len;
  int acp_len;
  WCHAR *wide;

  if (in == NULL || out == NULL || out_len == NULL) {
    return -1;
  }
  wide_len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, in, (int)in_len, NULL, 0);
  if (wide_len <= 0) {
    return -1; /* not valid UTF-8: leave the caller's bytes untouched */
  }
  wide = (WCHAR *)malloc(sizeof(WCHAR) * (size_t)wide_len);
  if (wide == NULL) {
    return -1;
  }
  if (MultiByteToWideChar(CP_UTF8, 0, in, (int)in_len, wide, wide_len) != wide_len) {
    free(wide);
    return -1;
  }
  acp_len = WideCharToMultiByte(CP_ACP, 0, wide, wide_len, out, (int)out_cap, NULL, NULL);
  free(wide);
  if (acp_len <= 0) {
    return -1;
  }
  *out_len = (size_t)acp_len;
  return 0;
}


/* Children of this process (execute-children). */
int sliver_proc_children(sliver_child_proc_t *out, int max) {
  HANDLE snap;
  PROCESSENTRY32 pe;
  DWORD self = GetCurrentProcessId();
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) {
    return -1;
  }
  pe.dwSize = sizeof(pe);
  if (!Process32First(snap, &pe)) {
    (void)CloseHandle(snap);
    return 0;
  }
  do {
    if (pe.th32ParentProcessID == self && count < max) {
      memset(&out[count], 0, sizeof(out[count]));
      out[count].pid = (int32_t)pe.th32ProcessID;
      out[count].ppid = (int32_t)pe.th32ParentProcessID;
      (void)snprintf(out[count].path, sizeof(out[count].path), "%s", pe.szExeFile);
      count++;
    }
  } while (Process32Next(snap, &pe));
  (void)CloseHandle(snap);
  return count;
}

/* --- P2: environment mutation ------------------------------------------- */
int sliver_local_timezone(char *name, size_t cap, int32_t *offset_seconds) {
  TIME_ZONE_INFORMATION tz;
  DWORD rc;
  int bias_minutes;
  WCHAR *zone_name;
  int n;

  if (name == NULL || cap == 0 || offset_seconds == NULL) {
    return -1;
  }
  /* GetTimeZoneInformation reports UTC = local + Bias (minutes), plus DaylightBias while daylight
   * time is in effect; Go's Zone() offset is measured east of UTC, hence the sign flip. */
  rc = GetTimeZoneInformation(&tz);
  if (rc == TIME_ZONE_ID_INVALID) {
    return -1;
  }
  bias_minutes = (int)tz.Bias;
  zone_name = tz.StandardName;
  if (rc == TIME_ZONE_ID_DAYLIGHT) {
    bias_minutes += (int)tz.DaylightBias;
    zone_name = tz.DaylightName;
  }
  *offset_seconds = (int32_t)(-bias_minutes * 60);
  n = WideCharToMultiByte(CP_UTF8, 0, zone_name, -1, name, (int)cap, NULL, NULL);
  if (n <= 0) {
    name[0] = '\0';
  }
  return 0;
}

unsigned long sliver_env_last_error = 0;

int sliver_env_set(const char *key, const char *value) {
  if (key == NULL || value == NULL || key[0] == '\0') {
    sliver_env_last_error = ERROR_INVALID_PARAMETER;
    return -1;
  }
  if (SetEnvironmentVariableA(key, value)) {
    sliver_env_last_error = 0;
    return 0;
  }
  sliver_env_last_error = (unsigned long)GetLastError();
  return -1;
}

int sliver_exe_name_equal(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return 0;
  }
  return _stricmp(a, b) == 0;
}

int sliver_env_key_equal(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return 0;
  }
  return _stricmp(a, b) == 0;
}

int sliver_env_unset(const char *key) {
  if (key == NULL || key[0] == '\0') {
    sliver_env_last_error = ERROR_INVALID_PARAMETER;
    return -1;
  }
  /* Removing a variable that is not set is a no-op that succeeds, exactly like os.Unsetenv. */
  if (SetEnvironmentVariableA(key, NULL)) {
    sliver_env_last_error = 0;
    return 0;
  }
  sliver_env_last_error = (unsigned long)GetLastError();
  return -1;
}

/* --- P2: minidump --------------------------------------------------------- */
int sliver_process_dump(int32_t pid, unsigned char **out, size_t *out_len) {
  HANDLE proc = NULL;
  HANDLE file = INVALID_HANDLE_VALUE;
  char path[MAX_PATH];
  DWORD written = 0;
  HANDLE read_handle;
  LARGE_INTEGER size;
  unsigned char *buf = NULL;
  size_t len;
  DWORD start_ms;
  int rc = -1;

  if (out == NULL || out_len == NULL || pid <= 0) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, (DWORD)pid);
  if (proc == NULL) {
    LOG_WARN("procdump: OpenProcess(%d) failed (%lu)", (int)pid, (unsigned long)GetLastError());
    return -1;
  }
  {
    /* GetTempPathA returns the required length on failure and leaves the buffer
     * untouched: strlen() on it would read uninitialised stack and turn the
     * MAX_PATH - strlen(path) expression into a huge size_t. */
    DWORD tlen = GetTempPathA(MAX_PATH, path);
    if (tlen == 0 || tlen >= MAX_PATH) {
      path[0] = '.';
      path[1] = '\\';
      path[2] = '\0';
    }
  }
  (void)snprintf(path + strlen(path), MAX_PATH - strlen(path), "sliver-%d-%lu.mdmp", (int)pid,
                 (unsigned long)GetTickCount());
  file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    /* %TEMP% is not always writable for the token in play (locked-down hosts deny
     * it outright). Fall back to the current directory before giving up. */
    char cwd[MAX_PATH];
    if (GetCurrentDirectoryA(MAX_PATH, cwd) != 0) {
      (void)snprintf(path, MAX_PATH, "%s\\sliver-%d-%lu.mdmp", cwd, (int)pid,
                     (unsigned long)GetTickCount());
      file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_TEMPORARY, NULL);
      if (file != INVALID_HANDLE_VALUE) {
        LOG_WARN("procdump: %%TEMP%% denied, dumping into %s instead", cwd);
      }
    }
  }
  if (file == INVALID_HANDLE_VALUE) {
    LOG_WARN("procdump: cannot create the dump file (win32 %lu)", (unsigned long)GetLastError());
    (void)CloseHandle(proc);
    return -1;
  }
  start_ms = (DWORD)GetTickCount();
  /* MiniDumpNormal keeps the dump small enough to travel in one envelope: the
   * frame layer refuses more than 8 MiB and a full-memory dump of a browser is
   * 35 MB+. Threads, stacks, modules and handle data are still included. */
  if (!MiniDumpWriteDump(proc, (DWORD)pid, file,
                         MiniDumpNormal | MiniDumpWithHandleData | MiniDumpWithThreadInfo, NULL,
                         NULL, NULL)) {
    LOG_WARN("procdump: MiniDumpWriteDump(%d) failed (%lu)", (int)pid, (unsigned long)GetLastError());
    goto done;
  }
  (void)FlushFileBuffers(file);
  (void)CloseHandle(file);
  file = INVALID_HANDLE_VALUE;

  read_handle = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, NULL);
  if (read_handle == INVALID_HANDLE_VALUE) {
    goto done;
  }
  if (!GetFileSizeEx(read_handle, &size) || size.QuadPart <= 0) {
    (void)CloseHandle(read_handle);
    goto done;
  }
  len = (size_t)size.QuadPart;
  buf = (unsigned char *)malloc(len);
  if (buf == NULL) {
    (void)CloseHandle(read_handle);
    goto done;
  }
  if (!ReadFile(read_handle, buf, (DWORD)len, &written, NULL) || written != (DWORD)len) {
    free(buf);
    (void)CloseHandle(read_handle);
    goto done;
  }
  (void)CloseHandle(read_handle);
  *out = buf;
  *out_len = len;
  LOG_INFO("procdump: pid %d -> %u bytes in %lu ms", (int)pid, (unsigned)len,
           (unsigned long)((DWORD)GetTickCount() - start_ms));
  rc = 0;
done:
  if (file != INVALID_HANDLE_VALUE) {
    (void)CloseHandle(file);
  }
  if (proc != NULL) {
    (void)CloseHandle(proc);
  }
  (void)DeleteFileA(path);
  return rc;
}

void sliver_process_exit(int code) { ExitProcess((UINT)code); }

