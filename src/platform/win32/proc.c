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

int sliver_proc_list(sliver_proc_t **out, size_t *count) {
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
      (void)snprintf(procs[n].arch, sizeof(procs[n].arch), "%s",
                     sizeof(void *) == 8 ? "x64" : "x86");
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
  /* The W API: environment values are localised (GBK on Chinese Windows) and a
   * protobuf `string` field must be valid UTF-8, otherwise the Go server rejects
   * the whole message. */
  block = GetEnvironmentStringsW();
  if (block == NULL) {
    free(vars);
    return -1;
  }
  for (cursor = block; *cursor != L'\0' && n < SLIVER_MAX_ENV; cursor += wcslen(cursor) + 1) {
    const WCHAR *eq;
    size_t klen;
    if (cursor[0] == L'=') {
      continue; /* hidden drive-current-directory variables */
    }
    eq = wcschr(cursor, L'=');
    if (eq == NULL) {
      continue;
    }
    klen = (size_t)(eq - cursor);
    if (klen >= sizeof(vars[n].key)) {
      klen = sizeof(vars[n].key) - 1;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, cursor, (int)klen, vars[n].key, (int)sizeof(vars[n].key) - 1,
                            NULL, NULL) <= 0) {
      continue;
    }
    if (WideCharToMultiByte(CP_UTF8, 0, eq + 1, -1, vars[n].value, (int)sizeof(vars[n].value),
                            NULL, NULL) <= 0) {
      vars[n].value[0] = '\0';
    }
    n++;
  }
  (void)FreeEnvironmentStringsW(block);
  *out = vars;
  *count = n;
  return 0;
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

void sliver_env_free(sliver_env_t *vars) { free(vars); }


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
int sliver_env_set(const char *key, const char *value) {
  if (key == NULL || value == NULL || key[0] == '\0') {
    return -1;
  }
  return SetEnvironmentVariableA(key, value) ? 0 : -1;
}

int sliver_env_unset(const char *key) {
  if (key == NULL || key[0] == '\0') {
    return -1;
  }
  return SetEnvironmentVariableA(key, NULL) ? 0 : -1;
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

