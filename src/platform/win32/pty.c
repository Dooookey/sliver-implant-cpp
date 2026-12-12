/* src/platform/win32/pty.c - ConPTY through kernel32 entry points loaded at runtime.
 *
 * consoleapi.h only declares CreatePseudoConsole et al. when NTDDI_VERSION targets Win10 RS5, and
 * the implant has to keep loading on older hosts anyway, so the entry points are resolved by hand.
 */
#if !defined(_WIN32)
#error "src/platform/win32/pty.c must only be compiled for win32 targets"
#endif

#include "sliver/pty.h"

#include "sliver/log.h"
#include "sliver/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#ifndef PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE
#define PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE 0x00020016
#endif

typedef void *pty_hpcon_t;

typedef HRESULT(WINAPI *create_pseudo_console_fn)(COORD, HANDLE, HANDLE, DWORD, pty_hpcon_t *);
typedef HRESULT(WINAPI *resize_pseudo_console_fn)(pty_hpcon_t, COORD);
typedef void(WINAPI *close_pseudo_console_fn)(pty_hpcon_t);

static HMODULE g_k32 = NULL;
static create_pseudo_console_fn p_create = NULL;
static resize_pseudo_console_fn p_resize = NULL;
static close_pseudo_console_fn p_close = NULL;

static int pty_load(void) {
  if (g_k32 != NULL) {
    return p_create != NULL ? 0 : -1;
  }
  g_k32 = GetModuleHandleA("kernel32.dll");
  if (g_k32 == NULL) {
    return -1;
  }
  p_create = (create_pseudo_console_fn)(void *)GetProcAddress(g_k32, "CreatePseudoConsole");
  p_resize = (resize_pseudo_console_fn)(void *)GetProcAddress(g_k32, "ResizePseudoConsole");
  p_close = (close_pseudo_console_fn)(void *)GetProcAddress(g_k32, "ClosePseudoConsole");
  if (p_create == NULL || p_resize == NULL || p_close == NULL) {
    LOG_DEBUG("pty: ConPTY is not available on this Windows build");
    return -1;
  }
  return 0;
}

int sliver_pty_spawn(const char *path, const char *const *args, size_t argc, uint16_t rows,
                     uint16_t cols, sliver_pty_t *out) {
  HANDLE in_read = NULL;
  HANDLE in_write = NULL;
  HANDLE out_read = NULL;
  HANDLE out_write = NULL;
  pty_hpcon_t pty = NULL;
  SIZE_T attr_size = 0;
  STARTUPINFOEXA si;
  PROCESS_INFORMATION pi;
  char exe[1024];
  char cmdline[4096];
  const char *app;
  size_t used;
  size_t i;

  if (path == NULL || out == NULL || pty_load() != 0) {
    return -1;
  }
  /* CreateProcess takes lpApplicationName verbatim, so a bare "cmd.exe" fails with
   * ERROR_FILE_NOT_FOUND; the platform helper resolves it (and normalises forward
   * slashes) exactly as the piped shell path does. */
  sliver_resolve_exe(path, exe, sizeof(exe));
  app = exe[0] != '\0' ? exe : path;
  memset(out, 0, sizeof(*out));
  /* Zeroed before the first call that can `goto fail`: the failure path reads
   * si.lpAttributeList, and an uninitialised one there is a free() of garbage. */
  memset(&si, 0, sizeof(si));
  si.StartupInfo.cb = sizeof(si);
  memset(&pi, 0, sizeof(pi));
  if (!CreatePipe(&in_read, &in_write, NULL, 0)) {
    return -1;
  }
  if (!CreatePipe(&out_read, &out_write, NULL, 0)) {
    (void)CloseHandle(in_read);
    (void)CloseHandle(in_write);
    return -1;
  }
  {
    COORD size;
    size.X = (SHORT)(cols != 0 ? cols : 80);
    size.Y = (SHORT)(rows != 0 ? rows : 24);
    if (FAILED(p_create(size, in_read, out_write, 0, &pty))) {
      LOG_DEBUG("pty: CreatePseudoConsole failed (%lu)", (unsigned long)GetLastError());
      goto fail;
    }
  }

  (void)InitializeProcThreadAttributeList(NULL, 1, 0, &attr_size);
  si.lpAttributeList = (LPPROC_THREAD_ATTRIBUTE_LIST)malloc(attr_size);
  if (si.lpAttributeList == NULL) {
    goto fail;
  }
  if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attr_size)) {
    goto fail;
  }
  if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pty,
                                 sizeof(pty), NULL, NULL)) {
    DeleteProcThreadAttributeList(si.lpAttributeList);
    goto fail;
  }

  used = (size_t)snprintf(cmdline, sizeof(cmdline), "\"%s\"", app);
  for (i = 0; i < argc && used + 3 < sizeof(cmdline); ++i) {
    used += (size_t)snprintf(cmdline + used, sizeof(cmdline) - used, " %s", args[i]);
  }
  memset(&pi, 0, sizeof(pi));
  if (!CreateProcessA(app, cmdline, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
                      &si.StartupInfo, &pi)) {
    LOG_DEBUG("pty: CreateProcess failed (%lu)", (unsigned long)GetLastError());
    DeleteProcThreadAttributeList(si.lpAttributeList);
    goto fail;
  }
  DeleteProcThreadAttributeList(si.lpAttributeList);
  (void)CloseHandle(pi.hThread);
  (void)CloseHandle(pi.hProcess);
  (void)CloseHandle(in_read);
  (void)CloseHandle(out_write);

  out->read_handle = (intptr_t)out_read;
  out->write_handle = (intptr_t)in_write;
  out->state = (intptr_t)pty;
  /* The Shell{RESP} carries this pid; the process handle itself stays closed so
   * a dead child cannot keep a handle open. */
  out->pid = (uint32_t)pi.dwProcessId;
  out->open = 1;
  /* Some ConPTY builds withhold the whole console stream until the console is
   * resized once after creation (a documented workaround in third-party ConPTY
   * wrappers). Same size, so nothing changes for a working host. */
  {
    COORD kick;
    kick.X = (SHORT)(cols != 0 ? cols : 80);
    kick.Y = (SHORT)(rows != 0 ? rows : 24);
    (void)p_resize(pty, kick);
  }
  return 0;

fail:
  if (si.lpAttributeList != NULL) {
    free(si.lpAttributeList);
  }
  if (in_read != NULL) (void)CloseHandle(in_read);
  if (in_write != NULL) (void)CloseHandle(in_write);
  if (out_read != NULL) (void)CloseHandle(out_read);
  if (out_write != NULL) (void)CloseHandle(out_write);
  if (pty != NULL) p_close(pty);
  return -1;
}

long sliver_pty_read(sliver_pty_t *p, void *buf, size_t len) {
  DWORD avail = 0;
  DWORD got = 0;

  if (p == NULL || !p->open || buf == NULL || len == 0) {
    return -1;
  }
  if (!PeekNamedPipe((HANDLE)p->read_handle, NULL, 0, NULL, &avail, NULL)) {
    return 0;
  }
  if (avail == 0) {
    return -2;
  }
  if ((size_t)avail < len) {
    len = avail;
  }
  if (!ReadFile((HANDLE)p->read_handle, buf, (DWORD)len, &got, NULL)) {
    return -1;
  }
  return (long)got;
}

long sliver_pty_write(sliver_pty_t *p, const void *buf, size_t len) {
  DWORD wrote = 0;

  if (p == NULL || !p->open || buf == NULL || len == 0) {
    return -1;
  }
  if (!WriteFile((HANDLE)p->write_handle, buf, (DWORD)len, &wrote, NULL)) {
    return -1;
  }
  return (long)wrote;
}

int sliver_pty_resize(sliver_pty_t *p, uint16_t rows, uint16_t cols) {
  COORD size;

  if (p == NULL || !p->open || p->state == 0 || p_resize == NULL) {
    return -1;
  }
  size.X = (SHORT)(cols != 0 ? cols : 80);
  size.Y = (SHORT)(rows != 0 ? rows : 24);
  return SUCCEEDED(p_resize((pty_hpcon_t)p->state, size)) ? 0 : -1;
}

void sliver_pty_close(sliver_pty_t *p) {
  if (p == NULL || !p->open) {
    return;
  }
  if (p->state != 0 && p_close != NULL) {
    p_close((pty_hpcon_t)p->state);
    p->state = 0;
  }
  (void)CloseHandle((HANDLE)p->read_handle);
  (void)CloseHandle((HANDLE)p->write_handle);
  p->open = 0;
}

/* Functional check, not a feature probe: CreatePseudoConsole exists on every
 * Windows 10 1809+ host, so the entry points prove nothing. What matters is
 * whether the child's stdio really arrives on the master.
 *
 * Observed on a host with security tooling in the process-creation path: the
 * child is put on the pseudo console (its console size is the requested one, so
 * console API calls resolve to it) but keeps the caller's std handles, so
 * `cmd.exe /K` exits at once and everything it prints goes to the caller's
 * console. A `shell --pty` there is alive, silent and useless. The check below
 * starts a console child, asks it to print one ASCII marker, and requires that
 * marker to show up on the master; anything else means "use pipes". */
static int g_pty_usable = -1;

int sliver_pty_available(void) {
  sliver_pty_t p;
  char acc[2048];
  size_t have = 0;
  uint32_t waited = 0;
  const char *marker = "pty-selftest-ok";
  const char *args[3];
  char cmd[64];
  int found = 0;

  if (g_pty_usable >= 0) {
    return g_pty_usable;
  }
  g_pty_usable = 0;
  if (pty_load() != 0) {
    return 0;
  }
  (void)snprintf(cmd, sizeof(cmd), "echo %s", marker);
  args[0] = "/c";
  args[1] = cmd;
  args[2] = NULL;
  if (sliver_pty_spawn("cmd.exe", args, 2, 24, 80, &p) != 0) {
    LOG_DEBUG("pty: selftest could not start cmd.exe");
    return 0;
  }
  acc[0] = '\0';
  while (waited < 2000) {
    char buf[1024];
    long n = sliver_pty_read(&p, buf, sizeof(buf) - 1);
    if (n > 0) {
      size_t want = (size_t)n;
      if (have + want + 1 < sizeof(acc)) {
        memcpy(acc + have, buf, want);
        have += want;
        acc[have] = '\0';
      }
      if (strstr(acc, marker) != NULL) {
        found = 1;
        break;
      }
      continue;
    }
    if (n == -1) {
      break;
    }
    if (n == 0) {
      break; /* child gone: whatever it printed should already be in acc */
    }
    sliver_sleep_ms(20);
    waited += 20;
  }
  sliver_pty_close(&p);
  g_pty_usable = found;
  LOG_INFO("pty: selftest %s (child stdio reaches the master: %s)",
           found ? "passed" : "failed", found ? "yes" : "no");
  return g_pty_usable;
}
