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

#include <stdio.h>
#include <stdlib.h>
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
  char cmdline[4096];
  size_t used;
  size_t i;

  if (path == NULL || out == NULL || pty_load() != 0) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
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

  memset(&si, 0, sizeof(si));
  si.StartupInfo.cb = sizeof(si);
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

  used = (size_t)snprintf(cmdline, sizeof(cmdline), "\"%s\"", path);
  for (i = 0; i < argc && used + 3 < sizeof(cmdline); ++i) {
    used += (size_t)snprintf(cmdline + used, sizeof(cmdline) - used, " %s", args[i]);
  }
  memset(&pi, 0, sizeof(pi));
  if (!CreateProcessA(path, cmdline, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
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
  out->open = 1;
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
