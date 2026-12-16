/* src/platform/win32/runas.c - RunAs via CreateProcessWithLogonW with output capture. */
#if !defined(_WIN32)
#error "src/platform/win32/runas.c must only be compiled for win32 targets"
#endif

#include "sliver/runas.h"

#include "sliver/log.h"

#include <windows.h>

#include <stdio.h>
#include <string.h>

/* CreateProcessWithLogonW has no ANSI variant (it is always Unicode), so every string goes
 * through MultiByteToWideChar. Returns the number of wide chars written, 0 on failure. */
static int to_wide(const char *in, wchar_t *out, int cap) {
  int n;
  if (in == NULL) {
    out[0] = L'\0';
    return 0;
  }
  n = MultiByteToWideChar(CP_UTF8, 0, in, -1, out, cap);
  if (n <= 0) {
    out[0] = L'\0';
    return 0;
  }
  return n;
}

/* Merge stdout and stderr into one temp file: pipes would need two reader threads and the
 * RPC only wants one blob of text. The file is removed before returning. */
int sliver_run_as(const char *user, const char *password, const char *domain, const char *program,
                  const char *args, int hide_window, int net_only, char *out, size_t cap,
                  size_t *out_len) {
  char cmdline[1024];
  wchar_t wuser[256];
  wchar_t wdomain[256];
  wchar_t wpassword[256];
  wchar_t wcmdline[1024];
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  DWORD logon_flags;

  if (out == NULL || out_len == NULL || cap == 0) {
    return -1;
  }
  out[0] = 0;
  *out_len = 0;
  if (user == NULL || user[0] == 0 || program == NULL || program[0] == 0) {
    return -1;
  }
  if (args != NULL && args[0] != 0) {
    (void)snprintf(cmdline, sizeof(cmdline), "\"%s\" %s", program, args);
  } else {
    (void)snprintf(cmdline, sizeof(cmdline), "\"%s\"", program);
  }
  if (to_wide(user, wuser, 256) == 0 || to_wide(cmdline, wcmdline, 1024) == 0) {
    return -1;
  }
  if (domain != NULL && domain[0] != 0) {
    (void)to_wide(domain, wdomain, 256);
  } else {
    wdomain[0] = L'\0';
  }
  (void)to_wide((password != NULL) ? password : "", wpassword, 256);

  memset(&si, 0, sizeof(si));
  si.cb = sizeof(si);
  /* Do NOT wait for the child and do not capture its output: the reference RunAs returns immediately
   * (RunAs{Response} has no output field). Waiting here blocked the session dispatch loop for up to
   * 60 s, which missed the heartbeat and made the server declare the session lost. */
  if (hide_window) {
    si.dwFlags |= STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
  }
  memset(&pi, 0, sizeof(pi));
  logon_flags = (net_only ? LOGON_NETCREDENTIALS_ONLY : LOGON_WITH_PROFILE);
  if (!CreateProcessWithLogonW(wuser, (wdomain[0] != 0) ? wdomain : NULL, wpassword, logon_flags,
                               NULL, wcmdline, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
    LOG_DEBUG("runas: CreateProcessWithLogonW(%s) failed (%lu)", user,
              (unsigned long)GetLastError());
    return -1;
  }
  (void)CloseHandle(pi.hThread);
  (void)CloseHandle(pi.hProcess);
  return 0;
}
