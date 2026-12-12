/* src/platform/win32/services.c - SCM enumeration and control. */
#if !defined(_WIN32)
#error "src/platform/win32/services.c must only be compiled for win32 targets"
#endif

#include "sliver/services.h"

#include "sliver/log.h"
#include "sliver/proc.h" /* sliver_utf8_from_acp */
#include "sliver/token.h"

#include <windows.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Every string goes to a protobuf `string` field, which must be valid UTF-8 or
 * the Go server rejects the whole message. The SCM A-APIs return ANSI (GBK on a
 * Chinese Windows), so convert before storing. */
unsigned long sliver_service_last_error = 0;

static void store_utf8(char *dst, size_t cap, const char *src) {
  if (dst == NULL || cap == 0) {
    return;
  }
  if (src == NULL) {
    dst[0] = '\0';
    return;
  }
  if (sliver_utf8_from_acp(src, dst, cap) != 0) {
    (void)snprintf(dst, cap, "%s", src);
  }
}

static void fill_details(SC_HANDLE scm, const char *name, sliver_service_t *out) {
  SC_HANDLE svc;
  QUERY_SERVICE_CONFIGA *cfg = NULL;
  SERVICE_DESCRIPTIONA *desc = NULL;
  DWORD needed = 0;

  (void)snprintf(out->name, sizeof(out->name), "%s", name);
  svc = OpenServiceA(scm, name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS);
  if (svc == NULL) {
    return;
  }
  (void)QueryServiceConfigA(svc, NULL, 0, &needed);
  if (needed != 0) {
    cfg = (QUERY_SERVICE_CONFIGA *)malloc(needed);
    if (cfg != NULL && QueryServiceConfigA(svc, cfg, needed, &needed)) {
      store_utf8(out->display_name, sizeof(out->display_name), cfg->lpDisplayName);
      store_utf8(out->bin_path, sizeof(out->bin_path), cfg->lpBinaryPathName);
      store_utf8(out->account, sizeof(out->account), cfg->lpServiceStartName);
      out->startup_type = cfg->dwStartType;
    }
    free(cfg);
  }
  needed = 0;
  (void)QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, NULL, 0, &needed);
  if (needed != 0) {
    desc = (SERVICE_DESCRIPTIONA *)malloc(needed);
    if (desc != NULL && QueryServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, (LPBYTE)desc, needed, &needed)) {
      if (desc->lpDescription != NULL) {
        store_utf8(out->description, sizeof(out->description), desc->lpDescription);
      }
    }
    free(desc);
  }
  {
    SERVICE_STATUS_PROCESS status;
    DWORD got = 0;
    if (QueryServiceStatusEx(svc, SC_STATUS_PROCESS_INFO, (LPBYTE)&status, sizeof(status), &got)) {
      out->status = status.dwCurrentState;
    }
  }
  (void)CloseServiceHandle(svc);
}

int sliver_services_list(sliver_service_t *out, int max) {
  SC_HANDLE scm;
  ENUM_SERVICE_STATUS_PROCESSA *items = NULL;
  DWORD needed = 0;
  DWORD returned = 0;
  DWORD resume = 0;
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
  if (scm == NULL) {
    sliver_service_last_error = (unsigned long)GetLastError();
    LOG_DEBUG("services: OpenSCManager failed (%lu)", sliver_service_last_error);
    return -1;
  }
  if (!EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0,
                             &needed, &returned, &resume, NULL)) {
    if (GetLastError() != ERROR_MORE_DATA) {
      sliver_service_last_error = (unsigned long)GetLastError();
      (void)CloseServiceHandle(scm);
      return -1;
    }
  }
  if (needed == 0) {
    (void)CloseServiceHandle(scm);
    return 0;
  }
  items = (ENUM_SERVICE_STATUS_PROCESSA *)malloc(needed);
  if (items == NULL) {
    (void)CloseServiceHandle(scm);
    return -1;
  }
  resume = 0;
  if (!EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                             (LPBYTE)items, needed, &needed, &returned, &resume, NULL)) {
    sliver_service_last_error = (unsigned long)GetLastError();
    free(items);
    (void)CloseServiceHandle(scm);
    return -1;
  }
  for (DWORD i = 0; i < returned && count < max; ++i) {
    sliver_service_t *it = &out[count];
    memset(it, 0, sizeof(*it));
    fill_details(scm, items[i].lpServiceName, it);
    it->status = items[i].ServiceStatusProcess.dwCurrentState;
    if (it->display_name[0] == 0) {
      store_utf8(it->display_name, sizeof(it->display_name), items[i].lpDisplayName);
    }
    count++;
  }
  free(items);
  (void)CloseServiceHandle(scm);
  return count;
}

int sliver_service_detail(const char *name, sliver_service_t *out) {
  SC_HANDLE scm;
  int rc = -1;

  if (name == NULL || out == NULL || name[0] == 0) {
    return -1;
  }
  scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
  if (scm == NULL) {
    sliver_service_last_error = (unsigned long)GetLastError();
    return -1;
  }
  memset(out, 0, sizeof(*out));
  fill_details(scm, name, out);
  rc = out->name[0] != 0 && (out->status != 0 || out->display_name[0] != 0) ? 0 : -1;
  if (rc != 0) {
    sliver_service_last_error = ERROR_SERVICE_DOES_NOT_EXIST;
  }
  (void)CloseServiceHandle(scm);
  return rc;
}

int sliver_service_start(const char *name) {
  SC_HANDLE scm;
  SC_HANDLE svc;
  int rc = -1;

  if (name == NULL || name[0] == 0) {
    return -1;
  }
  scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
  if (scm == NULL) {
    sliver_service_last_error = (unsigned long)GetLastError();
    LOG_DEBUG("services: OpenSCManager failed (%lu)", sliver_service_last_error);
    return -1;
  }
  svc = OpenServiceA(scm, name, SERVICE_START | SERVICE_QUERY_STATUS);
  if (svc != NULL) {
    rc = StartServiceA(svc, 0, NULL) ? 0 : -1;
    if (rc != 0) {
      sliver_service_last_error = (unsigned long)GetLastError();
      LOG_DEBUG("services: StartService(%s) failed (%lu)", name, sliver_service_last_error);
    }
    (void)CloseServiceHandle(svc);
  } else {
    sliver_service_last_error = (unsigned long)GetLastError();
  }
  (void)CloseServiceHandle(scm);
  return rc;
}


/* v0.22 StartServiceReq: create the service with the operator's BinPath (or repoint an
 * existing one) and start it. SERVICE_DEMAND_START keeps the box from starting it again on
 * reboot, which is what the reference does for a one-shot lateral action. */
int sliver_service_create_start(const char *name, const char *bin_path, const char *args,
                                const char *description) {
  SC_HANDLE scm;
  SC_HANDLE svc = NULL;
  char cmdline[1024];
  int rc = -1;

  if (name == NULL || name[0] == 0 || bin_path == NULL || bin_path[0] == 0) {
    return -1;
  }
  if (args != NULL && args[0] != 0) {
    (void)snprintf(cmdline, sizeof(cmdline), "\"%s\" %s", bin_path, args);
  } else {
    (void)snprintf(cmdline, sizeof(cmdline), "\"%s\"", bin_path);
  }
  scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_CREATE_SERVICE);
  if (scm == NULL) {
    LOG_DEBUG("services: OpenSCManager(create) failed (%lu)", (unsigned long)GetLastError());
    return -1;
  }
  svc = CreateServiceA(scm, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                       SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmdline, NULL, NULL, NULL, NULL,
                       NULL);
  if (svc == NULL && GetLastError() == ERROR_SERVICE_EXISTS) {
    /* Already there: repoint it at the new binary so the operator's intent wins. */
    svc = OpenServiceA(scm, name, SERVICE_START | SERVICE_CHANGE_CONFIG | SERVICE_QUERY_STATUS);
    if (svc != NULL) {
      if (!ChangeServiceConfigA(svc, SERVICE_NO_CHANGE, SERVICE_DEMAND_START, SERVICE_NO_CHANGE,
                                cmdline, NULL, NULL, NULL, NULL, NULL, NULL)) {
        LOG_DEBUG("services: ChangeServiceConfig(%s) failed (%lu)", name,
                  (unsigned long)GetLastError());
      }
    }
  }
  if (svc != NULL) {
    if (StartServiceA(svc, 0, NULL)) {
      rc = 0;
    } else if (GetLastError() == ERROR_SERVICE_ALREADY_RUNNING) {
      rc = 0;
    } else {
      LOG_DEBUG("services: StartService(%s) failed (%lu)", name, (unsigned long)GetLastError());
    }
    if (description != NULL && description[0] != 0) {
      SERVICE_DESCRIPTIONA desc;
      desc.lpDescription = (LPSTR)description;
      (void)ChangeServiceConfig2A(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    }
    (void)CloseServiceHandle(svc);
  } else {
    LOG_DEBUG("services: CreateService(%s) failed (%lu)", name, (unsigned long)GetLastError());
  }
  (void)CloseServiceHandle(scm);
  return rc;
}

int sliver_revert_to_self(void) {
  /* RevertToSelf succeeds when the thread is not impersonating, which is what the operator sees
   * after a fresh start; a real failure has to carry the Win32 code. */
  if (RevertToSelf()) {
    return 0;
  }
  sliver_token_set_error((unsigned long)GetLastError());
  return -1;
}


/* --- P2: stop / remove a service ---------------------------------------- */
static SC_HANDLE svc_open_manager(void) {
  return OpenSCManagerA(NULL, NULL, SC_MANAGER_CONNECT);
}

int sliver_service_stop(const char *name) {
  SC_HANDLE scm;
  SC_HANDLE svc;
  SERVICE_STATUS status;
  int rc = -1;
  if (name == NULL || name[0] == '\0') {
    return -1;
  }
  scm = svc_open_manager();
  if (scm == NULL) {
    sliver_service_last_error = (unsigned long)GetLastError();
    return -1;
  }
  svc = OpenServiceA(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
  if (svc != NULL) {
    if (ControlService(svc, SERVICE_CONTROL_STOP, &status)) {
      rc = 0;
    } else if (GetLastError() == ERROR_SERVICE_NOT_ACTIVE) {
      rc = 0; /* already stopped: the operator asked for this state */
    } else {
      sliver_service_last_error = (unsigned long)GetLastError();
    }
    (void)CloseServiceHandle(svc);
  } else {
    sliver_service_last_error = (unsigned long)GetLastError();
  }
  (void)CloseServiceHandle(scm);
  return rc;
}

int sliver_service_remove(const char *name) {
  SC_HANDLE scm;
  SC_HANDLE svc;
  int rc = -1;
  if (name == NULL || name[0] == '\0') {
    return -1;
  }
  scm = svc_open_manager();
  if (scm == NULL) {
    sliver_service_last_error = (unsigned long)GetLastError();
    return -1;
  }
  svc = OpenServiceA(scm, name, DELETE | SERVICE_STOP | SERVICE_QUERY_STATUS);
  if (svc != NULL) {
    SERVICE_STATUS status;
    (void)ControlService(svc, SERVICE_CONTROL_STOP, &status);
    if (DeleteService(svc)) {
      rc = 0;
    } else {
      sliver_service_last_error = (unsigned long)GetLastError();
    }
    (void)CloseServiceHandle(svc);
  } else {
    sliver_service_last_error = (unsigned long)GetLastError();
  }
  (void)CloseServiceHandle(scm);
  return rc;
}
