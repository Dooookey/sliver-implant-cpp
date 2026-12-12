/* src/platform/posix/proc.c - process list/terminate and environment (POSIX). */
#define _POSIX_C_SOURCE 200809L

#if !!defined(_WIN32)
#error "src/platform/posix/proc.c must only be compiled for posix targets"
#endif

#include "sliver/platform.h"
#include "sliver/proc.h"

#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define SLIVER_MAX_PROCS 2048
#define SLIVER_MAX_ENV 1024

static int read_file_line(const char *path, char *buf, size_t cap) {
  FILE *f = fopen(path, "r");
  if (f == NULL) {
    return -1;
  }
  if (fgets(buf, (int)cap, f) == NULL) {
    (void)fclose(f);
    return -1;
  }
  (void)fclose(f);
  buf[strcspn(buf, "\r\n")] = '\0';
  return 0;
}

/* Architecture of another process, from the ELF header of its executable.
 * EI_CLASS sits at offset 4: 1 = ELFCLASS32, 2 = ELFCLASS64. An unreadable or non-ELF target answers
 * "?" rather than a guess - a wrong arch is worse than a missing one. */
static const char *proc_arch(long pid) {
  char path[64];
  unsigned char hdr[5];
  FILE *f;
  size_t got;

  (void)snprintf(path, sizeof(path), "/proc/%ld/exe", pid);
  f = fopen(path, "rb");
  if (f == NULL) {
    return "?";
  }
  got = fread(hdr, 1, sizeof(hdr), f);
  (void)fclose(f);
  if (got < sizeof(hdr) || hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F') {
    return "?";
  }
  if (hdr[4] == 1) {
    return "x86";
  }
  if (hdr[4] == 2) {
    return "x64";
  }
  return "?";
}

int sliver_proc_list(int full, sliver_proc_t **out, size_t *count) {
  DIR *dir;
  struct dirent *de;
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
  dir = opendir("/proc");
  if (dir == NULL) {
    free(procs);
    return -1;
  }
  while ((de = readdir(dir)) != NULL && n < SLIVER_MAX_PROCS) {
    char path[256];
    char buf[512];
    char *end = NULL;
    long pid;
    struct stat st;

    pid = strtol(de->d_name, &end, 10);
    if (end == NULL || *end != '\0' || pid <= 0) {
      continue;
    }
    procs[n].pid = (int32_t)pid;
    (void)snprintf(path, sizeof(path), "/proc/%ld/stat", pid);
    if (read_file_line(path, buf, sizeof(buf)) == 0) {
      char *rp = strrchr(buf, ')');
      if (rp != NULL) {
        long ppid = 0;
        if (sscanf(rp + 2, "%*c %ld", &ppid) == 1) {
          procs[n].ppid = (int32_t)ppid;
        }
      }
    }
    (void)snprintf(path, sizeof(path), "/proc/%ld/comm", pid);
    if (read_file_line(path, procs[n].exe, sizeof(procs[n].exe)) != 0) {
      (void)snprintf(procs[n].exe, sizeof(procs[n].exe), "?");
    }
    if (!full) {
      n++;
      continue;
    }
    (void)snprintf(path, sizeof(path), "/proc/%ld", pid);
    if (stat(path, &st) == 0) {
      /* Report the account name, not the number: every other column is readable, and "1000" forces
       * the operator to do the lookup. Keep the number when the account is gone. */
      struct passwd pw;
      struct passwd *found = NULL;
      char pwbuf[1024];
      if (getpwuid_r(st.st_uid, &pw, pwbuf, sizeof(pwbuf), &found) == 0 && found != NULL &&
          found->pw_name != NULL) {
        (void)snprintf(procs[n].owner, sizeof(procs[n].owner), "%s", found->pw_name);
      } else {
        (void)snprintf(procs[n].owner, sizeof(procs[n].owner), "%d", (int)st.st_uid);
      }
    }
    {
      char cmd[512];
      FILE *cf;
      (void)snprintf(path, sizeof(path), "/proc/%ld/cmdline", pid);
      cf = fopen(path, "rb");
      if (cf != NULL) {
        size_t got = fread(cmd, 1, sizeof(cmd) - 1, cf);
        (void)fclose(cf);
        for (size_t k = 0; k < got; ++k) {
          if (cmd[k] == 0) {
            cmd[k] = (k + 1 < got) ? ' ' : '\0';
          }
        }
        cmd[got] = 0;
        (void)snprintf(procs[n].cmdline, sizeof(procs[n].cmdline), "%s", cmd);
      }
    }
    /* The ELF class of that process's executable, not the implant's own architecture: on a mixed
     * 32/64-bit host the old answer was wrong for every process that was not our size. */
    (void)snprintf(procs[n].arch, sizeof(procs[n].arch), "%s", proc_arch(pid));
    n++;
  }
  (void)closedir(dir);
  *out = procs;
  *count = n;
  return 0;
}

void sliver_proc_free(sliver_proc_t *procs) { free(procs); }

int sliver_proc_terminate(int32_t pid, int force) {
  /* kill(0) signals the whole process group and kill(-1) every process this user
   * owns; the decoder rejects those, this is the belt-and-braces check. */
  if (pid <= 0) {
    return -1;
  }
  return kill((pid_t)pid, force ? SIGKILL : SIGTERM) == 0 ? 0 : -1;
}

int sliver_env_list(sliver_env_t **out, size_t *count) {
  sliver_env_t *vars;
  size_t n = 0;
  char **it;

  if (out == NULL || count == NULL) {
    return -1;
  }
  *out = NULL;
  *count = 0;

  vars = (sliver_env_t *)calloc(SLIVER_MAX_ENV, sizeof(sliver_env_t));
  if (vars == NULL) {
    return -1;
  }
  for (it = environ; it != NULL && *it != NULL && n < SLIVER_MAX_ENV; ++it) {
    const char *eq = strchr(*it, '=');
    size_t klen;
    size_t vlen;
    char *key;
    char *value;

    if (eq == NULL) {
      continue;
    }
    klen = (size_t)(eq - *it);
    vlen = strlen(eq + 1);
    key = (char *)malloc(klen + 1);
    value = (char *)malloc(vlen + 1);
    if (key == NULL || value == NULL) {
      free(key);
      free(value);
      break;
    }
    memcpy(key, *it, klen);
    key[klen] = '\0';
    memcpy(value, eq + 1, vlen + 1);
    vars[n].key = key;
    vars[n].value = value;
    n++;
  }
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

/* Children of this process (execute-children): scan /proc and match the parent pid. */
int sliver_proc_children(sliver_child_proc_t *out, int max) {
  DIR *d;
  struct dirent *e;
  int self = (int)getpid();
  int count = 0;

  if (out == NULL || max <= 0) {
    return -1;
  }
  d = opendir("/proc");
  if (d == NULL) {
    return -1;
  }
  while ((e = readdir(d)) != NULL && count < max) {
    char path[64];
    FILE *f;
    int pid;
    int ppid;
    char comm[128];
    if (e->d_name[0] < '0' || e->d_name[0] > '9') {
      continue;
    }
    pid = atoi(e->d_name);
    (void)snprintf(path, sizeof(path), "/proc/%d/stat", pid);
    f = fopen(path, "r");
    if (f == NULL) {
      continue;
    }
    if (fscanf(f, "%d %127s %*c %d", &pid, comm, &ppid) == 3 && ppid == self) {
      memset(&out[count], 0, sizeof(out[count]));
      out[count].pid = pid;
      out[count].ppid = ppid;
      (void)snprintf(out[count].path, sizeof(out[count].path), "%s", comm);
      count++;
    }
    (void)fclose(f);
  }
  (void)closedir(d);
  return count;
}

int sliver_acp_from_utf8(const char *in, size_t in_len, char *out, size_t out_cap,
                         size_t *out_len) {
  /* POSIX is UTF-8 native: copy as-is. */
  if (in == NULL || out == NULL) {
    return -1;
  }
  if (in_len > out_cap) {
    return -1;
  }
  memcpy(out, in, in_len);
  if (out_len != NULL) {
    *out_len = in_len;
  }
  return 0;
}

int sliver_utf8_from_acp(const char *in, char *out, size_t out_cap) {
  /* POSIX is UTF-8 native: copy as-is. */
  size_t len;
  if (in == NULL || out == NULL || out_cap == 0) {
    return -1;
  }
  len = strlen(in);
  if (len >= out_cap) {
    len = out_cap - 1;
    /* Do not split a UTF-8 sequence. */
    while (len > 0 && ((unsigned char)in[len] & 0xC0) == 0x80) {
      len--;
    }
  }
  memcpy(out, in, len);
  out[len] = '\0';
  return 0;
}

/* P2: environment mutation mirrors setenv/unsetenv. */
int sliver_local_timezone(char *name, size_t cap, int32_t *offset_seconds) {
  time_t now = time(NULL);
  struct tm local;
  char zone[64];
  char numeric[16];
  int sign = 1;
  int hours;
  int minutes;

  if (name == NULL || cap == 0 || offset_seconds == NULL) {
    return -1;
  }
  if (localtime_r(&now, &local) == NULL) {
    return -1;
  }
  /* %Z is the abbreviation ("CST"), %z the numeric offset ("+0800"); both are POSIX strftime, so
   * this needs no glibc-only fields such as tm_gmtoff. */
  if (strftime(zone, sizeof(zone), "%Z", &local) == 0) {
    zone[0] = '\0';
  }
  *offset_seconds = 0;
  if (strftime(numeric, sizeof(numeric), "%z", &local) >= 5) {
    const char *p = numeric;
    if (*p == '-' || *p == '+') {
      sign = (*p == '-') ? -1 : 1;
      ++p;
    }
    hours = (p[0] - '0') * 10 + (p[1] - '0');
    minutes = (p[2] - '0') * 10 + (p[3] - '0');
    *offset_seconds = (int32_t)(sign * (hours * 3600 + minutes * 60));
  }
  (void)snprintf(name, cap, "%s", zone);
  return 0;
}

unsigned long sliver_env_last_error = 0;

int sliver_env_set(const char *key, const char *value) {
  if (key == NULL || value == NULL || key[0] == '\0') {
    sliver_env_last_error = EINVAL;
    return -1;
  }
  if (setenv(key, value, 1) == 0) {
    sliver_env_last_error = 0;
    return 0;
  }
  sliver_env_last_error = (unsigned long)errno;
  return -1;
}

int sliver_exe_name_equal(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return 0;
  }
  return strcmp(a, b) == 0;
}

int sliver_env_key_equal(const char *a, const char *b) {
  if (a == NULL || b == NULL) {
    return 0;
  }
  return strcmp(a, b) == 0;
}

int sliver_env_unset(const char *key) {
  if (key == NULL || key[0] == '\0') {
    sliver_env_last_error = EINVAL;
    return -1;
  }
  if (unsetenv(key) == 0) {
    sliver_env_last_error = 0;
    return 0;
  }
  sliver_env_last_error = (unsigned long)errno;
  return -1;
}

int sliver_process_dump(int32_t pid, unsigned char **out, size_t *out_len) {
  (void)pid; (void)out; (void)out_len;
  return -1; /* no minidump backend on this platform */
}


void sliver_process_exit(int code) { exit(code); }

