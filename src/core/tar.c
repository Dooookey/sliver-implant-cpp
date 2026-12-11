/*
 * Minimal ustar writer for `download <dir>`: the Go implant packs a directory as tar.gz and the
 * console unpacks it, so a byte-compatible archive is all that matters here - compression comes
 * from sliver_gzip_compress().
 */
#include "sliver/fs.h"
#include "sliver/log.h"
#include "sliver/tar.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TAR_BLOCK 512
#define TAR_MAX_TOTAL (48u * 1024u * 1024u)
#define TAR_MAX_FILE (32u * 1024u * 1024u)

static void put_octal(char *field, size_t width, unsigned long long value) {
  /* "0000644\0" style: width-1 digits, NUL terminated. */
  char tmp[32];
  size_t len = width - 1;
  /* ustar stores octal; hex here made every size/mtime unreadable and the console could not
   * open the archive. */
  (void)snprintf(tmp, sizeof(tmp), "%0*llo", (int)len, (unsigned long long)value);
  memcpy(field, tmp, len);
  field[len] = '\0';
}

static int tar_header(sliver_buf_t *out, const char *name, int is_dir, int64_t size, int64_t mtime) {
  unsigned char hdr[TAR_BLOCK];
  unsigned char *p;
  unsigned int sum = 0;
  size_t i;

  memset(hdr, 0, sizeof(hdr));
  (void)snprintf((char *)hdr, 100, "%s%s", name, is_dir ? "/" : "");
  put_octal((char *)hdr + 100, 8, is_dir ? 0755 : 0644);
  put_octal((char *)hdr + 108, 8, 0);
  put_octal((char *)hdr + 116, 8, 0);
  put_octal((char *)hdr + 124, 12, is_dir ? 0 : (unsigned long long)size);
  put_octal((char *)hdr + 136, 12, (unsigned long long)(mtime > 0 ? mtime : (int64_t)time(NULL)));
  memset(hdr + 148, ' ', 8); /* checksum field counted as spaces */
  hdr[156] = is_dir ? '5' : '0';
  memcpy(hdr + 257, "ustar", 6);
  memcpy(hdr + 263, "00", 2);
  for (i = 0; i < sizeof(hdr); ++i) {
    sum += hdr[i];
  }
  p = hdr + 148;
  (void)snprintf((char *)p, 8, "%06o", sum);
  p[6] = '\0';
  p[7] = ' ';
  return sliver_buf_append(out, hdr, sizeof(hdr));
}

static int tar_walk(const char *dir, const char *prefix, int recurse, size_t max_total,
                    sliver_buf_t *out, int *files, int *unreadable, int *truncated);

typedef struct {
  const char *root;   /* directory on disk this walk lists */
  const char *prefix; /* member prefix for the archive ("" at the top level) */
  int recurse;
  size_t max_total;
  sliver_buf_t *out;
  int *files;
  int *unreadable;
  int *truncated;
} tar_ctx_t;

static int tar_entry_cb(const sliver_dir_entry_t *entry, void *ctxp) {
  tar_ctx_t *ctx = (tar_ctx_t *)ctxp;
  char rel[512];
  char full[1024];

  /* The transport refuses an envelope past SLIVER_FRAME_MAX_ENVELOPE and the session dies with
   * it, so the walk stops at the caller's budget instead of building a frame that cannot be sent. */
  if (ctx->out->len + TAR_BLOCK + (size_t)((entry->size + (int64_t)TAR_BLOCK - 1) / TAR_BLOCK) * TAR_BLOCK >
      ctx->max_total) {
    *ctx->truncated = 1;
    return 1;
  }
  if (ctx->prefix[0] != '\0') {
    (void)snprintf(rel, sizeof(rel), "%.250s/%.250s", ctx->prefix, entry->name);
  } else {
    (void)snprintf(rel, sizeof(rel), "%.250s", entry->name);
  }
  if (strlen(rel) >= 100) {
    /* A ustar name longer than 100 bytes needs the prefix field; skip instead of writing a
     * corrupt header - the caller counts it as unreadable. */
    (*ctx->unreadable)++;
    return 0;
  }
  /* The disk path is always root/name; the member name carries the prefix. Conflating the two
   * made every top-level file resolve to "/name". */
  (void)snprintf(full, sizeof(full), "%.500s/%.250s", ctx->root, entry->name);
  if (entry->is_dir) {
    if (tar_header(ctx->out, rel, 1, 0, entry->mtime) != 0) {
      return 1;
    }
    if (ctx->recurse) {
      char child_root[1024];
      char child_prefix[512];
      (void)snprintf(child_root, sizeof(child_root), "%.500s/%.250s", ctx->root, entry->name);
      (void)snprintf(child_prefix, sizeof(child_prefix), "%.250s", rel);
      if (tar_walk(child_root, child_prefix, ctx->recurse, ctx->max_total, ctx->out, ctx->files,
                   ctx->unreadable, ctx->truncated) != 0) {
        return 1;
      }
    }
    return 0;
  }
  {
    sliver_buf_t data;
    int64_t size = entry->size;
    size_t need;
    const char *path = full;
    if (size < 0 || size > (int64_t)TAR_MAX_FILE) {
      (*ctx->unreadable)++;
      return 0;
    }
    sliver_buf_init(&data);
    if (sliver_fs_read_chunk(path, 0, size, &data) != 0 || (int64_t)data.len != size) {
      sliver_buf_free(&data);
      (*ctx->unreadable)++;
      return 0;
    }
    if (tar_header(ctx->out, rel, 0, size, entry->mtime) != 0) {
      sliver_buf_free(&data);
      return 1;
    }
    if (data.len != 0 && sliver_buf_append(ctx->out, data.data, data.len) != 0) {
      sliver_buf_free(&data);
      return 1;
    }
    need = (size_t)(TAR_BLOCK - (data.len % TAR_BLOCK)) % TAR_BLOCK;
    sliver_buf_free(&data);
    if (need != 0) {
      unsigned char pad[TAR_BLOCK];
      memset(pad, 0, sizeof(pad));
      if (sliver_buf_append(ctx->out, pad, need) != 0) {
        return 1;
      }
    }
    (*ctx->files)++;
  }
  return 0;
}

static int tar_walk(const char *dir, const char *prefix, int recurse, size_t max_total,
                    sliver_buf_t *out, int *files, int *unreadable, int *truncated) {
  tar_ctx_t ctx;
  ctx.root = dir;
  ctx.prefix = prefix;
  ctx.recurse = recurse;
  ctx.max_total = max_total;
  ctx.out = out;
  ctx.files = files;
  ctx.unreadable = unreadable;
  ctx.truncated = truncated;
  return sliver_fs_list(dir, tar_entry_cb, &ctx);
}

int sliver_tar_build(const char *root, const char *prefix, int recurse, size_t max_total,
                     sliver_buf_t *out, int *files, int *unreadable, int *truncated) {
  unsigned char zero[TAR_BLOCK];

  if (root == NULL || out == NULL || files == NULL || unreadable == NULL || truncated == NULL) {
    return -1;
  }
  *files = 0;
  *unreadable = 0;
  *truncated = 0;
  if (tar_walk(root, prefix != NULL ? prefix : "", recurse, max_total, out, files, unreadable,
               truncated) != 0) {
    return 0; /* the archive is still well formed; the caller decides what to do */
  }
  memset(zero, 0, sizeof(zero));
  if (sliver_buf_append(out, zero, sizeof(zero)) != 0 ||
      sliver_buf_append(out, zero, sizeof(zero)) != 0) {
    return -1;
  }
  return 0;
}

int sliver_tar_add_file(sliver_buf_t *out, const char *disk_path, const char *member, int64_t size,
                        int64_t mtime) {
  sliver_buf_t data;
  size_t need;

  if (out == NULL || disk_path == NULL || member == NULL || size < 0 ||
      size > (int64_t)TAR_MAX_FILE || strlen(member) >= 100) {
    return -1;
  }
  sliver_buf_init(&data);
  if (sliver_fs_read_chunk(disk_path, 0, size, &data) != 0 || (int64_t)data.len != size) {
    sliver_buf_free(&data);
    return -1;
  }
  if (tar_header(out, member, 0, size, mtime) != 0) {
    sliver_buf_free(&data);
    return -1;
  }
  if (data.len != 0 && sliver_buf_append(out, data.data, data.len) != 0) {
    sliver_buf_free(&data);
    return -1;
  }
  need = (size_t)(TAR_BLOCK - (data.len % TAR_BLOCK)) % TAR_BLOCK;
  sliver_buf_free(&data);
  if (need != 0) {
    unsigned char pad[TAR_BLOCK];
    memset(pad, 0, sizeof(pad));
    if (sliver_buf_append(out, pad, need) != 0) {
      return -1;
    }
  }
  return 0;
}

int sliver_tar_finish(sliver_buf_t *out) {
  unsigned char zero[TAR_BLOCK];
  if (out == NULL) {
    return -1;
  }
  memset(zero, 0, sizeof(zero));
  if (sliver_buf_append(out, zero, sizeof(zero)) != 0 ||
      sliver_buf_append(out, zero, sizeof(zero)) != 0) {
    return -1;
  }
  return 0;
}

static int tar_octal(const unsigned char *field, size_t width, unsigned long long *out) {
  unsigned long long v = 0;
  size_t i;
  int seen = 0;
  for (i = 0; i < width; ++i) {
    unsigned char c = field[i];
    if (c == ' ' || c == 0) {
      if (seen) {
        break;
      }
      continue;
    }
    if (c < '0' || c > '7') {
      return -1;
    }
    v = (v << 3) + (unsigned long long)(c - '0');
    seen = 1;
  }
  *out = v;
  return 0;
}

int sliver_tar_extract(const void *data, size_t len, const char *dest, int overwrite, int *written,
                       int *skipped) {
  const unsigned char *p = (const unsigned char *)data;
  char long_name[512];
  size_t off = 0;

  if (data == NULL || dest == NULL || written == NULL || skipped == NULL) {
    return -1;
  }
  *written = 0;
  *skipped = 0;
  long_name[0] = '\0';
  while (off + TAR_BLOCK <= len) {
    const unsigned char *hdr = p + off;
    unsigned long long size = 0;
    char name[256];
    char path[1024];
    char type;
    int all_zero = 1;
    size_t i;

    for (i = 0; i < TAR_BLOCK; ++i) {
      if (hdr[i] != 0) {
        all_zero = 0;
        break;
      }
    }
    if (all_zero) {
      break;
    }
    if (tar_octal(hdr + 124, 12, &size) != 0) {
      (*skipped)++;
      break;
    }
    type = (char)hdr[156];
    if (long_name[0] != '\0' && type != 'L') {
      (void)snprintf(name, sizeof(name), "%.255s", long_name);
      long_name[0] = '\0';
    } else {
      (void)snprintf(name, sizeof(name), "%.100s", (const char *)hdr);
    }
    off += TAR_BLOCK;
    if (off + (size_t)size > len) {
      (*skipped)++;
      break;
    }
    if (type == 'L') {
      /* GNU long name: the payload is the next member's name. */
      (void)snprintf(long_name, sizeof(long_name), "%.511s", (const char *)(p + off));
    } else if (type == 'x' || type == 'g') {
      /* pax extended header: nothing we need. */
    } else if (type == '5') {
      (void)snprintf(path, sizeof(path), "%.500s/%.200s", dest, name);
      if (sliver_fs_mkdirs(path) == 0) {
        (*written)++;
      } else {
        (*skipped)++;
      }
    } else if (type == '0' || type == 0) {
      (void)snprintf(path, sizeof(path), "%.500s/%.200s", dest, name);
      {
        /* Make sure the parent exists: archives from the console carry dir entries, but not
         * always in front of their children. */
        char parent[1024];
        char *slash;
        (void)snprintf(parent, sizeof(parent), "%s", path);
        slash = strrchr(parent, '/');
        if (slash != NULL) {
          *slash = '\0';
          (void)sliver_fs_mkdirs(parent);
        }
      }
      /* extractFiles() skips an existing member unless Overwrite was requested; writing in
       * append mode doubled the content on a second upload. */
      if (!overwrite && sliver_fs_exists(path)) {
        (*skipped)++;
      } else if (sliver_fs_write_chunk(path, p + off, (size_t)size, 1) == 0) {
        (*written)++;
      } else {
        (*skipped)++;
      }
    }
    off += (size_t)((size + TAR_BLOCK - 1) / TAR_BLOCK) * TAR_BLOCK;
  }
  return 0;
}
