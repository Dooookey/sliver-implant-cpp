"""gen_wasi_memfs.py - the memfs hierarchy fixture (P-D1, 2026-12-25).

The module exercises the directory tree of the WASI memory filesystem:

    path_create_directory(3, "a")
    path_create_directory(3, "a/b")
    path_create_directory(3, "a/b/c")
    path_open(3, 0, "a/f1.txt", O_CREAT)        -> file fd
    path_open(3, 0, "a", O_DIRECTORY)           -> directory fd
    fd_readdir(3, buf, ...)  -> printed raw     (root: only "a")
    fd_readdir(fd_a, buf, ...) -> printed raw   ("a": "b" dir, "f1.txt" file)
    path_create_directory(3, "x/y") -> u32      (missing parent -> 44 ENOENT)
    fd_write(1, ...)

Linear memory:
    16   "a"
    32   "a/b"
    48   "a/b/c"
    64   "a/f1.txt"
    96   "x/y"
    256  dirent buffer 1 (256 bytes)
    512  dirent buffer 2 (256 bytes)
    768  bufused1 (u32)
    772  bufused2 (u32)
    776  fd_a (u32)
    780  errno result (u32)
    784  iovec1, 792 iovec2, 800 iovec3 (each 8 bytes)
    808  nwritten
"""

import io
import os

PRE = b"wasi_snapshot_preview1"


def uleb(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(n):
    out = bytearray()
    more = True
    while more:
        byte = n & 0x7F
        n >>= 7
        if (n == 0 and not (byte & 0x40)) or (n == -1 and (byte & 0x40)):
            more = False
        else:
            byte |= 0x80
        out.append(byte)
    return bytes(out)


def name(s):
    raw = s.encode() if isinstance(s, str) else s
    return uleb(len(raw)) + raw


def vec(items):
    return uleb(len(items)) + b"".join(items)


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def i32(v):
    return b"\x41" + sleb(v)


def i64(v):
    return b"\x42" + sleb(v)


def i32_store(offset=0):
    return b"\x36" + uleb(2) + uleb(offset)


def i32_load(offset=0):
    return b"\x28" + uleb(2) + uleb(offset)


def call(idx):
    return b"\x10" + uleb(idx)


DROP = b"\x1a"
END = b"\x0b"


def build():
    magic = b"\x00asm\x01\x00\x00\x00"

    t_3i = b"\x60" + uleb(3) + b"\x7f" * 3 + uleb(1) + b"\x7f"
    # path_open: (i,i,i,i,i,I,I,i,i) -> i
    t_po = b"\x60" + uleb(9) + b"\x7f\x7f\x7f\x7f\x7f\x7e\x7e\x7f\x7f" + uleb(1) + b"\x7f"
    t_readdir = b"\x60" + uleb(5) + b"\x7f\x7f\x7f\x7e\x7f" + uleb(1) + b"\x7f"
    t_write = b"\x60" + uleb(4) + b"\x7f" * 4 + uleb(1) + b"\x7f"
    t_exit = b"\x60" + uleb(1) + b"\x7f" + uleb(0)
    t_start = b"\x60" + uleb(0) + uleb(0)
    types = section(1, vec([t_3i, t_po, t_readdir, t_write, t_exit, t_start]))

    imports = section(2, vec([
        name(PRE) + name("path_create_directory") + b"\x00" + uleb(0),  # 0
        name(PRE) + name("path_open") + b"\x00" + uleb(1),              # 1
        name(PRE) + name("fd_readdir") + b"\x00" + uleb(2),             # 2
        name(PRE) + name("fd_write") + b"\x00" + uleb(3),               # 3
        name(PRE) + name("proc_exit") + b"\x00" + uleb(4),              # 4
    ]))

    funcs = section(3, vec([uleb(5)]))  # local func = type t_start
    memory = section(5, vec([b"\x00" + uleb(1)]))
    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(5),  # 5 imports before the local func
    ]))

    body = b"".join([
        # path_create_directory(3, "a", 1)
        i32(3), i32(16), i32(1), call(0), DROP,
        # path_create_directory(3, "a/b", 3)
        i32(3), i32(32), i32(3), call(0), DROP,
        # path_create_directory(3, "a/b/c", 5)
        i32(3), i32(48), i32(5), call(0), DROP,
        # path_open(3, 0, "a/f1.txt", 8, O_CREAT=1, 0, 0, 0, 776)
        i32(3), i32(0), i32(64), i32(8), i32(1), i64(0), i64(0), i32(0), i32(776), call(1), DROP,
        # path_open(3, 0, "a", 1, O_DIRECTORY=2, 0, 0, 0, 776)  -> fd_a
        i32(3), i32(0), i32(16), i32(1), i32(2), i64(0), i64(0), i32(0), i32(776), call(1), DROP,
        # fd_readdir(3, 256, 256, cookie 0, 768)
        i32(3), i32(256), i32(256), i64(0), i32(768), call(2), DROP,
        # iovec1 @784 = {256, bufused1}; fd_write(1, 784, 1, 808)
        i32(784), i32(256), i32_store(),
        i32(788), i32(768), i32_load(), i32_store(),
        i32(1), i32(784), i32(1), i32(808), call(3), DROP,
        # fd_readdir(fd_a, 512, 256, cookie 0, 772)
        i32(776), i32_load(), i32(512), i32(256), i64(0), i32(772), call(2), DROP,
        # iovec2 @792 = {512, bufused2}; fd_write(1, 792, 1, 808)
        i32(792), i32(512), i32_store(),
        i32(796), i32(772), i32_load(), i32_store(),
        i32(1), i32(792), i32(1), i32(808), call(3), DROP,
        # errno = path_create_directory(3, "x/y", 3); store at 780
        i32(780), i32(3), i32(96), i32(3), call(0), i32_store(),
        # iovec3 @800 = {780, 4}; fd_write(1, 800, 1, 808)
        i32(800), i32(780), i32_store(),
        i32(804), i32(4), i32_store(),
        i32(1), i32(800), i32(1), i32(808), call(3), DROP,
        # proc_exit(0)
        i32(0), call(4),
        END,
    ])
    locals = uleb(0)
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))

    data = section(11, vec([
        b"\x00" + i32(16) + END + uleb(2) + b"a\x00",
        b"\x00" + i32(32) + END + uleb(4) + b"a/b\x00",
        b"\x00" + i32(48) + END + uleb(6) + b"a/b/c\x00",
        b"\x00" + i32(64) + END + uleb(9) + b"a/f1.txt\x00",
        b"\x00" + i32(96) + END + uleb(4) + b"x/y\x00",
    ]))

    return magic + types + imports + funcs + memory + exports + code + data


out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-memfs.wasm")
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
