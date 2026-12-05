"""gen_wasi_ls.py - the directory-listing fixture (v0.26 W2).

    path_create_directory(3, "sub", 3)
    fd_readdir(3, buf, 256, cookie=0, &bufused)
    fd_write(1, {buf, bufused}, 1, &n)

The raw dirent buffer goes to stdout on purpose: the C test then parses it record by record
(d_next, d_ino, d_namlen, d_type + name bytes) and asserts the layout, which is exactly the part
that is easy to get wrong. A fixture that pre-digested the records would hide that.

Linear memory:
    16  "sub\\0"
    24  dirent buffer (256 bytes) -> 24..279
    280 bufused (u32)
    288 iovec {buf: 24, len: <bufused>}
    296 nwritten
"""

import io
import os

PRE = b"wasi_snapshot_preview1"
DIR_NAME = b"sub\x00"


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

    t_2i = b"\x60" + uleb(2) + b"\x7f" * 2 + uleb(1) + b"\x7f"          # (i,i)->i  path_create_directory? no: 3 args
    t_3i = b"\x60" + uleb(3) + b"\x7f" * 3 + uleb(1) + b"\x7f"          # (i,i,i)->i
    t_write = b"\x60" + uleb(4) + b"\x7f" * 4 + uleb(1) + b"\x7f"       # (i,i,i,i)->i
    t_readdir = (b"\x60" + uleb(5) + b"\x7f" * 3 + b"\x7e" + b"\x7f" + uleb(1) + b"\x7f")  # (i,i,i,I,i)->i
    t_exit = b"\x60" + uleb(1) + b"\x7f" + uleb(0)
    t_start = b"\x60" + uleb(0) + uleb(0)
    types = section(1, vec([t_2i, t_3i, t_write, t_readdir, t_exit, t_start]))

    imports = section(2, vec([
        name(PRE) + name("path_create_directory") + b"\x00" + uleb(1),  # 0 (i,i,i)->i
        name(PRE) + name("fd_readdir") + b"\x00" + uleb(3),             # 1
        name(PRE) + name("fd_write") + b"\x00" + uleb(2),               # 2
        name(PRE) + name("proc_exit") + b"\x00" + uleb(4),              # 3
    ]))

    funcs = section(3, vec([uleb(5)]))
    memory = section(5, vec([b"\x00" + uleb(1)]))
    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(4),   # 4 imports -> index 4
    ]))

    body = b"".join([
        # path_create_directory(3, 16, 3)
        i32(3), i32(16), i32(3), call(0), DROP,
        # fd_readdir(3, 24, 256, cookie=0, 280)
        i32(3), i32(24), i32(256), i64(0), i32(280), call(1), DROP,
        # iovec @288 = {24, bufused}
        i32(288), i32(24), i32_store(),
        i32(292), i32(280), i32_load(), i32_store(),
        # fd_write(1, 288, 1, 296)
        i32(1), i32(288), i32(1), i32(296), call(2), DROP,
        # proc_exit(0)
        i32(0), call(3),
        END,
    ])
    locals = uleb(0)
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))

    data = section(11, vec([
        b"\x00" + b"\x41\x10" + b"\x0b" + uleb(len(DIR_NAME)) + DIR_NAME,
    ]))

    return magic + types + imports + funcs + memory + exports + code + data


out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-ls.wasm")
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
