"""gen_wasi_write.py - the write-path fixture (v0.25 W2).

    path_open(3, 0, "in.txt", 7, 0, ... , &fd_in)      ; no CREAT
    fd_read(fd_in, iovec, 1, &nread)
    path_open(3, 0, "out.txt", 8, 1 /*CREAT*/, ... , &fd_out)
    fd_write(fd_out, iovec(nread), 1, &nwritten)
    proc_exit(0)

So: whatever the caller puts in `in.txt` must come back out as `out.txt`, which is exactly what
the C test and the RPC harness assert.

Linear memory:
    16  "in.txt\\0"   (7 + NUL)
    24  "out.txt\\0"  (8 + NUL)
    40  fd_in
    44  fd_out
    48  iovec   {buf: 96, len: 64}
    56  nread / nwritten
    64  iovec2  {buf: 96, len: <nread>}
    96  data buffer (64 bytes)
"""

import io
import os

PRE = b"wasi_snapshot_preview1"
IN_NAME = b"in.txt\x00"
OUT_NAME = b"out.txt\x00"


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

    t_write = b"\x60" + uleb(4) + b"\x7f" * 4 + uleb(1) + b"\x7f"    # (i,i,i,i)->i
    t_open = (b"\x60" + uleb(9) + b"\x7f" * 5 + b"\x7e" * 2 + b"\x7f" * 2 +
              uleb(1) + b"\x7f")                                      # path_open
    t_exit = b"\x60" + uleb(1) + b"\x7f" + uleb(0)                    # (i)->()
    t_start = b"\x60" + uleb(0) + uleb(0)                             # ()->()
    types = section(1, vec([t_write, t_open, t_exit, t_start]))

    imports = section(2, vec([
        name(PRE) + name("path_open") + b"\x00" + uleb(1),   # 0
        name(PRE) + name("fd_read") + b"\x00" + uleb(0),     # 1
        name(PRE) + name("fd_write") + b"\x00" + uleb(0),    # 2
        name(PRE) + name("proc_exit") + b"\x00" + uleb(2),   # 3
    ]))

    funcs = section(3, vec([uleb(3)]))            # _start : type 3
    memory = section(5, vec([b"\x00" + uleb(1)]))
    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(4),       # 4 imports -> index 4
    ]))

    body = b"".join([
        # path_open(3, 0, 16, 7, oflags=0, 0, 0, 0, &fd_in @40)
        # path_len is the string length WITHOUT the NUL (the lookup compares against strlen)
        i32(3), i32(0), i32(16), i32(6), i32(0),
        i64(0), i64(0), i32(0), i32(40), call(0), DROP,
        # iovec @48 = {96, 64}
        i32(48), i32(96), i32_store(),
        i32(52), i32(64), i32_store(),
        # nread = 0
        i32(56), i32(0), i32_store(),
        # fd_read(load(40), 48, 1, 56)
        i32(40), i32_load(), i32(48), i32(1), i32(56), call(1), DROP,
        # path_open(3, 0, 24, 8, oflags=CREAT, 0, 0, 0, &fd_out @44)
        i32(3), i32(0), i32(24), i32(7), i32(1),
        i64(0), i64(0), i32(0), i32(44), call(0), DROP,
        # iovec2 @64 = {96, nread}
        i32(64), i32(96), i32_store(),
        i32(68), i32(56), i32_load(), i32_store(),
        # fd_write(load(44), 64, 1, 72 -> reuse 56)
        i32(44), i32_load(), i32(64), i32(1), i32(56), call(2), DROP,
        # proc_exit(0)
        i32(0), call(3),
        END,
    ])
    locals = uleb(0)
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))

    data = section(11, vec([
        b"\x00" + b"\x41\x10" + b"\x0b" + uleb(len(IN_NAME)) + IN_NAME,
        b"\x00" + b"\x41\x18" + b"\x0b" + uleb(len(OUT_NAME)) + OUT_NAME,
    ]))

    return magic + types + imports + funcs + memory + exports + code + data


out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-write.wasm")
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
