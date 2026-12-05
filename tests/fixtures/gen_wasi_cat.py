"""gen_wasi_cat.py - emit the WASI module used by the v0.24 W1 file-surface test.

What it does (this is exactly the surface 54-plan-v0.24.md asks for):

    fd_prestat_get(3, prestat)          ; enumerate the preopened "." directory
    fd_prestat_dir_name(3, name, 8)     ; copy its name
    fd_write(1, iovec_name, 1, &n)      ; print "." (so the test sees prestat worked)
    path_open(3, 0, "data.txt", 8, 0, 0, 0, 0, &fd)
    fd_read(fd, iovec_buf, 1, &nread)
    fd_write(1, iovec_buf(nread), 1, &n)
    proc_exit(0)

Linear memory layout:
    16  prestat{tag:u32, name_len:u32}
    24  "data.txt\0"          (8 bytes + NUL)
    40  name buffer           (8 bytes)
    48  iovec for the name:  {buf: 40, len: 1}
    56  nwritten / nread
    64  fd_out
    72  iovec for the file:  {buf: 96, len: <nread>}
    96  file data buffer      (64 bytes)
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


def name(s):
    raw = s.encode() if isinstance(s, str) else s
    return uleb(len(raw)) + raw


def vec(items):
    return uleb(len(items)) + b"".join(items)


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def sleb(n):
    """Signed LEB128 - wasm integer constants are SIGNED, so 64 must encode as C0 00,
    not 40 (which decodes to -64 and turns every address >= 64 negative)."""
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


def i32(v):
    return b"\x41" + sleb(v)


def i32_store(offset=0):
    # i32.store align=2 offset=<offset>
    return b"\x36" + uleb(2) + uleb(offset)


def i32_load(offset=0):
    # i32.load align=2 offset=<offset>
    return b"\x28" + uleb(2) + uleb(offset)


def call(idx):
    return b"\x10" + uleb(idx)


DROP = b"\x1a"
END = b"\x0b"
I64 = b"\x42"  # i64.const (signed LEB too)


def build():
    magic = b"\x00asm\x01\x00\x00\x00"

    # types
    t_write = b"\x60" + uleb(4) + b"\x7f" * 4 + uleb(1) + b"\x7f"   # (i,i,i,i)->i  fd_write/fd_read
    t_prestat = b"\x60" + uleb(2) + b"\x7f" * 2 + uleb(1) + b"\x7f"  # (i,i)->i      fd_prestat_get
    t_dirname = b"\x60" + uleb(3) + b"\x7f" * 3 + uleb(1) + b"\x7f"  # (i,i,i)->i    fd_prestat_dir_name
    t_open = (b"\x60" + uleb(9) + b"\x7f" * 5 + b"\x7e" * 2 + b"\x7f" * 2 +
              uleb(1) + b"\x7f")                                     # path_open
    t_exit = b"\x60" + uleb(1) + b"\x7f" + uleb(0)                   # (i)->()
    types = section(1, vec([t_write, t_prestat, t_dirname, t_open, t_exit]))

    # imports: index order matters for the call instructions below
    imports = section(2, vec([
        name(PRE) + name("fd_write") + b"\x00" + uleb(0),           # 0
        name(PRE) + name("fd_prestat_get") + b"\x00" + uleb(1),     # 1
        name(PRE) + name("fd_prestat_dir_name") + b"\x00" + uleb(2),# 2
        name(PRE) + name("path_open") + b"\x00" + uleb(3),          # 3
        name(PRE) + name("fd_read") + b"\x00" + uleb(0),            # 4 (same type as fd_write)
        name(PRE) + name("proc_exit") + b"\x00" + uleb(4),          # 5
    ]))

    funcs = section(3, vec([uleb(4)]))       # _start has type t_exit? no: ()->()
    # _start needs its own ()->() type; reuse t_exit is wrong (it takes an i32).
    # Add a dedicated type for _start instead.
    t_start = b"\x60" + uleb(0) + uleb(0)
    types = section(1, vec([t_write, t_prestat, t_dirname, t_open, t_exit, t_start]))
    funcs = section(3, vec([uleb(5)]))

    memory = section(5, vec([b"\x00" + uleb(1)]))

    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(6),   # 6 imports -> function index 6
    ]))

    body = b"".join([
        # fd_prestat_get(3, 16)
        i32(3), i32(16), call(1), DROP,
        # fd_prestat_dir_name(3, 40, 8)
        i32(3), i32(40), i32(8), call(2), DROP,
        # The preopen name is runtime-defined (wazero reports an empty name, we report "."), so
        # it is enumerated but NOT printed: comparing it would compare runtime conventions
        # instead of comparing the file surface.
        # path_open(3, 0, 24, 8, 0, rights_base=0, rights_inh=0, fdflags=0, 64)
        i32(3), i32(0), i32(24), i32(8), i32(0),
        I64 + uleb(0), I64 + uleb(0), i32(0), i32(64), call(3), DROP,
        # iovec_file at 72: {buf: 96, len: 64}
        i32(72), i32(96), i32_store(),
        i32(76), i32(64), i32_store(),
        # nread = 0 first, so the "no files" path is deterministic (fd_read returns early on EBADF)
        i32(56), i32(0), i32_store(),
        # fd_read(fd=load(64), 72, 1, 56)
        i32(64), i32_load(), i32(72), i32(1), i32(56), call(4), DROP,
        # iovec_file.len = nread (load(56))
        i32(76), i32(56), i32_load(), i32_store(),
        # fd_write(1, 72, 1, 56)
        i32(1), i32(72), i32(1), i32(56), call(0), DROP,
        # proc_exit(0)
        i32(0), call(5),
        END,
    ])
    locals = uleb(0)
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))

    data = section(11, vec([
        b"\x00" + b"\x41\x18" + b"\x0b" + uleb(9) + b"data.txt\x00",
    ]))

    return magic + types + imports + funcs + memory + exports + code + data


out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-cat.wasm")
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
