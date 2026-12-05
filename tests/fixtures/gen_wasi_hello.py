"""gen_wasi_hello.py - emit the minimal WASI module used by the v0.23 A3 test.

The module does exactly three things, which is all the extension ABI needs to prove:

    fd_write(1, iovec, 1, &nwritten)   ; write "hello\\n" to stdout
    proc_exit(0)                       ; normal exit
    _start                             ; the only entry point (see 51-wasm-abi.md)

Layout in linear memory:
    0..3   iovec.buf   = 16
    4..7   iovec.len   = 6
    8..11  nwritten
    16..21 "hello\\n"
"""

import io
import os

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

def vec(items):
    return uleb(len(items)) + b"".join(items)

def name(s):
    raw = s.encode()
    return uleb(len(raw)) + raw

def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload

def build():
    magic = b"\x00asm\x01\x00\x00\x00"

    # type 0: (i32,i32,i32,i32)->i32   fd_write
    # type 1: (i32)->()                proc_exit
    # type 2: ()->()                   _start
    t0 = b"\x60" + uleb(4) + b"\x7f" * 4 + uleb(1) + b"\x7f"
    t1 = b"\x60" + uleb(1) + b"\x7f" + uleb(0)
    t2 = b"\x60" + uleb(0) + uleb(0)
    types = section(1, vec([t0, t1, t2]))

    imp_fd_write = name("wasi_snapshot_preview1") + name("fd_write") + b"\x00" + uleb(0)
    imp_proc_exit = name("wasi_snapshot_preview1") + name("proc_exit") + b"\x00" + uleb(1)
    imports = section(2, vec([imp_fd_write, imp_proc_exit]))

    funcs = section(3, vec([uleb(2)]))          # one function, type 2 (_start)

    memory = section(5, vec([b"\x00" + uleb(1)]))  # 1 page, no max

    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(2),      # func index 2 (two imports first)
    ]))

    body = (
        b"\x41\x00"          # i32.const 0
        b"\x41\x10"          # i32.const 16
        b"\x36\x02\x00"      # i32.store   (iovec.buf = 16)
        b"\x41\x04"          # i32.const 4
        b"\x41\x06"          # i32.const 6
        b"\x36\x02\x00"      # i32.store   (iovec.len = 6)
        b"\x41\x01"          # i32.const 1  fd = stdout
        b"\x41\x00"          # i32.const 0  iovs
        b"\x41\x01"          # i32.const 1  iovs_len
        b"\x41\x08"          # i32.const 8  nwritten
        b"\x10\x00"          # call 0 (fd_write)
        b"\x1a"              # drop
        b"\x41\x00"          # i32.const 0
        b"\x10\x01"          # call 1 (proc_exit)
        b"\x0b"              # end
    )
    locals = uleb(0)                    # no locals
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))

    data = section(11, vec([b"\x00" + b"\x41\x10" + b"\x0b" + uleb(6) + b"hello\n"]))

    return magic + types + imports + funcs + memory + exports + code + data

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-hello.wasm")
out = os.path.normpath(out)
os.makedirs(os.path.dirname(out), exist_ok=True)
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
print("hex: " + blob.hex())
