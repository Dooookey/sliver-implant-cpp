"""gen_wasi_spin.py - the runaway fixture (v0.25 resource limits).

_start is an infinite loop:

    loop
      br 0
    end

Nothing else: no imports, no output. Without an instruction budget this module never returns and
the caller is wedged. It declares one page of memory so the host hook (which reads the runtime
through the memory header) always has a valid pointer - see third_party/wasm3/VENDOR.md.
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


def name(s):
    raw = s.encode() if isinstance(s, str) else s
    return uleb(len(raw)) + raw


def vec(items):
    return uleb(len(items)) + b"".join(items)


def section(sid, payload):
    return bytes([sid]) + uleb(len(payload)) + payload


def build():
    magic = b"\x00asm\x01\x00\x00\x00"
    types = section(1, vec([b"\x60" + uleb(0) + uleb(0)]))          # ()->()
    funcs = section(3, vec([uleb(0)]))
    memory = section(5, vec([b"\x00" + uleb(1)]))                   # 1 page
    exports = section(7, vec([
        name("memory") + b"\x02" + uleb(0),
        name("_start") + b"\x00" + uleb(0),
    ]))
    body = b"\x03\x40" + b"\x0c\x00" + b"\x0b" + b"\x0b"            # loop; br 0; end; end
    locals = uleb(0)
    func_body = uleb(len(locals) + len(body)) + locals + body
    code = section(10, vec([func_body]))
    return magic + types + funcs + memory + exports + code


out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "wasi-spin.wasm")
blob = build()
io.open(out, "wb").write(blob)
print("wrote %s (%d bytes)" % (out, len(blob)))
