"""param_matrix.py - v0.28 W2: which proto fields does the implant actually read?

The command *flags* are not the contract - several of them (`ls --recursive`, `--filter`) are handled
by the client and never reach the wire. What the implant must align with is the RPC's **fields**.

For every request type the implant routes:
  * fields the proto defines (parsed from protobuf/sliverpb/sliver.pb.go)
  * fields the handler reads (the `field == N` / `case N:` literals in its body)
  * the difference, which is the real gap list for W2

Output: docs/refactor/67-param-matrix.md
"""

import io
import os
import re

ROOT = "/mnt/d/GOPATH/src/C2/sliver"
PROTO = os.path.join(ROOT, "protobuf", "sliverpb", "sliver.pb.go")
IMPLANT = os.path.join(ROOT, "implant-cpp")
OUT = os.path.join(ROOT, "docs", "refactor", "67-param-matrix.md")


def read(p):
    return io.open(p, encoding="utf-8", errors="replace").read()


# ---------------------------------------------------------------- proto fields
def proto_fields():
    """type XxxReq struct { Field ... `protobuf:"bytes,N,..."` } -> {XxxReq: {field: name}}"""
    src = read(PROTO)
    out = {}
    for m in re.finditer(r"type (\w+Req) struct \{(.*?)\n\}", src, re.S):
        name = m.group(1)
        body = m.group(2)
        fields = {}
        for fm in re.finditer(r"^\s*(\w+)\s+[^\n`]*`protobuf:\"bytes?,(\d+),", body, re.M):
            fields[int(fm.group(2))] = fm.group(1)
        if fields:
            out[name] = fields
    return out


# --------------------------------------------------------------- our handlers
def handler_fields():
    """function name -> field numbers it reads (plus one level of `*_decode` calls)."""
    files = []
    for dirpath, _dirnames, filenames in os.walk(os.path.join(IMPLANT, "src")):
        for fn in filenames:
            if fn.endswith(".c"):
                files.append(os.path.join(dirpath, fn))

    sig = re.compile(r"^([A-Za-z_][\w\s\*]*?\b(\w+))\s*\(([^;{}]*)\)\s*\{", re.M | re.S)
    out = {}
    calls = {}
    for path in files:
        text = read(path)
        matches = list(sig.finditer(text))
        for i, m in enumerate(matches):
            name = m.group(2)
            if name in ("if", "for", "while", "switch"):
                continue
            body = text[m.end(): matches[i + 1].start() if i + 1 < len(matches) else len(text)]
            fields = {int(x) for x in re.findall(r"field\s*==\s*(\d+)", body)}
            fields |= {int(x) for x in re.findall(r"case\s+(\d+)\s*:", body)}
            out.setdefault(name, set()).update(fields)
            calls.setdefault(name, set()).update(re.findall(r"\b(sliver_\w+_decode)\s*\(", body))

    for fn, callees in calls.items():
        for callee in callees:
            out[fn] |= out.get(callee, set())
    return out


def routes():
    """SLIVER_MSG_X_REQ -> handler, from the table in dispatch.c."""
    src = read(os.path.join(IMPLANT, "src", "rpc", "dispatch.c"))
    out = {}
    for m in re.finditer(r"\{\s*SLIVER_MSG_(\w+?)_REQ\s*,\s*[^,]+,\s*(\w+)\s*\}", src):
        out[m.group(1)] = m.group(2)
    return out


def camel(snake):
    return "".join(p.capitalize() for p in snake.lower().split("_"))


def main():
    fields = proto_fields()
    handlers = handler_fields()
    table = routes()

    rows = []
    for msg, handler in sorted(table.items()):
        name = camel(msg)
        want = fields.get(name + "Req")
        if not want:
            continue
        got = handlers.get(handler, set())
        missing = sorted(set(want) - got - {9})   # 9 is the shared Request envelope
        rows.append((msg, name, handler, want, got, missing))

    out = []
    out.append("# 67 · 参数矩阵：proto 字段 vs implant 实际读取（v0.28 W2）\n")
    out.append("> 由 `implant-cpp/tests/scripts/param_matrix.py` 生成，不要手工编辑。\n")
    out.append("> `9=Request` 是共享信封字段（pid/trace 元数据），植入体执行命令不需要它，故不计入缺口。\n")
    out.append("> 命令行的 flag **不是**契约：`ls --recursive` 之类由客户端处理，不落到 wire 上。")
    out.append("> 这里比对的是 RPC 的字段。\n")

    gaps = [r for r in rows if r[5]]
    out.append("## 0. 概览\n")
    out.append("| 项 | 数值 |")
    out.append("|---|---|")
    out.append("| 路由到的请求类型 | %d |" % len(rows))
    out.append("| 字段全部读取 | %d |" % (len(rows) - len(gaps)))
    out.append("| **存在未读字段** | **%d** |" % len(gaps))
    out.append("")

    out.append("## 1. 未读字段（W2 的缺口清单）\n")
    if gaps:
        out.append("| 请求 | handler | proto 字段 | 已读 | **未读** |")
        out.append("|---|---|---|---|---|")
        for msg, name, handler, want, got, missing in gaps:
            want_txt = ", ".join("%d=%s" % (k, v) for k, v in sorted(want.items()))
            got_txt = ", ".join(str(n) for n in sorted(got)) or "—"
            miss_txt = ", ".join("**%d=%s**" % (k, want[k]) for k in missing)
            out.append("| `%s` | `%s` | %s | %s | %s |" % (
                msg, handler, want_txt, got_txt, miss_txt))
    else:
        out.append("- 无：每个路由到的请求，其 proto 字段都被 handler 读取")
    out.append("")

    out.append("## 2. 已对齐\n")
    out.append("| 请求 | handler | 字段 |")
    out.append("|---|---|---|")
    for msg, name, handler, want, got, missing in rows:
        if missing:
            continue
        out.append("| `%s` | `%s` | %s |" % (
            msg, handler, ", ".join("%d=%s" % (k, v) for k, v in sorted(want.items()))))
    out.append("")

    io.open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("wrote %s: %d routes, %d with unread fields" % (OUT, len(rows), len(gaps)))


if __name__ == "__main__":
    main()
