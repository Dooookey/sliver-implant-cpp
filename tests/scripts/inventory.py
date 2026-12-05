"""inventory.py - build the command matrix (v0.28 W0).

Sources of truth, all inside this repository:

  * implant-cpp/src/rpc/dispatch.c
      - `g_handlers[]`  : {SLIVER_MSG_<X>_REQ, SLIVER_MSG_<Y>, handler}   (the routing table)
      - the label table  : {SLIVER_MSG_<X>_REQ, "command name"}            (the operator-facing name)
      - the handler bodies: which protobuf field numbers each one parses
  * client/command/**/commands.go - the cobra commands and the flags they expose
  * docs are generated, never hand-edited.

Anything that cannot be resolved is written as an explicit "待确认" row with the reason, so the
matrix never looks complete when it is not.
"""

import io
import os
import re

ROOT = "/mnt/d/GOPATH/src/C2/sliver"
DISPATCH = os.path.join(ROOT, "implant-cpp", "src", "rpc", "dispatch.c")
OUT = os.path.join(ROOT, "docs", "refactor", "63-command-matrix.md")


def read(path):
    return io.open(path, encoding="utf-8", errors="replace").read()


# --------------------------------------------------------------------- C side
def handler_spans(src):
    lines = src.split("\n")
    starts = []
    for i, line in enumerate(lines):
        m = re.match(r"(?:static\s+)?int\s+(\w+)\s*\(const sliver_envelope_t", line)
        if m:
            starts.append((i, m.group(1)))
    out = {}
    for k, (i, name) in enumerate(starts):
        end = starts[k + 1][0] if k + 1 < len(starts) else len(lines)
        body = "\n".join(lines[i:end])
        entry = {
            "line": i + 1,
            "lines": end - i,
            "fields": sorted({int(m) for m in re.findall(r"field\s*==\s*(\d+)", body)}),
            "cases": sorted({int(m) for m in re.findall(r"case\s+(\d+)\s*:", body)}),
        }
        # the same name can be defined twice (windows and posix variants): keep the largest one
        prev = out.get(name)
        if prev is None or entry["lines"] > prev["lines"]:
            out[name] = entry
    return out


def routing(src):
    routes = []  # (req_symbol, resp_symbol, handler)
    for m in re.finditer(r"\{\s*(SLIVER_MSG_\w+)\s*,\s*(SLIVER_MSG_\w+|0)\s*,\s*(\w+)\s*\}", src):
        routes.append((m.group(1), m.group(2), m.group(3)))
    return routes


def labels(src):
    table = {}
    for m in re.finditer(r"\{\s*(SLIVER_MSG_\w+)\s*,\s*\"([^\"]+)\"\s*\}", src):
        table.setdefault(m.group(1), m.group(2))
    return table


# ------------------------------------------------------------------ client side
FLAG_RE = re.compile(r"\.(?:String|Int|Bool|StringSlice|Int64|Uint32|Duration)\w*\(\s*\"([\w\-.]+)\"")


def client_commands():
    base = os.path.join(ROOT, "client", "command")
    cmds = {}
    for dirpath, _dirnames, filenames in os.walk(base):
        for fn in filenames:
            if not fn.endswith(".go"):
                continue
            path = os.path.join(dirpath, fn)
            src = read(path)
            if "cobra.Command{" not in src:
                continue
            domain = os.path.basename(dirpath)
            for m in re.finditer(r'Use:\s*"([^"]+)"', src):
                use = m.group(1)
                window = src[m.end():m.end() + 5000]
                flags = []
                seen = set()
                for f in FLAG_RE.finditer(window):
                    fl = f.group(1)
                    if fl not in seen:
                        seen.add(fl)
                        flags.append(fl)
                cmds[(domain, use)] = {
                    "domain": domain,
                    "use": use,
                    "name": use.split()[0],
                    "flags": flags,
                    "file": os.path.relpath(path, ROOT).replace("\\", "/"),
                }
    return sorted(cmds.values(), key=lambda c: (c["domain"], c["name"], c["use"]))



REQ_TYPE_RE = re.compile(r"&sliverpb\.(\w+?)(?:Req)?\{")
RPC_METHOD_RE = re.compile(r"con\.Rpc\.(\w+)\(")


def camel_to_snake(name):
    """InvokeExecuteAssembly -> INVOKE_EXECUTE_ASSEMBLY, SSHCommand -> SSH_COMMAND,
    BOFOutput -> BOF_OUTPUT. Consecutive capitals must stay together, otherwise SSH becomes
    S_S_H and every such type shows up as a false gap."""
    out = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", name)
    out = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", out)
    out = re.sub(r"_+", "_", out).upper()
    return out



def normalize_rpc(name):
    """Strip the prefixes/suffixes that differ between the proto type name and our C constants.

    The C table uses names like SLIVER_MSG_INVOKE_EXECUTE_ASSEMBLY_REQ and SLIVER_MSG_SPAWN_DLL_REQ,
    while the proto message is InvokeExecuteAssemblyReq / InvokeSpawnDllReq. Without
    normalisation the gap list would be full of false positives - exactly the kind of
    confident-looking, wrong output this inventory must not produce.
    """
    core = name
    for prefix in ("INVOKE_", "CALL_", "START_"):
        if core.startswith(prefix):
            core = core[len(prefix):]
    for suffix in ("_REQ", "_REQUEST"):
        if core.endswith(suffix):
            core = core[: -len(suffix)]
    return core


def domain_rpc_map():
    """domain -> {rpc request constants used anywhere in that package}.

    Why domain level: in this tree a command is *declared* in `<domain>/commands.go` (Use:, Flags,
    RunE) but *implemented* in a sibling file, and several commands share helper functions. A
    per-command attribution would need a Go AST (RunE symbol -> function body); doing it with
    regexes produced confident-looking but wrong edges. Domain granularity is what the sources
    actually support: it answers "which RPC does this command family need", and W2 refines it
    command by command while each one is implemented and verified.
    """
    base = os.path.join(ROOT, "client", "command")
    mapping = {}
    for dirpath, _dirnames, filenames in os.walk(base):
        domain = os.path.basename(dirpath)
        for fn in filenames:
            if not fn.endswith(".go"):
                continue
            src = read(os.path.join(dirpath, fn))
            bucket = mapping.setdefault(domain, {"reqs": set(), "non_sliverpb": 0})
            for m in REQ_TYPE_RE.finditer(src):
                bucket["reqs"].add(camel_to_snake(m.group(1)) + "_REQ")
            for m in re.finditer(r"&(clientpb|commonpb|sliverpb)\.(\w+?)(?:Req)?\{", src):
                if m.group(1) != "sliverpb":
                    bucket["non_sliverpb"] += 1
    return mapping


def main():
    src = read(DISPATCH)
    spans = handler_spans(src)
    routes = routing(src)
    label = labels(src)
    cmds = client_commands()
    dom_rpc = domain_rpc_map()

    total = len(src.split("\n")) - (1 if src.endswith("\n") else 0)
    nonblank = len([l for l in src.split("\n") if l.strip()])

    by_handler = {}
    for req, resp, handler in routes:
        by_handler.setdefault(handler, []).append((req, resp))

    out = []
    out.append("# 63 · 命令矩阵（v0.28 W0）\n")
    out.append("> 由 `implant-cpp/tests/scripts/inventory.py` 生成，**不要手工编辑**。")
    out.append("> 重新生成：`cd implant-cpp && python3 tests/scripts/inventory.py`\n")
    out.append("## 0. 规模\n")
    out.append("| 项 | 数值 |")
    out.append("|---|---|")
    out.append("| `dispatch.c` 总行数 | **%d**（非空 %d） |" % (total, nonblank))
    out.append("| 派发路由条目 | %d |" % len(routes))
    out.append("| 被路由到的 handler | %d |" % len(by_handler))
    out.append("| 文件内定义的 handler | %d |" % len(spans))
    out.append("| 有命令名标签的类型 | %d |" % len(label))
    out.append("| 客户端 cobra 命令/子命令 | %d |" % len(cmds))
    out.append("")
    out.append("> 行数取 **总行数**。`Measure-Object -Line` 只数非空行（曾因此把 2985 报成 2784），")
    out.append("> 统计行数一律用 `wc -l` 或按 `\\n` 切分。\n")

    out.append("## 1. RPC 面（类型 → 命令名 → handler）\n")
    out.append("| 命令名 | 请求类型 | 响应类型 | handler | handler 行数 | 解析字段号 |")
    out.append("|---|---|---|---|---|---|")
    seen = set()
    for req, resp, handler in routes:
        key = (req, handler)
        if key in seen:
            continue
        seen.add(key)
        span = spans.get(handler)
        if span is None:
            size = "—"
            fields = "—"
        else:
            size = "**%d**" % span["lines"]
            fields = ",".join(str(f) for f in span["fields"]) or "—"
        out.append("| `%s` | %s | %s | `%s` | %s | %s |" % (
            label.get(req, "（无标签）"), req.replace("SLIVER_MSG_", ""),
            resp.replace("SLIVER_MSG_", ""), handler, size, fields))
    out.append("")

    out.append("## 2. 最大的 handler（拆分目标）\n")
    out.append("| handler | 起始行 | 行数 |")
    out.append("|---|---|---|")
    for name, span in sorted(spans.items(), key=lambda kv: -kv[1]["lines"])[:12]:
        out.append("| `%s` | %d | %d |" % (name, span["line"], span["lines"]))
    out.append("")

    out.append("## 3. 客户端命令（含子命令）\n")
    out.append("| 域 | 命令 | `Use` 原文 | 暴露参数 | 定义文件 |")
    out.append("|---|---|---|---|---|")
    for c in cmds:
        flags = ", ".join("`--%s`" % f for f in c["flags"]) or "—"
        out.append("| %s | `%s` | `%s` | %s | `%s` |" % (
            c["domain"], c["name"], c["use"], flags, c["file"]))
    out.append("")

    # ---- command -> RPC -> route
    router = {}
    for req, resp, handler in routes:
        router.setdefault(req, (resp, handler))

    out.append("## 4. 命令域 → 用到的 RPC → C 路由\n")
    out.append("| 域 | 该域的命令 | 域内用到的 sliverpb 请求 | 已路由 | 未实现 |")
    out.append("|---|---|---|---|---|")
    gaps = []
    for domain in sorted(dom_rpc):
        bucket = dom_rpc[domain]
        names = sorted({c["name"] for c in cmds if c["domain"] == domain})
        reqs = sorted(bucket["reqs"])
        if not reqs:
            out.append("| %s | %s | — | — | — |" % (
                domain, ", ".join("`%s`" % n for n in names) or "—"))
            continue
        routed = [r for r in reqs if ("SLIVER_MSG_" + r) in router]
        renamed = []
        missing = []
        for r in reqs:
            if ("SLIVER_MSG_" + r) in router:
                continue
            core = normalize_rpc(r).replace("_", "")
            near = [sym for sym in router
                    if normalize_rpc(sym.replace("SLIVER_MSG_", "")).replace("_", "") == core
                    or normalize_rpc(sym.replace("SLIVER_MSG_", "")).replace("_", "").startswith(core)]
            if near:
                renamed.append((r, near))
            else:
                missing.append(r)
        for r in missing:
            gaps.append((domain, r))
        notes = []
        if renamed:
            for r, near in renamed:
                notes.append("`%s`≈`%s`（命名不同）" % (r, near[0].replace("SLIVER_MSG_", "")))
        if missing:
            notes.append(", ".join("**`%s`** 未实现" % r for r in missing))
        out.append("| %s | %s | %s | %d | %s |" % (
            domain,
            ", ".join("`%s`" % n for n in names) or "—",
            ", ".join("`%s`" % r for r in reqs),
            len(routed),
            "；".join(notes) if notes else "0",
        ))
    out.append("")
    out.append("> 粒度说明：命令在 `commands.go` 里**声明**、在别的文件里**实现**，且多个命令共用 helper。")
    out.append("> 用正则做（命令 -> RPC）会得到看起来确定、实际错误的边，所以这里只按**域**归属。")
    out.append("> W2 在逐条实现并验收时再细化到命令级。")

    out.append("## 5. 候选缺口（自动判定，必须人工确认）\n")
    if gaps:
        for domain, req in gaps:
            out.append("- `%s` 域需要 `SLIVER_MSG_%s`，C 侧没有对应 handler" % (domain, req))
    else:
        out.append("- 无候选：各域发出的每个 sliverpb 请求都能对上 C 侧的路由或近似命名")
    out.append("")
    out.append("> 这里给的是**候选**，不是判定。以下两类会出现在本表里但并非缺口：")
    out.append("> ① 服务端 ↔ 客户端的类型（如 `BOFOutputReq`、`Pivot*`）根本不经过植入体；")
    out.append("> ② 命名差异（`GetPrivsReq` vs `GETPRIVS_REQ`）已用归一化吸收，但仍有残余。")
    out.append("> W2 逐条实现时必须先确认（是否是植入体命令），再决定（实现 / 标注不适用）。")

    out.append("## 6. 未解析项\n")
    unresolved = []
    for name, span in spans.items():
        if name not in by_handler:
            unresolved.append("- `%s`（%d 行，第 %d 行起）没有被 `g_handlers[]` 路由："
                              "确认它是否由别的 handler 间接调用" % (name, span["lines"], span["line"]))
    for handler in by_handler:
        if handler not in spans:
            unresolved.append("- 路由指向 `%s`，但文件里没有匹配签名的定义" % handler)
    labeled = {req for req, _ in [r[:2] for r in routes]}
    for req, _resp, _h in routes:
        if req not in label:
            unresolved.append("- %s 没有命令名标签（`g_commands` 表缺项）" % req)
    if not unresolved:
        unresolved.append("- 无：所有 handler、路由与标签都对得上")
    out.extend(unresolved)
    out.append("")

    out.append("## 7. W2 要填的列\n")
    out.append("本文件只记录**事实**。W2 时对每条命令补：")
    out.append("`参数覆盖状态（完整/部分/未实现）` + `缺口`，并在 `66-command-verification.md` 里")
    out.append("给出**测试命令与预期输出**，供逐条验收。")

    io.open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("wrote %s" % OUT)
    print("routes=%d handlers=%d labeled=%d commands=%d" % (
        len(routes), len(by_handler), len(label), len(cmds)))


if __name__ == "__main__":
    main()
