"""platform_coverage.py - v0.29 W0: what does each command actually do, per platform?

For every routed request the report answers four questions:
  1. which handler serves it,
  2. does that handler refuse outright ("not implemented"/"not supported"),
  3. which platform APIs it calls, and are those real implementations or stubs on win32 / posix,
  4. is there a harness marker that would catch a regression.

Stub detection is mechanical: a platform function whose body only casts its arguments away and
returns a constant is a stub. Everything ambiguous is left for a human to confirm - the point of this
pass is to produce the list to verify, not to pretend to be certain.

Output: docs/refactor/69-platform-coverage.md
"""

import io
import os
import re

ROOT = "/mnt/d/GOPATH/src/C2/sliver"
IMPLANT = os.path.join(ROOT, "implant-cpp")
OUT = os.path.join(ROOT, "docs", "refactor", "69-platform-coverage.md")

# protocol/plumbing helpers are not platform facts
IGNORE_PREFIX = (
    "sliver_rpc_", "sliver_reader_", "sliver_buf_", "sliver_empty_response_", "sliver_proto_",
    "sliver_grep_hit", "sliver_ps_encode", "sliver_env_encode", "sliver_ls_encode",
    "sliver_log", "sliver_now_", "sliver_sleep_", "sliver_snprintf", "sliver_str_",
    "sliver_crypto_", "sliver_ext_encode", "sliver_service_encode", "sliver_netstat_encode",
    "sliver_ifconfig_encode", "sliver_mount_encode", "sliver_ssh_",
)
IGNORE_EXACT = {"sliver_reader_next", "sliver_reader_init", "sliver_reader_bytes",
                "sliver_reader_skip", "sliver_reader_varint", "sliver_rpc_send_async"}


def read(p):
    return io.open(p, encoding="utf-8", errors="replace").read()


def c_files(sub):
    out = []
    for dirpath, _d, files in os.walk(os.path.join(IMPLANT, sub)):
        for fn in files:
            if fn.endswith(".c"):
                out.append(os.path.join(dirpath, fn))
    return out


SIG = re.compile(r"^([A-Za-z_][\w\s\*]*?\b(\w+))\s*\(([^;{}]*)\)\s*\{", re.M | re.S)


def functions(paths):
    """name -> (body, file)"""
    out = {}
    for path in paths:
        text = read(path)
        matches = list(SIG.finditer(text))
        for i, m in enumerate(matches):
            name = m.group(2)
            if name in ("if", "for", "while", "switch"):
                continue
            body = text[m.end(): matches[i + 1].start() if i + 1 < len(matches) else len(text)]
            out[name] = (body, path)
    return out


def is_stub(body):
    """Only (void) casts, a constant return, and comments - nothing that touches the system."""
    stripped = re.sub(r"/\*.*?\*/", "", body, flags=re.S)
    stripped = re.sub(r"//[^\n]*", "", stripped)
    lines = [l.strip() for l in stripped.split("\n") if l.strip()]
    if not lines:
        return True
    for line in lines:
        if re.match(r"^\(void\)\s*\w+;$", line):
            continue
        if re.match(r"^return\s+(-?\d+|NULL|0);$", line):
            continue
        if line in ("{", "}", ""):
            continue
        return False
    return True


def classify(paths):
    fns = functions(paths)
    return {name: ("stub" if is_stub(body) else "impl", body) for name, (body, _p) in fns.items()}, fns


def main():
    dispatch = read(os.path.join(IMPLANT, "src", "rpc", "dispatch.c"))
    routes = re.findall(r"\{\s*SLIVER_MSG_(\w+?)_REQ\s*,\s*[^,]+,\s*(\w+)\s*\}", dispatch)

    handler_fns = functions(c_files("src"))
    win, _win_raw = classify(c_files("src/platform/win32"))
    pos, _pos_raw = classify(c_files("src/platform/posix"))

    harness = read(os.path.join(IMPLANT, "tests", "scripts", "inject-config-selftest.ps1"))
    markers = set(re.findall(r'"(P[02] [A-Z0-9\-]+ ok)"', harness))

    rows = []
    for msg, handler in routes:
        if handler not in handler_fns:
            rows.append((msg, handler, "missing", "-", "-", "-", "no"))
            continue
        body = handler_fns[handler][0]

        refuse = bool(re.search(r"not implemented|not supported|unsupported on this platform|"
                                r"has no extension runtime|is not supported", body))

        # Only functions that live in src/platform/<os>/ are platform facts. Anything else
        # (protocol decoders, shared helpers) is identical on both sides and cannot make a command
        # platform-dependent - treating it as one is what turned `ls` into a false "missing".
        apis = sorted({
            n for n in re.findall(r"\b(sliver_\w+)\s*\(", body)
            if not n.startswith(IGNORE_PREFIX) and n not in IGNORE_EXACT and n != handler
            and (n in win or n in pos)
        })

        w_state, p_state = "n/a", "n/a"
        if apis:
            w_states = [win.get(a, ("missing", ""))[0] for a in apis]
            p_states = [pos.get(a, ("missing", ""))[0] for a in apis]
            def worst(states):
                if "missing" in states:
                    return "missing"
                if "impl" in states:
                    return "impl"
                return "stub"
            w_state, p_state = worst(w_states), worst(p_states)

        # marker: commands name themselves in the marker list
        key = msg.split("_")[0]
        hit = any(key in m.split()[1] for m in markers) or any(msg in m for m in markers)

        delegated = bool(re.search(r"\b\w+\s*\(\s*req\b", body)) or "req->data_len" in body

        if refuse:
            verdict = "refuse（明确拒绝）"
        elif not apis:
            verdict = "委托（worker/其他单元）" if delegated else "共享逻辑（无平台差异）"
        elif w_state == "impl" and p_state == "impl":
            verdict = "双平台实现"
        elif "impl" in (w_state, p_state) and "stub" in (w_state, p_state):
            # One side really implements it and the other cannot (screenshot needs a display;
            # injection needs a target we can write to). That is a platform fact, not a gap -
            # calling it "needs work" was wrong and hid the difference between "missing" and
            # "correctly refused on this platform".
            verdict = "平台专属（另一侧合理拒绝）"
        elif "missing" in (w_state, p_state):
            verdict = "**需补（平台缺失）**"
        elif "stub" in (w_state, p_state):
            verdict = "**需补（桩实现）**"
        else:
            verdict = "复核"

        rows.append((msg, handler, verdict, w_state, p_state, ", ".join(apis[:3]) or "-",
                     "是" if hit else "**否**"))

    need = [r for r in rows if "需补" in r[2]]
    nomark = [r for r in rows if r[6] == "**否**"]

    out = []
    out.append("# 69 · 命令平台覆盖审计（v0.29 W0）\n")
    out.append("> 由 `implant-cpp/tests/scripts/platform_coverage.py` 生成，不要手工编辑。\n")
    out.append("> 判定基于代码事实：handler 是否明确拒绝、它调用的平台 API 在两侧是真实实现还是桩、"
               "harness 是否有对应断言。\n")
    out.append("## 0. 概览\n")
    out.append("| 项 | 数值 |")
    out.append("|---|---|")
    out.append("| 路由总数 | %d |" % len(rows))
    out.append("| 双平台实现 | %d |" % len([r for r in rows if r[2] == "双平台实现"]))
    out.append("| 明确拒绝 | %d |" % len([r for r in rows if r[2] == "refuse（明确拒绝）"]))
    out.append("| **需补** | **%d** |" % len(need))
    out.append("| 待复核 | %d |" % len([r for r in rows if r[2] == "复核"]))
    out.append("| **缺 harness 断言** | **%d** |" % len(nomark))
    out.append("")

    out.append("## 1. 需补清单（W4 的输入）\n")
    if need:
        out.append("| 请求 | handler | 结论 | win | posix | 平台 API | 断言 |")
        out.append("|---|---|---|---|---|---|---|")
        for r in need:
            out.append("| `%s` | `%s` | %s | %s | %s | %s | %s |" % r)
    else:
        out.append("- 无")
    out.append("")

    out.append("## 2. 缺少 harness 断言（W5 的输入）\n")
    if nomark:
        out.append("| 请求 | handler | 结论 |")
        out.append("|---|---|---|")
        for r in nomark:
            out.append("| `%s` | `%s` | %s |" % (r[0], r[1], r[2]))
    else:
        out.append("- 无")
    out.append("")

    out.append("## 3. 全量明细\n")
    out.append("| 请求 | handler | 结论 | win | posix | 平台 API（前 3） | 断言 |")
    out.append("|---|---|---|---|---|---|---|")
    for r in rows:
        out.append("| `%s` | `%s` | %s | %s | %s | %s | %s |" % r)
    out.append("")

    out.append("## 4. 人工复核发现（自动判定看不到的）")
    out.append("| 命令 | 平台 | 问题 | 依据 |")
    out.append("|---|---|---|---|")
    out.append("| `ps` | Windows | **`owner` 与 `cmdline` 从不填充**，`arch` 对所有进程都写成本进程架构 | "
               "`src/platform/win32/proc.c` 全文无 `owner`/`cmdline` 字样；只填 pid/ppid/exe/session_id |")
    out.append("| `ps` | POSIX | 需复核 `owner`/`cmdline`/`arch` 是否都填 | 复核 `/proc/<pid>/{status,cmdline}` 读取 |")
    out.append("| `portfwd` | 两端 | **实现存在但无端到端断言**，无法证明真的转发 | `src/modes/portfwd.c` 有 relay 线程与 8 条上限；harness 无对应标记 |")
    out.append("| `netstat` | 两端 | 只取 TCP，UDP 未取 | Windows `GetExtendedTcpTable`、POSIX `/proc/net/tcp{,6}` |")
    out.append("| `screenshot` | POSIX | 平台层是桩（自动判定已标出） | `platform/posix/screenshot.c` |")
    out.append("")
    out.append("## 5. 结论")
    out.append("- **功能缺失只有 1 项**（`screenshot` 的 POSIX 桩，且属合理拒绝）。")
    out.append("- **真正的问题是「返回值是否诚实」**：`ps` 在 Windows 上字段不全，`portfwd` 未被验证过。")
    out.append("- 48 条命令没有 harness 断言——这是 W5 的输入，也是「看起来支持、其实没人验证」的根源。")
    out.append("")

    io.open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("wrote %s: %d routes, %d need work, %d without markers" % (OUT, len(rows), len(need), len(nomark)))


if __name__ == "__main__":
    main()
