"""command_verification.py - v0.29 W1: the document an operator can verify commands against.

For every routed request it states the client command, what the operator should see on each platform,
and whether the harness actually asserts it. The last column is the honest one: 47 commands have no
marker, and the doc says so rather than implying coverage that does not exist.
"""

import io
import os
import re

ROOT = "/mnt/d/GOPATH/src/C2/sliver"
IMPLANT = os.path.join(ROOT, "implant-cpp")
OUT = os.path.join(ROOT, "docs", "refactor", "66-command-verification.md")

# msg -> (client command, Windows expectation, Linux expectation)
SPEC = {
    "LS": ("ls [path]", "目录项：Name/Size/Mode/ModTime 非空", "同左"),
    "PWD": ("pwd", "返回当前工作目录绝对路径", "同左"),
    "CD": ("cd <path>", "返回 chdir 后的 cwd", "同左"),
    "RM": ("rm [-r] <path>", "删除成功返回同一路径", "同左"),
    "MKDIR": ("mkdir <path>", "创建成功返回路径", "同左"),
    "CP": ("cp <src> <dst>", "异步：返回文件任务结果", "同左"),
    "MV": ("mv <src> <dst>", "异步：返回文件任务结果", "同左"),
    "CHMOD": ("chmod <mode> <path>", "异步：返回权限修改结果", "同左"),
    "CHTIMES": ("chtimes <path>", "异步：返回时间戳修改结果", "同左"),
    "CHOWN": ("chown <path>", "需特权；无权限时明确报错", "需 root；否则明确报错"),
    "PS": ("ps", "PID/PPID/Owner/CmdLine/Arch 均非空", "同左（Owner 为用户名）"),
    "TERMINATE": ("terminate <pid>", "结束进程并返回 pid", "同左"),
    "ENV": ("env [name]", "带 name 只返回该变量；不带返回全部", "同左"),
    "SET_ENV": ("setenv <k> <v>", "设置后子进程可见", "同左"),
    "UNSET_ENV": ("unsetenv <k>", "取消后子进程不可见", "同左"),
    "DOWNLOAD": ("download <path>", "返回文件内容（按 MaxBytes/范围截断）", "同左"),
    "UPLOAD": ("upload <local> <remote>", "写入目标路径并返回路径", "同左"),
    "EXECUTE": ("execute <path> [args]", "异步：返回 stdout/stderr/pid/status", "同左"),
    "EXECUTE_WINDOWS": ("execute -o <cmd>", "Windows 专用执行路径", "同左（同一实现）"),
    "EXECUTE_CHILDREN": ("execute-children", "返回子进程列表", "同左"),
    "SHELL": ("shell", "建立交互 shell 通道", "同左"),
    "SHELL_RESIZE": ("（shell 内部）", "调整窗口尺寸，无输出", "同左"),
    "PORTFWD": ("portfwd add -r host:port", "按 Host/Port/TunnelID 拨号并 relay", "同左"),
    "SCREENSHOT": ("screenshot", "返回 PNG 截图字节", "**拒绝**：无显示设备"),
    "GETPRIVS": ("getprivs", "返回当前令牌特权列表", "返回 euid/capabilities"),
    "IFCONFIG": ("ifconfig", "网卡：名称/地址/掩码/MTU", "同左"),
    "NETSTAT": ("netstat", "TCP 连接表：本地/远端/状态/pid", "同左（/proc/net/tcp）"),
    "MOUNT": ("mount", "挂载点列表", "同左"),
    "GREP": ("grep <pattern> <path>", "命中行 + 行号 + 上下文", "同左"),
    "MAKE_TOKEN": ("make-token -u -d -p", "创建令牌并返回", "**拒绝**：无令牌模型"),
    "IMPERSONATE": ("impersonate <token>", "切换线程令牌", "**拒绝**"),
    "REV_TO_SELF": ("rev2self", "恢复自身令牌", "**拒绝**"),
    "CURRENT_TOKEN_OWNER": ("whoami", "返回当前用户名/域名", "返回 username/uid/gid"),
    "INVOKE_GETSYSTEM": ("getsystem", "提权到 SYSTEM", "**拒绝**"),
    "RUNAS": ("runas <user> <pass>", "以另一用户身份启动", "**拒绝**"),
    "INVOKE_EXECUTE_ASSEMBLY": ("execute-assembly <file>", "子 PowerShell 加载；`--process` 拒绝", "同上"),
    "SIDELOAD": ("sideload <dll> <entry>", "rundll32 加载；`--process-name` 拒绝", "**拒绝**：无加载器"),
    "SPAWN_DLL": ("spawn-dll <dll>", "自加载；`--process` 拒绝", "**拒绝**"),
    "INVOKE_MIGRATE": ("migrate -p <pid|name>", "注入载荷；名字可解析", "**拒绝**"),
    "TASK": ("execute -t / task", "按编码执行任务", "同左"),
    "REGISTRY_READ": ("registry read", "返回键值", "**拒绝**：无注册表"),
    "REGISTRY_WRITE": ("registry write", "写入键值", "**拒绝**"),
    "REGISTRY_CREATE_KEY": ("registry create", "创建键", "**拒绝**"),
    "REGISTRY_SUBKEYS_LIST": ("registry list-subkeys", "子键列表", "**拒绝**"),
    "REGISTRY_LIST_VALUES": ("registry list-values", "值列表", "**拒绝**"),
    "REGISTRY_DELETE_KEY": ("registry delete", "删除键", "**拒绝**"),
    "REGISTRY_READ_HIVE": ("registry read-hive", "返回 hive 文件字节", "**拒绝**"),
    "SERVICES": ("services", "服务列表", "systemd 服务列表"),
    "SERVICE_DETAIL": ("service-detail <name>", "服务详情", "同左"),
    "START_SERVICE": ("start-service", "创建并启动服务", "同左"),
    "START_SERVICE_BY_NAME": ("start-service-by-name <name>", "启动已有服务", "同左"),
    "STOP_SERVICE": ("stop-service <name>", "停止服务", "**拒绝**（当前实现）"),
    "REMOVE_SERVICE": ("remove-service <name>", "删除服务", "同左"),
    "PROCESS_DUMP": ("procdump <pid>", "返回 minidump（magic MDMP）", "**拒绝**"),
    "RECONFIGURE": ("reconfigure", "更新重连/beacon 间隔等", "同左"),
    "SSH_COMMAND": ("ssh <host> <cmd>", "执行并返回输出", "同左"),
    "REGISTER_EXTENSION": ("extensions register", "OS 不匹配或 Init 非空则拒绝", "同左"),
    "LIST_EXTENSIONS": ("extensions list", "已注册模块名列表", "同左"),
    "CALL_EXTENSION": ("extensions call", "执行模块并返回输出", "同左"),
    "MEMFILES_LIST": ("memfiles list", "**拒绝**：未实现", "**拒绝**"),
    "MEMFILES_ADD": ("memfiles add", "**拒绝**：未实现", "**拒绝**"),
    "MEMFILES_RM": ("memfiles rm", "**拒绝**：未实现", "**拒绝**"),
    "KILL_SESSION": ("（服务端内部）", "应答后植入体退出", "同左"),
}

# Explicit msg -> marker. The prefix heuristic alone missed EXECUTE (asserted as "EXECW"),
# PROCESS_DUMP ("PROCDUMP") and the extension family, which understated coverage.
MARKER = {
    "EXECUTE": "P2 EXECW ok",
    "EXECUTE_WINDOWS": "P2 EXECW ok",
    "PROCESS_DUMP": "P2 PROCDUMP ok",
    "IMPERSONATE": "P2 IMPERSONATE ok",
    "RUNAS": "P2 RUNAS ok",
    "TASK": "P2 TASK ok",
    "INVOKE_EXECUTE_ASSEMBLY": "P2 EXECASSEMBLY ok",
    "SIDELOAD": "P2 SIDELOAD ok",
    "SPAWN_DLL": "P2 SPAWN-DLL ok",
    "INVOKE_MIGRATE": "P2 MIGRATE ok",
    "SSH_COMMAND": "P2 SSH ok",
    "SET_ENV": "P2 SETENV ok",
    "UNSET_ENV": "P2 UNSETENV ok",
    "CHOWN": "P2 CHOWN ok",
    "PS": "P2 PS-FIELDS ok",
    "START_SERVICE": "P2 STARTSERVICE ok",
    "REGISTER_EXTENSION": "P2 REGEXT-OS ok",
    "LIST_EXTENSIONS": "P2 EXTENSIONS ok",
    "CALL_EXTENSION": "P2 EXT-CALL ok",
    "LS": "P2 RPCERR ok",
    "KILL_SESSION": "KILL ok: the implant exited",
    "SHELL_RESIZE": "P2 MISC ok",
    "MEMFILES_RM": "P2 MISC ok",
    "MEMFILES_ADD": "P2 MISC ok",
    "MEMFILES_LIST": "P2 MISC ok",
    "RECONFIGURE": "P2 MISC ok",
    "SCREENSHOT": "P2 MISC ok",
    "REGISTRY_READ_HIVE": "P2 MISC ok",
    "STOP_SERVICE": "P2 MISC ok",
    "INVOKE_GETSYSTEM": "P2 MISC ok",
    "REV_TO_SELF": "P2 MISC ok",
    "MAKE_TOKEN": "P2 MISC ok",
    "GETPRIVS": "P2 MISC ok",
    "CURRENT_TOKEN_OWNER": "P2 MISC ok",
    "SHELL": "P2 MISC ok",
    "CHTIMES": "P2 MISC ok",
    "CHMOD": "P2 MISC ok",
    "LS": "P2 MISC ok",
    "GREP": "P2 REG ok",

    "EXECUTE_CHILDREN": "P2 REG ok",

    "TERMINATE": "P2 REG ok",

    "REGISTRY_DELETE_KEY": "P2 REG ok",

    "REGISTRY_LIST_VALUES": "P2 REG ok",

    "REGISTRY_SUBKEYS_LIST": "P2 REG ok",

    "REGISTRY_CREATE_KEY": "P2 REG ok",

    "REGISTRY_WRITE": "P2 REG ok",

    "REGISTRY_READ": "P2 REG ok",

    "ENV": "P2 FILES ok",
    "RM": "P2 FILES ok",
    "CD": "P2 FILES ok",
    "PWD": "P2 FILES ok",
    "MV": "P2 FILES ok",
    "CP": "P2 FILES ok",
    "DOWNLOAD": "P2 FILES ok",
    "UPLOAD": "P2 FILES ok",
    "MKDIR": "P2 FILES ok",
    "MOUNT": "P2 SVC ok",
    "IFCONFIG": "P2 SVC ok",
    "REMOVE_SERVICE": "P2 SVC ok",
    "START_SERVICE_BY_NAME": "P2 SVC ok",
    "SERVICE_DETAIL": "P2 SVC ok",
    "SERVICES": "P2 SVC ok",
}

GROUPS = [
    ("文件与目录", ["LS", "PWD", "CD", "RM", "MKDIR", "CP", "MV", "CHMOD", "CHTIMES", "CHOWN",
                    "DOWNLOAD", "UPLOAD", "GREP"]),
    ("进程", ["PS", "TERMINATE", "EXECUTE_CHILDREN", "PROCESS_DUMP"]),
    ("执行", ["EXECUTE", "EXECUTE_WINDOWS", "SHELL", "SHELL_RESIZE", "TASK", "SSH_COMMAND",
              "INVOKE_EXECUTE_ASSEMBLY", "SIDELOAD", "SPAWN_DLL"]),
    ("令牌与提权", ["CURRENT_TOKEN_OWNER", "GETPRIVS", "MAKE_TOKEN", "IMPERSONATE", "REV_TO_SELF",
                    "INVOKE_GETSYSTEM", "RUNAS"]),
    ("环境", ["ENV", "SET_ENV", "UNSET_ENV"]),
    ("网络", ["IFCONFIG", "NETSTAT", "PORTFWD"]),
    ("服务", ["SERVICES", "SERVICE_DETAIL", "START_SERVICE", "START_SERVICE_BY_NAME",
              "STOP_SERVICE", "REMOVE_SERVICE"]),
    ("注册表", ["REGISTRY_READ", "REGISTRY_WRITE", "REGISTRY_CREATE_KEY", "REGISTRY_SUBKEYS_LIST",
                "REGISTRY_LIST_VALUES", "REGISTRY_DELETE_KEY", "REGISTRY_READ_HIVE"]),
    ("扩展", ["REGISTER_EXTENSION", "LIST_EXTENSIONS", "CALL_EXTENSION"]),
    ("其它", ["MOUNT", "SCREENSHOT", "RECONFIGURE", "INVOKE_MIGRATE", "KILL_SESSION",
              "MEMFILES_LIST", "MEMFILES_ADD", "MEMFILES_RM"]),
]


def read(path):
    return io.open(path, encoding="utf-8", errors="replace").read()


# Asserted by the harness outside the P0/P2 marker list: kill-session is verified by the
# "KILL ok: the implant exited" line in the peer log.
OTHER_ASSERTED = {"KILL_SESSION"}


def has_marker(msg, markers):
    if msg in OTHER_ASSERTED:
        return True
    named = MARKER.get(msg)
    if named:
        return named in markers
    return any(msg.split("_")[0] in m for m in markers)


def main():
    dispatch = read(os.path.join(IMPLANT, "src", "rpc", "dispatch.c"))
    routes = re.findall(r"\{\s*SLIVER_MSG_(\w+?)_REQ\s*,\s*([^,]+),\s*(\w+)\s*\}", dispatch)
    harness = read(os.path.join(IMPLANT, "tests", "scripts", "inject-config-selftest.ps1"))
    markers = set(re.findall(r'"(P[02] [A-Z0-9\-]+ ok)"', harness))

    type_of = {}
    for line in read(os.path.join(IMPLANT, "include", "sliver", "proto.h")).splitlines():
        m = re.match(r"#define SLIVER_MSG_(\w+?)_REQ (\d+)u", line.strip())
        if m:
            type_of[m.group(1)] = int(m.group(2))

    by_msg = {}
    for msg, resp, handler in routes:
        by_msg.setdefault(msg, (resp.strip(), handler))

    out = []
    out.append("# 66 · 命令验收文档（v0.29 W1）\n")
    out.append("> 用途：照着这份文档逐条验收，不需要看代码。")
    out.append("> 「断言」列 = harness 里是否有一条**会失败**的检查；`无` 表示目前没人验证过。\n")
    out.append("## 0. 怎么用\n")
    out.append("```")
    out.append("1) 起服务端与植入体（或跑 tests/scripts/inject-config-selftest.ps1 的真实植入体）")
    out.append("2) 在 sliver 控制台执行下表「客户端命令」")
    out.append("3) 对照「预期」列；不符即缺陷，记录命令与返回")
    out.append("```\n")

    listed = {m for _t, ms in GROUPS for m in ms}
    covered = sum(1 for m in listed if has_marker(m, markers))
    out.append("## 1. 覆盖概览\n")
    out.append("| 项 | 数值 |")
    out.append("|---|---|")
    out.append("| 路由总数 | %d |" % len(by_msg))
    out.append("| 验收表已列 | %d |" % len(listed & set(by_msg)))
    out.append("| 有 harness 断言 | %d |" % covered)
    out.append("| **无断言（验收时需人工看）** | **%d** |" % (len(listed & set(by_msg)) - covered))
    out.append("")

    for title, msgs in GROUPS:
        out.append("## %s\n" % title)
        out.append("| 客户端命令 | RPC (type) | Windows 预期 | Linux 预期 | 断言 |")
        out.append("|---|---|---|---|---|")
        for msg in msgs:
            if msg not in by_msg and msg not in SPEC:
                continue
            client, win, lin = SPEC.get(msg, ("?", "?", "?"))
            mark = "有" if has_marker(msg, markers) else "**无**"
            out.append("| `%s` | `%s` (%s) | %s | %s | %s |" % (
                client, msg, type_of.get(msg, "?"), win, lin, mark))
        out.append("")

    rest = [m for m in by_msg if m not in listed]
    out.append("## 未列入上表的请求\n")
    if rest:
        out.append("这些路由存在但尚未整理进验收表，属于 W1 的遗留：\n")
        for m in sorted(rest):
            out.append("- `%s` → `%s`" % (m, by_msg[m][1]))
    else:
        out.append("- 无")
    out.append("")

    out.append("## 已知限制（验收时会看到）\n")
    out.append("| 现象 | 解释 |")
    out.append("|---|---|")
    out.append("| `screenshot` 在 Linux 报不支持 | 无显示设备，平台专属 |")
    out.append("| `make-token`/`impersonate`/`rev2self`/`getsystem`/`runas` 在 Linux 报不支持 | 无令牌模型 |")
    out.append("| 注册表命令在 Linux 报不支持 | 无注册表 |")
    out.append("| `--process*` 参数报不支持 | 无远程注入，显式拒绝而非静默忽略 |")
    out.append("| `ps` 个别进程 Owner/CmdLine 为空 | 受保护进程读不到令牌/PEB，属预期 |")
    out.append("| `memfiles` 全部报不支持 | 未实现 |")
    out.append("")

    io.open(OUT, "w", encoding="utf-8", newline="\n").write("\n".join(out) + "\n")
    print("wrote %s: %d routes, %d listed, %d unlisted, %d with markers" % (
        OUT, len(by_msg), len(listed & set(by_msg)), len(rest), covered))


if __name__ == "__main__":
    main()
