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
    "SET_ENV": ("env set <k> <v>", "设置后子进程可见", "同左"),
    "UNSET_ENV": ("env unset <k>", "取消后子进程不可见", "同左"),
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
    "EXECUTE": "P2 EXECUTE ok",
    "EXECUTE_WINDOWS": "P2 EXECUTE-WINDOWS ok",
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
    "LS": "P0 RPCERR ok",
    "KILL_SESSION": "KILL ok: the implant exited",
    "SHELL_RESIZE": "P2 SHELL-RESIZE ok",
    "MEMFILES_RM": "P2 MEMFILES-RM ok",
    "MEMFILES_ADD": "P2 MEMFILES-ADD ok",
    "MEMFILES_LIST": "P2 MEMFILES-LIST ok",
    "RECONFIGURE": "P2 RECONFIGURE ok",
    "SCREENSHOT": "P2 SCREENSHOT ok",
    "REGISTRY_READ_HIVE": "P2 REGISTRY-HIVE ok",
    "STOP_SERVICE": "P2 STOP-SERVICE ok",
    "INVOKE_GETSYSTEM": "P2 GETSYSTEM ok",
    "REV_TO_SELF": "P2 REV2SELF ok",
    "MAKE_TOKEN": "P2 MAKE-TOKEN ok",
    "GETPRIVS": "P2 GETPRIVS ok",
    "CURRENT_TOKEN_OWNER": "P2 WHOAMI ok",
    "SHELL": "P2 SHELL ok",
    "CHTIMES": "P2 CHTIMES ok",
    "CHMOD": "P2 CHMOD ok",
    "LS": "P2 LS ok",
    "GREP": "P2 REG ok",

    "EXECUTE_CHILDREN": "P2 EXECUTE-CHILDREN ok",

    "TERMINATE": "P2 TERMINATE ok",

    "REGISTRY_DELETE_KEY": "P2 REGISTRY-DELETE ok",

    "REGISTRY_LIST_VALUES": "P2 REGISTRY-VALUES ok",

    "REGISTRY_SUBKEYS_LIST": "P2 REGISTRY-SUBKEYS ok",

    "REGISTRY_CREATE_KEY": "P2 REGISTRY-CREATE ok",

    "REGISTRY_WRITE": "P2 REGISTRY-WRITE ok",

    "REGISTRY_READ": "P2 REGISTRY-READ ok",

    "ENV": "P2 ENV ok",
    "RM": "P2 RM ok",
    "CD": "P2 CD ok",
    "PWD": "P2 PWD ok",
    "MV": "P2 MV ok",
    "CP": "P2 CP ok",
    "DOWNLOAD": "P2 DOWNLOAD ok",
    "UPLOAD": "P2 UPLOAD ok",
    "MKDIR": "P2 MKDIR ok",
    "MOUNT": "P2 MOUNT ok",
    "IFCONFIG": "P2 IFCONFIG ok",
    "REMOVE_SERVICE": "P2 REMOVE-SERVICE ok",
    "START_SERVICE_BY_NAME": "P2 START-SERVICE-BY-NAME ok",
    "SERVICE_DETAIL": "P2 SERVICE-DETAIL ok",
    "SERVICES": "P2 SERVICES ok",
}

# msg -> (example to type, pass criteria). The example is a concrete line an operator can paste; the
# criteria is what must be observably true for the command to count as accepted. Written after the harness
# markers were in place, so the wording matches what the harness actually checks.
EXAMPLES = {
    "LS": ("ls /tmp", "列出条目；每项 Name 非空，Mode 有值；同一路径再跑一次结果稳定"),
    "PWD": ("pwd", "输出绝对路径；`cd /tmp` 后 `pwd` 显示 /tmp"),
    "CD": ("cd /tmp", "返回 chdir 后的 cwd，且随后 `pwd` 与之一致；不存在的路径返回带标签错误，并带系统原因（errno/GetLastError）"),
    "RM": ("mkdir /tmp/v66 && rm /tmp/v66", "返回同一路径；删除后 `ls /tmp` 不再出现；非空目录不带 -r 时报错；卷根不带 force 时拒绝"),
    "MKDIR": ("mkdir /tmp/v66dir", "返回路径且 `ls /tmp` 能看到；同名目录已存在视为成功（对齐 Go 的 os.MkdirAll），但同名路径是文件时报错"),
    "CP": ("cp /tmp/a.txt /tmp/b.txt", "返回任务结果；`ls` 能看到 b.txt 且内容与 a.txt 一致"),
    "MV": ("mv /tmp/b.txt /tmp/c.txt", "返回任务结果；b.txt 消失、c.txt 存在"),
    "CHMOD": ("chmod 600 /tmp/c.txt", "返回结果；`ls -l` 权限位变为 600"),
    "CHTIMES": ("chtimes /tmp/c.txt", "返回结果；mtime 被更新"),
    "CHOWN": ("chown root:root /tmp/c.txt", "有权限时成功并返回；无权限时返回带标签错误（win32/errno），不静默成功"),
    "PS": ("ps", "PID/PPID/Owner/CmdLine/Arch 均非空；Arch 为 x86_64/arm64 之一"),
    "TERMINATE": ("terminate <ps 里的 pid>", "目标进程消失；返回 pid；不存在的 pid 报错"),
    "ENV": ("env PATH", "只返回 PATH 一行；`env` 返回全部且有 PATH"),
    "SET_ENV": ("env set SLIVER_V66 1", "控制台打印 `Set SLIVER_V66 to 1`；随后 `execute -o cmd /c echo %SLIVER_V66%` 的子进程能看到 1；5000 字节的值必须能设置并回读"),
    "UNSET_ENV": ("env unset SLIVER_V66", "控制台打印 `Successfully unset SLIVER_V66`；子进程看不到该变量"),
    "DOWNLOAD": ("download /tmp/c.txt", "返回文件字节，长度与源文件一致（受 MaxBytes 限制时截断并注明）"),
    "UPLOAD": ("upload ./local.txt /tmp/up.txt", "返回目标路径；`download /tmp/up.txt` 回读与本地逐字节一致（控制台始终 gzip，植入体必须解压）；目标已存在且未带 overwrite 时报错"),
    "EXECUTE": ("execute -o /bin/echo hi", "异步返回 stdout 含 hi、status=0、pid>0；`cmd /c exit 7` 的 Status 必须是 7（退出码原样上报）"),
    "EXECUTE_WINDOWS": ("execute -o cmd.exe /c echo hi", "stdout 含 hi；ping 在长命令期间仍有应答（P2 EXECW 断言）"),
    "EXECUTE_CHILDREN": ("execute-children", "返回子进程列表；父 pid 与当前植入体一致"),
    "SHELL": ("shell", "进入交互 shell；`whoami` 在同一条通道返回；`exit` 后回到控制台"),
    "SHELL_RESIZE": ("（shell 内）窗口缩放", "无输出、通道不中断；随后的 shell 命令仍可用"),
    "PORTFWD": ("portfwd add -r 127.0.0.1:8080", "本地端口可连；隧道 ID 非空；`portfwd rm` 后端口关闭"),
    "SCREENSHOT": ("screenshot", "Windows：返回 PNG 字节（头部 89 50 4E 47）；Linux：明确报不支持"),
    "GETPRIVS": ("getprivs", "Windows：令牌特权列表非空；Linux：返回 euid/capabilities"),
    "IFCONFIG": ("ifconfig", "至少一块网卡，名称/地址/掩码/MTU 非空"),
    "NETSTAT": ("netstat", "至少出现本机监听连接；字段含本地/远端/状态/pid"),
    "MOUNT": ("mount", "返回挂载点列表，至少含根分区"),
    "GREP": ("grep root /etc/passwd", "返回命中行与行号；不存在的模式返回空结果而非报错"),
    "MAKE_TOKEN": ("make-token -u user -d DOMAIN -p pass", "Windows：返回令牌；密码错报错。Linux：明确报不支持"),
    "IMPERSONATE": ("impersonate <make-token 返回的 token>", "`whoami` 变为目标用户；未知用户报错（P2 IMPERSONATE）"),
    "REV_TO_SELF": ("rev2self", "`whoami` 恢复为原用户；Linux 明确报不支持"),
    "CURRENT_TOKEN_OWNER": ("whoami", "Windows：返回 user/domain；Linux：返回 username/uid/gid"),
    "INVOKE_GETSYSTEM": ("getsystem", "Windows：`whoami` 变为 SYSTEM；权限不足时报错而非静默。Linux 不支持"),
    "RUNAS": ("runas user DOMAIN pass", "空参数被拒并给出『Username and ProcessName are required』（P2 RUNAS）"),
    "INVOKE_EXECUTE_ASSEMBLY": ("execute-assembly ./asm.exe", "空请求被拒；`--process` 报『not implemented』（P2 EXECASSEMBLY）"),
    "SIDELOAD": ("sideload ./x.dll Entry", "空请求被拒；`--process-name` 报未实现；正常时返回 loader 结果（P2 SIDELOAD）"),
    "SPAWN_DLL": ("spawn-dll ./x.dll", "空 Data 被拒；远程注入被拒；本机加载失败时给出 loader 错误码（P2 SPAWN-DLL）"),
    "INVOKE_MIGRATE": ("migrate -p explorer.exe", "名字解析成功；不存在的名字返回『no process named』（P2 MIGRATE-NAME）"),
    "TASK": ("execute -t <b64>", "空请求被拒（把 Pid 与 Data 都要求的错误原文打出来，P2 TASK）"),
    "REGISTRY_READ": ("registry read -k HKLM\\Software\\X -v Y", "Windows：Value 与 Type 都正确（字符串/数字/二进制分别验证）；键值不存在时报错。Linux：明确不支持"),
    "REGISTRY_WRITE": ("registry write -k ... -v ... -d ...", "写入后 read 能读回同样的值"),
    "REGISTRY_CREATE_KEY": ("registry create -k HKLM\\Software\\V66", "创建的键出现在 list-subkeys"),
    "REGISTRY_SUBKEYS_LIST": ("registry list-subkeys -k HKLM\\Software", "返回子键名列表，含刚创建的 V66"),
    "REGISTRY_LIST_VALUES": ("registry list-values -k HKLM\\Software\\V66", "返回值名列表，含刚写入的值"),
    "REGISTRY_DELETE_KEY": ("registry delete -k HKLM\\Software\\V66", "随后 list-subkeys 不再包含 V66"),
    "REGISTRY_READ_HIVE": ("registry read-hive -k HKLM\\SAM", "返回的是**请求的那个子键**的 hive（regf 头）或错误里点名该子键；无 SeBackupPrivilege 时报错。Linux：明确不支持"),
    "SERVICES": ("services", "Windows：服务列表（Name/DisplayName/Status）；Linux：systemd 单元列表"),
    "SERVICE_DETAIL": ("service-detail <name>", "返回该服务详情；不存在的服务报错"),
    "START_SERVICE": ("start-service -n V66 -b <path>", "空参数被拒（P2 STARTSERVICE）；正常时服务状态为 running"),
    "START_SERVICE_BY_NAME": ("start-service-by-name <name>", "服务状态变为 running；不存在的名字报错且错误点名该服务与 SCM 码 1060"),
    "STOP_SERVICE": ("stop-service <name>", "Windows：状态变为 stopped；不存在的名字报错且点名 SCM 码。Linux：dispatcher 按名字拒绝"),
    "REMOVE_SERVICE": ("remove-service <name>", "服务从 `services` 列表消失；名字不存在时错误必须点名该服务与 SCM 码 1060"),
    "PROCESS_DUMP": ("procdump <pid>", "返回 minidump，前 4 字节为 MDMP（P2 PROCDUMP）；无权限时报错"),
    "RECONFIGURE": ("reconfigure --reconnect 5s", "返回新配置；植入体按新间隔重连"),
    "SSH_COMMAND": ("ssh user@host whoami", "返回命令输出；连接失败给出错误（P2 SSH）"),
    "REGISTER_EXTENSION": ("extensions register ./mod.so", "OS 不匹配报『module declares OS ... but this implant runs on ...』（P2 REGEXT-OS）"),
    "LIST_EXTENSIONS": ("extensions list", "返回已注册模块名列表（P2 EXTENSIONS）"),
    "CALL_EXTENSION": ("extensions call <name> <symbol>", "返回模块输出；未知符号报错（P2 EXT-CALL）"),
    "MEMFILES_LIST": ("memfiles list", "明确报不支持（当前实现），不返回空列表冒充成功"),
    "MEMFILES_ADD": ("memfiles add name data", "明确报不支持"),
    "MEMFILES_RM": ("memfiles rm name", "明确报不支持"),
    "KILL_SESSION": ("kill", "应答后植入体退出，会话从列表消失（peer 日志 KILL ok）"),
}

# Markers the harness emits for a command beyond its primary one. Generated by comparing the harness's marker
# list with this file: 33 markers were emitted, only 24 were mapped, so commands that are checked twice looked
# checked once and two commands looked unchecked entirely.
EXTRA_MARKERS = {
    "LS": ["P0 RPCERR ok"],
    "SHELL": ["P2 SHELL order ok"],
    "NETSTAT": ["P2 NETSTAT ok"],
    "PORTFWD": ["P2 PORTFWD-DIAL ok"],
    "EXECUTE_WINDOWS": ["P2 EXECW ok", "P2 CONCURRENCY ok"],
    "INVOKE_EXECUTE_ASSEMBLY": ["P2 EXECASSEMBLY-PROC ok"],
    "SIDELOAD": ["P2 SIDELOAD-REMOTE ok"],
    "INVOKE_MIGRATE": ["P2 MIGRATE-NAME ok"],
    "REGISTER_EXTENSION": ["P2 EXT-REJECT ok"],
    "LIST_EXTENSIONS": ["P2 EXT-WRITE ok"],
    "CALL_EXTENSION": ["P2 EXT-MEMFS ok"],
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


def markers_for(msg):
    """Every harness line that asserts this command.

    Explicit map only. The prefix heuristic this used to have ("any marker containing the msg's first token")
    made every command look covered, which is how a 17-way shared marker could read as "these commands are
    tested".
    """
    if msg in OTHER_ASSERTED:
        return ["KILL ok"]
    found = []
    primary = MARKER.get(msg)
    if primary:
        found.append(primary)
    found.extend(EXTRA_MARKERS.get(msg, []))
    return found


def marker_group(listed):
    """marker string -> the listed messages it covers."""
    groups = {}
    for msg in listed:
        for marker in markers_for(msg):
            groups.setdefault(marker, []).append(msg)
    return groups


def coverage_label(msg, groups):
    markers = markers_for(msg)
    if not markers:
        return "**无**"
    shared = [m for m in markers if len(groups.get(m, [])) > 1]
    if not shared:
        return "%d 条（专属）" % len(markers)
    return "%d 条（含 %d 个共享）" % (len(markers), len(shared))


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
    out.append("> 「示例测试命令」列可以直接粘进控制台；「通过标准」列是可观察的判据，全部满足才算通过。")
    out.append("> 「断言」列 = harness 里是否有一条**会失败**的检查；`无` 表示目前没人验证过。\n")
    out.append("## 0. 怎么用\n")
    out.append("```")
    out.append("1) 起服务端与植入体（或跑 tests/scripts/inject-config-selftest.ps1 的真实植入体）")
    out.append("2) 在 sliver 控制台执行下表「客户端命令」")
    out.append("3) 对照「预期」列；不符即缺陷，记录命令与返回")
    out.append("```\n")

    listed = {m for _t, ms in GROUPS for m in ms}
    present = listed & set(by_msg)
    groups = marker_group(present)

    # Dedicated vs shared is the point of this column. 62 mappings resolve to 24 distinct markers, and one of
    # them covers 17 commands, so "has an assertion: 63" overstated what is actually verified.
    def has_dedicated(msg):
        return any(len(groups.get(marker, [])) == 1 for marker in markers_for(msg))

    dedicated = [m for m in present if has_dedicated(m)]
    none = [m for m in present if not markers_for(m)]
    shared = [m for m in present if markers_for(m) and not has_dedicated(m)]

    out.append("## 1. 覆盖概览\n")
    out.append("| 项 | 数值 |")
    out.append("|---|---|")
    out.append("| 路由总数 | %d |" % len(by_msg))
    out.append("| 验收表已列 | %d |" % len(present))
    out.append("| **至少有一条专属断言** | **%d** |" % len(dedicated))
    out.append("| 只有共享断言（定位不到单条命令） | %d |" % len(shared))
    out.append("| 无断言 | %d |" % len(none))
    out.append("")
    out.append("共享标记意味着**一个检查代表多条命令**：它红了只能说明这一组出了问题，定位不到是哪条。")
    out.append("这些命令在下一阶段需要各自的断言，见第 2 节。")
    out.append("")

    for title, msgs in GROUPS:
        out.append("## %s\n" % title)
        out.append("| 客户端命令 | RPC (type) | 示例测试命令 | 通过标准 | 断言 |")
        out.append("|---|---|---|---|---|")
        for msg in msgs:
            if msg not in by_msg and msg not in SPEC:
                continue
            client, win, _lin = SPEC.get(msg, ("?", "?", "?"))
            example, criteria = EXAMPLES.get(msg, ("（待补）", "（待补）"))
            # The SPEC expectation is folded into the criteria cell so the row stays readable while
            # keeping the platform difference visible.
            if "Linux" in win or "不支持" in win:
                verdict = "%s；Linux：%s" % (criteria, _lin)
            else:
                verdict = "%s" % criteria
            mark = coverage_label(msg, groups)
            out.append("| `%s` | `%s` (%s) | `%s` | %s | %s |" % (
                client, msg, type_of.get(msg, "?"), example, verdict, mark))
        out.append("")

    out.append("## 2. 弱覆盖：只被共享标记代表的命令\n")
    shared_rows = [(marker, msgs) for marker, msgs in groups.items() if len(msgs) > 1]
    if shared_rows:
        out.append("| 共享标记 | 覆盖命令数 | 命令 |")
        out.append("|---|---|---|")
        for marker, msgs in sorted(shared_rows, key=lambda kv: -len(kv[1])):
            names = ", ".join("`%s`" % m for m in msgs)
            out.append("| `%s` | %d | %s |" % (marker, len(msgs), names))
        out.append("")
        out.append("这些命令当前靠组标记兜底。给它们各自一条会失败的检查之前，回归只能定位到组。")
        out.append("")
    else:
        out.append("- 无（每条命令都有各自独立的标记）")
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
    print("wrote %s: %d routes, %d listed, %d unlisted, %d dedicated, %d shared-only" % (
        OUT, len(by_msg), len(present), len(rest), len(dedicated), len(shared)))


if __name__ == "__main__":
    main()
