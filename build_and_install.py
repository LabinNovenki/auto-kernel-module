#!/usr/bin/env python3
"""
build_and_install.py
=====================
一键编译 + 部署内核模块。串调两个现成脚本，**不重复实现逻辑**：

    1) compile_client.py   —— 远程编译，产出本地 .ko
    2) deploy_module.py    —— adb push + insmod + dmesg tail + lsmod 校验

模块名按 .ko 文件名自动推断（与 deploy_module.py 行为一致），不支持 insmod 参数。

用法
----
    # 编译并部署（最常用）
    python3 build_and_install.py ./demo --env android16-6.12

    # 指定 adb 设备
    python3 build_and_install.py ./demo --env android16-6.12 --serial 1234abcd

    # 指定输出 .ko 路径
    python3 build_and_install.py ./demo --env android16-6.12 -o /tmp/demo.ko

    # 部署前先卸载同名模块（应对 already_loaded）
    python3 build_and_install.py ./demo --env android16-6.12 --force-reload

    # 只编译，不部署（等价于直接用 compile_client.py）
    python3 build_and_install.py ./demo --env android16-6.12 --skip-deploy

退出码
------
    0  全部成功
    1  编译失败
    2  部署失败
    3  参数/环境错误
"""

import argparse
import json
import os
import subprocess
import sys


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
COMPILE_CLIENT = os.path.join(SCRIPT_DIR, "compile_client.py")

# deploy_module.py 位于 kernel-module-builder skill 内
DEPLOY_MODULE_DEFAULT = os.path.normpath(
    os.path.join(
        SCRIPT_DIR,
        "..",
        ".codebuddy",
        "skills",
        "kernel-module-builder",
        "scripts",
        "deploy_module.py",
    )
)


# ---- 颜色（沿用 compile_client.py 的简化版） ----
if sys.platform == "win32":
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for h in (-11, -12):
            mode = ctypes.c_ulong()
            kernel32.GetConsoleMode(kernel32.GetStdHandle(h), ctypes.byref(mode))
            kernel32.SetConsoleMode(kernel32.GetStdHandle(h), mode.value | 0x0004)
    except Exception:
        pass

_NO_COLOR = not sys.stdout.isatty()


def c(code, text):
    if _NO_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"


CYAN, GREEN, RED, YELLOW, BOLD, DIM = "36", "32", "31", "33", "1", "2"


def step(title):
    print()
    print(c(CYAN + ";" + BOLD, f"━━━ {title} ━━━"))


def die(msg, code):
    print(c(RED, f"[错误] {msg}"))
    sys.exit(code)


# ---- 子流程 ----

def run_compile(module_dir, env, output_ko, server, no_tunnel, verbose):
    """同步调用 compile_client.py，返回是否成功。stdout 实时透传。"""
    cmd = [sys.executable, COMPILE_CLIENT, module_dir, "--env", env, "--output", output_ko]
    if server:
        cmd += ["--server", server]
    if no_tunnel:
        cmd.append("--no-tunnel")
    if verbose:
        cmd.append("--verbose")

    print(c(DIM, f"$ {' '.join(cmd)}"))
    rc = subprocess.call(cmd)
    return rc == 0


def run_deploy(deploy_script, ko_path, serial, dmesg_lines, force_reload):
    """同步调用 deploy_module.py。
    deploy_module.py 输出的是 JSON，我们透传，并解析其退出码 + ok 字段。
    返回 (ok: bool, parsed: dict|None)
    """
    inferred_name = os.path.splitext(os.path.basename(ko_path))[0]

    if force_reload:
        unload_cmd = [sys.executable, deploy_script]
        if serial:
            unload_cmd += ["--serial", serial]
        unload_cmd += ["unload", "--name", inferred_name]
        print(c(DIM, f"$ {' '.join(unload_cmd)}"))
        # 卸载失败（模块没加载等）不阻塞主流程
        try:
            subprocess.run(unload_cmd, capture_output=True, text=True, timeout=30)
        except Exception:
            pass

    load_cmd = [sys.executable, deploy_script]
    if serial:
        load_cmd += ["--serial", serial]
    load_cmd += [
        "load",
        "--ko", ko_path,
        "--dmesg-lines", str(dmesg_lines),
    ]
    print(c(DIM, f"$ {' '.join(load_cmd)}"))

    proc = subprocess.run(load_cmd, capture_output=True, text=True, timeout=180)
    # deploy_module.py 把 JSON 打到 stdout
    parsed = None
    if proc.stdout:
        # 它会 indent=2 输出，整个 stdout 就是单个 JSON
        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError:
            # 兜底：直接打印原文
            print(proc.stdout)
    if proc.stderr:
        # deploy_module.py 不该向 stderr 写东西，写了说明是 Python 异常
        print(c(YELLOW, proc.stderr), end="")

    ok = (proc.returncode == 0) and (parsed or {}).get("ok") is True
    return ok, parsed


def render_deploy_report(parsed):
    """把 deploy_module.py 的 JSON 渲染成人类可读摘要"""
    if not parsed:
        print(c(YELLOW, "(无 JSON 报告)"))
        return

    steps = parsed.get("steps", [])
    for s in steps:
        name = s.get("name", "?")
        ok = s.get("ok")
        mark = c(GREEN, "✓") if ok else c(RED, "✗")
        if name == "push":
            print(f"  {mark} push -> {c(BOLD, s.get('device_path', ''))}")
            if not ok and s.get("err"):
                print(f"      {c(RED, s['err'])}")
        elif name == "insmod":
            rc = s.get("returncode")
            dur = s.get("duration_sec")
            print(f"  {mark} insmod (rc={rc}, {dur}s)")
            if not ok:
                if s.get("stderr"):
                    print(f"      stderr: {c(RED, s['stderr'].strip())}")
                cat = parsed.get("failure_category")
                hint = parsed.get("hint")
                if cat:
                    print(f"      分类:   {c(YELLOW, cat)}")
                if hint:
                    print(f"      建议:   {c(YELLOW, hint)}")

    if parsed.get("ok"):
        loaded = parsed.get("loaded")
        name = parsed.get("module_name_inferred", "")
        if loaded:
            print(f"  {c(GREEN, '✓')} lsmod 已确认: {c(BOLD, name)}")
        else:
            print(f"  {c(YELLOW, '!')} insmod 成功但 lsmod 未见 {name}（可能模块名 ≠ ko 名）")

    dmesg = parsed.get("dmesg_tail", "")
    if dmesg:
        print()
        print(c(DIM, "── dmesg tail ──"))
        for line in dmesg.rstrip().splitlines()[-40:]:
            print(c(DIM, "  " + line))


# ---- 主流程 ----

def main():
    parser = argparse.ArgumentParser(
        description="一键编译 + 部署内核模块（compile_client + deploy_module 串调）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  %(prog)s ./demo --env android16-6.12
  %(prog)s ./demo --env android16-6.12 --serial 1234abcd --force-reload
  %(prog)s ./demo --env android16-6.12 -o /tmp/demo.ko --skip-deploy
""",
    )
    parser.add_argument("module_dir", help="模块源码目录")
    parser.add_argument("--env", "-e", required=True, help="内核版本（如 android16-6.12）")
    parser.add_argument("--server", "-s", help="编译服务器地址（默认走 compile_client config.json）")
    parser.add_argument("--no-tunnel", action="store_true", help="禁用 SSH 隧道")
    parser.add_argument("--output", "-o", help="本地 .ko 输出路径（默认 <module_dir>/<dir_name>.ko）")
    parser.add_argument("--verbose", "-v", action="store_true", help="编译阶段显示详细日志")

    parser.add_argument("--serial", help="adb 设备序列号（多设备时必填）")
    parser.add_argument("--dmesg-lines", type=int, default=80, help="加载后采集的 dmesg 行数")
    parser.add_argument("--force-reload", action="store_true",
                        help="部署前先 rmmod 同名模块（应对 already_loaded）")
    parser.add_argument("--skip-deploy", action="store_true", help="只编译，跳过部署")

    parser.add_argument("--deploy-script", default=DEPLOY_MODULE_DEFAULT,
                        help=f"deploy_module.py 路径（默认: {DEPLOY_MODULE_DEFAULT}）")

    args = parser.parse_args()

    # ---- 前置检查 ----
    if not os.path.isfile(COMPILE_CLIENT):
        die(f"找不到 compile_client.py: {COMPILE_CLIENT}", 3)
    if not os.path.isdir(args.module_dir):
        die(f"模块目录不存在: {args.module_dir}", 3)
    if not args.skip_deploy and not os.path.isfile(args.deploy_script):
        die(f"找不到 deploy_module.py: {args.deploy_script}\n"
            f"提示：可用 --deploy-script 显式指定，或 --skip-deploy 跳过部署", 3)

    # ---- 计算 .ko 输出路径 ----
    # compile_client.py 默认是 <module_dir>/<服务端返回的 ko_name>，
    # 我们这里强制 --output，wrapper 全程心里有数。
    if args.output:
        ko_path = os.path.abspath(args.output)
    else:
        dir_name = os.path.basename(os.path.normpath(args.module_dir))
        ko_path = os.path.abspath(os.path.join(args.module_dir, f"{dir_name}.ko"))

    # 删除旧 .ko，避免编译失败时误用
    if os.path.exists(ko_path):
        try:
            os.remove(ko_path)
        except OSError as e:
            print(c(YELLOW, f"[警告] 无法删除旧 ko {ko_path}: {e}"))

    # ---- 阶段 1: 编译 ----
    step(f"阶段 1/2 编译  →  {ko_path}")
    ok = run_compile(
        module_dir=args.module_dir,
        env=args.env,
        output_ko=ko_path,
        server=args.server,
        no_tunnel=args.no_tunnel,
        verbose=args.verbose,
    )
    if not ok:
        die("编译失败，跳过部署", 1)
    if not os.path.isfile(ko_path):
        die(f"编译成功但找不到 .ko 文件: {ko_path}", 1)

    if args.skip_deploy:
        print()
        print(c(GREEN, f"✓ 编译完成，已跳过部署。输出: {ko_path}"))
        sys.exit(0)

    # ---- 阶段 2: 部署 ----
    step(f"阶段 2/2 部署  →  device={args.serial or '<default>'}")
    ok, parsed = run_deploy(
        deploy_script=args.deploy_script,
        ko_path=ko_path,
        serial=args.serial,
        dmesg_lines=args.dmesg_lines,
        force_reload=args.force_reload,
    )

    print()
    print(c(BOLD + ";" + CYAN, "—— 部署摘要 ——"))
    render_deploy_report(parsed)

    if ok:
        print()
        print(c(GREEN + ";" + BOLD, "✓ 全部成功"))
        sys.exit(0)
    else:
        print()
        print(c(RED + ";" + BOLD, "✗ 部署失败"))
        # 已 already_loaded 且没开 --force-reload 时给个提示
        cat = (parsed or {}).get("failure_category")
        if cat == "already_loaded":
            print(c(YELLOW, "提示: 加 --force-reload 让 wrapper 在 insmod 前先 rmmod"))
        sys.exit(2)


if __name__ == "__main__":
    main()
