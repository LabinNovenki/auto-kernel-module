#!/usr/bin/env python3
"""
内核模块编译客户端
==================

将本地模块源码打包上传到编译服务器，获取编译好的 .ko 文件。

配置:
    在同目录下创建 config.json，或复制 config.json.example 并修改:
    {
        "server": "http://localhost:9000",
        "timeout": 120,
        "verbose": false,
        "ssh_tunnel": {
            "enabled": true,
            "ssh_host": "your-devcloud.example.com",
            "ssh_user": "your_username",
            "remote_host": "127.0.0.1",
            "remote_port": 9000,
            "local_port": 9000
        }
    }

如果开启 ssh_tunnel.enabled=true，客户端会自动建立 SSH 本地端口转发：
    localhost:<local_port> -> <ssh_host>:<remote_host>:<remote_port>
此时 server 应指向 http://localhost:<local_port>。

用法:
    python3 compile_client.py <module_dir> --env <kernel_version>
    python3 compile_client.py ./demo --env android16-6.12
    python3 compile_client.py ./wlan10 --env android14-6.1 --server http://10.0.0.1:9000

    # 下载指定内核版本的 kernel-headers.tar.gz
    python3 compile_client.py --headers --env android16-6.12
    python3 compile_client.py --headers --env android14-6.1 -o headers.tgz

模块目录结构:
    my_module/
    ├── src/
    │   ├── main.c
    │   └── utils.c
    ├── include/          (可选)
    │   └── myheader.h
    ├── Makefile          (可选, 指定 MODULE_NAME)
    └── cfi_blacklist.txt (可选)
"""

import os
import sys
import json
import zipfile
import argparse
import io
import socket
import subprocess
import time
import atexit
import shutil

try:
    from urllib.request import Request, urlopen
    from urllib.error import URLError, HTTPError
except ImportError:
    print("需要 Python 3")
    sys.exit(1)


# 关闭 stdout/stderr 的块缓冲，防止"看起来卡住、其实在跑"的体验问题。
# Python 3.7+ 才有 reconfigure，旧版本退化为无脑 flush 包装。
try:
    sys.stdout.reconfigure(line_buffering=True)
    sys.stderr.reconfigure(line_buffering=True)
except AttributeError:
    import functools
    _orig_print = print
    print = functools.partial(_orig_print, flush=True)  # type: ignore


CONFIG_FILE = "config.json"


# ========== 终端颜色 ==========
# Windows 10+ 需要显式启用 ANSI 转义序列
if sys.platform == "win32":
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        for handle_id in (-11, -12):  # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
            mode = ctypes.c_ulong()
            kernel32.GetConsoleMode(kernel32.GetStdHandle(handle_id), ctypes.byref(mode))
            kernel32.SetConsoleMode(kernel32.GetStdHandle(handle_id), mode.value | 0x0004)
    except Exception:
        pass

_NO_COLOR = not sys.stdout.isatty()  # 管道/重定向时关闭颜色


def c(code, text):
    """用 ANSI 颜色码包裹文本，非交互终端时原样返回"""
    if _NO_COLOR:
        return text
    return f"\033[{code}m{text}\033[0m"

# 颜色快捷方式
BOLD   = "1"       # 粗体
DIM    = "2"       # 暗淡
RED    = "31"      # 红色 - 错误/失败
GREEN  = "32"      # 绿色 - 成功
YELLOW = "33"      # 黄色 - 警告
BLUE   = "34"      # 蓝色 - 信息
CYAN   = "36"      # 青色 - 步骤标题
WHITE  = "37"      # 白色
BG_RED = "41"      # 红色背景
BG_GRN = "42"      # 绿色背景


def load_config():
    """从 config.json 加载配置，不存在则返回空 dict"""
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), CONFIG_FILE)
    if os.path.isfile(config_path):
        with open(config_path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def get_default_server():
    """获取默认服务器地址，优先读 config.json"""
    config = load_config()
    return config.get("server", "http://localhost:9000")


# ========== SSH 端口转发 ==========

def _is_port_open(host, port, timeout=1.0):
    """检测指定 host:port 是否可连接"""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (socket.timeout, ConnectionRefusedError, OSError):
        return False


class SshTunnel:
    """通过 ssh -L 建立本地端口转发，进程退出时自动关闭"""

    def __init__(self, cfg):
        self.ssh_host = cfg["ssh_host"]
        # ssh_port / ssh_user 留空时，让 OpenSSH 自己读 ~/.ssh/config，避免覆盖用户配置
        self.ssh_port = cfg.get("ssh_port")
        self.ssh_user = cfg.get("ssh_user")
        self.remote_host = cfg.get("remote_host", "127.0.0.1")
        self.remote_port = int(cfg["remote_port"])
        self.local_port = int(cfg.get("local_port", self.remote_port))
        self.ssh_key = cfg.get("ssh_key")
        self.extra_args = cfg.get("extra_args", []) or []
        self.proc = None

    def _build_cmd(self):
        ssh_bin = shutil.which("ssh")
        if not ssh_bin:
            raise RuntimeError("找不到 ssh 命令，请先安装 OpenSSH 客户端")

        target = f"{self.ssh_user}@{self.ssh_host}" if self.ssh_user else self.ssh_host
        cmd = [
            ssh_bin,
            "-N",                                  # 不执行远端命令
            "-T",                                  # 不分配 tty
            "-o", "ExitOnForwardFailure=yes",      # 端口转发失败立即退出
            "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=3",
            "-o", "StrictHostKeyChecking=accept-new",
            "-L", f"{self.local_port}:{self.remote_host}:{self.remote_port}",
        ]
        # 仅当显式配置 ssh_port 时才传 -p，否则让 ssh 走 ~/.ssh/config
        if self.ssh_port:
            cmd += ["-p", str(self.ssh_port)]
        if self.ssh_key:
            cmd += ["-i", os.path.expanduser(self.ssh_key)]
        cmd += list(self.extra_args)
        cmd.append(target)
        return cmd

    def start(self, wait_timeout=15):
        # 已经被占用：可能已有同样的隧道在跑，直接复用
        if _is_port_open("127.0.0.1", self.local_port):
            print(f"{c(CYAN, '>>>')} 本地端口 {c(BOLD, str(self.local_port))} 已可访问，跳过 SSH 隧道建立")
            return

        cmd = self._build_cmd()
        print(f"{c(CYAN, '>>>')} 建立 SSH 隧道: localhost:{c(BOLD, str(self.local_port))} -> "
              f"{self.ssh_host}:{self.remote_host}:{self.remote_port}")
        print(f"    命令: {c(DIM, ' '.join(cmd))}")

        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
            )
        except FileNotFoundError as e:
            raise RuntimeError(f"启动 ssh 失败: {e}")

        atexit.register(self.stop)

        # 等待端口可用
        deadline = time.time() + wait_timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                # ssh 已退出
                _, stderr = self.proc.communicate(timeout=1)
                msg = stderr.decode(errors="replace") if stderr else ""
                raise RuntimeError(f"SSH 隧道建立失败:\n{msg}")
            if _is_port_open("127.0.0.1", self.local_port):
                print(f"    隧道已就绪 {c(GREEN, '✓')} (PID={c(BOLD, str(self.proc.pid))})")
                return
            time.sleep(0.3)

        # 超时
        self.stop()
        raise RuntimeError(f"SSH 隧道建立超时（{wait_timeout}s），请检查 SSH 连通性与认证")

    def stop(self):
        if self.proc and self.proc.poll() is None:
            print(f"{c(CYAN, '>>>')} 关闭 SSH 隧道 (PID={self.proc.pid})")
            try:
                self.proc.terminate()
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
            except Exception:
                pass
        self.proc = None


def maybe_start_tunnel(config):
    """根据配置决定是否启动 SSH 隧道，返回 SshTunnel 实例或 None"""
    tunnel_cfg = config.get("ssh_tunnel") or {}
    if not tunnel_cfg.get("enabled"):
        return None
    if not tunnel_cfg.get("ssh_host") or not tunnel_cfg.get("remote_port"):
        print(c(YELLOW, "警告: ssh_tunnel.enabled=true 但缺少 ssh_host / remote_port，已跳过"))
        return None

    tunnel = SshTunnel(tunnel_cfg)
    tunnel.start()
    return tunnel


def zip_directory(dir_path):
    """将目录打包为 zip bytes"""
    buf = io.BytesIO()
    base_name = os.path.basename(os.path.normpath(dir_path))
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(dir_path):
            # 跳过隐藏目录
            dirs[:] = [d for d in dirs if not d.startswith('.')]
            for f in files:
                if f.startswith('.'):
                    continue
                filepath = os.path.join(root, f)
                arcname = os.path.join(base_name, os.path.relpath(filepath, dir_path))
                zf.write(filepath, arcname)
    return buf.getvalue()


def list_envs(server):
    """列出服务器上可用的编译环境"""
    url = f"{server}/envs"
    try:
        resp = urlopen(url, timeout=10)
        data = json.loads(resp.read())
        return data.get("envs", [])
    except Exception as e:
        print(f"{c(RED, '错误')}: 无法连接服务器 {url}: {e}")
        sys.exit(1)


def download_headers(server, env_name, output_path=None, timeout=600):
    """
    从服务器下载指定内核版本的 kernel-headers.tar.gz。

    服务端可能因为需要现场打包而耗时较久，故 timeout 默认 600s。
    """
    url = f"{server}/headers?env={env_name}"
    print(f"{c(CYAN, '>>>')} 请求 kernel-headers: {c(BLUE, url)}")
    print(f"    {c(DIM, '(服务端如未缓存压缩包，会现场打包，可能需要 10~60s，请耐心等待)')}")

    req = Request(url, method="GET")
    req.add_header("Accept", "application/gzip")

    try:
        resp = urlopen(req, timeout=timeout)
    except HTTPError as e:
        body = e.read()
        try:
            err = json.loads(body)
            print(f"{c(RED, '错误')}: 服务器返回 HTTP {e.code}: {err.get('error', body.decode(errors='replace'))}")
            if "available_envs" in err:
                print(f"可用环境: {c(CYAN, ', '.join(err['available_envs']))}")
        except Exception:
            print(f"{c(RED, '错误')}: HTTP {e.code}")
            print(body.decode(errors="replace"))
        sys.exit(1)
    except URLError as e:
        print(f"{c(RED, '错误')}: 无法连接服务器: {e}")
        sys.exit(1)

    # 默认输出文件名：服务端 header 提示 / URL 名 / 兜底
    if not output_path:
        cd = resp.headers.get("Content-Disposition", "")
        filename = None
        if "filename=" in cd:
            filename = cd.split("filename=", 1)[1].strip().strip('"').strip("'")
        output_path = filename or f"kernel-headers-{env_name}.tar.gz"

    total_size = int(resp.headers.get("Content-Length", 0) or 0)
    kernel_version = resp.headers.get("X-Kernel-Version", "")

    print(f"{c(CYAN, '>>>')} 开始下载 -> {c(BOLD, output_path)}"
          + (f" ({total_size / 1024 / 1024:.1f} MB)" if total_size else ""))

    received = 0
    last_print = 0
    with open(output_path, "wb") as f:
        while True:
            chunk = resp.read(1024 * 256)
            if not chunk:
                break
            f.write(chunk)
            received += len(chunk)
            # 每 1MB 打印一次进度
            if total_size and received - last_print >= 1024 * 1024:
                last_print = received
                pct = received * 100.0 / total_size
                print(f"    {c(DIM, f'{received / 1024 / 1024:7.1f} / {total_size / 1024 / 1024:.1f} MB ({pct:5.1f}%)')}")

    print(f"")
    print(f"  {c(BG_GRN + BOLD, '  ✓ 下载成功!  ')}")
    print(f"  {c(DIM, '─────────────────────────────────')}")
    print(f"  环境:     {c(CYAN, env_name)}")
    if kernel_version:
        print(f"  内核版本: {c(BLUE, kernel_version)}")
    print(f"  文件:     {c(BOLD, output_path)}")
    print(f"  大小:     {received / 1024 / 1024:.2f} MB")
    print(f"")
    print(f"  {c(DIM, '解压:')} tar -xzf {output_path}")
    print(f"")


def build_module(server, module_dir, env_name, output_path=None, tunnel=None):
    """上传模块源码并获取编译结果"""
    # 打包源码
    print(f"{c(CYAN, '>>>')} 打包模块: {c(BOLD, module_dir)}")
    zip_data = zip_directory(module_dir)
    print(f"    压缩包大小: {len(zip_data) / 1024:.1f} KB")

    # 上传
    url = f"{server}/build?env={env_name}"
    print(f"{c(CYAN, '>>>')} HTTP 请求端点: {c(BLUE, url)}")
    if tunnel is not None:
        print(f"    编译服务目标: {c(BLUE, f'{tunnel.ssh_host}:{tunnel.remote_host}:{tunnel.remote_port}')}"
              f" {c(DIM, '(经 SSH 本地端口转发)')}")
    else:
        try:
            from urllib.parse import urlparse
            endpoint_host = (urlparse(server).hostname or "").lower()
        except Exception:
            endpoint_host = ""
        if endpoint_host in ("localhost", "127.0.0.1", "::1"):
            print(f"    编译服务目标: {c(YELLOW, '未知')}"
                  f" {c(DIM, '(当前是本地端点；若使用外部隧道/代理，客户端无法获知最终远端地址)')}")
        else:
            print(f"    编译服务目标: {c(BLUE, server)} {c(DIM, '(直连)')}")
    print(f"    {c(DIM, '等待服务端编译中... (默认 120s 超时，编译过程无中间日志)')}")

    req = Request(url, data=zip_data, method='POST')
    req.add_header("Content-Type", "application/zip")
    req.add_header("Accept", "application/json")

    t0 = time.time()
    try:
        resp = urlopen(req, timeout=120)
        result = json.loads(resp.read())
        print(f"    服务端响应耗时: {c(BOLD, f'{time.time() - t0:.1f}s')}")
    except HTTPError as e:
        body = e.read()
        try:
            result = json.loads(body)
        except:
            print(f"{c(RED, '错误')}: HTTP {e.code}")
            print(body.decode(errors='replace'))
            sys.exit(1)

        if not result.get("success", False):
            print(f"")
            print(f"  {c(BG_RED + BOLD, '  ✗ 编译失败  ')}")
            print(f"  {c(DIM, '─────────────────────────────────')}")
            print(f"")
            print(c(RED, result.get("build_output", result.get("error", "未知错误"))))
            sys.exit(1)
    except URLError as e:
        print(f"{c(RED, '错误')}: 无法连接服务器: {e}")
        sys.exit(1)

    # 处理结果
    if result.get("success"):
        print(f"")
        print(f"  {c(BG_GRN + BOLD, '  ✓ 编译成功!  ')}")
        print(f"  {c(DIM, '─────────────────────────────────')}")
        print(f"  模块: {c(BOLD, result.get('module', ''))}")
        print(f"  大小: {result.get('size', 0)} bytes")
        print(f"")

        # 保存 .ko 文件
        if "ko_base64" in result:
            import base64
            ko_data = base64.b64decode(result["ko_base64"])
            if not output_path:
                ko_name = result.get("module", "module.ko")
                output_path = os.path.join(module_dir, ko_name)
            with open(output_path, "wb") as f:
                f.write(ko_data)
            import zlib
            crc = zlib.crc32(ko_data) & 0xFFFFFFFF
            print(f"  已保存:  {c(GREEN, output_path)}")
            print(f"  CRC32:   {c(YELLOW, f'{crc:08X}')}")
        else:
            print(f"  {c(YELLOW, '(服务器未返回 .ko 数据)')}")

        # 显示编译输出 (可选)
        if "--verbose" in sys.argv:
            print(f"\n  {c(DIM, '--- 编译日志 ---')}")
            print(result.get("build_output", ""))
    else:
        print(f"")
        print(f"  {c(BG_RED + BOLD, '  ✗ 编译失败  ')}")
        print(f"  {c(DIM, '─────────────────────────────────')}")
        print(f"")
        print(c(RED, result.get("build_output", result.get("error", "未知错误"))))
        sys.exit(1)


def main():
    # 加载配置文件
    config = load_config()
    default_server = config.get("server", "http://localhost:9000")

    parser = argparse.ArgumentParser(
        description="内核模块远程编译客户端",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
配置:
  首次使用请复制 config.json.example 为 config.json 并修改 server 地址。
  命令行 --server 参数会覆盖配置文件中的设置。

示例:
  %(prog)s ./demo --env android16-6.12
  %(prog)s ./wlan10 --env android14-6.1 --server http://10.0.0.1:9000
  %(prog)s ./demo --env android16-6.12 --output hello.ko --verbose
  %(prog)s --headers --env android16-6.12              # 下载 kernel-headers.tar.gz
  %(prog)s --headers --env android14-6.1 -o headers.tgz
""")
    parser.add_argument("module_dir", nargs="?", help="模块源码目录")
    parser.add_argument("--env", "-e", help="内核版本 (如 android16-6.12)")
    parser.add_argument("--server", "-s", default=None, help=f"编译服务器地址 (默认从 config.json 读取，当前: {default_server})")
    parser.add_argument("--output", "-o", help="输出文件路径 (build 时为 .ko，headers 时为 .tar.gz)")
    parser.add_argument("--list", action="store_true", help="列出可用的内核环境")
    parser.add_argument("--headers", action="store_true",
                        help="下载指定 --env 的 kernel-headers.tar.gz 到本地 (不编译)")
    parser.add_argument("--verbose", "-v", action="store_true", help="显示详细编译日志")
    parser.add_argument("--no-tunnel", action="store_true", help="跳过 SSH 端口转发（即使 config.json 中已启用）")
    args = parser.parse_args()

    # 优先使用命令行参数，否则使用配置文件
    server = args.server if args.server else default_server

    # 启动 SSH 隧道（如配置启用）
    tunnel = None
    if not args.no_tunnel:
        try:
            tunnel = maybe_start_tunnel(config)
        except RuntimeError as e:
            print(f"{c(RED, '错误')}: {e}")
            sys.exit(1)

    if args.list:
        envs = list_envs(server)
        print(f"{c(CYAN, '可用内核环境:')}")
        for env in envs:
            print(f"  {c(BOLD, env['name']):20s} {c(DIM, env.get('kernel_version', ''))}")
        sys.exit(0)

    if args.headers:
        if not args.env:
            print(f"{c(RED, '错误')}: --headers 需要指定 --env <内核版本>")
            envs = list_envs(server)
            print(f"\n{c(CYAN, '可用环境:')}")
            for env in envs:
                print(f"  {env['name']}")
            sys.exit(1)
        download_headers(server, args.env, args.output)
        sys.exit(0)

    if not args.module_dir:
        parser.print_help()
        sys.exit(1)

    if not args.env:
        print(f"{c(RED, '错误')}: 请指定内核版本 (--env)")
        envs = list_envs(server)
        print(f"\n{c(CYAN, '可用环境:')}")
        for env in envs:
            print(f"  {env['name']}")
        sys.exit(1)

    if not os.path.isdir(args.module_dir):
        print(f"{c(RED, '错误')}: 目录不存在: {args.module_dir}")
        sys.exit(1)

    build_module(server, args.module_dir, args.env, args.output, tunnel=tunnel)


if __name__ == "__main__":
    main()
