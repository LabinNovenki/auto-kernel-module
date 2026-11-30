# KernelDBG for macOS

`kerneldbg` 是 Android 内核调试的 macOS 命令行入口。它通过 ADB 部署 ARM64 bridge，使用设备上的 `akdbg.ko` 进行进程调试。发布文件内置 .NET、Android bridge、Capstone 和混合追踪 worker。常规运行只需要 ADB。远程编译可选用系统的 OpenSSH，模块代码生成检查使用 Xcode Command Line Tools 提供的 `llvm-objdump`。

## 构建

在 macOS 安装 .NET 10 SDK、Python 3.9+、Xcode Command Line Tools 和 Android SDK/NDK，然后从仓库根目录执行以下命令。

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r host/Tools/requirements-build.txt
make publish PYTHON="$PWD/.venv/bin/python"
```

产物是 `dist/osx-arm64/kerneldbg`（Apple Silicon）或 `dist/osx-x64/kerneldbg`（Intel）。构建时使用目标架构的 Python。默认从 `~/Library/Android/sdk/ndk` 选择最新的可用 NDK，也可设置 `ANDROID_NDK_HOME` 或 `ANDROID_SDK_ROOT`。`make bridge` 可独立交叉编译 Android bridge，`make bridge-self-test` 生成可在 Android 上运行的原生自测程序。

## 使用

```sh
KDBG=./dist/osx-arm64/kerneldbg
"$KDBG" commands
"$KDBG" describe device-connect
"$KDBG" device-list
"$KDBG" device-probe
"$KDBG" module-catalog
```

业务命令输出单个 JSON 值。`commands` 列出命令和会话要求，`describe <command>` 返回 JSON 参数 schema，包括嵌套字段和默认值。参数名使用 `snake_case`。命令支持 `--json '<object>'`、`--json -`（从 stdin 读取）或 `--file args.json`。需要精确表示的地址和身份值使用字符串，地址支持十进制或 `0x` 前缀。退出码 `0` 表示请求成功，`2` 表示参数错误，`1` 表示操作失败，`130` 表示命令被中断。异步任务的最终状态由对应的 `status` 或 `wait` 命令报告。

`device-list`、`device-probe` 和 `module-list` 可直接运行。后两者在只有一台已授权设备时可自动选择，也接受 `serial`。ADB 可通过绝对路径 `AKDBG_ADB_PATH` 指定，默认从 Android SDK 或 `PATH` 定位。

### 调试会话

```sh
"$KDBG" session-start
"$KDBG" module-load --json '{"path":"android-kernel-debugger-6.12/akdbg.ko"}'
"$KDBG" device-connect --json '{"serial":"YOUR_ADB_SERIAL"}'
"$KDBG" process-list --json '{"app_only":false,"query":"my-target"}'
"$KDBG" process-open --json '{"pid":12345}'
"$KDBG" thread-list
"$KDBG" memory-read --json '{"address":"0x7000001000","length":32,"format":"hex"}'
"$KDBG" device-disconnect
"$KDBG" session-stop
```

`session-start` 启动本机后台会话，断点、停止事件、搜索结果和任务状态会跨 CLI 调用保留。`session-serve` 可在前台运行，`session-stop` 会等待资源清理。默认的本地 socket 和后台日志位于 `/tmp/kerneldbg-<uid>/`。可用 `AKDBG_SESSION_DIR` 指定独立会话目录，例如为不同设备隔离测试。设备端 bridge 对每台设备独占。可先用 `initialize` 的 `bridge_binary` 参数选用自编译 bridge。

- **执行与断点**涵盖 `breakpoint-set`、`breakpoint-batch-set`、`breakpoint-coverage`、`execution-wait-stop`、`execution-continue`、`execution-step` 和 `execution-step-n`。继续或单步时使用停止事件的 `stop_id`。
- **内存与寄存器**涵盖地址映射、内存读取/搜索、反汇编，以及需要明确确认的内存写入、寄存器修改和动态库注入。
- **启动与追踪**涵盖启动监听、launch profile、模块加载停点、混合追踪、连续追踪、批量追踪和文件导出。混合追踪默认使用内置 worker。`batch-trace-run` 的嵌套 `output_directory` 使用绝对路径。
- **调试任务**使用 `job-start` 接受 `recipe_path` 或 `recipe_json`。样例见 [host/recipes](host/recipes)，运行前按目标填写路径和断点。`job-status`、`job-events`、`job-export`、`job-cancel` 与 `job-repair` 管理任务。

### 内核模块编译与部署

`module-environments`、`module-build`、`module-headers` 和 `module-build-catalog` 使用原有远程编译服务协议。复制 [config.json.example](config.json.example) 为 `config.json`，按需填写服务地址和 SSH 转发。命令也接受 `server`、`config` 和 `no_tunnel` 参数。

```sh
"$KDBG" module-environments
"$KDBG" module-headers --json '{"env":"android16-6.12"}'
"$KDBG" module-build --json '{"env":"android16-6.12","module_dir":"android-kernel-debugger-6.12"}'
"$KDBG" module-build-catalog --json '{"ids":["android16-6.12"],"dry_run":true}'
"$KDBG" module-check-contracts
```

`module-build-catalog` 在替换现有产物前校验 ELF、vermagic、ABI、5.10 CFI 和 SIMD/FP 指令。`module-build-install` 将远程编译与设备部署合并为一次调用。`module-load` 和 `module-unload` 通过会话执行，以便与 bridge 连接互斥。替换已加载的模块需传 `force_reload:true`。

## 测试

`make test` 运行主机测试。测试集包含需要兼容 `.ko` 的设备测试，默认跳过。准备好模块、原生测试目标及 bridge 后，按各测试类的 `DeviceFact` 设置对应环境变量，`AKDBG_BRIDGE_PATH` 指向 `make bridge` 的产物。`make contracts` 使用已发布的 CLI 检查两套内核源码的 UAPI 一致性。
