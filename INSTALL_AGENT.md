# 从零安装 Android Kernel Debugger：Agent 操作手册

本文面向不了解项目背景的 Agent。命令以 Windows x64 / PowerShell 为准；从仓库根目录执行，除非明确要求切换目录。每一步先检查结果，再进入依赖它的下一步。不要只给用户一串命令：能够自行完成的检查、构建和验证由 Agent 执行。

## 1. 安装边界与完成条件

链路为：Windows 客户端或 MCP → ADB → 手机 root bridge → `/dev/akdbg` 内核模块。
APP 包名 `com.labin.kerneldbg`，负责 Root 授权、内核识别和模块加载。
客户端与 MCP 1.2.0、APP 1.3、Kernel ABI 11 / Wire 11、Trace Schema v2。

Git 仓库包含安装所需的项目源码和构建入口；**不包含外部内核编译服务、工具链、私人凭据或预编译模块**。
单独 `git clone` 不会自动获得 Root 或可用的内核编译服务器。缺这些条件时必须引导用户提供或配置，不能报告安装成功。

完整成功需要分别取得以下证据：

1. 两份 KO、native bridge、Windows 程序和 APK 构建成功。
2. APK 安装成功，手机已首次解锁，APP 获得 Root。
3. APP 自动选择匹配模块并显示就绪，ABI=11，存在 `/dev/akdbg`。
4. Windows 客户端或 MCP 能连接该序列号，返回 ABI/Wire 11，并能列出进程；验证后正常断开。

构建完成但设备离线、APP 未运行，必须明确记为“构建完成，设备安装/验证待完成”。不要把命令行 insmod 成功当作 APP 加载功能已验证。

## 2. 拉取源码，确认工作区

先确认 Git 可用，选择一个不存在的新目录（不要覆盖用户已有仓库）：

```powershell
git clone --branch master https://github.com/LabinNovenki/auto-kernel-module.git AndroidKernelDebugger
if ($LASTEXITCODE -ne 0) { throw '克隆失败，先解决网络或仓库权限' }
Set-Location -LiteralPath AndroidKernelDebugger
git status --porcelain
git rev-parse HEAD
```

内网镜像可用 `https://git.woa.com/labinzhao/KernelDBG.git`，需要用户具有相应网络和仓库权限。
已有仓库先检查状态；发现改动时保留它们，使用独立克隆，不能通过 reset/clean 强行变干净。

正式目录：

| 路径 | 用途 |
| --- | --- |
| `android-kernel-debugger-5.10/` | Android 12 GKI / Linux 5.10 模块完整源码 |
| `android-kernel-debugger-6.12/` | Android 16 GKI / Linux 6.12 模块完整源码 |
| `kernel-modules.json` | 模块目标、源码位置及 ABI 清单 |
| `app/KernelDBG/` | Android APP 与 Gradle wrapper |
| `KernelDBG-Avalonia-Client/` | Windows UI、MCP、native bridge |
| `compile_client.py` | 兼容编译服务的 HTTP 客户端，可选 SSH 隧道 |
| `scripts/build-release.ps1` | 仅依赖已跟踪文件的完整构建入口 |

`demo/`、`system-call-hook/` 不参与安装。无需寻找旧交付 ZIP、`test.ps1` 或 `scripts/build-delivery.ps1`，它们不属于正式源码安装入口。

## 3. 优先确认手机可用

先请用户用数据线连接目标手机、开启开发者选项和 USB 调试，并解锁屏幕。如果还未安装 ADB，先完成下一节 SDK 的安装，再回到这里。

```powershell
$env:ANDROID_SDK_ROOT = Join-Path $env:LOCALAPPDATA 'Android\Sdk' # 自定义 SDK 路径时改这里
$env:ANDROID_HOME = $env:ANDROID_SDK_ROOT
$adb = Join-Path $env:ANDROID_SDK_ROOT 'platform-tools/adb.exe'
$env:AKDBG_ADB_PATH = $adb
& $adb devices -l
```

- 无设备：请用户检查数据线、USB 调试和 Windows OEM USB 驱动，再重试。
- `unauthorized`：请用户在手机确认本机 RSA 授权；不能替用户绕过。
- `offline`：请用户解锁并重新插拔；确认没有另一套 adb 反复重启服务。统一使用上面的 `$adb` 路径。
- 多设备：请用户指出目标手机，之后所有 adb 命令都带 `-s`。

```powershell
$serial = '替换为 devices 中目标手机的序列号'
& $adb -s $serial shell uname -r
& $adb -s $serial shell uname -m
& $adb -s $serial shell getprop ro.build.version.sdk
& $adb -s $serial shell 'su -c id'
& $adb -s $serial shell dumpsys user
```

期望架构 `aarch64`，Android API ≥29，`su` 输出 `uid=0`；用户 0 状态应为 `RUNNING_UNLOCKED`。
`RUNNING_LOCKED` 表示重启后尚未首次解锁，即使 ADB/root 可用，APP 也可能无法启动；让用户输入手机凭据解锁，不索取凭据。
无 `su` 或被拒绝时，引导用户在已有 Root 管理器中授权 shell/ADB。仓库不负责 Root 手机；不要自行解锁 bootloader、刷机或清数据。需要这些操作时说明影响，交由用户决定。

内核匹配依据 **`uname -r`，不是 Android 系统版本**：

| 示例 release | 清单目标 |
| --- | --- |
| `5.10.136-android12-9-…` | `android12-5.10` |
| `6.12.23-android16-5-…` | `android16-6.12` |
| `5.10.…-android13-…`、6.1、未知厂商 release | 当前未打包，停止设备安装，需开发适配 |

相同 `5.10` 或 `6.12` 前缀不保证内核配置、KMI、符号版本及签名兼容。不要通过改清单名称、强制 insmod 或关闭 SELinux 把不兼容变成“支持”。

## 4. Windows 构建依赖

先运行 `git --version`、`python --version`、`dotnet --list-sdks`、`java -version`。

| 依赖 | 要求与检查 |
| --- | --- |
| Git for Windows | 能克隆仓库 |
| Python | 3.11+；构建脚本使用 `hashlib.file_digest`；`python` 必须为真实解释器 |
| .NET SDK | `KernelDBG-Avalonia-Client/global.json` 固定 10.0.303，允许同 feature band 后续 patch；仅装 Runtime 不够 |
| JDK | 21；设置 `JAVA_HOME` 为 JDK 根目录，PATH 包含其 bin；Gradle daemon 也要求 21 |
| Android SDK | Platform Tools、Command-line Tools、Android 36.1 platform、Build Tools 36.0.0/36.1.0、NDK 27.0.12077973 |
| 网络 | 能访问 NuGet、Google Maven、Gradle/JDK 分发站及用户的内核编译服务 |

官方安装入口：[.NET Windows SDK](https://learn.microsoft.com/en-us/dotnet/core/install/windows)、[Android Studio](https://developer.android.com/studio)、[SDK Manager 命令](https://developer.android.com/tools/sdkmanager)、[JDK 21](https://adoptium.net/temurin/releases/?version=21)、[Python Windows](https://www.python.org/downloads/windows/)。

优先使用已有合适工具，不覆盖用户其他版本。Android Studio 中 SDK Manager 也可完成 SDK 安装；使用命令行时：

```powershell
$sdkmanager = Join-Path $env:ANDROID_SDK_ROOT 'cmdline-tools/latest/bin/sdkmanager.bat'
& $sdkmanager --licenses
# 许可证需要用户接受，不替用户自动同意。
& $sdkmanager 'platform-tools' 'platforms;android-36.1' 'build-tools;36.0.0' 'build-tools;36.1.0' 'ndk;27.0.12077973'
if ($LASTEXITCODE -ne 0) { throw 'SDK 安装未完成' }
$env:PATH = "$env:JAVA_HOME\bin;$env:ANDROID_SDK_ROOT\platform-tools;$env:PATH"
Push-Location KernelDBG-Avalonia-Client
dotnet --version
Pop-Location
& app/KernelDBG/gradlew.bat -p app/KernelDBG --version
```

Gradle wrapper 已跟踪，不需要安装系统 Gradle。若 daemon JDK 下载受阻，安装本地 JDK 21 并检查 Gradle 输出；不要删 wrapper、降低插件版本或复制作者缓存作为修复。
SDK 包名找不到时执行 sdkmanager `--list` 检查官方包和网络；不要静默把 compileSdk 改低。

可选混合 trace 功能使用 Python worker，需要在实际传给该功能的 Python 环境安装依赖：

```powershell
python -m venv .venv
& .venv/Scripts/python.exe -m pip install unicorn capstone pyelftools
& .venv/Scripts/python.exe -c 'import unicorn, capstone, elftools; print("hybrid dependencies ready")'
```

调用时将 worker 的 Python 路径指向此虚拟环境。普通连接和内核编译不依赖这些包。

## 5. 配置内核编译服务

先询问用户是否已有兼容 `compile_client.py` 的服务，以及可访问的地址/SSH 主机。仓库不带服务端，默认 `localhost:9000` 只是默认值，不表示服务已安装。不要从作者电脑复制 config.json 或猜测内网地址。

不存在配置时才复制模板：

```powershell
if (!(Test-Path -LiteralPath config.json)) {
    Copy-Item -LiteralPath config.json.example -Destination config.json
}
```

让用户提供实际服务信息，编辑被忽略的 `config.json`。直连 HTTP 最小示例：

```json
{
  "server": "http://BUILD_SERVER:9000",
  "timeout": 300,
  "verbose": false,
  "ssh_tunnel": { "enabled": false }
}
```

`BUILD_SERVER` 必须替换。直连不需要 SSH 密钥；SSH 隧道可在模板中启用并填写主机，`ssh_key: null` 使用用户自己的 OpenSSH 配置/agent。**项目没有默认 SSH 私钥**。需要登录时让用户在本机配置凭据或由服务管理员授权，不把密码/私钥写入仓库或回传日志。

```powershell
python compile_client.py --list
if ($LASTEXITCODE -ne 0) { throw '编译服务尚不可用' }
```

应至少包含 `android12-5.10` 与 `android16-6.12`。APP 默认打包两份，不能只编当前手机的那一份。
无服务时明确阻塞在此：请用户/管理员提供兼容服务及两个构建环境。也可以由熟悉内核构建的人提供匹配设备配置的 Kbuild 输出，分别编译后放到清单的 `module_file`；单独下载 headers 不等于完整可用构建树。
可用 `python scripts/build-kernel-modules.py --headers` 下载开发头文件到 `kernel-headers/`，但这不是必需安装步骤。

编译服务的工具链和后处理影响模块兼容性。已用过的服务对 `__cfi_check_fail` 有返回指令后处理；不要声称它等同于未修改的上游 CFI 产物。正式构建保留日志并执行仓库的 CFI、ABI、ELF 和 SIMD/FP 代码生成检查。

## 6. 从源码构建全部组件

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1
if ($LASTEXITCODE -ne 0) { throw '构建失败：检查 generated/release 下对应阶段日志' }
```

脚本先调用编译服务生成两份模块，再验证契约，编译 bridge，发布 Windows UI/MCP，最后构建并复制 APP。
不需要任何未入库的测试/交付脚本。配置来自本仓库的 config.json，SDK 来自环境变量；所有输出都在忽略目录内。

若仅重新构建上层且两份模块已经由可信构建生成，可加 `-SkipKernelBuild`；仍会验证模块。新克隆不要使用该选项跳过缺失模块。

应得到：

```text
generated/release/
  KernelDBG-1.3-debug.apk
  client/KernelDBG.Avalonia.Client.exe
  mcp/KernelDBG.Mcp.Server.exe
  client/resources/android/arm64-v8a/akdbg-bridge
  mcp/resources/android/arm64-v8a/akdbg-bridge
  kernels/android12-5.10/akdbg.ko
  kernels/android16-6.12/akdbg.ko
  kernel-modules.json
```

保留 client、mcp 整个目录，不单独复制 exe。脚本检查退出码，失败后修复对应原因再运行，不忽略失败继续安装。
APK 是本机 debug keystore 签名，适用于当前受控设备安装；`master` 是正式源码分支，不代表 APK 已具备统一的商业发布签名。
跨电脑重新构建可能签名不同。需要稳定签名发行时由用户保管签名密钥并配置独立签名流程，密钥不能入 Git。

## 7. 安装 APP，让 APP 加载模块

再次确认 `$serial` 设备在线、解锁并有 Root，退出占用同一设备的旧 UI/MCP 调试会话。不要自行卸载活动内核模块。

```powershell
& $adb -s $serial install -r generated/release/KernelDBG-1.3-debug.apk
if ($LASTEXITCODE -ne 0) { throw 'APK 安装失败，按下方故障表处理' }
& $adb -s $serial shell am start -n com.labin.kerneldbg/.MainActivity
```

请用户在 Root 管理器允许 KernelDBG，确认 APP 显示的完整内核 release、选择的 5.10/6.12 模块，并按“安装模块”。
APP 会检测 KernelSU 是否支持 `ksud debug insmod`，不支持则使用系统 insmod；不要手工假设所有 KernelSU 版本都有 debug 子命令。
安装时临时文件写入随机 root 私有目录 `/data/local/tmp/akdbg-app-<UUID>/module.ko`，结束后清理。
已加载 ABI 11 的兼容模块时 APP 保持就绪，不重新加载。升级已有不同 ABI 时先正常结束调试，由用户选择受控卸载/重启，不强行覆盖。

APP 显示就绪后只读确认，不要 `cat /dev/akdbg`（它是独占事件设备）：

```powershell
@'
ls -l /dev/akdbg
for f in /sys/module/*/parameters/abi_version; do echo "$f"; cat "$f"; done
'@ | & $adb -s $serial shell -T 'su -c sh'
```

已知服务构建模块名可能为 `android-kernel-debugger-5.10`、`android-kernel-debugger-6.12` 或旧 `android-kernel-debugger`，Kbuild 也可能为 `akdbg`。APP 使用 APK 清单里的实际名称，同时考虑连字符归一化；不要硬编码一个作者设备上的 sysfs 路径。
模块不是跨重启持久安装：重启后需先解锁，再由 APP 加载；本流程不安装开机自动加载服务。

## 8. Windows / MCP 连接验证

UI 路线：在设置了 `AKDBG_ADB_PATH` 的 PowerShell 中启动 `generated/release/client/KernelDBG.Avalonia.Client.exe`，选择 `$serial`、连接，确认内核 ABI 11 并能列出进程，再断开。

Agent 的 MCP 路线：将以下条目合并进用户实际使用的 MCP 宿主配置，不覆盖其它服务器。把路径替换为绝对路径；宿主若有专用导入格式，按其格式填写 command/args/env。

```json
{
  "mcpServers": {
    "kerneldbg": {
      "command": "C:/path/to/AndroidKernelDebugger/generated/release/mcp/KernelDBG.Mcp.Server.exe",
      "args": [],
      "env": {
        "AKDBG_ADB_PATH": "C:/path/to/Android/Sdk/platform-tools/adb.exe"
      }
    }
  }
}
```

这是 stdio MCP，不是 HTTP 服务，没有要访问的 localhost 端口；exe 启动后等待 stdin 是正常行为。让宿主重载该服务器，读取工具 schema，然后按顺序调用：

1. `kerneldbg_initialize`，默认使用发布目录附带的 bridge。
2. `kerneldbg_device_list`，确认目标序列号在线。
3. `kerneldbg_device_connect`，参数 `serial` 为目标序列号。
4. `kerneldbg_status`，需要时传 `include_connection=true`；检查 ABI/Wire=11。
5. `kerneldbg_process_list`，`app_only=false`，应返回进程列表。
6. `kerneldbg_device_disconnect`，正常释放会话。

设备支持时会报告实际 execute/watchpoint CPU 槽位；64 是 perf handle 软件预算或单次批量上限，不能作为物理槽位数。
同一设备一次只允许一个调试所有者。不要并行启动 UI 与 MCP 抢占，也不要通过改单实例 mutex 绕过冲突。

## 9. 故障处理与向用户求助

| 实际问题 | Agent 先做什么 | 需要用户如何解决 / 恢复判据 |
| --- | --- | --- |
| Git 认证失败、连接超时 | 核对远端地址、网络；保留原仓库 | 用户提供 Git 权限或连接所需网络；ls-remote/clone 成功后继续 |
| 设备 offline/unauthorized/未首次解锁 | 重查同一个 adb 的 devices、dumpsys user | 用户重连、确认 RSA、输入手机凭据；device + RUNNING_UNLOCKED |
| su 不存在/拒绝，APP Root 未授权 | 区分 ADB shell 授权与 APP 授权 | 用户在 Root 管理器授权对应对象；id=0、APP Root 就绪 |
| 服务 connection refused/超时 | 检查 config 的地址、隧道及 --list，不打印密钥 | 用户/管理员启动服务、给出可访问地址/SSH 权限；两个环境可列出 |
| .NET SDK not found | 在 client 目录检查 dotnet --version 与 global.json | 安装匹配 SDK；不随意改目标框架 |
| SDK/NDK/JDK 缺失或许可证错误 | 核对 SDK 根目录、sdkmanager --list、JAVA_HOME | 用户安装对应包/接受许可证；编译工具能够启动 |
| NuGet/Maven/Gradle 下载失败 | 保留 URL、退出码，检查代理和网络 | 用户提供可用网络/企业代理；不要关闭 TLS 验证 |
| APK 缺模块、ELF/ABI/CFI 检查失败 | 看 kernel-contracts 与 build-kernels 日志 | 修复编译环境，重新生成两份模块；不能关掉检查或塞空文件 |
| INSTALL_FAILED_USER_RESTRICTED | 检查手机是否阻止 USB 安装 | 用户允许 USB 安装/确认系统安装提示，再重试 |
| INSTALL_FAILED_UPDATE_INCOMPATIBLE | 说明新旧签名不同 | 优先使用原签名构建；卸载会清 APP 数据，需用户明确选择后才做 |
| insmod Invalid module format/Unknown symbol/签名错误 | 读取本次相关 dmesg、完整 release、模块 vermagic | 向用户解释内核/KMI/签名不匹配，需管理员提供匹配构建；停止重试错误模块 |
| APP 不支持当前内核 | 对照 uname 与清单 | 说明需新增该 GKI/厂商目标，不自动选相近版本 |
| EBUSY/已有 MCP 实例/bridge 连接失败 | 检查是否已有 UI/MCP 会话，先正常断开；核对发布目录 bridge | 请用户结束实际占用会话；不要盲目 kill、不关闭 SELinux |
| 重启或内核崩溃 | 停止加载该产物，保留相关构建及崩溃证据 | 请用户恢复设备并提供内核信息；不能宣称测试通过 |

求助消息应具体，例如：“手机序列号 XXX 当前 unauthorized，请解锁并允许 USB 调试；我会在 devices 显示 device 后继续。Windows 构建可先完成。”不要只说“失败了，请检查环境”。

最后向用户报告：源码提交号、设备 release、匹配目标、输出路径、各阶段结果、未完成步骤及用户下一步。记录放在 `generated/`；检查 `git status --porcelain` 仍为空。不提交 config.json、凭据、APK/KO/EXE、日志或缓存，也不通过强制 add 把中间文档带入 master。
