# Android Kernel Debugger 与 T-Protect 分析文档

本目录收录 Android Kernel Debugger 的配套分析报告，主要用于在已授权的 Android 设备和样本上开展 T-Protect 载荷提取、运行时调试以及 UE4 内存访问链分析。

项目调试链路如下：

```text
Windows 客户端或 MCP → ADB → Android Root Bridge → /dev/akdbg 内核模块
```

## 文档说明

建议按以下顺序阅读：

1. [`TPROTECT_UNPACKING_SOP.md`](TPROTECT_UNPACKING_SOP.md)：介绍 T-Protect 样本识别、运行时脱壳、内存导出、分析 ELF 重建和结果验收。
2. [`TPROTECT_UE4_MEMORY_CHAIN_SOP.md`](TPROTECT_UE4_MEMORY_CHAIN_SOP.md)：介绍在取得真实载荷后，如何识别远程内存后端、恢复偏移解码算法，并建立可审计的 UE4 内存访问链。

这些文档是分析流程和证据规范，不包含目标样本、第三方凭据或可直接套用到任意版本的固定偏移。

## 环境要求

- Windows x64 与 PowerShell
- Git、Python 3.11+
- .NET SDK 10.0.303
- JDK 21
- Android SDK Platform Tools、Android 36.1、Build Tools 36.0.0/36.1.0
- Android NDK 27.0.12077973
- ARM64、已 Root、已开启 USB 调试且已解锁的 Android 手机
- 可访问且兼容 `compile_client.py` 的内核编译服务

当前内核模块目标：

- Android 12 GKI / Linux 5.10
- Android 16 GKI / Linux 6.12

是否兼容必须以手机的 `uname -r`、KMI、符号版本和模块签名为准，不能只看 Android 系统版本。

## 安装方法

首次安装前请完整阅读仓库根目录的 [`INSTALL_AGENT.md`](../INSTALL_AGENT.md)。以下仅为快速流程。

### 1. 获取源码

```powershell
git clone --branch master https://github.com/LabinNovenki/auto-kernel-module.git AndroidKernelDebugger
Set-Location AndroidKernelDebugger
```

### 2. 配置 Android SDK

```powershell
$env:ANDROID_SDK_ROOT = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
$env:ANDROID_HOME = $env:ANDROID_SDK_ROOT
$env:AKDBG_ADB_PATH = Join-Path $env:ANDROID_SDK_ROOT 'platform-tools\adb.exe'
```

确认手机在线并具备 Root：

```powershell
& $env:AKDBG_ADB_PATH devices -l
& $env:AKDBG_ADB_PATH -s <设备序列号> shell uname -r
& $env:AKDBG_ADB_PATH -s <设备序列号> shell 'su -c id'
```

### 3. 配置内核编译服务

```powershell
Copy-Item config.json.example config.json
```

在本地 `config.json` 中填写实际服务地址，然后确认所需环境可用：

```powershell
python compile_client.py --list
```

输出至少应包含 `android12-5.10` 和 `android16-6.12`。不要提交包含内部地址或凭据的 `config.json`。

### 4. 构建全部组件

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/build-release.ps1
```

构建结果位于 `generated/release/`，主要包括：

```text
KernelDBG-1.3-debug.apk
client/KernelDBG.Avalonia.Client.exe
mcp/KernelDBG.Mcp.Server.exe
kernels/android12-5.10/akdbg.ko
kernels/android16-6.12/akdbg.ko
```

### 5. 安装 Android APP

```powershell
$adb = $env:AKDBG_ADB_PATH
$serial = '<设备序列号>'
& $adb -s $serial install -r generated/release/KernelDBG-1.3-debug.apk
& $adb -s $serial shell am start -n com.labin.kerneldbg/.MainActivity
```

在手机的 Root 管理器中允许 KernelDBG 获取 Root 权限。APP 会识别内核并选择匹配模块；确认信息正确后安装模块，直到界面显示 ABI 11 且模块已就绪。

## 使用方法

### Windows 图形客户端

```powershell
$env:AKDBG_ADB_PATH = '<adb.exe 的绝对路径>'
& generated/release/client/KernelDBG.Avalonia.Client.exe
```

在客户端中选择设备并连接。连接成功后可查看进程、线程和内存信息，并使用断点、观察点、内存读写和 Trace 等功能。结束操作后应正常断开连接。

### MCP 接入

在 MCP 宿主中配置发布目录下的服务端：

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

推荐调用顺序：

1. `kerneldbg_initialize`
2. `kerneldbg_device_list`
3. `kerneldbg_device_connect`
4. `kerneldbg_status`
5. `kerneldbg_process_list`
6. 根据分析任务调用进程、内存、断点或 Trace 工具
7. `kerneldbg_device_disconnect`

同一设备同一时间只允许一个调试所有者，不要同时使用 Windows 客户端和 MCP 连接同一设备。

## 使用分析报告

进行 T-Protect 分析时：

1. 先按照脱壳 SOP 固定样本 Hash、运行环境、PID/TID、maps 和运行标识。
2. 在可验证的稳定边界导出 RX、RO、RW、栈、TLS 和必要的上下文数据。
3. 校验每个内存块的地址、长度和 Hash，再重建分析 ELF。
4. 取得真实载荷后，按照 UE4 内存链 SOP 从远程读写后端反向追踪地址来源。
5. 区分固定根偏移、动态偏移、成员偏移、步长和边界，不能把相邻常量直接串成指针链。
6. 最终结论应附带静态证据、动态验证结果和未覆盖范围。

## 注意事项

- 仅在拥有明确授权的设备、程序和样本上使用本项目。
- 不要强制加载与当前内核不匹配的模块，也不要通过关闭 SELinux 掩盖兼容性错误。
- 不要直接读取 `/dev/akdbg`；它是调试会话使用的独占事件设备。
- 手机重启后模块不会自动保持加载，需要先解锁设备，再通过 APP 重新加载。
- 内核崩溃或设备重启后应立即停止使用当前模块，并重新核对构建环境和内核兼容性。
- 完整安装、验证和故障处理以 [`INSTALL_AGENT.md`](../INSTALL_AGENT.md) 为准。
