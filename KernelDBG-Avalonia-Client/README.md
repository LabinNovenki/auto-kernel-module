# KernelDBG Avalonia Client

使用 C#、.NET 10、Avalonia 12 和 CommunityToolkit.Mvvm 重构的 Windows Android 内核调试客户端。
它与 `KernelDBG-PC-Client` 使用同一套 Android root bridge、ADB 动态转发和二进制协议，不需要 Electron、Node.js 或 Visual Studio。

## 已实现功能

- 自动发现 ADB 设备，部署并校验 ARM64 root bridge。
- 随机会话 socket、动态本机端口、设备端 256-bit 一次性令牌握手。
- 应用进程/全部进程筛选、字符串搜索、PID start-time 防复用打开。
- 进程内核元数据、线程、RSS、SELinux 上下文和 `/proc/<pid>/maps`。
- 内核地址查询、最大 256 KiB 只读内存读取和虚拟化十六进制查看器。
- 任务级 execute/write/read-write 硬件断点，单线程或当前全部线程展开。
- 活动断点管理、实时命中事件、通用寄存器快照和事件序列缺口提示。
- 命中线程可靠暂停；暂停期间仍可读取内存，并可继续或执行 ARM64 单步。
- 删除已命中的断点只移除硬件触发器，不会隐式恢复线程；显式继续后才释放暂停上下文。
- 断点事件采用有界队列和分批刷新，异常高频事件不会耗尽客户端内存。
- 界面设置页，字体范围 85%–200%，设置持久化到本机。
- 浮动式加载/错误提示不改变页面布局；长进程、映射、Hex 和事件表按需创建可视行。
- 大列表批量更新、搜索防抖、断点事件 75 ms 合并刷新，避免高频 UI 重排。
- 退出、断线和切换会话时自动清理 ADB forward、bridge 和临时文件。

## 开发运行

需要 .NET 10 SDK。本机已安装系统级 SDK，可直接运行：

```powershell
cd D:\projects\project\auto-analysis\auto-kernel-module\KernelDBG-Avalonia-Client
.\run.ps1
```

Debug 输出是 framework-dependent 程序，请用 `run.ps1` 或系统级 .NET 10 启动；Release 发布命令会生成无需预装 .NET 的自包含程序。

常规命令：

```powershell
dotnet build -c Debug
dotnet run
dotnet test .\Tests\KernelDBG.Avalonia.Client.Tests.csproj
```

每次构建会通过 `scripts/build-android-bridge.ps1` 使用本机 Android NDK 重新生成 bridge。
若只检查 C#、且明确不需要刷新 bridge，可使用：

```powershell
dotnet build -c Debug -p:SkipAndroidBridgeBuild=true
```

## 发布 Windows x64

```powershell
dotnet publish -c Release -r win-x64 --self-contained true `
  -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
  -p:PublishTrimmed=false
```

发布结果位于 `bin\Release\net10.0\win-x64\publish`。

## 通信结构

```text
Avalonia UI / C# DebugSession
  -> adb.exe
  -> adb forward tcp:随机端口 localabstract:kerneldbg_<nonce>
  -> root akdbg-bridge
  -> /dev/akdbg ioctl
  -> Android 内核模块
```

bridge 文件在推送后会执行 SHA-256 比对；令牌只以 root-only 临时文件存在，并在读取后由 bridge 删除。

## 为什么多个 Android App 的 Code/Data/brk/Initial stack 相同

普通 App 通常由 Zygote 从同一个 `/system/bin/app_process64` fork。内核里的
`mm->start_code`、`start_data`、`start_brk/brk` 和 `start_stack` 描述主 ELF、传统
program break 与创建时初始栈，不代表 App 的全部 DEX/JIT 代码、ART/Java 堆或当前线程 SP。
这些虚拟地址会在 fork 时继承，所以多个 App 完全相同是正常现象。

查看具体 App 的实际布局时，应以地址空间列表中的 APK/DEX/OAT、可执行 `.so`、ART/JIT
code cache、匿名映射和线程栈为准。客户端仍会校验每次打开操作的 PID 与 start-time；
`PGD Physical`、`MM Cookie / TGID` 也用于确认当前目标身份。
