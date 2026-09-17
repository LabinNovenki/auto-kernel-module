# Android Kernel Debugger

Windows 调试客户端 / MCP → ADB → Android root bridge → `/dev/akdbg` 内核模块。
Android APP 负责识别内核和加载对应模块，不承载高频调试数据。

**首次安装，包括由 Agent 安装，请完整阅读 [安装与故障处理](INSTALL_AGENT.md)。**

正式源码分支：`master`。Windows/MCP 1.2.0，APP 1.3，Kernel ABI 11，Wire 11，Trace Schema v2。
当前模块目标为 ARM64 Android 12 / Linux 5.10 和 Android 16 / Linux 6.12，见 `kernel-modules.json`。
Android 系统版本不能代替实际内核分支；同一内核主次版本也不保证厂商 KMI 兼容。

仓库提供源码、构建工具和配置模板，不包含编译好的 APK/KO/EXE、私人配置或内核编译服务器。
首次构建需要 Windows 工具链、可访问的兼容内核编译服务；设备安装还需要已 Root 且已授权 ADB 的手机。
缺少服务地址或设备权限时，Agent 应按安装文档向用户说明缺什么，而不是假定作者的环境存在。

安装步骤完成后，从仓库根目录运行 `scripts/build-release.ps1` 可构建两份内核模块、bridge、Windows 程序和 APP。
输出统一放在被 Git 忽略的 `generated/release/`。

`demo/` 和 `system-call-hook/` 是独立源码项目，不属于本项目安装流程；测试源码供维护使用，非安装前置步骤。
只提交必要源码、资源、配置和这三份入口文档；交付报告、测试执行脚本、构建缓存及二进制不入库。
