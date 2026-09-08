# KernelDBG 动态分析提效交付报告 · 2026-09-06

本次以 `dev-debug-module` / `95a80b94143cc141d018b784cb859cf1fdc7d7bc` 为基线实施。
原需求文档保持原样；未执行 reset、覆盖工作区或提交到远端。实现保留在当前工作区，并提供编译产物、源码归档、测试证据和 SHA-256 清单。

## 交付内容

`generated/delivery-20260906/` 包含：

| 文件/目录 | 用途 |
|---|---|
| `client/KernelDBG.Avalonia.Client.exe` | Windows x64 Release GUI，附带 .NET 运行时 |
| `mcp/KernelDBG.Mcp.Server.exe` | Windows x64 Release MCP stdio server，附带 .NET 运行时 |
| `akdbg-bridge` | Android ARM64 原生 bridge |
| `akdbg-android16-6.12-abi10.ko` | 本次设备内核匹配的模块 |
| `KernelDBG-1.1-debug.apk` | 开发签名 APK，内含本次模块，版本与连接诊断已启用 |
| `docs/`、`MCP-README.md`、`recipes/` | 迁移说明、协议细节、Job 验证及通用示例 |
| `evidence/` | 最终 TRX、性能 JSON、内核契约日志与 App 截图 |
| `source.zip` | 当前仓库受版本管理和新增的非忽略源码文件，不含本地配置密钥 |
| `SHA256SUMS.txt` | 交付文件校验值 |

两个 Windows 目录请整体保留，不能只复制 exe。MCP 启动入口和工具接入方法见 `MCP-README.md`。APK 为调试签名，并非应用商店发布包；模块只针对报告中的设备内核编译。

## 版本与兼容

- Kernel UAPI **10**：保留 ABI 9 的旧命令与 336 字节事件布局；新增 SIMD 查询和线程组租约命令。ABI 8 及错误命令版本拒绝。
- Bridge Wire **10**：继续接受旧 Wire 9 低层请求，新字段和未来线程覆盖、maps history 通过 v10 提供。
- Trace JSON **2**：所有新写出使用 `format=kerneldbg.trace`；保留 v1 reader。缺失寄存器、历史 maps 或统计基线时报告未知，不能补造完整性。
- GUI/MCP **1.1.0**、Android App **1.1**、模块诊断版本 **10.0**。
- 原有写内存、改寄存器、执行和 Trace 确认保留；SIMD 新能力只读。Recipe 是严格声明式白名单，不执行任意 shell/script。

部署时请同步更新 PC 程序和 bridge。旧客户端若严格要求 Hello 中版本等于 9，仍需升级；接受旧 wire 请求不代表旧程序自己的版本检查会自动兼容。

详细迁移见 `KernelDBG-Avalonia-Client/docs/migration-trace-v2.md`；桥接协议与文件格式见同目录 `bridge-trace-v10.md`。

## 需求落实

| 需求 | 实现与验收点 |
|---|---|
| P0-01 | 根目录 `test.ps1`；修复 Debug/Release 共享 NuGet assets 时 Diagnostics 引用失效；设备测试显式 skip |
| P0-02/03 | Schema v2 命名 GP、PSTATE/NZCV、TPIDR、SIMD、run 身份；不可变 cursor，consume 独立，导出从 0 读取，数量一致校验 |
| P0-04 | sticky gap，session dropped 基线/增量；区分 kernel、worker、writer、client、快照失败；旧协议未知统计不冒充本次 delta |
| P0-05/06 | Batch 事务和独立 run 目录；startup 在断点/Trace 就绪后继续；幂等 finally 清理与残余资源报告；Job 协作取消和独占编排 |
| P0-07 | fake transport、VM schema/事务/地址、Job 白名单/阶段/补抓/清理回归；实机故障注入 |
| P1-01 | reader 尝试提高优先级，4096 项有界队列，capture worker 顺序处理；延迟最大值、队列高水位及满队列背压 |
| P1-02/07 | 持续 writer、flush/fsync/原子提交；SHA-256 page blob 去重；memory/stream/hybrid、内存和磁盘配额、损坏页面检测 |
| P1-03 | maps 缓存和有界 revision 历史；事件/快照引用自己的 revision；Cmd46 分页下载历史，Windows 按 revision 解释地址 |
| P1-04 | 四种内置 profile、逐断点采集、GP 白名单、TPIDR base、深度至 4 的指针链；读取状态和总预算 |
| P1-05/06 | exact/all_current/all_current_and_future，TID start-time 防复用；逐 TID 失败、覆盖率和真实 64 BP/256 ring 能力 |
| P1-20/21 | 6 个异步 Job 工具；启动/附加、模块选择、分阶段断点与捕获、停止条件、独立 artifacts |
| P1-22 | replay failure 来源、下一次 recipe 运行补抓、parent run/snapshot revision、地址缓存与 SHA-256 页面引用 |
| P1-23/24 | 同 TID/start-time 外部调用关联；FP chain、LR/栈扫描、PAC/TBI 规范化、来源和置信度 |
| P1-25 | 默认文件和摘要、事件字段投影、不默认内联页面、资源/完整性/下一动作与清理诊断 |
| P2-01 | 安全 task-work 上下文 SIMD；默认关闭，V0–V31/FPSR/FPCR 端到端传输和实值验证 |
| P2-02 | 可选线程组 best effort，10–2000 ms 内核租约、恢复、超时/关闭兜底；失败明确 unknown |
| P2-03 | `/dev/akdbg` 独立 open 排他，第二 reader 返回 EBUSY；owner 关闭后可以重新打开 |
| 地址通用性 | runtime/static/module RVA/file offset；path/basename/glob/regex、device/inode 和本次 maps 匿名区域别名；移除样本专用 X5 统计 |
| App/GUI | App 读取已加载模块版本/ABI、kernel release 和 bridge 连接；GUI 展示 ABI/Wire、断点/ring 能力 |

## 构建与测试

环境：Windows、.NET SDK 10.0.303、Android NDK 21.4.7075529、Clang 9、Android Gradle 构建；使用项目已有编译服务构建 `android16-6.12` 模块。

设备：`3314a32`，Android ARM64；实际内核 `6.12.23-android16-5-g6928909e3148-abogki444322847-4k`，Root 可用。

初始 Release/Debug 基线分别记录在 `generated/test-results/baseline/`。旧客户端的 30 项中有 5 项未启用设备时直接返回；本次改为真正的 skip，避免把未执行的设备验证算作通过。

最终离线回归（`generated/test-results/20260906-223209/`）：

| 配置 | 客户端 | MCP |
|---|---|---|
| Debug | 43 通过、9 设备项跳过 | 110 通过、1 设备项跳过 |
| Release | 43 通过、9 设备项跳过 | 110 通过、1 设备项跳过 |

内核契约在实机验证 ABI 9/10 兼容、排他 owner、256 项 ring/overflow/copy failure、SIMD 开关及实值、线程组暂停/继续/超时/owner close。汇编检查确认交付模块中无普通 SIMD/FP 指令，避免编译器向量化内核 memcpy 后破坏用户 SIMD。

原生 self-test 覆盖 Wire 9/10、payload 边界、构造的 5000 事件、重复分页、consume 后完整读取、gap/drop、安全路径、SHA-256 标准向量、去重、磁盘损坏、配额、两份 maps revision 和原子 writer。构造事件的耗时不作为真实断点吞吐。

实机集成覆盖两次 ASLR 启动各 5000 hits、16 事件 stream/hybrid + SIMD + 并发写线程的 group 快照、未来线程 64 hits、bridge SIGKILL 后 stop 恢复，以及 Job 多阶段、补抓和取消。以交付包 `evidence/final-device/` 中最后一轮报告为准。

最终结果目录：`generated/test-results/20260906-223739/`，Release 客户端 **47 通过 / 5 旧设备项跳过**、MCP **111 通过**；native self-test 和 5 组内核契约全部通过。MCP 在最后修复后单独重跑两个配置及完整设备套件，最新 TRX 和 `evidence/test-summary.json` 为最终计数，早期控制台日志仅保留过程记录。

真实轻量采集性能（GP 白名单 X0/X1/X5/X29/X30、memory retention、无页面）：

| Run / PID | 模块基址 | 事件数 | 耗时 ms | events/s | reader 最大 μs | capture 最大 μs | resume 最大 μs | memory B / disk B |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 0 / 10742 | `0x0000005e42ea8000` | 5000 | 1604.05 | 3117.12 | 274.06 | 850.47 | 116.15 | 2416687 / 0 |
| 1 / 10771 | `0x0000005b0ff18000` | 5000 | 1425.68 | 3507.09 | 500.68 | 690.42 | 88.49 | 2416687 / 0 |

两轮 queue high watermark 均为 1，sequence_gap=false、dropped_events_delta=0，分页得到全部 5000 个唯一事件；清理后目标正常退出。

并发写线程的 group + SIMD 采集，每次 16 事件、每事件两次读取同一地址，两份快照一致；两种 retention 均能重复从磁盘取回事件并校验历史 maps：

| Retention | memory B | disk B | capture 最大 μs | resume 最大 μs | 完整性 |
|---|---:|---:|---:|---:|---|
| stream | 8427 | 63335 | 1359.17 | 44.27 | complete=true、gap=false、delta=0 |
| hybrid | 32503 | 63335 | 1869.06 | 263.70 | complete=true、gap=false、delta=0 |

Job 两阶段 4/4、repair 4/4 完整；采集中取消保留全部已采事件并标记无法补抓的在途快照，startup 等待取消 0 事件；均 cleanup.complete=true。未来线程规则验证两种 TID 身份共 64/64 事件。SIGKILL 自有 bridge 后连接丢失被观察到，owner 可以重新打开，已停目标恢复并正常退出。

封包前重复运行发现并修复了跨 run 竞态：旧目标的迟到退出回调会取消新准备任务并清掉新启动 stop。现在 Job 在 open 前绑定 PID/start-time，Host 原子发布目标身份并只清理对应记录，退出策略只处理自身已启动的 Trace。三个确定性失败回归（preparing、不同 PID、同 PID 不同 start-time）先复现后通过；最终实机重跑再次验证完整采集与补抓。未启动 Trace 的取消同时正确报告统计不可用，不再误报事件数不一致或全局 dropped=0。

发布程序 smoke：GUI 保持运行后正常结束；MCP 1.1.0 初始化和 52 个工具 schema 导出成功，6 个 Job 工具及 Trace cursor 参数存在。Android APK 编译及单元测试成功，安装后实际显示模块 10.0 / ABI 10。

## 复现命令

```powershell
# 默认不需要设备：两个 C# 项目 Debug/Release + NDK native 编译
./test.ps1

# 已加载匹配模块，指定获授权设备后执行本次设备套件
$env:AKDBG_DEVICE_TESTS = '1'
$env:AKDBG_KERNEL_TESTS = '1'
$env:AKDBG_JOB_DEVICE_TESTS = '1'
$env:AKDBG_DEVICE_SERIAL = '3314a32'
./test.ps1 -Configuration Release -BuildKernel

# 生成 Windows 自包含程序、native bridge 和开发签名 APK
./scripts/build-delivery.ps1 -KernelModule generated/kernel-tests/akdbg-abi10.ko
```

`BuildKernel` 只编译，不自动替换设备模块。内核测试不接管已有 debugger；排他 open 被占用时直接失败。

## 未完成验证与边界

1. 仓库未提供需求中提及的 Zenith VM2 输入、重放器和 500/500 基准 artifacts，未执行该样本重放验收；使用通用 native 目标验证 5000 hits。核心接口不含样本语义。
2. 未物理拔插 ADB 线缆或制造整机内核故障。已测试 fake transport 断开、真实 bridge SIGKILL、owner 关闭和线程组租约恢复；不能据此宣称覆盖所有设备异常。
3. `thread_group_best_effort` 不保证外部进程、内核/DMA 对共享内存的修改静止；默认仍是 thread_only。Job 的客户端阶段捕获使用 thread_only，未停止的补抓明确 unknown。
4. 未来线程断点由异步 lifecycle 通知安装，有创建到安装的窗口；实机测试使用明确延迟屏障后验证覆盖，不声称捕获新线程第一条指令。
5. 清理目标策略当前只支持保留并恢复目标（Batch retain / Job resume_and_retain）；其它策略拒绝。自动终止目标未实现。可选 shadow stack 未实现，现有 FP/LR/stack scan 已提供。
6. 旧 batch 工具保持同步兼容；新长流程应使用异步 Job。attach 重跑不保证目标输入可重复；需要重现执行时应使用 launch。
7. maps 匿名区域别名在本 run/maps 中有效，不承诺跨进程重启稳定。v1 缺失字段只能标未知。旧 Wire 9 无完整 maps 历史时不伪造地址解释。
8. 性能是该设备的通用轻量命中结果；报告的 reader/capture/resume 延迟是 session 最大值，非平均或 p95。memory_bytes 为保留结构估算，不是整个进程 RSS。较大 profile、磁盘同步和 Job 的客户端往返会降低吞吐。
9. App 应用/进程列表仍是原项目演示页面，已修正文案；本次只启用真实部署与诊断。Windows GUI 完成编译和启动检查，采集行为由共享 DebugSession 的自动测试覆盖。
10. 旧的低层 Trace export 在 Windows 汇总全量事件再生成 JSON，大型 stream/hybrid 导出仍可能需要较多 PC 内存；Job 的事件和页面采用增量文件 writer。native retention 配额不等同于 Windows 导出内存上限。

源码变更与可运行交付在本地，未提交 Git commit，也未发布到外部服务。
