# KernelDBG 动态分析提效优化需求清单

## 1. 文档目的

本文档用于交给独立 agent，在以下项目中实施动态分析效率、可靠性和 Agent 可用性优化：

```text
D:\projects\project\auto-analysis\auto-kernel-module
```

目标不是重写 KernelDBG，也不是增加样本专用逻辑，而是在现有 ABI 9、root bridge、Avalonia 客户端和 MCP Server 基础上，形成可持续采集、自动补全上下文、可稳定导出、可由 Agent 少量调用完成的通用动态分析能力。

本文档只定义需求与验收条件，不授权删除现有代码、覆盖未提交修改或改变现有安全确认约束。

## 2. 接手前硬性要求

1. 首先执行 `git status --short`、记录当前分支和 HEAD，不得执行 `reset --hard`、`checkout --` 等覆盖操作。
2. 审计期间仓库 HEAD 曾从 `aabb035` 前进到 `95a80b9`，说明可能存在并行 agent；实施前必须重新确认状态。
3. 当前审计基线为分支 `dev-debug-module`、HEAD `95a80b9`。若实际 HEAD 已变化，应以新代码为准，并逐项复核本文中的“已发现问题”。
4. 先运行现有测试，再修改代码；每个缺陷必须先有失败测试或可重复的最小复现。
5. 保持 Kernel UAPI、bridge wire protocol、C# model 和 MCP JSON 四层版本一致；任何协议字段变化必须升级格式版本并提供兼容读取。
6. 所有修改必须保留现有写内存、改寄存器、Trace 和注入的显式确认机制。

## 3. 当前三层结构

| 层 | 当前实现 | 当前职责 |
|---|---|---|
| 内核层 | `android-kernel-debugger/`，ABI 9 | 进程内存、硬件断点、停止/继续/单步、早期附加、生命周期事件、GP/TPIDR_EL0 快照、事件统计 |
| Android 层 | `app/KernelDBG/` 和 native `akdbg-bridge` | App 负责 Root、模块安装和状态展示；root bridge 是实际数据面，负责 ADB 转发、认证、IOCTL、事件排空和 Trace 采集 |
| Windows/Agent 层 | `KernelDBG-Avalonia-Client/`，含 Avalonia、Services、MCP | 会话管理、地址解析、断点控制、Trace 作业、导出、GUI 和 MCP 工具 |

实际调试数据路径是：

```text
Agent / Avalonia
→ MCP / DebugSession
→ ADB forward
→ root akdbg-bridge
→ /dev/akdbg
→ 内核模块
```

Android App 当前不是 Trace 数据通路；它主要用于模块部署和设备状态，部分应用/进程页面仍是演示数据。不要把高频采集逻辑放进 Android App。

## 4. 当前已经具备的能力

以下能力已经存在，不应重复开发：

- 结构化 root native 目标启动，支持 argv、工作目录、环境变量和输出重定向；
- exec/process/library 早期附加；
- 单断点和批量断点；
- runtime absolute、module relative、static 地址模式；
- 断点命中后 GP、PSTATE、SP、PC、TPIDR_EL0 快照；
- 按 X0-X30、SP、PC 派生地址的内存窗口抓取；
- bridge 端连续 Trace、自动继续、最大事件/时间限制；
- 生命周期事件及 PID/TID start-time 身份；
- 多次启动的批量 Trace；
- Unicorn-oriented JSON 导出；
- dropped event 计数和 sequence gap 字段；
- `stop_id` 与 `breakpoint_id` 分离后的停止/继续/单步接口；
- MCP 低 token 投影和寄存器字段裁剪。

当前 Release 测试基线：

```text
Mcp.Tests：28/28 通过
Avalonia Tests：30/30 通过
```

当前 Debug 配置会因 `App.AttachDeveloperTools` 缺失而编译失败，必须纳入 P0 修复。

## 5. 总体验收目标

完成后，Agent 应能用一个高层任务完成：

```text
检查设备和 ABI
→ 启动/附加目标
→ 自动解析模块与 ASLR
→ 分阶段设置断点
→ 连续采集分级快照
→ 流式落盘
→ 导出稳定 Schema
→ 根据离线模拟缺页请求补抓
→ 关联外部调用和调用栈
→ 安全清理所有停止线程与断点
```

量化目标：

- PID、TID 或 ASLR 改变时无需人工改地址；
- 连续 5,000 次轻量断点事件无已知序列缺口，`dropped_events_delta == 0`；
- 导出事件数与 Trace 状态事件数严格一致；
- Trace events 可重复分页读取，不因先前读取而影响导出；
- 任意取消、异常、目标退出或 MCP 断开后无遗留 stopped thread；
- 同一 recipe 可重复运行并生成独立、可追溯的 run artifacts；
- 现有 Zenith 500/500 VM2 事件可作为真实回归样本继续通过，但产品接口不得包含 Zenith/X5 等样本语义。

## 6. P0：正确性和可交付基线

### KD-P0-01：修复并统一构建测试入口

要求：

- Debug 和 Release 均能执行两个测试项目；
- 修复 Debug 下 `AttachDeveloperTools` 编译失败；
- 提供一个仓库根级测试命令或脚本，覆盖 C#、bridge 协议和可选设备测试；
- 默认测试不得要求连接设备；设备测试必须通过环境变量显式启用。

验收：

```text
dotnet test -c Debug ... 通过
dotnet test -c Release ... 通过
```

### KD-P0-02：建立 Trace Schema v2

当前 `BuildUnicornDocument`/事件投影存在以下风险，实施前应通过测试确认：

- `registers` 以数组输出，而现有重放器通常按 `{x0: value, ...}` 映射读取；
- 导出遗漏或不稳定表达 PSTATE/NZCV；
- PC、SP、TPIDR_EL0、断点地址和模块信息的层级不统一；
- bridge 的一种导出路径将十六进制数据写入名为 `data_base64` 的字段；
- 缺少采集配置、maps、输入身份和完整性状态。

v2 最少包含：

```json
{
  "format": "kerneldbg.trace",
  "format_version": 2,
  "architecture": "aarch64",
  "run": {
    "run_id": "...",
    "device_serial": "...",
    "pid": 123,
    "process_start_time_ticks": "...",
    "kernel_abi": 9,
    "wire_version": 9
  },
  "modules": [],
  "capture_profile": {},
  "events": [
    {
      "sequence": "1",
      "registers": {"x0": "0x...", "x30": "0x..."},
      "pc": "0x...",
      "sp": "0x...",
      "pstate": "0x...",
      "system_registers": {"tpidr_el0": "0x..."},
      "snapshots": []
    }
  ],
  "integrity": {
    "event_count": 1,
    "sequence_gap": false,
    "dropped_events_delta": "0",
    "complete": true
  }
}
```

要求保留 v1 读取兼容，但新写出统一使用 v2。

### KD-P0-03：修复分页与导出语义

当前接口返回 `next_cursor`，请求却没有显式 cursor；`unconsumed=true` 会推进 bridge 内部游标。先读取 events 后再 export，可能只导出剩余事件。

要求：

- `trace_session_events` 增加显式 `cursor`；
- `cursor` 是不可变事件序号或不透明 token；
- 读取不得改变事件是否可导出；
- `consume` 只能作为明确参数，不能与分页耦合；
- export 必须从 cursor 0 读取完整事件，或直接从持久化文件构建；
- 返回 `next_cursor`、`has_more`、`total` 和本页范围；
- 同一个 cursor 重复读取必须得到相同结果。

### KD-P0-04：修复完整性统计

要求：

- `sequence_gap` 是整个 session 的 sticky 状态，不能只检查最后一个事件；
- session 启动时记录 kernel `dropped_events` 基线；
- 状态和导出报告 `dropped_events_start/end/delta`；
- 区分 kernel ring 丢失、bridge worker 丢失、客户端落盘失败；
- 任一层不完整时 `integrity.complete=false` 并给出原因；
- 不允许把全局累计 dropped counter 直接当成本次 Trace 丢失数。

### KD-P0-05：批量运行必须是事务

审计发现 `RunBatchTraceAsync` 需要重点验证：默认 launch profile 会保留 startup stop，但后续流程未明显保证在断点和 Trace 就绪后继续该 stop。

每次 run 必须按以下事务执行：

```text
launch/startup stop
→ open process
→ resolve maps
→ install breakpoints
→ create trace session
→ continue startup stop
→ wait completion
→ flush/export
→ clear breakpoints/watches
→ continue every owned stop
→ terminate/retain target according to policy
```

任何阶段异常都必须进入 `finally` 清理，并在结果中报告清理状态。

### KD-P0-06：可靠取消、断开与目标退出

要求：

- Trace stop、job cancel、MCP 进程退出、ADB 断开、bridge socket 断开、目标退出均使用同一清理状态机；
- 清理顺序必须可重复调用并保持幂等；
- 返回仍未释放的 stop/breakpoint/watch 列表；
- 若无法安全恢复线程，必须显式报告，不得静默成功；
- 增加 watchdog，避免 bridge 异常后目标永久停住。

### KD-P0-07：补齐 Trace/MCP 自动测试

目前测试主要覆盖 stop/breakpoint 合约，缺少对新 VM Trace API 的系统覆盖。至少增加：

- launch profile 参数、安全校验和输出投影；
- module-relative 地址解析；
- breakpoint batch 部分成功；
- trace create/status/events/stop；
- cursor 分页和重复读取；
- 先读 events 再 export；
- v2 Schema round-trip；
- sequence gap sticky；
- dropped counter delta；
- batch run startup stop；
- cancel/disconnect cleanup；
- process/TID reuse；
- malformed bridge payload 和 ABI/version mismatch。

## 7. P1：采集性能和长时间稳定性

### KD-P1-01：事件排空与快照采集解耦

当前 bridge event loop 在处理一个事件时会读取 maps、抓取多个内存窗口、同步写文件并恢复线程。此过程可能阻塞对内核 256 项 ring 的排空。

要求：

- 高优先级 reader 只负责尽快从 `/dev/akdbg` 排空事件并进入有界工作队列；
- capture worker 负责 maps、内存快照、序列化和恢复；
- 同一 TID 事件保持顺序；不同 TID 可在安全前提下并行；
- 队列满时采用明确的 backpressure 策略，禁止静默丢事件；
- 统计 reader latency、capture latency、resume latency 和队列高水位；
- 状态中暴露性能诊断。

### KD-P1-02：持续文件 writer

当前每个事件可能重新打开、追加并关闭 JSONL 文件。

要求：

- session 持有一个持续 writer；
- 批量缓冲写入并定期 flush；
- session 完成和异常退出时 fsync/close；
- Windows 和 device 两侧均使用临时文件加原子完成标记；
- 大块 snapshot 不重复 hex/base64 转换；
- 支持事件元数据 JSONL 与二进制 page blob 分离，按 SHA-256 去重。

### KD-P1-03：maps 缓存与刷新

要求：

- session 启动时抓取一次完整 maps；
- 每个事件不再无条件读取 `/proc/<pid>/maps`；
- 遇到 library lifecycle、地址不在缓存、VMA 读取失败时刷新；
- 每次刷新生成 maps revision；
- event 和 snapshot 记录使用的 revision；
- 支持匿名 RX、memfd、deleted mapping 和 offset 非零段的区域身份。

### KD-P1-04：分级与按断点定制的采集 Profile

支持以下内置 profile：

| Profile | 内容 |
|---|---|
| `dispatch-lite` | PC/SP、指定 GP、少量字节流 |
| `entry-full` | 全 GP、PSTATE、TPIDR_EL0、栈、TLS、入口流页面 |
| `external-call` | X0-X8、X29/X30、栈、目标函数信息 |
| `repair-page` | 明确地址或寄存器派生页面 |

要求：

- 每个 breakpoint 可绑定不同 capture profile；
- `KernelDbgTraceCapture.Registers`、`MapsOnStart` 等模型字段必须真正生效，或删除无效字段；
- 支持寄存器白名单，减少轻量事件体积；
- 支持 `tpidr_el0` 作为内存 capture base；
- 支持简单 pointer chain，例如 `[[x2+0x10]+0x20]`，最大深度和总读取量必须受限；
- 每个 snapshot 返回完整、部分读取或失败状态。

### KD-P1-05：当前及未来线程断点

内核已产生 thread create/exit lifecycle 事件，但 `all_threads=true` 目前只覆盖设置时存在的线程。

要求：

- 新增 `thread_scope = exact | all_current | all_current_and_future`；
- bridge 收到 thread-create 后自动为符合规则的新 TID 安装断点；
- 使用 TID start-time 防复用；
- 线程退出后清理 handle；
- 状态中报告每条逻辑断点的当前 TID 覆盖率；
- 安装失败时逐 TID 报告，不影响其他线程。

### KD-P1-06：资源能力必须真实报告

要求：

- Hello/capabilities 返回 kernel 最大断点数、事件 ring 容量、最大读取量和实际 feature flags；
- batch breakpoint 响应中的 `max_breakpoints` 不能用“当前已安装数量”代替；
- 报告逻辑断点数、底层 perf handle 数和剩余容量；
- 在安装前做资源预算，避免执行一半才发现 ENOSPC。

### KD-P1-07：Trace 内存有界

当前 `trace_.events` 会保留所有事件和快照，消费游标不会释放内存。

要求：

- 支持 `memory`, `stream`, `hybrid` 三种保留策略；
- `stream` 模式只保留近期窗口和磁盘索引；
- `hybrid` 模式保留事件元数据，snapshot page 外置去重；
- 暴露内存占用、磁盘占用和 retention policy；
- 达到配额时安全结束 Trace，不得 OOM 或静默丢弃。

## 8. P1：Agent 级自动化

### KD-P1-20：通用 Debug Job/Recipe

新增高层、异步、可取消的调试任务，避免 Agent 逐次调用十几个低层 MCP 工具。

建议工具：

```text
kerneldbg_job_start
kerneldbg_job_status
kerneldbg_job_events
kerneldbg_job_export
kerneldbg_job_cancel
```

Recipe 最少表达：

- launch 或 attach；
- 模块选择规则；
- 地址模式和断点阶段；
- 每个断点的 capture profile；
- 停止条件；
- 输出目录；
- 目标退出和清理策略；
- 是否允许执行、写内存或修改寄存器。

Recipe 必须是白名单式声明，不允许执行任意 shell 或动态脚本。

### KD-P1-21：分阶段断点调度

支持：

```text
startup → unpack/mprotect → VM entry → dispatcher → external call → exit
```

每个阶段可定义触发断点、安装下一组、清除上一组和 capture profile。用于在硬件资源有限时覆盖更多位置。

### KD-P1-22：上下文补抓接口

为离线重放器提供稳定的补抓协议：

```json
{
  "trigger": "module+0x1234",
  "requests": [
    {"base": "x2", "offset": 0, "length": 4096},
    {"address": "0x...", "length": 4096}
  ]
}
```

要求：

- 在相同 recipe 的下一次可重复运行中补抓；
- 记录请求来自哪个 replay failure；
- 页面按运行和地址缓存、按 hash 去重；
- 合并后生成新的 snapshot revision；
- 不在目标未停止时伪装成一致快照。

KernelDBG 不负责理解 Unicorn 语义，只负责可靠执行补抓请求。

### KD-P1-23：外部调用、系统调用与 VM 事件关联

不要求 hook syscall table。通过已知 libc wrapper、raw SVC、PLT/GOT 或用户指定 callgate 断点实现。

每个 external-call 事件至少记录：

- PC、LR、SP、FP；
- X0-X8；
- 所属模块和 module-relative 地址；
- 最近一次用户定义 dispatcher/Handler 事件；
- 同 TID 的事件时间差和序列差；
- 可用时的调用栈。

提供离线关联结果，使 `ioctl/read/write/close` 能直接追溯到最近 VM episode。

### KD-P1-24：混合调用栈

Windows/Agent 层实现：

1. X29 FP chain；
2. LR 和栈返回地址候选；
3. 模块可执行区过滤；
4. PAC/TBI 地址规范化；
5. 可选 BL/BLR/RET shadow stack；
6. 每帧标记 `exact_fp`、`lr_candidate`、`stack_scan` 等来源和置信度。

调用栈失败不得影响原始事件采集。

### KD-P1-25：低 token、文件优先的 Agent 输出

- 大 Trace 默认写文件并返回摘要、run_id 和路径；
- MCP 不内联 base64 页面，除非显式请求；
- events 支持字段投影；
- status 返回新增事件数、完整性、资源和下一动作；
- 错误响应包含可恢复建议和当前 owned stops；
- 所有长任务使用 job_id，不让 MCP 调用长时间阻塞。

## 9. P2：需要跨层协议升级的能力

### KD-P2-01：SIMD/FP 状态

UAPI 已定义 `AKDBG_EVENT_REGS_SIMD`，但当前事件结构和 UI仍标记 V0-V31/FPSR/FPCR 未捕获。

要求：

- 在安全上下文保存 V0-V31、FPSR、FPCR；
- 通过新 ABI/Wire 字段传递；
- 默认关闭以控制事件大小；
- capture profile 可按需启用；
- resume-with-registers 是否允许修改 SIMD 必须单独确认。

### KD-P2-02：一致性快照模式

线程级停止期间其他线程仍可修改共享内存。新增可选模式：

- `thread_only`：当前行为；
- `thread_group_best_effort`：短时暂停线程组，抓取后恢复；
- `consistency=unknown`：无法保证时明确标记。

该能力风险较高，必须有超时、自动恢复和设备测试，不能成为默认模式。

### KD-P2-03：内核事件所有权

当前内核事件 ring 是全局队列，而 breakpoint/watch 本身按 `struct file *owner` 管理。需要验证多 open reader 是否可能互相消费事件。

若存在风险，二选一：

- 内核强制 `/dev/akdbg` 独占打开；或
- 为每个 owner 建立独立队列/事件路由。

必须增加两个客户端并发打开的测试，证明事件不会被错误客户端消费。

## 10. 地址与样本无关要求

KernelDBG 核心不得出现 `Zenith`、`X5 handler` 等样本语义。现有 batch summary 中硬编码的 `distinct_x5_handlers` 应改为：

- 通用 `distinct_register_values`，由 recipe 指定寄存器；或
- 删除语义统计，仅输出事件和由上层分析框架计算。

模块解析应支持：

- 精确路径；
- basename；
- path regex/glob；
- inode/device/offset 身份；
- anonymous executable mapping 的稳定 region alias；
- static VA、module RVA、file offset 和 runtime VA。

所有 64 位地址在 JSON 中继续使用十六进制字符串。

## 11. 三层改动责任

### 内核模块

仅承担必须在内核安全上下文完成的能力：

- 断点、停止、继续、单步；
- GP/TPIDR/SIMD 捕获；
- 生命周期；
- 事件队列、所有权和统计；
- 可选线程组一致性支持。

不要在内核中实现地址符号化、调用栈语义或样本规则。

### Android App/root bridge

- App：模块版本、ABI、bridge 连接和诊断展示；不承担高频 Trace。
- bridge：事件快速排空、capture worker、未来线程扩展、流式落盘、资源统计和协议实现。
- device 输出路径必须限制到允许目录，使用 `O_NOFOLLOW` 和安全权限，避免 root 任意路径写入。

### Windows/Avalonia/MCP

- recipe/job 编排；
- maps/module 地址解析；
- Schema v2；
- 快照缓存和补抓请求；
- 调用栈与事件关联；
- Agent 低 token 投影；
- GUI 状态和错误诊断。

## 12. 测试与验收矩阵

| 类型 | 必须覆盖 |
|---|---|
| 单元测试 | 地址、Schema、cursor、gap、drop delta、recipe 校验、状态机 |
| fake bridge | 分页、乱序、gap、断开、目标退出、部分快照、异常 cleanup |
| bridge native | wire v9/vNext、payload 边界、文件 writer、队列压力 |
| 内核模块 | owner、ring overflow、未来线程、stop/resume、模块卸载清理 |
| 设备集成 | 早期启动、ASLR 多次运行、5,000 hits、目标崩溃、ADB 断开 |
| 回归样本 | 当前 VM2 500/500 事件、TPIDR_EL0、栈和页面导出可重放 |

设备测试必须检查：

- `sequence_gap == false`；
- `dropped_events_delta == 0`；
- 导出 count 与状态一致；
- 无遗留 breakpoint/watch/stop；
- 目标在 cleanup 后可继续或按 recipe 退出；
- 第二次运行不受第一次 session 状态污染。

## 13. 交付物

接手 agent 最终必须提交：

1. 分层代码修改；
2. UAPI/Wire/JSON 版本说明；
3. Debug/Release 测试结果；
4. 可选设备集成测试结果；
5. MCP README 和工具 schema 更新；
6. 一份 migration note，说明 v1 调用方如何迁移到 v2；
7. 示例通用 recipe，不得绑定 Zenith；
8. 性能数据：事件吞吐、恢复延迟、内存/磁盘使用和 5,000 hits 完整性；
9. 未完成项和风险清单。

## 14. 推荐实施顺序

```text
P0 测试/Schema/cursor/完整性
→ P0 batch/cleanup 状态机
→ P1 reader-worker-writer 性能重构
→ P1 capture profile/maps/future threads
→ P1 job recipe/补抓/事件关联
→ P2 SIMD/一致性/owner 隔离
```

每个阶段完成后都必须保证现有低层 MCP 工具仍可工作；高层 job 是增量接口，不应强制现有用户一次性迁移。
