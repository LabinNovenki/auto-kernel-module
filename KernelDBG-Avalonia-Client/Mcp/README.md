# KernelDBG MCP Server

`KernelDBG.Mcp.Server` 是 KernelDBG 桌面客户端的配套 stdio MCP Server，面向 CodeBuddy、Claude Desktop、MCP Inspector 等 Agent Host。它复用桌面客户端同一套 ADB、Bridge、内核 ABI、断点、执行控制和混合 Trace 实现，不维护第二份调试协议。

## 1. 架构

```text
Agent / MCP Host
  -> MCP JSON-RPC over stdio
  -> KernelDBG.Mcp.Server
  -> DebugSession / HybridTraceService
  -> adb forward + authenticated akdbg-bridge
  -> /dev/akdbg ioctl/events
  -> android-kernel-debugger (akdbg.ko)
```

Server 使用单会话模型：一个 MCP 进程同时连接一台 Android 设备、打开一个进程。这样能明确管理被停线程、事件所有权、临时断点和 Trace 状态，避免多个 Agent 并发争用同一 Bridge。

## 2. 构建和发布

从仓库根目录运行统一入口，默认不要求连接设备；结果写入 `generated/test-results/<timestamp>/`：

```powershell
.\test.ps1
.\test.ps1 -Configuration Release -BuildKernel
```

只有设置 `AKDBG_DEVICE_TESTS=1` 才启用真实设备回归。设备准备、测试程序部署和 PID/地址发现由 `scripts/prepare-device-tests.ps1` 负责；有多台设备时设置 `AKDBG_DEVICE_SERIAL`。单独运行以下命令时，当前目录应为 `KernelDBG-Avalonia-Client`。

```powershell
dotnet build .\Mcp\KernelDBG.Mcp.Server.csproj -c Debug
dotnet test .\Mcp.Tests\KernelDBG.Mcp.Server.Tests.csproj -c Debug
dotnet publish .\Mcp\KernelDBG.Mcp.Server.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=false -o .\publish\mcp
```

发布目录必须同时包含：

```text
KernelDBG.Mcp.Server.exe
resources/android/arm64-v8a/akdbg-bridge
Tools/hybrid_trace_worker.py
```

运行 Trace 的机器还需要：

```powershell
python -m pip install unicorn capstone pyelftools
```

## 3. CodeBuddy 配置

项目级配置推荐写入工作区根目录 `.mcp.json`：

```json
{
  "mcpServers": {
    "kerneldbg": {
      "type": "stdio",
      "command": "D:\\absolute\\path\\to\\publish\\mcp\\KernelDBG.Mcp.Server.exe",
      "description": "Android KernelDBG debugging, breakpoints, startup watches and hybrid Trace"
    }
  }
}
```

也可以使用 CLI：

```powershell
codebuddy mcp add --scope project kerneldbg -- "D:\absolute\path\to\publish\mcp\KernelDBG.Mcp.Server.exe"
codebuddy mcp list
codebuddy mcp get kerneldbg
```

CodeBuddy 用户级配置推荐路径：

```text
%USERPROFILE%\.codebuddy\.mcp.json
```

MCP Server 的 stdout 只输出 MCP JSON-RPC，日志全部写入 stderr。

## 4. Agent 推荐工作流

### 4.1 普通调试

1. `kerneldbg_initialize`
2. `kerneldbg_device_list`
3. `kerneldbg_device_connect`
4. `kerneldbg_process_list`
5. `kerneldbg_process_open`
6. `kerneldbg_thread_list`、`kerneldbg_memory_regions`
7. `kerneldbg_breakpoint_set`，保存返回的 `breakpoint_id`
8. 如果启动流程已经暂停，使用该停止快照的 `stop_id` 调用 `kerneldbg_execution_continue`
9. 调用 `kerneldbg_execution_wait_stop()` 等待任意断点，或传 `breakpoint_id` 精确等待某条规则
10. `kerneldbg_memory_read`、`kerneldbg_disassemble`
11. 使用当前停止快照的 `stop_id` 调用 `kerneldbg_execution_step_n`、`kerneldbg_execution_step` 或 `kerneldbg_execution_continue`
12. `kerneldbg_device_disconnect`

执行控制使用两种刻意分离的 ID：

- `breakpoint_id` 标识一条断点规则，只用于 `breakpoint_list/clear` 和 `execution_wait_stop` 的精确筛选。
- `stop_id` 标识一次具体的 STOPPED 事件（格式为不透明字符串 `stop:<sequence>`），只用于 `continue/step/step_n/resume_registers`。
- `logical_id` 仅作为旧响应字段兼容保留，不能再作为上述 execution 工具的输入；启动监听工具仍使用自身的 `logical_id`。

`kerneldbg_execution_wait_stop` 不传 `breakpoint_id` 时匹配下一个任意 STOPPED 事件，显式传入时才精确匹配。命中会直接返回 `stop_id`、PC、SP、停止原因和完整的已捕获寄存器快照。等待期间若其他断点先停止，则立即返回 `outcome="non_matching_stop"`；纯超时返回 `outcome="timeout"`。两者都不是空的超时异常，而会在 `buffered_stops` 中内联当前全部停止快照。

不存在或已清除的显式 `breakpoint_id` 会立即返回 `Unknown breakpoint id`，不会等待超时。清除断点并不会恢复已经停下来的线程：此时不能再用旧 `breakpoint_id` 精确等待，但仍可用无筛选的 `execution_wait_stop()` 取得保留的 `stop_id`，随后明确 `continue(stop_id)`。

一个标准的“启动后暂停并继续到断点”序列如下：

```text
startup_launch_and_wait -> stop_id=startupStop
breakpoint_set          -> breakpoint_id=bp
execution_continue(stop_id=startupStop)
execution_wait_stop()                     # 任意下一次停止
# 或 execution_wait_stop(breakpoint_id=bp) # 只接受 bp
execution_continue(stop_id=<wait 返回的 stop_id>)
```

### 4.2.1 低 token / 低往返调用

- `kerneldbg_status` 默认不返回重复的连接元数据；需要时传 `include_connection=true`。
- `kerneldbg_execution_wait_stop` 命中、超时和非匹配响应中的停止快照默认包含全部已捕获通用寄存器；传 `registers=["x0","x1","pstate"]` 可裁剪字段。`kerneldbg_execution_stops` 和 `kerneldbg_startup_wait` 仍默认使用紧凑投影，`pc`、`sp` 始终位于顶层。
- `kerneldbg_memory_read` 通过 `format="hex"|"ascii"|"base64"` 只返回一种编码，默认 `hex`。
- `kerneldbg_disassemble` 默认只返回 `address`、`mnemonic`、`operands`；通过 `fields` 按需加入 `bytes` 或冗余的 `instruction`。
- `kerneldbg_execution_step_n(stop_id, count, until_address?)` 在一次调用中完成多次真实单步并返回最终停止事件。
- `kerneldbg_execution_continue` 本身是非阻塞提交；仅在预计会命中断点时调用 `kerneldbg_execution_wait_stop`。
- `kerneldbg_execution_resume_registers` 优先使用 `register_delta={"x0":"0x...","pc":"0x..."}`；前一次停止事件必须通过 `registers` 返回完整的 `x0..x30,pstate` 快照，旧版全量参数仍兼容。

### 4.2 启动监控

1. 连接设备，但不要求先打开进程。
2. `kerneldbg_startup_watch_add`，类型选择 `exec`、`process_name` 或 `library`。
3. 启动目标程序/App。
4. `kerneldbg_startup_wait(open_process=true)`。
5. 命中后使用内存、反汇编、单步或继续工具。

### 4.3 混合 Trace

1. 打开进程并调用 `kerneldbg_thread_list`。
2. 准备目标运行时对应的本地 AArch64 ELF。
3. `kerneldbg_trace_start`，传入函数运行时范围、load bias、TID、线程 `start_time_ticks`。
4. 保存返回的 `job_id`。
5. 周期调用 `kerneldbg_trace_status`，或用 `kerneldbg_trace_wait` 等待。
6. 需要中止时调用 `kerneldbg_trace_cancel`，再用 `kerneldbg_trace_wait` 等到状态变为 `cancelled`；只有此时目标恢复清理才已完成。

Trace 会推进真实线程状态，因此必须设置 `confirm_execution=true`。预计日志至少 256 MiB 时还必须设置 `confirm_large_output=true`。

### 4.4 连续采集与稳定导出

`kerneldbg_trace_session_create/status/events/stop/export` 是 bridge 连续断点采集接口。创建前打开目标进程并安装断点；若目标因启动监听暂停，须在 trace 创建成功后恢复 startup stop。需要自动处理整条流程时，使用下面的 Job 或 `kerneldbg_batch_trace_run`。

低层工具的结构化对象（`options`、`launch_profile`、`breakpoints[]`）使用 `tools/list` 定义的 camelCase 字段，例如 `maxEvents`、`addressMode`、`startupStop`、`pointerOffsets`；顶层工具参数保留 `output_path` 等 snake_case 名称。`recipe_json` 内部则统一使用 snake_case。

断点地址模式还支持 `file_offset`；module selector 的 `moduleMatch` 可选 `exact`、`basename`、`glob`、`regex`，可结合 `moduleDevice/moduleInode` 消歧。导出 maps 的 `region_alias` 可作为 `regionAlias` 使用，匿名可执行映射还提供 `anonymous-exec:0` 等按 maps 排序的别名。这类匿名别名限定当前 run/maps 修订，不保证跨运行顺序不变。

可选 SIMD 与线程组尽力快照通过 `options.capture` 启用，例如 `{"captureSimd":true,"consistency":"thread_group_best_effort","consistencyTimeoutMs":200}`。两者默认关闭/单线程模式；需要 ABI 10 对应能力。事件和 snapshot 都返回实际 `consistency` 与失败原因；`unknown` 会使 integrity 不完整，线程组模式也不等于强一致全局快照。

分页从 `cursor=0` 开始，后续传上一页的 `next_cursor`。例如工具 `kerneldbg_trace_session_events` 的参数为：

```json
{"cursor":0,"limit":100,"consume":false,"include_snapshots":false,"fields":["sequence","tid","pc","registers"]}
```

同一 cursor 可重复读取；`consume` 只显式标记已观察数据，不删除可导出事件。旧 `unconsumed_only` 参数保留为兼容参数，不再推进隐藏游标。返回值包含 `next_cursor`、`has_more`、`total`、本页数量和首尾 sequence。

停止后调用 `kerneldbg_trace_session_export`，传绝对 `output_path`。新文件统一为 `kerneldbg.trace` Schema v2，包含寄存器映射、PSTATE/NZCV、TLS、模块、采集配置、输入身份和完整性结果。导出总是从 cursor 0 开始；活动 trace 要先停止。默认 events 响应不内联 snapshot bytes，文件导出可包含完整数据。详见 [v2 迁移说明](../docs/migration-trace-v2.md)。

`kerneldbg_batch_trace_run` 为每个 run 执行 launch/open → maps/断点 → trace → continue startup → collect/export → finally cleanup。要求 `startup_stop=true`；每次重新解析 ASLR，输出独立的 `batch-<id>/run-0001/` 等目录，内含 `snapshot.json`、`events.jsonl`、`result.json`。`statisticsRegisters` 可指定 `x0` 至 `x30` 的通用统计；不再输出样本专用的寄存器语义。批量目标策略目前支持 `targetPolicy="retain"`。

### 4.5 声明式 Debug Job/Recipe

高层接口为 `kerneldbg_job_start/status/events/export/cancel`；需要补抓时使用 `kerneldbg_job_repair`。`job_start` 立即返回 `job_id/run_id`，任务在后台运行。`recipe_json` 是严格的 snake_case JSON 字符串；未知字段、脚本和任意 shell 动作会被拒绝。以下是 `recipe_json` 的内容示例（目标路径和模块 RVA 应替换为自己的值）：

```json
{
  "format_version": 1,
  "name": "native-call-capture",
  "output_directory": "D:\\captures",
  "target": {
    "mode": "launch",
    "launch": {"executable":"/data/local/tmp/example","startup_stop":true,"open_process":true}
  },
  "permissions": {"allow_execution":true,"allow_memory_write":false,"allow_register_write":false},
  "max_events": 5000,
  "max_duration_ms": 300000,
  "stages": [{
    "name": "dispatch",
    "breakpoints": [{
      "name": "dispatch-point",
      "location": {"address":"0x1234","address_mode":"module_relative","module":"example"},
      "capture_profile": "dispatch-lite",
      "role": "dispatcher"
    }]
  }]
}
```

调用时同时显式传 `confirm_execution=true`、`confirm_trace=true`。附加模式使用 `target.mode="attach"`，选择 `pid` 或唯一的 `process_name`；可传十进制字符串 `process_start_time_ticks`，避免 PID 复用。每阶段可定义触发断点名 `trigger`、命中次数 `trigger_hits`、清除前阶段规则及下一组断点；调度时保留当前停止，直到下一阶段准备完成。

内置 profile 为 `dispatch-lite`、`entry-full`、`external-call`、`repair-page`；每个断点可以自定义寄存器白名单和内存窗口。内存 base 支持 `x0..x30`、`sp`、`pc`、`tpidr_el0`，`pointer_offsets` 最多 4 次解引用；每窗口最多 256 KiB，每 profile 总计最多 4 MiB（包括指针解引用读取）。外部调用角色 `external-call` 可关联同一进程/线程最近的 `dispatcher` 或 `handler`，栈帧标明 `exact_fp`、`lr_candidate` 或 `stack_scan` 的来源和置信度。

补抓工具接收 `repair_requests_json`，例如：

```json
[{"replay_failure_id":"missing-page-7","trigger":"dispatch-point","requests":[{"base":"x2","offset":0,"length":4096}]}]
```

补抓会以同一 recipe 创建新 run，保留旧产物、父 run 身份和 snapshot revision。每个 run 的 `pages/<sha256>.bin` 保存去重数据，`snapshot.json` 和 `events.jsonl` 使用相对 `data_ref`；默认 MCP 响应只返回索引和路径。取消后应查询 status 直到终态，并检查 `cleanup.complete` 与未释放资源清单。

当前 job 清理策略为 `resume_and_retain`，不提供终止目标或任意写内存/改寄存器动作；这些权限标志不能绕过原有明确确认工具。线程停止快照与全进程一致快照有不同保证，消费方应检查事件的 consistency 元数据，不能把单线程停止当作其他线程也已停止。

## 5. 工具参考

### 会话与目标

| 工具 | 说明 |
|---|---|
| `kerneldbg_initialize` | 初始化 ADB 和 Bridge 路径 |
| `kerneldbg_status` | 查看会话、停止线程、Trace 和错误状态 |
| `kerneldbg_device_list` | 列出 ADB 设备 |
| `kerneldbg_device_connect` | 部署并连接 root Bridge |
| `kerneldbg_device_disconnect` | 断开并清理会话 |
| `kerneldbg_process_list` | 列出进程 |
| `kerneldbg_process_open` | 按 PID/start-time 打开进程 |
| `kerneldbg_process_query` | 刷新当前进程元数据 |
| `kerneldbg_thread_list` | 列出 TID 和 start-time 身份 |

### 内存和代码

| 工具 | 说明 |
|---|---|
| `kerneldbg_memory_regions` | `/proc/<pid>/maps`，支持 `path` 与 `executable_only` 过滤 |
| `kerneldbg_memory_query_address` | 查询地址对应 VMA |
| `kerneldbg_memory_read` | kernel/process_vm_read 读取；`format` 单选编码 |
| `kerneldbg_memory_write` | 写内存，需要 `confirm_write=true` |
| `kerneldbg_disassemble` | Capstone ARM64 反汇编 |
| `kerneldbg_memory_search_first` | 有界首次扫描，返回 `search_id` |
| `kerneldbg_memory_search_next` | 复查已有命中地址 |
| `kerneldbg_memory_search_clear` | 删除搜索快照 |

### 断点和执行控制

| 工具 | 说明 |
|---|---|
| `kerneldbg_breakpoint_set` | 执行/写/读写硬件断点；返回规则级 `breakpoint_id`，支持精确 TID |
| `kerneldbg_breakpoint_list` | 列出断点规则及其 `breakpoint_id` |
| `kerneldbg_breakpoint_clear` | 按 `breakpoint_id` 清除规则；已停线程仍保持停止 |
| `kerneldbg_breakpoint_batch_set` | ASLR 地址归一化、每项结果、容量预算；支持 `threadScope` 与采集 profile |
| `kerneldbg_breakpoint_coverage` | 当前/未来线程覆盖、TID start-time 身份及安装失败明细 |
| `kerneldbg_execution_wait_stop` | 缺省匹配任意停止，`breakpoint_id` 精确筛选；命中和诊断均内联完整快照 |
| `kerneldbg_execution_stops` | 查看所有当前停止线程及其 `stop_id` |
| `kerneldbg_execution_step` | 按一次停止事件的 `stop_id` 非阻塞单步一条指令 |
| `kerneldbg_execution_step_n` | 按 `stop_id` 完成 1..1000 条单步，可按目标 PC 提前停止 |
| `kerneldbg_execution_continue` | 按 `stop_id` 非阻塞继续并自动越过/重装断点；仅有一个停止时可省略 |
| `kerneldbg_execution_resume_registers` | 按 `stop_id` 修改 GP/PC/SP/NZCV 后恢复，支持 `register_delta`，需要确认 |

### 启动监控

| 工具 | 说明 |
|---|---|
| `kerneldbg_startup_watch_add` | 添加 exec/进程名/库映射规则 |
| `kerneldbg_startup_watch_list` | 列出规则 |
| `kerneldbg_startup_watch_clear` | 删除规则 |
| `kerneldbg_startup_wait` | 等待命中并可自动打开进程 |

### Trace 和注入

| 工具 | 说明 |
|---|---|
| `kerneldbg_trace_start` | 启动异步混合 Trace 作业 |
| `kerneldbg_trace_status` | 非阻塞查询作业 |
| `kerneldbg_trace_wait` | 等待作业完成 |
| `kerneldbg_trace_cancel` | 请求取消并恢复目标 |
| `kerneldbg_library_inject` | 实验性动态库注入，需要确认；当前仅支持 `known_pc=0` 的运行中主线程 |
| `kerneldbg_trace_session_create/status/events/stop/export` | bridge 连续采集、显式分页、v2 导出 |
| `kerneldbg_batch_trace_run` | 多次 launch/采集/导出事务及统一清理 |
| `kerneldbg_job_start/status/events/export/cancel` | 异步声明式分阶段调试任务 |
| `kerneldbg_job_repair` | 依据 replay failure 发起同 recipe 新一轮补抓 |

## 6. 安全和一致性约定

- 所有地址参数均使用十进制或 `0x` 前缀字符串，避免 JSON 64 位精度丢失。
- 改内存、改寄存器、Trace、注入均要求显式确认布尔值。
- 混合 Trace 启动要求不存在已有停止、用户断点或启动规则；Debug Job 自己管理启动 stop 和阶段断点。运行期间其他目标状态修改工具会被排他锁拒绝。
- TID 专用断点和 Trace 使用线程 `start_time_ticks` 防止 TID 复用。
- MCP 进程退出或断开时会取消 Trace、清理 Bridge，并尝试释放所拥有的停止状态。
- 旧 `all_threads=true` 仍表示当前线程；batch location 的 `threadScope="all_current_and_future"` 订阅未来线程，`exact` 可配 `tid/threadStartTimeTicks`。Recipe 的 location 字段使用 snake_case 对应名字。
- 内存搜索默认有扫描字节上限和结果上限；单个模式不超过 256 KiB，每个会话最多保留 16 个搜索快照。
- 动态库注入功能仍属于实验路径，完成后必须检查目标日志和 maps。

## 7. 可维护性和扩展方式

目录按职责拆分：

```text
Mcp/
  Program.cs
  Runtime/
    KernelDbgAgentHost.cs             会话生命周期
    KernelDbgAgentHost.Debug.cs       断点/执行/启动/注入
    KernelDbgAgentHost.Memory.cs      内存/搜索/反汇编
    KernelDbgAgentHost.Trace.cs       Trace 提交和作业入口
    KernelDbgTraceJob.cs              长时间 Trace 作业
    KernelDbgAgentHost.VmTrace.cs     连续采集、cursor 导出与批量事务
    TraceSchema.cs                   v2 写出与 v1 兼容读取
    TraceAnalysis.cs                 离线寄存器统计、关联和栈候选
    KernelDbgAgentHost.Jobs.cs        Debug Job 所有权与执行
    DebugRecipeArtifacts.cs          持续 writer、索引和 page blob
    McpJson.cs                        JSON 与地址解析
  Tools/
    SessionTools.cs
    MemoryTools.cs
    DebugTools.cs
    TraceAndInjectionTools.cs
    VmTraceTools.cs
    JobTools.cs
```

新增工具时优先：

1. 在桌面客户端 `Services/` 中实现与 UI 无关的能力。
2. 在 `KernelDbgAgentHost` 对应 partial 文件维护状态和安全策略。
3. 在 `Tools/` 中只做 MCP 参数说明、类型转换和 JSON 投影。
4. 在 `Mcp.Tests` 增加 schema、参数和 stdio 回归测试。

不要在工具类中直接操作 `/dev/akdbg`、ADB 子进程或 Bridge 二进制协议。
