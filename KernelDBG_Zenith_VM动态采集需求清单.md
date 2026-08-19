# KernelDBG：Zenith VM 动态采集能力需求清单

## 1. 文档目的

为支持 Zenith 的真实路径确认、VM Handler 收集、真实上下文导出和 Unicorn 重放，KernelDBG 需要从“单次断点调试工具”扩展为“可批量、可持续、可导出”的 ARM64 运行时采集器。

目标不是替代 Unicorn，而是：

```text
KernelDBG 真机采集真实上下文
        ↓
导出快照、寄存器、内存和路径事件
        ↓
Unicorn 离线重放、差分和语义恢复
```

---

## 2. 当前能力与主要缺口

### 2.1 当前已有能力

- ADB 设备发现和连接；
- Root bridge 部署；
- 原子启动 `/data/local/tmp` 下 ELF 并捕获启动停止点；
- ARM64 硬件执行断点；
- 读写断点/观察点的基础接口；
- 单线程继续和等待停止；
- 读取进程寄存器；
- 读取进程内存；
- 读取 `/proc/<pid>/maps`；
- 进程和线程查询；
- ARM64 运行时反汇编。

### 2.2 当前无法高效完成的事情

- 带环境变量、工作目录和 Root shell 的真实启动；
- 连续命中同一个断点并自动采集；
- 多断点按顺序形成完整路径；
- 批量启动、采集、结束和汇总；
- 断点命中后的自动内存快照；
- 内存读写事件的持续采集；
- 全线程断点自动扩展到新线程；
- 断点命中时自动归一化模块地址；
- 将寄存器、maps、内存和路径事件导出为 Unicorn 可重放快照；
- 断点命中后自动继续，避免每次由客户端轮询；
- 对断点事件进行稳定的进程/TID 生命周期关联。

---

## 3. P0：必须新增的能力

## 3.1 真实启动配置

新增启动配置对象 `launch_profile`，至少包含：

```json
{
  "executable": "/data/adb/Zenith",
  "arguments": ["--auto"],
  "working_directory": "/data/adb",
  "environment": {
    "_A7_LS": "..."
  },
  "uid": 0,
  "startup_stop": true,
  "open_process": true
}
```

要求：

1. 支持自定义 `argv`；
2. 支持自定义工作目录；
3. 支持注入环境变量；
4. 支持 Root shell 启动；
5. 支持 `setsid`、`nohup`、后台启动模式；
6. 支持启动命令的标准输入、输出和错误输出重定向；
7. 支持启动前清理旧进程；
8. 返回 PID、TID、进程启动时间、模块路径、命令行和启动停止点；
9. 启动停止点必须是可配置的：入口前、入口后或首个用户态地址。

### 3.1.1 安全要求

- 禁止默认执行任意未声明的 shell 字符串；
- `argv`、环境变量和工作目录应分别传递，避免拼接注入；
- 明确记录实际启动配置；
- 启动失败必须返回 stderr 和退出原因。

---

## 3.2 断点批量注册

新增批量断点 API：

```json
{
  "breakpoints": [
    {"address": "0x316CC7C", "type": "execute", "length": 4},
    {"address": "0x318860C", "type": "execute", "length": 4},
    {"address": "0x3B72EF8", "type": "execute", "length": 4},
    {"address": "0x3AC41A0", "type": "execute", "length": 4}
  ],
  "address_mode": "module_relative",
  "thread_scope": "all_current_and_future"
}
```

要求：

1. 支持一次提交多个断点；
2. 支持 `static/module_relative/runtime_absolute` 三种地址模式；
3. 支持按模块路径自动计算运行时地址；
4. 支持单线程、当前全部线程、当前及未来线程；
5. 返回每个断点的逻辑 ID、运行时地址、静态地址、模块基址和安装状态；
6. 允许断点设置失败时部分成功，并逐项返回错误；
7. 支持批量清理；
8. 支持按采集任务整体清理。

### 3.2.1 断点类型

- `execute`：执行断点；
- `read`：读观察点；
- `write`：写观察点；
- `read_write`：读写观察点。

需要明确返回硬件资源使用情况：

```text
可用执行断点数
已使用执行断点数
可用观察点数
已使用观察点数
```

---

## 3.3 连续命中采集模式

新增 `trace_session`，支持在一次会话中持续采集多次断点命中：

```json
{
  "session_id": "...",
  "max_events": 1000,
  "max_duration_ms": 30000,
  "auto_continue": true,
  "stop_on_process_exit": true,
  "capture": {
    "registers": true,
    "maps": "on_start_and_module_change",
    "memory": []
  }
}
```

要求：

1. 断点命中后自动采集并继续执行；
2. 支持命中次数上限；
3. 支持总时长上限；
4. 支持指定断点命中上限；
5. 支持命中后暂停、采集后继续、命中后终止三种策略；
6. 支持按 TID 过滤；
7. 支持按断点 ID 过滤；
8. 支持进程退出自动结束；
9. 支持调试桥断开时保存已采集事件；
10. 事件不能依赖客户端逐次 `continue` 才能形成连续采集。

建议策略字段：

```text
on_hit = capture_and_continue
on_limit = stop_session_and_leave_process_stopped
on_process_exit = finalize
```

---

## 3.4 事件顺序与生命周期

每个事件必须包含稳定序号：

```json
{
  "sequence": 136,
  "timestamp_ns": "...",
  "session_id": "...",
  "pid": 13260,
  "tid": 13260,
  "process_start_time_ticks": "...",
  "breakpoint_id": 7,
  "runtime_pc": "0x...",
  "static_pc": "0x3B72EF8",
  "stop_reason": "hardware_breakpoint"
}
```

要求：

1. 使用单调递增序号；
2. TID 复用时必须通过 `process_start_time_ticks` 和 `thread_start_time_ticks` 区分；
3. 记录是否存在事件丢失；
4. 记录 `sequence_gap`；
5. 记录断点自动禁用/重新启用状态；
6. 进程退出、exec、模块变化必须产生生命周期事件；
7. 客户端读取事件后不应重复消费；
8. 提供“查看未消费事件”和“查看全部保留事件”两个接口。

---

## 4. P1：真实上下文采集能力

## 4.1 扩展寄存器快照

当前基础寄存器快照需要扩展为：

### 通用寄存器

```text
X0-X30
SP
PC
PSTATE/NZCV
```

### SIMD/浮点

```text
V0-V31
FPSR
FPCR
```

### 系统/线程寄存器

至少支持：

```text
TPIDR_EL0
TPIDRRO_EL0（若内核允许）
```

API 应支持字段过滤：

```json
{
  "registers": ["x0", "x1", "x5", "x27", "pc", "sp", "pstate", "tpidr_el0"]
}
```

完整快照模式：

```text
register_set = full_aarch64
```

若某寄存器不可读，必须逐项返回 `unavailable`，不能整体失败。

---

## 4.2 断点命中自动内存快照

断点配置支持内存区域：

```json
{
  "memory_snapshots": [
    {"base": "x1", "before": 32, "after": 512},
    {"base": "x27", "before": 512, "after": 1024},
    {"base": "sp", "before": 4096, "after": 8192},
    {"address": "0x...", "length": 4096}
  ]
}
```

要求：

1. 支持绝对地址；
2. 支持寄存器基址；
3. 支持基址加偏移；
4. 支持按页自动扩展；
5. 记录实际读取地址、长度、成功长度和失败原因；
6. 支持 `hex/base64`；
7. 单次快照最大长度可配置，默认不超过 256 KiB；
8. 读取失败不能导致整个采集任务失败；
9. 快照中记录内存区域所属映射权限和路径。

Zenith 默认采集模板：

```json
[
  {"base":"x1","before":32,"after":512},
  {"base":"x27","before":512,"after":1024},
  {"base":"sp","before":4096,"after":8192},
  {"base":"tpidr_el0","before":4096,"after":8192}
]
```

---

## 4.3 内存读写事件采集

硬件观察点不能覆盖整个 VM 状态区，因此需要新增高效的数据访问采集机制，至少提供以下两种模式：

### 模式 A：硬件观察点

适合少量关键地址：

```text
[X27]
[X27+8]
[X1]
目标外部内存地址
```

### 模式 B：内核事件级访问跟踪

如底层实现允许，支持按页或地址范围采集：

```json
{
  "ranges": [
    {"start":"0x...","length":4096,"access":"read_write"}
  ],
  "max_events": 100000
}
```

每个访问事件包含：

```json
{
  "pc": "0x...",
  "static_pc": "0x...",
  "address": "0x...",
  "size": 8,
  "access": "write",
  "value": "...",
  "tid": 13260,
  "sequence": 1001
}
```

如果无法实现完整访问跟踪，必须明确 API 能力边界，不能把“内存快照差分”伪装成逐访问 Trace。

---

## 5. P1：模块与地址归一化

## 5.1 模块查询

新增模块查询 API，返回：

```json
{
  "path": "/data/adb/Zenith",
  "start": "0x...",
  "end": "0x...",
  "file_offset": "0x...",
  "permissions": "r-xp",
  "load_bias": "0x...",
  "inode": "..."
}
```

### 地址模式

必须支持：

```text
module_base + IDA/static_address
```

对于 Zenith，默认规则为：

```text
runtime = module_mapping_base + static_address
```

不能额外重复减去 ELF `p_offset`。

## 5.2 断点地址自动重定位

断点配置可以写成：

```json
{
  "module": "/data/adb/Zenith",
  "static_address": "0x3B72EF8"
}
```

KernelDBG 自动等待模块出现并转换为运行时地址。

要求：

1. 模块尚未加载时暂存断点；
2. 模块加载后自动安装；
3. 模块卸载后标记失效；
4. 重新加载后重新计算；
5. 记录当次 load bias；
6. 不允许把同一地址重复加偏移。

---

## 6. P1：按 VM 分派点的路径采集

新增高级 `dispatch_trace` 配置，抽象出“分派点—Handler—下一次分派”的采集模式：

```json
{
  "dispatch_points": [
    {"module":"/data/adb/Zenith","static_address":"0x3B72EF8","name":"primary"},
    {"module":"/data/adb/Zenith","static_address":"0x3AC41A0","name":"secondary"}
  ],
  "target_register": "x5",
  "boundary_mode": "between_dispatches",
  "max_episodes": 1000
}
```

KernelDBG 不需要自己解释 Handler，只需在每个分派点：

1. 捕获断点前寄存器；
2. 读取 `X5`；
3. 计算静态 Handler 地址；
4. 记录当前 `X1/W16/X27/SP`；
5. 自动继续；
6. 在下一分派点封闭 episode；
7. 输出 Handler 序列。

输出：

```json
{
  "episode": 17,
  "dispatch":"primary",
  "bytecode_runtime":"0x...",
  "bytecode_static":"0x315E2B6",
  "decode_key":"0x...",
  "handler_runtime":"0x...",
  "handler_static":"0x4CC66BC",
  "next_dispatch":"primary",
  "register_snapshot_id":"...",
  "memory_snapshot_id":"..."
}
```

注意：KernelDBG 不应只返回 `X5`，还应返回真实后继 PC 或下一断点事件，以便确认间接跳转确实落到目标。

---

## 7. P1：多次启动和批量采集

新增 `batch_trace` API，支持：

```json
{
  "launch_profile": {...},
  "runs": 20,
  "delay_between_runs_ms": 500,
  "breakpoints": [...],
  "dispatch_trace": {...},
  "capture": {...},
  "stop_policy": "process_exit"
}
```

要求：

1. 自动执行 N 次启动；
2. 每次启动生成独立 `run_id`；
3. 每次重新读取模块基址；
4. 每次重新安装模块相对断点；
5. 处理 PID/TID 变化；
6. 处理 ASLR 变化；
7. 处理进程提前退出；
8. 保存成功、失败和超时原因；
9. 支持不同启动参数矩阵；
10. 支持不同环境变量矩阵；
11. 支持按运行结果自动去重路径。

建议参数矩阵：

```json
{
  "variants": [
    {"name":"default","arguments":[]},
    {"name":"auto","arguments":["--auto"]}
  ]
}
```

批量输出目录或逻辑数据结构：

```text
session/
  manifest.json
  runs/
    run-0001/
      launch.json
      maps.json
      events.jsonl
      snapshots/
      status.json
    run-0002/
      ...
  merged-handler-map.json
  coverage-summary.json
```

---

## 8. P1：线程和进程生命周期

要求：

1. 支持 `all_current_and_future_threads`；
2. 新线程出现时自动继承执行断点；
3. 可配置是否暂停其他线程；
4. 每个事件带 TID 和线程启动时间；
5. 支持只跟踪指定线程；
6. 记录线程创建、退出和切换；
7. 进程 exec 后重新解析模块和断点；
8. PID 复用时拒绝继续使用旧会话；
9. 目标退出后所有断点和观察点自动清理。

建议线程策略：

```text
thread_scope = all_current_and_future
thread_filter = process_main_or_selected_tids
other_threads = continue_or_stop_by_policy
```

---

## 9. P2：Unicorn 重放导出格式

KernelDBG 需要提供稳定的 `unicorn_snapshot` 格式：

```json
{
  "format_version": 1,
  "architecture": "aarch64",
  "pid": 13260,
  "tid": 13260,
  "process_start_time_ticks": "...",
  "module": {
    "path": "/data/adb/Zenith",
    "module_base": "0x...",
    "load_bias": "0x..."
  },
  "pc": "0x...",
  "sp": "0x...",
  "registers": {
    "x0":"0x...",
    "x1":"0x...",
    "x30":"0x...",
    "pstate":"0x..."
  },
  "system_registers": {},
  "memory_pages": [
    {
      "start":"0x...",
      "permissions":"rw-p",
      "path":"[stack]",
      "data_base64":"..."
    }
  ],
  "environment": {
    "_A7_LS":"..."
  }
}
```

要求：

- 内存页按页对齐；
- 保留真实权限；
- 记录页面路径和文件偏移；
- 记录读取失败页面；
- 区分静态地址和运行时地址；
- 提供静态地址归一化选项；
- 可被现有 `unicorn_trace_vm.py` 直接转换或读取。

---

## 10. P2：断点命中动作脚本

支持断点命中后执行有限动作序列：

```json
{
  "on_hit": [
    {"action":"capture_registers"},
    {"action":"capture_memory","template":"zenith_fetch"},
    {"action":"append_event"},
    {"action":"continue"}
  ]
}
```

内置模板：

```text
zenith_entry
zenith_primary_dispatch
zenith_fetch
zenith_stage_transition
zenith_secondary_dispatch
```

动作至少包括：

- 读取寄存器；
- 读取内存；
- 读取 maps；
- 记录事件；
- 设置/清理断点；
- 继续；
- 单步 N 条；
- 终止采集；
- 终止进程（必须显式配置并二次确认）。

为避免断点资源耗尽，动态设置的断点必须支持生命周期和自动清理。

---

## 11. 失败恢复与可观测性

每个批量会话和单次运行必须输出：

```text
started
module_found
breakpoints_installed
first_hit
last_hit
event_count
snapshot_count
sequence_gap
process_exit
bridge_disconnect
timeout
error
```

错误必须区分：

- 设备未授权；
- bridge 断开；
- 目标未启动；
- 模块未加载；
- 断点地址无映射；
- 硬件断点资源不足；
- 观察点资源不足；
- 读取内存失败；
- 目标进程退出；
- TID/PID 复用；
- 事件队列溢出；
- 序列号间隙。

不能把所有错误统一成“timeout”。

---

## 12. 建议 API 清单

### 基础

```text
trace_session_create
trace_session_status
trace_session_stop
trace_session_events
trace_session_export
```

### 启动

```text
launch_profile_create
launch_profile_run
batch_trace_run
```

### 断点

```text
breakpoint_batch_set
breakpoint_list
breakpoint_clear
breakpoint_batch_clear
```

### 采集

```text
capture_registers
capture_memory
capture_maps
capture_snapshot
capture_dispatch_episode
```

### 线程/模块

```text
module_list
thread_list
thread_policy_set
```

### 导出

```text
export_unicorn_snapshot
export_jsonl_trace
export_handler_map
```

现有单次 API 可以保留，新增能力应向后兼容。

---

## 13. 验收标准

### 13.1 启动和断点

1. 可启动真实 Zenith 进程；
2. 可注入工作目录和 `_A7_LS`；
3. 可在 `module_base + 0x316CC7C` 命中；
4. 可在 `module_base + 0x3B72EF8` 命中；
5. 命中后自动继续 100 次以上；
6. 不需要客户端逐次手工 continue。

### 13.2 VM 路径采集

给定 Zenith 真实运行：

```text
应能输出：
0x316CC7C
→ 0x318860C
→ 0x4DEE9B0
→ 0x37A968C
→ 0x4AF4568
→ 0x3B72EF8
→ 真实 X5 Handler
```

至少每条事件包含：

```text
runtime PC
static PC
X1
W16
X27
X5
SP
TID
sequence
```

### 13.3 批量运行

执行 10 次启动时：

- 每次拥有独立 `run_id`；
- 能正确处理 ASLR；
- 能合并去重 Handler；
- 能报告每次失败原因；
- 至少保留一份可导入 Unicorn 的完整快照。

### 13.4 快照重放

导出的快照应能：

1. 被 Unicorn 读取；
2. 恢复 PC、SP、通用寄存器和关键内存；
3. 在前 20～100 个基本块内与真机 Trace 一致；
4. 对读取失败页面给出明确提示，而不是静默补零。

### 13.5 资源和稳定性

- 硬件断点资源不足时明确失败；
- 事件队列不丢事件，或明确报告丢失；
- 目标退出后不残留逻辑断点；
- bridge 断开可恢复或明确终止会话；
- 1000 次断点命中不会导致 bridge 内存无界增长。

---

## 14. 开发优先级

### P0：先做

1. 真实启动配置：工作目录、环境变量、Root shell；
2. 模块相对地址断点；
3. 批量断点注册；
4. 自动命中采集并继续；
5. 进程/TID 生命周期和事件序号；
6. 基础寄存器、maps、内存快照；
7. 批量启动和运行结果汇总。

### P1：随后做

1. 一级/次级 dispatch episode 模式；
2. 基于寄存器的内存快照模板；
3. 全线程及新线程断点继承；
4. 扩展 SIMD/系统寄存器；
5. 内存读写事件；
6. Unicorn 快照导出。

### P2：最后做

1. 断点命中动作脚本；
2. 事件流式导出；
3. 路径去重和覆盖分析；
4. 自动生成 Handler 映射表；
5. 自动生成 Unicorn/IDA 标注文件。

---

## 15. 对 KernelDBG 开发者的最终要求

请将本需求拆分为以下可交付模块：

1. **Launch Profile**：真实 Zenith 启动、环境和 Root shell；
2. **Breakpoint Manager**：批量、模块相对地址、动态重定位、生命周期；
3. **Continuous Trace Session**：自动继续、事件队列、批量运行；
4. **Context Capture**：寄存器、maps、内存和线程；
5. **VM Dispatch Collector**：一级/次级分派 episode；
6. **Snapshot Exporter**：Unicorn 可重放格式；
7. **Reliability Layer**：断开恢复、目标退出、资源和丢事件报告；
8. **Acceptance Test**：使用 Zenith 关键地址完成端到端验收。

最小可用版本必须先实现：

```text
真实启动
→ 识别模块基址
→ 批量安装模块相对断点
→ 命中后自动采集寄存器和指定内存
→ 自动继续
→ 批量重复运行
→ 导出 JSONL 和 Unicorn 快照
```
