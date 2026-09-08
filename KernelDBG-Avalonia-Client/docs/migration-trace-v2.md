# Trace Schema v2 迁移

新 Windows 导出统一写 `format="kerneldbg.trace"`、`format_version=2`、`architecture="aarch64"`。Kernel ABI、bridge wire version 和文件格式是独立版本：本次内核 ABI 10、wire 10，读取兼容 ABI/wire 9 的已有能力。以连接 Hello 与每份文件 `run.kernel_abi/wire_version` 为实际来源，旧内核没有的采集能力不能视为可用。

## 最小结构

```json
{
  "format": "kerneldbg.trace",
  "format_version": 2,
  "architecture": "aarch64",
  "run": {"run_id":"example","device_serial":"device","pid":123,"process_start_time_ticks":"456","kernel_abi":10,"wire_version":10},
  "modules": [],
  "capture_profile": {"registers":true,"maps_on_start":true},
  "events": [{
    "sequence":"1","timestamp_ns":"1000","pid":123,"tid":123,
    "process_start_time_ticks":"456","breakpoint_id":7,"breakpoint_address":"0x0000000000001234",
    "pc":"0x0000000000001234","sp":"0x0000000000002000","pstate":"0x0000000060000000","nzcv":"0x0000000060000000",
    "registers":{"x0":"0xffffffffffffffff","x30":"0x0000000000003456"},
    "system_registers":{"tpidr_el0":"0x0000000000004000"},"snapshots":[]
  }],
  "integrity":{"event_count":1,"expected_event_count":1,"sequence_gap":false,"dropped_events_start":"9","dropped_events_end":"9","dropped_events_delta":"0","bridge_worker_dropped_events":"0","bridge_writer_failed":false,"client_write_failed":false,"complete":true,"reasons":[]}
}
```

所有 64 位地址、sequence、计时和 counter 均用字符串，避免 JSON/JavaScript 精度损失。寄存器未被 profile 选择时从 `registers` 省略，不能把缺失项当成零。GP 是小写 `x0..x30` 映射；PC/SP/PSTATE 位于 event 顶层；TPIDR_EL0 位于 `system_registers`。`nzcv` 是 PSTATE 的 `0xf0000000` 掩码。

每个模块带 start/end、文件 offset、权限、path、device/inode、region_id 与可计算的 load_bias。使用完整路径避免同名模块歧义；module_relative 会优先使用 offset-zero 映射锚点，也支持仅有非零 offset 的可执行映射。static 地址可同时传 `static_image_base`（低层结构参数为 `staticImageBase`），计算 `runtime = load_bias + static_address - static_image_base`。maps revision 标明 event/snapshot 使用的缓存修订，导出保留各历史集合和对应 revision。

连续 Trace 导出通过 wire 10 的只读 `TraceSessionMaps` 分页读取全部 revision，在 `maps_revisions:[{revision,modules}]` 保存历史；顶层 `modules/maps_revision` 是最新已记录版本，`maps_source="bridge_capture"`。事件、snapshot、外部调用和栈都按自身 revision 解析，不会拿启动 maps 解释后续重映射。缺失 revision 时事件 `maps_available=false`、module 为空、调用栈为空，并以 `maps_revision_unavailable` 和 `missing_maps_revisions` 标记不完整。wire 9 没有该历史接口，明确保留未知状态。

Debug Job 在停止期间自行刷新 maps，使用独立的 `maps_source="client_capture"` 及本 run 的 `maps/revision-*.json`、`maps_revision_refs`/事件 `maps_ref`。client revision 与 bridge revision 是不同命名空间，消费方应先读取 maps_source 再解析引用。

Android PIE/RELRO 可能将多个 PT_LOAD 的同一文件页映射到相邻地址，甚至各段 offset 都为零；地址归一、事件和栈投影共享同 path/device/inode 的最低 load anchor，不能独立用某个 RX 段的 start 作为整个 image base。`file_offset` 模式按所选可执行段的文件 offset 转换地址，映射不唯一时要求细化 region selector。

`module_match` 支持 exact、basename、glob、regex，并可同时指定 `module_device/module_inode`。低层结构参数使用对应 camelCase。`region_alias` 可选导出 maps 中的 region_id/region_alias，匿名 RX 另提供 `anonymous-exec:<index>`；该序号限定当前 run/maps 修订，跨 ASLR 重启或映射顺序改变后需重新选择，不能当成跨 run 内容身份。

## v1 消费方需要修改的字段

| v1 | v2 |
|---|---|
| `registers:[{"name":"x0","value":"..."}]` | `registers:{"x0":"..."}` |
| 某些事件投影为 `runtime_pc` | `pc` |
| `memory_pages[].start` | `snapshots[].address` |
| 不稳定或缺失 PSTATE | `pstate`、`nzcv` |
| 全局 `dropped_events` | 本 session 的 start/end/delta |
| `unconsumed=true` 推进隐式游标 | 请求 `cursor`，返回 next_cursor/has_more/total |

`TraceSchema.Read(json)` 支持现有 C# 与 native v1 变体，并归一为 v2 JSON tree。v1 旧 native 把 hex 写进 `data_base64` 的情况，只在 bytes_read 与编码长度明确匹配时转换；正常 base64 保持原样。缺失的 PSTATE、采集配置或完整性不伪造；legacy import 的 `integrity.complete=false`，原因是 `legacy_integrity_unavailable`。未知 format_version 和非法 v2 寄存器数组会被拒绝。

## Snapshot 数据

`snapshots` 包含 address、requested、bytes_read、status、read_state、VMA、permissions、path 和 maps_revision。`read_state` 为 `complete`、`partial` 或 `failed`；失败/部分读取仍保留明确状态。

普通连续 trace JSON 文件可包含 `data_base64`。Debug Job 默认将二进制外置为 `data_ref="pages/<sha256>.bin"` 与 `sha256`，路径相对于本 run 目录。读取器应优先使用 inline bytes，否则按相对引用读 blob 并校验 hash。不要把不同 run 的同一运行时地址直接合并；ASLR 和进程身份可能已变化。Job 补抓使用父 run/replay failure/snapshot revision 记录来源。

MCP `events` 默认省略 byte payload，显式 `include_snapshots=true` 才内联。`fields` 是顶层字段白名单。文件写入先使用 `.partial`，flush/fsync 后原子发布；失败不会把半份文件命名成成功结果。Job 的 `artifacts.complete` 表示文件集合完成，实际事件完整性仍以 `integrity.complete` 为准。

## 分页与完整性

cursor 是不可变保留事件列表的零基索引。相同 cursor 重读得到相同已有事件。limit 只控制单页大小，consume 不控制分页也不改变导出可见性；兼容参数 `unconsumed_only` 不再消费。停止之后，export 固定从 cursor 0 读完并检查每页范围与 status.event_count；缺页、错误 cursor 或数量变化会失败，不返回成功摘要。

`sequence_gap` 是整个 session 的 sticky 状态。`dropped_events_delta` 是 end-start，历史全局累计不属于本次丢失。`reasons` 区分 kernel ring loss、bridge worker loss、bridge writer failure、client write failure、计数不符、采集未完成和统计不可用；任何一项存在均不能宣称完整。外部事件造成的过滤序号间隔不应自行等同为丢失，应使用采集层提供的 gap 状态。

`kerneldbg_trace_session_stop` 停止采集并由 bridge 清理 trace 所有的断点/停止；事件保留用于导出。批量 run 和 Job 另外执行共享 cleanup，删除它们拥有的 watch/BP 并恢复剩余 stop。取消请求不会取消 finally 清理；如果设备断开导致无法确认线程状态，结果必须保留错误和残余资源信息。

## 当前边界

- `memory/stream/hybrid` 保留策略和配额通过 trace options 配置；stream/hybrid 的保留窗口、文件指标以 status 返回为准。
- Batch `targetPolicy` 目前支持 `retain`；Job `cleanup_policy` 支持 `resume_and_retain`。不支持的终止目标策略会明确拒绝。
- Job recipe 只支持声明式调试与读操作；修改内存、寄存器和注入沿用原明确确认工具。`job_start/repair` 另要求 execution/trace 两次明确确认。
- 混合栈基于已捕获的 FP chain、LR 和栈扫描候选，不声称完整 DWARF unwind；PAC/TBI 规范化后必须落在可执行模块。每帧带 source/confidence，失败不影响原始事件保留。
- SIMD 为可选能力，需检查 ABI/feature flags 和实际 snapshot status。单线程、全进程与尽力采集模式的保证由 consistency 字段表示，消费者不能自行提高一致性级别。

SIMD 启用字段为 capture 的 `captureSimd`（导出 `capture_simd`），默认 false。成功事件的 `simd.registers` 包含 `v0..v31`，每项是完整 128 位数值十六进制字符串；kernel 的每个向量原始字节为 little-endian，转成数值字符串时不丢失高 64 位。`simd` 同时带 FPSR、FPCR、status 与 available；未采集时省略，采集失败时不填造零寄存器。

一致性请求使用 `consistency="thread_only"`（默认）或 `"thread_group_best_effort"`，`consistencyTimeoutMs` 限定 1..5000 ms，默认 200 ms。event 与 snapshot 各有实际 consistency/consistency_reason。超时、能力不足或恢复失败标记 unknown；v1 导入同样是 unknown，`integrity.complete=false`。线程组尽力模式是短时间的有界暂停和恢复，不声称全系统强一致。
