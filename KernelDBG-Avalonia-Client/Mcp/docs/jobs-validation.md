# Debug Job 实现与验证

实现对应 KD-P1-20/21/22/25；外部调用关联与调用栈使用共享 TraceSchema/TraceAnalysis，对应 KD-P1-23/24。

## 交付接口

- `kerneldbg_job_start`：严格声明式 recipe，显式 `confirm_execution` 和 `confirm_trace`，异步返回 job_id/run_id。
- `kerneldbg_job_status/events/export/cancel`：状态、只读稳定游标、文件导出和协作取消。
- `kerneldbg_job_repair`：按 breakpoint 名称或唯一 `module+0xRVA` 触发补抓，保留 replay failure 来源，重跑同一 recipe，递增 snapshot revision 并关联 parent run。

示例见 `../recipes/native-staged.json`、`../recipes/repair-requests.json` 和 `../recipes/README.md`。Recipe 拒绝未知字段、动态 shell/script 动作、明确的 shell/script 启动路径，以及内存和寄存器写入权限；目标启动继续使用项目既有的独立参数/环境/路径安全验证。

每阶段使用同一个 bridge trace session，`AutoContinue=false`，等待已捕获且由该任务拥有的 stop。切换先以 preserve-stopped 清除上一组断点，再设置下一组，最后显式继续。client 捕获验证 PID/start-time、stop sequence 和可用时的 TID/start-time。页面捕获总预算（含指针读取）4 MiB，每窗口 256 KiB、最多 32 窗口和 4 层指针链。

## 文件与完整性

独立运行目录包含 `recipe.json`、`events.jsonl`、Schema v2 `snapshot.json`、`manifest.json`、SHA-256 去重的 `pages/*.bin`、每个 client maps revision 的 `maps/revision-*.json` 和 `artifacts.complete` 标记。header 的 maps_source 是 client_capture；maps_ref 与 header maps_revision_refs 明确区分 client 捕获历史和 native trace maps revision。事件、页面和 maps 都先写临时文件再完成。

重复 events cursor 读取不会改变最终导出。未请求 `include_snapshots` 时 MCP 不内联 base64。取消时已在 bridge 中捕获的在途事件仍全部落盘；若停止已经释放而无法补抓 profile，标记 `capture_complete=false`、`consistency=unknown`，完整性显式为 false。成功运行要求客户端事件数和 bridge event_count 相等、无 sequence gap、无本次 dropped delta、无 writer 或 snapshot 错误。

正常取消在有超时上限的 bridge 请求边界生效，避免取消半个协议请求触发断连。startup 纯事件等待可立即取消。任务保存自己的 watch、breakpoint 和 stop；取消恰好先于 startup open 时，会先用该 watch 的 PID/start-time 恢复进程选择，再执行共享清理。换设备前先验证旧会话无已有 stop、breakpoint、watch 或 trace，防止任务清理用户已有操作。Disconnect/Dispose 先取消并等待任务；超过等待上限关闭连接，由 bridge/kernel owner 清理兜底。真实连接丢失时保留 last_known_stops_at_disconnect，清理失败显式报告，不伪报恢复成功。

## 自动测试与实机证据

离线测试位于 `Mcp.Tests/DebugJobTests.cs`，覆盖声明白名单、显式确认、换设备前资源保护、阶段触发计数、repair 来源、地址溢出/读取预算、重复游标、读后导出、页面去重、磁盘配额和异步失败诊断。Debug 和 Release 可分别执行：

```powershell
dotnet test KernelDBG-Avalonia-Client/Mcp.Tests/KernelDBG.Mcp.Server.Tests.csproj -c Debug -p:SkipAndroidBridgeBuild=true --filter FullyQualifiedName~DebugJobTests
dotnet test KernelDBG-Avalonia-Client/Mcp.Tests/KernelDBG.Mcp.Server.Tests.csproj -c Release -p:SkipAndroidBridgeBuild=true --filter FullyQualifiedName~DebugJobTests
```

`DebugJobDeviceTests.cs` 默认报告 skip。显式设置 `AKDBG_JOB_DEVICE_TESTS=1`、`AKDBG_DEVICE_SERIAL`、`AKDBG_BRIDGE_PATH` 以及 prepare-device-tests.ps1 生成的 `AKDBG_TRACE_TARGET_LOCAL/REMOTE/RVA` 后启用；`AKDBG_TEST_RESULTS` 指定证据目录。使用通用 `trace_target.c`，不依赖样本规则。

2026-09-06 在设备 3314a32、ABI 10/Wire 10 的实测：两个阶段共 4/4 事件；repair 重跑 4/4 事件，revision=2 且 parent run 正确；两次运行完整性为 true、sequence_gap=false、dropped_events_delta=0。采集中取消保留 2/2 事件，未完成补抓的在途事件明确为 unknown，完整性为 false；三个运行均清空所有 stop/breakpoint/watch，目标正常退出。原始报告为 `generated/test-results/device-debug-job.json` 和 `device-debug-job.trx`。最后代码审查新增了 startup 等待取消用例，最终仓库统一设备回归会同时执行该用例；以最终 TRX 为准。

实机失败复现曾揭示并推动修复：未 open 时读取 breakpoint 列表、同页多个 PT_LOAD 被误判为不同 load bias、manual trace 未发送 stop 通知、动态阶段 breakpoint 未进入 native 清理集合，以及 cancel token 导致 bridge 断连。这些不通过伪造 stop 或强行标记成功来绕过。

## 明确边界

- cleanup_policy 当前仅支持 `resume_and_retain`；其它策略拒绝，任务不会隐式终止目标。
- Job 的阶段调度和补抓采用客户端继续，因此高频轻量连续采集可使用 bridge continuous trace；5000 事件吞吐测试由独立设备 Trace 测试覆盖。
- Job 默认一致性是 thread_only，其它线程仍可能修改共享页面。未停止时不生成声称一致的补抓页面。
- attach 重跑保留选择规则，不保证被附加进程输入/执行路径可重复；要求重复启动时使用 launch。
- 同一 MCP 进程最多保留 100 个 job 记录，事件元数据索引有界至 native session 的 100000 条上限（收尾在途事件也保留）；大型页面位于磁盘。磁盘配额耗尽会结束采集并报告失败。
