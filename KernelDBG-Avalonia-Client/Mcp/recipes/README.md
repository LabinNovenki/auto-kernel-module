# Debug Recipe

`native-staged.json` 是通用示例；运行前按目标 ELF 修改 executable、模块名称、RVA 和参数，并设置本机绝对输出目录。设备需已连接，或在 recipe 顶层设置 `device_serial` 自动初始化并连接。attach 示例：`"target":{"mode":"attach","process_name":"native-target"}`；也可用 PID 和十进制字符串 `process_start_time_ticks` 验证进程身份。

调用 `kerneldbg_job_start(recipe_json, confirm_execution=true, confirm_trace=true)`，立即获得 `job_id` 和 `run_id`。之后使用 `kerneldbg_job_status(job_id, since_cursor)`、`kerneldbg_job_events(job_id, cursor, limit, fields)`、`kerneldbg_job_export(job_id)` 或 `kerneldbg_job_cancel(job_id)`。`events` 默认不内联页面；只有显式 `include_snapshots=true` 才返回 base64。取消后需轮询终态并检查 `cleanup`。

每个 stage 按 `trigger` 的 `trigger_hits` 次命中切换；省略 trigger 表示任一当前阶段断点的命中均计数。最后一阶段达到触发条件，或达到全局事件/时间限制后结束。切换保持命中线程停止，清除上一阶段断点、安装下一阶段，再继续线程；`clear_previous=false` 保留前阶段断点，安装前仍检查硬件容量。其它线程不会因为当前线程停止而自动暂停，快照标记为 `thread_only`。

四种 profile：`dispatch-lite`、`entry-full`（全 GP、栈、TLS、PC 窗口）、`external-call`（X0–X8、FP/LR、栈）和 `repair-page`。`memory` 支持绝对 `address`，或 `base=x0..x30|sp|pc|tpidr_el0`、有符号 `offset`、`length` 和最多 4 层 `pointer_offsets`；指针链语义为先计算 base+offset，再逐层读取 64 位指针并加对应偏移。每个窗口不超过 256 KiB，每个 profile 的页面与指针读取总计不超过 4 MiB。GP 的 `registers` 字段是输出白名单。Job 采用客户端明确继续来保障阶段边界，持续高频采集也可直接使用 bridge trace session 工具。

运行结果保存在独立的 `run-<run_id>` 目录，含原 recipe、`events.jsonl`、Schema v2 `snapshot.json`、manifest 和 `artifacts.complete` 原子完成标记。页面按 SHA-256 去重，事件中的 `address`、`run_id`、`snapshot_revision` 和 `data_ref` 构成按运行/地址读取的页面索引；`data_ref` 相对于运行目录。已有游标读取不会影响最终导出。因取消或目标退出而来不及补抓的在途事件仍写入导出，但标记 `capture_complete=false`、`consistency=unknown`，完整性不会伪报成功。

`kerneldbg_job_repair(job_id, repair_requests_json, confirm_execution=true, confirm_trace=true)` 使用原 recipe 重跑，`repair-requests.json` 演示协议。trigger 接受断点名称或能唯一匹配原断点的 `module+0xRVA`。新结果保留 `parent_run_id`、递增 `snapshot_revision` 和每个请求的 `replay_failure_id`。新运行会重新读取模块地址及捕获页面，不会把不同进程身份或 ASLR 下的旧页面拼成同一次一致快照。attach 重跑复用选择规则，不承诺被附加进程的输入或执行路径可重复；要求可重复启动时使用 launch。

Recipe 使用严格白名单 JSON，拒绝未知字段、shell/script 入口及内存/寄存器写入权限。当前 `cleanup_policy` 仅支持 `resume_and_retain`，不隐式终止目标；`target_exit_policy` 可为 `complete` 或 `fail`。单 MCP 会话最多保留 100 个 job 记录，所有大型数据保存在磁盘。默认测试无需设备，真实运行仍需设备 ABI、断点权限及有效目标地址。
