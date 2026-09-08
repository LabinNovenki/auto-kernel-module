# Bridge Trace Wire 10

本文说明 `native/bridge` 与 `Infrastructure/Protocol` 的实际实现。JSON Trace 的迁移说明见 [migration-trace-v2.md](migration-trace-v2.md)。

## 版本与兼容性

| 层 | 当前版本 | 兼容范围 |
|---|---:|---|
| Kernel UAPI | 10 | 现有命令继续接受 ABI 9；原始事件仍为 336 字节 |
| Bridge frame | 10 | 接受版本 9、10 的帧；其他版本拒绝 |
| Trace JSON | 2 | 新导出写 v2；MCP 读取兼容 v1 |

客户端先发送版本 9 Hello，从返回的 `ProtocolVersion` 选择后续帧版本。普通 IOCTL 使用 ABI 9 请求头，因此新版 bridge 可连接旧内核。SIMD、线程组快照使用 ABI 10 追加命令，并核验实际 feature flags；不支持时返回明确错误。

Hello 中的最大读取量、内核断点槽数和 ring 容量分别来自 UAPI 常量：256 KiB、64、256。64 是内核管理的底层句柄容量，单个线程的硬件资源可能先耗尽。安装前检查总句柄预算；硬件安装错误仍通过错误响应或逐 TID coverage 返回。

旧版本的 Trace status 没有丢失计数基线。C# 将其标为 `StatsAvailable=false`，不能据此证明本次 Trace 无丢失。旧服务器的分页兼容实现从头读取再切片，最多跨越 10,000 个事件；完整显式分页应使用 Wire 10。旧 `unconsumed` 参数在新版接口中不再隐式消费。

## 分页与完整性

Wire 10 的 events 请求依次为 `legacy_mode:u32`、`limit:u32`、`cursor:u32`、`consume:u32`。客户端固定 legacy mode 为 0。响应依次为 `total`、`returned`、`next_cursor`、`start_cursor`，随后是事件。`has_more` 等于 `next_cursor < total`。

Cursor 是从 0 开始的不可变事件位置。相同 cursor 和 limit 可以重复读取；`consume=true` 仅记录确认位置，不删除事件。响应在 8 MiB 帧上限前截断，因此调用方必须使用返回的 next cursor，不能自行加请求的 limit。导出从 cursor 0 开始。

整个 reader 流中的 sequence gap 保持 sticky；正常被过滤的 Trace 事件、生命周期事件不会被误认为丢失。session 启动记录 kernel dropped counter，结束保存 end，报告 start/end/delta。队列采用阻塞背压，不静默丢弃；`BridgeDroppedEvents` 和 writer 错误与 kernel counter 分离。

`Complete` 表示 session 已结束。`IntegrityComplete` 还要求无 gap、无丢失、统计可用、无 writer/capture 错误，结束原因为 `max_events`、`max_duration`、`stopped_by_client` 或 `process_exit`。断开、配额、快照失败和清理失败均不能证明完整性。

## 采集配置

Wire 10 在原配置后增加寄存器 mask、maps-on-start、retention、内存配额、近期窗口、逐断点 capture bindings、SIMD 开关和一致性模式。C# `TraceSessionConfig` 提供对应字段。

- GP mask 的 bit 0–30 对应 X0–X30。Wire 只传选中的寄存器；C# 为兼容保留 31 项数组，消费者须依据 `RegisterMask` 区分未采集值。PC、SP、PSTATE、TPIDR_EL0 独立保存。
- 内存 base 支持绝对地址、GP、SP、PC、TPIDR_EL0。最多 32 个窗口、单窗口最多 256 KiB；pointer chain 最深 4 次，每次读取 8 字节指针，地址加减检查溢出。
- 每个 snapshot 保存 requested、bytes read、status、独立 maps revision。部分读取与失败有明确状态，并使 session 完整性失败。
- `CaptureSimd=false` 为默认值。开启后按仍停止的 exact kernel handle 查询 512 字节 V0–V31 和 FPSR/FPCR；此接口只读，没有增加修改 SIMD 的隐式授权。
- `Consistency=thread_only` 为默认值。`thread_group_best_effort` 使用内核租约，超时范围为 10–2,000 ms，默认 200 ms。检查进程 start time，并等待其他 TID 进入停止状态。采集后再次验证租约，在继续当前线程前释放；失败标为 `unknown`，保留原因。异常析构和内核租约 watchdog 提供恢复路径。

`AutoContinue=false` 会同时保留 Trace 记录和正常 BreakpointHit 通知，使调用方能证明 stop 所有权后补抓或继续。自动继续模式不会重复发送人工停止通知。

## Reader、writer 与保留策略

专用 reader 只读内核事件并放入容量 4,096 的队列；单个 capture worker 按顺序处理所有 TID，因此同 TID 的顺序不变。reader 尝试 nice -5，权限不足时记录诊断。队列满时每 100 ms 检查退出状态，避免 SIGTERM 时卡住清理。

| Retention | 内存内容 | 磁盘内容 |
|---|---|---|
| `memory` | 全部事件和快照 | 指定 output path 时额外写 JSONL |
| `stream` | 默认最近 256 个事件及磁盘索引 | 事件元数据、SHA-256 去重的二进制 blob |
| `hybrid` | 全部事件元数据，快照字节外置 | 事件元数据、SHA-256 去重的二进制 blob |

默认内存配额为 256 MiB，可设 1 MiB–1 GiB；近期窗口可设 1–10,000。事件数最多 100,000，时长最多一小时。内存统计包含保留事件、maps history 和 blob 索引的估算占用。磁盘达到内部约 4 GiB 上限后停止；写盘失败显式报告。

每个 session 持有持续缓冲 writer。JSONL 每 64 个事件 flush，空闲时也定期 flush。stream/hybrid 产生：

```text
<output>             事件 JSONL；快照使用 blob_sha256/path/offset/length
<output>.events      bridge 内部事件索引记录
<output>.pages       按 SHA-256 去重的原始快照字节
<output>.meta.json   maps revisions、计数和结束诊断
```

`.events` 是 bridge 内部保留格式，稳定互操作格式是 Trace JSON v2。分页按磁盘位置读取 metadata，恢复 blob 并验证 SHA-256；损坏或短读返回错误并使 writer 完整性失败。原始事件 JSON 导出可以重新内联真正的 base64 数据。

输出只允许 `/data/local/tmp/` 下的单层文件名，使用 `O_NOFOLLOW | O_EXCL` 创建 0600 临时文件。结束时 fsync 文件、原子 rename，并 fsync 目录；JSONL 最后提交，使引用的 blob 和 maps 先持久化。允许目录以外的路径、目录穿越和临时文件覆盖均拒绝。

## Maps、线程覆盖与清理

启动时可缓存 maps；库监听、PC/窗口地址不在缓存、读取失败会刷新。每次刷新保存 revision，最多 1,024 个 revision，并计入内存配额。映射保留 offset、inode、device、权限和原始路径，包括匿名、memfd 与 deleted mapping。

完整 maps history 当前可从 device `.meta.json` 或 native TraceSessionExport 的 `maps_revisions` 获得。C# events 分页带 revision 标识，尚没有独立的 maps-history 下载命令；只使用该分页接口的消费者不能假定已获得全部历史映射。

`thread_scope` 支持 exact、all current、all current and future。Wire 10 的 SetBreakpoint scope 为 0、1、2；追加命令 45 返回逐逻辑断点的 scope、TID/start-time 覆盖和逐 TID 失败。复用 TID 时比较 start time，清理旧 handle 后重新安装。安装依赖异步 thread-create 事件，线程创建到安装之间仍存在可运行窗口，不保证新线程第一条用户指令之前已经设好断点。

Trace 拥有创建时匹配的断点以及运行期间新增并匹配的断点。结束先清除这些句柄并恢复相关 stopped/retained stops；失败保留可诊断记录，stop 返回 EUCLEAN。连接级清理另外清除 watch 和其他 owner 资源，最终关闭设备 fd，由内核 owner 清理兜底。客户端取消已发送的请求会关闭连接，避免未知修改结果或半帧继续污染协议。

## 验证记录

`native/bridge/tests/run-tests.ps1` 默认编译原生回归二进制；设置 `AKDBG_DEVICE_TESTS=1` 后在设备运行无需 `/dev/akdbg` 的 self-test。已覆盖 Wire 9/10、5,000 个构造事件、重复分页、consume 后从零读取、gap/drop 语义、安全路径、base64/JSON、stream/hybrid、SHA-256 空串/abc/百万 a 标准向量、重复 blob 去重、损坏 blob 检测以及 fsync/rename。

这些构造事件测试不是硬断点吞吐测试。实际 5,000 hits、SIMD、线程组快照、ASLR 与 Job 测试结果以仓库最终测试报告为准。
