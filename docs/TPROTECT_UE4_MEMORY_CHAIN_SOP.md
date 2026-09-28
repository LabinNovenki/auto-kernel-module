# TProtect 样本 UE4 偏移与内存读写链分析 SOP

## 1. 文档目标

本 SOP 供分析 Agent 处理经过 TProtect 保护的 Android AArch64 样本。最终目标不是输出一张“疑似偏移常量表”，而是输出可审计的 UE4 远程内存访问图：

```text
libUE4.so 映射基址
  → 固定或动态根偏移
  → 远程读取返回的对象指针
  → 成员偏移、数组索引和步长
  → 最终 R8/R16/R32/R64/RBUF 或写操作
```

每个结论必须能回答：

1. 目标进程和 `libUE4.so` 基址从哪里获得；
2. 偏移是明文、编码表、VM 结果还是运行时配置；
3. 最终地址通过哪个后端读写；
4. 每一跳是否真的发生了解引用；
5. 访问宽度、调用点、条件和证据是什么；
6. 静态公式是否被独立动态证据验证；
7. 未闭合的父对象或动态变量有哪些。

本 SOP 不要求猜测 `GWorld`、`GNames`、Actor、Controller 等 UE 类型名称。只有结构、字符串、交叉引用或目标版本符号证据足够时才做业务命名。

## 2. TProtect 分析模型

此类样本通常至少包含以下层次：

```text
原始 ELF / TProtect 宿主
  ├─ 解包器、反调试、环境检查、导入解码
  ├─ 运行时 main 代码区：主要业务和远程内存包装器
  └─ second 代码区
       ├─ 真正的 VM dispatcher / Handler / token wrapper
       └─ 普通 PLT/GOT 跳板或 native helper
```

分析时必须坚持三项区分：

- “地址落在 second 区域”不等于“正在执行 VM Handler”；普通导入跳板也可能位于该范围。
- 字符串 XOR、游戏偏移 XOR 和 VM 记录滚动密钥是三套不同问题，不得因都出现 `EOR` 而共用密钥或算法。
- 原始宿主、解包后的 main、second VM 和目标游戏内存使用不同地址空间，报告中不得混写裸地址。

## 3. 最终交付物

每个项目只保留以下稳定交付物；大体积 trace、内存页和扫描缓存进入 `.reflow/`：

```text
ue4-offsets.csv                 # 扁平偏移清单，便于筛选
ue4-memory-chains.json          # 权威机器可读链图
ue4-memory-chain-report.md      # 人类可读结论和证据边界
remote-access-backends.json     # ioctl/syscall/proc-mem 等后端
offset-decoders.json            # 各偏移编码族的公式、表和密钥来源
```

不能只交付 `offsets.txt`。偏移常量只有被挂入根节点、读写节点或明确标注为未闭合候选后才有分析价值。

## 4. 证据等级

统一使用以下等级：

| 等级 | 含义 |
|---|---|
| Confirmed | 指令级数据流闭合，并由独立动态轨迹、Unicorn 边界执行或真实返回值验证 |
| High | 静态数据流完整，调用 ABI、访问宽度和父节点明确，但业务路径动态不可达 |
| Medium | 局部地址形成式成立，父对象来自缓存/函数参数，尚未闭合到 UE4 根 |
| Candidate | 仅发现常量、调用邻近关系或间接调用可能性 |
| Rejected | 已由反例、目标符号、调用 ABI 或动态值证伪 |

动态没有命中只能记为“本次未观察到”，不能证明调用不存在。静态出现 `ioctl` 也不能自动证明该调用用于游戏内存。

## 5. Phase 0：预检和任务建档

### 5.1 必做预检

在 REFlow 根目录执行：

```powershell
.\reflow.ps1 --project .\profiles\<sample>.toml doctor --require static --require emulation
.\reflow.ps1 --project .\profiles\<sample>.toml doctor --require dynamic --kerneldbg
.\reflow.ps1 --project .\profiles\<sample>.toml project status
```

如果当前任务明确只做静态分析，可以暂时跳过动态检查，但报告必须写明动态端不可用。计划引用历史动态证据时仍要验证证据文件 hash 和采集环境。

### 5.2 固定输入

至少登记：

- 原始样本、设备样本和每个 dump 的 SHA-256；
- CPU 架构、端序、Android 版本和目标游戏版本；
- 原始 ELF、main dump、second dump、RW/RO 快照、目标设备 libc；
- 每次运行的 PID、模块 maps、ASLR 基址和 runtime-id；
- TProtect 版本字符串或可识别构建特征；
- IDA 数据库基址和导入方式。

输入 hash 改变时不得沿用旧偏移结论，除非先完成二进制差分和地址迁移验证。

## 6. Phase 1：获取真实代码载体

### 6.1 静态识别解包边界

优先定位：

- `mmap`、`mprotect`、`munmap`；
- 匿名 RW 内存写入后切换为 RX；
- 大块解密/解压循环和重定位修复；
- token wrapper、间接 `BR/BLR`、异常处理跳转；
- TProtect magic、版本字符串和嵌入 ELF。

### 6.2 动态 dump

使用内核级调试能力在最终 `mprotect(region, ..., PROT_READ|PROT_EXEC)` 或首次执行新 RX 页时停止，记录：

```text
region start/end、原权限、新权限、调用栈、线程、maps、入口寄存器
```

分别 dump main RX、second RX、相关 RO/RW 页。不要只 dump 可执行页：偏移密文表、函数指针 staging、全局 UE4 基址和动态配置通常在 RW/RO 区。

### 6.3 无动态可达性时

如果样本在环境检查处退出：

1. 先在解包完成点 dump，不依赖业务路径；
2. 通过系统调用、`mprotect` 或已知可达外调类比恢复导入链；
3. 对 worker 入口采集隔离快照，在离线环境重放；
4. 不得把手工伪造返回值产生的路径当成真机成功路径。

## 7. Phase 2：重构可分析映像

将 raw dump 重构为独立 ELF，至少划分：

```text
.text / executable load segment
.rodata
.data
.bss 或零初始化区
.dynamic/.rela/.got/.plt（能恢复多少记录多少）
```

原则：

- 原始 dump 为证据源，重构 ELF 仅为分析视图；
- section 名称是分析分类，不得冒充原始链接器布局；
- 每个重构段保留 raw file offset、static VA、runtime VA 的转换关系；
- 去花版本另建文件和 IDA 数据库，不覆盖原版；
- 所有补丁由 manifest 描述并绑定输入 hash。

对 TProtect 常见的常量不透明谓词、无效写回、克隆块和间接跳板可做保守去花。只有证明分支恒定且补丁前后有效路径等价时才修改。

## 8. Phase 3：先识别远程内存后端

这是后续所有切片的锚点。不要先全局搜大整数。

### 8.1 必查接口

静态和动态同时检查：

- `ioctl` 及自定义 `/dev/*`；
- `syscall` 包装器和直接 `SVC #0`；
- `process_vm_readv/process_vm_writev`，包括用 `syscall(number, ...)` 隐藏函数名；
- `/proc/<pid>/mem` + `pread64/pwrite64`；
- `ptrace`、`process_madvise` 或厂商扩展 syscall；
- 通过 socket、Binder 或共享内存委托其他进程读写的路径；
- 内核模块加载、设备枚举和特殊 syscall 握手。

### 8.2 不能只靠符号名

TProtect 可能使用：

- 两级 PLT/GOT；
- 带 addend 或常量混合的函数指针；
- second 区普通跳板；
- `LDR Xn,[context+slot]; BLR Xn` 通用外调模板；
- libc `syscall` 或内部直接 `SVC`。

确认导入目标时应闭合：

```text
调用点 → 本地跳板 → GOT/编码槽 → 解码公式 → libc 基址+符号偏移
```

### 8.3 通过参数语义确认 READ/WRITE

将后端归一化前，至少确认：

```text
PID/FD
目标进程地址
本地缓冲区
长度
方向
调用后的缓冲区或返回值使用
```

典型 READ 证据是：调用前清零本地缓冲区，将其地址与远端地址一同传入，调用后从本地缓冲区取值。典型 WRITE 证据是：本地已有数据，远端地址作为目的地址传入。请求码本身只能辅助，不能替代数据流证明。

## 9. Phase 4：归一化读写原语

给每个已确认包装器建立统一 IR：

```text
R8(address)
R16(address)
R32(address)
R64(address)
RF32(address)
RV3(address)             # 例如 12 字节
RBUF(address, size)

W8(address, value)
W32(address, value)
W64(address, value)
WBUF(address, source, size)
```

每个 wrapper 记录：

- 函数地址和所有克隆地址；
- 读写宽度、符号扩展规则和失败返回值；
- driver mode 分派；
- 最终 `ioctl/syscall/pread/pwrite` 边界；
- PID、FD 和对象全局来源；
- 直接 callers、间接 callers 和尾调用者。

从此以后，链分析以这些 IR 节点为终点，不再反复展开驱动协议。

## 10. Phase 5：恢复 UE4 基址发现链

### 10.1 查找模块名与 maps 解析

搜索明文、UTF-16、逐字节构造或短 XOR 解码后的：

```text
libUE4.so
/proc/%d/maps
/proc/%d/mem
r--p / r-xp / rw-p
```

从字符串引用确认是否存在：

```text
format maps path
  → fopen/open/read
  → fgets/line parser
  → strstr(module_name)
  → split '-'
  → strtoull/sscanf(..., 16)
  → return/store mapping start
```

### 10.2 区分映射类型

必须分开记录：

- 主 ELF 映射基址；
- 可执行段基址；
- 可写辅助映射；
- anonymous/bss-like 映射；
- 其他模块或由配置指定的映射。

只有解析条件和后续使用均指向 `libUE4.so` 时，才能将节点命名为 `UE4_BASE`。辅助 `rw-p` 返回值不得自动当作主基址。

### 10.3 基址传播

对返回值做前向切片，记录它被保存到哪些全局、对象字段或 TLS 槽。后续所有根链优先从这些已命名槽向外扩展。

## 11. Phase 6：恢复偏移编码算法

### 11.1 从地址参数反向切片

以每个 `R*/W*` 调用的地址参数为 sink，反向恢复：

```text
address = base + index*stride + decoded_offset
decoded_offset = F(encoded, key, state)
encoded = load(table_or_global)
```

常见 TProtect 形式包括：

- `LDR Wn,[global] → EOR Wn,Wn,Wkey → ADD Xaddr,Xbase,Wn,SXTW`；
- `MOV/MOVK` 直接构造 32/64 位明文偏移；
- 多个偏移先相加，再进行一次读取；
- VM Handler 解码常量并写入 native 上下文；
- 运行时配置字段或 getter 返回动态根偏移；
- 每个函数或每个表使用不同 key。

### 11.2 符号扩展不可省略

必须保留机器语义：

```text
UE4 + zero_extend_32(offset)
UE4 + sign_extend_32(offset)
UE4 + offset64
```

尤其是 `ADD Xd,Xbase,Wn,SXTW`，不能简写成无类型的 `base+offset`。高位偏移、负偏移和截断写入会因此产生不同地址。

### 11.3 找到密钥“来源”，不只记录值

每个 decoder 至少输出：

```json
{
  "decoder_id": "offset-family-01",
  "formula": "decoded32 = encoded32 XOR key32",
  "key_source": "instruction-immediate | global | VM-output | runtime-config",
  "key_value": "known-or-symbolic",
  "encoded_storage": ["image+offset"],
  "use_sites": ["image+offset"],
  "validation": ["static", "dynamic-snapshot", "emulation"]
}
```

不要把某一个样本中的固定 key 写入通用规则。算法族可复用，key 必须重新从当前样本恢复。

### 11.4 动态验证 decoder

在同一运行时刻读取 encoded 表、key 来源和调用前地址寄存器，检查：

```text
static_decode(encoded, key, state) == runtime_decoded
base + decoded == wrapper_address_argument
```

至少对一个根偏移和两个成员偏移验证；如果存在多个 decoder family，每族都要验证。

## 12. Phase 7：穷举偏移使用点

在 decoder 公式确认后，扫描所有符合地址形成模板的使用点，并补充明文立即数：

```text
table/global load
  → decode
  → ADD/SUB/MADD address formation
  → R*/W* wrapper
```

每个常量先分类，不能立即假设都是 UE4 根：

| 分类 | 例子 |
|---|---|
| module_root | `UE4_BASE + fixed_offset` |
| dynamic_root | `UE4_BASE + config/getter/VM_value` |
| member | `object + field_offset` |
| stride | `list + i*stride` |
| bound | 数组上限、循环次数、长度 |
| flat_component | 与另一常量相加后一次访问 |
| aux_mapping | 相对辅助映射，不是主 UE4 根 |
| unresolved | 父对象或 sink 尚不明确 |

常量表只是此阶段的索引，不能作为最终结论。

## 13. Phase 8：构建真正的内存链图

### 13.1 节点模型

使用以下节点：

```text
ModuleBase(module, mapping_kind)
DynamicValue(source)
Address(base_node, offset, index, stride, extension)
Read(width, address, backend, call_site)
Write(width, address, value_source, backend, call_site)
Cache(storage, value_node)
Condition(expression, source_site)
Unknown(reason, required_capture)
```

### 13.2 最关键规则：只有远程读取返回值才形成下一跳

以下是三级指针链：

```text
p0 = R64(UE4_BASE + ROOT)
p1 = R64(p0 + A)
v  = R32(p1 + B)
```

以下只是一次平面读取：

```text
v = R32(object + A + B)
```

判断依据是 `A` 地址形成后是否调用了返回指针的 `R64`，以及后续 base 寄存器是否来自该调用返回值。不能因为两个偏移在相邻指令中出现就画成两次解引用。

### 13.3 防止错误串链

逐条维护 SSA/版本化寄存器：

```text
x0_1 = R64(UE4_BASE + ROOT_A)
x0_2 = call dynamic_offset_getter()
x0_3 = R64(UE4_BASE + x0_2)
x0_4 = R64(x0_3 + MEMBER)
```

这里 `MEMBER` 的父节点是 `x0_3`，不是 `x0_1`。任何函数调用、寄存器覆盖、栈恢复、条件合并或全局重载都必须产生新版本。这条规则可以避免把一个固定根错误连接到后面的动态根成员链。

### 13.4 并行字段不能串行化

```text
a = R64(object + A)
b = R64(object + B)
c = R64(object + C)
```

应画为三个兄弟节点，而不是 `object+A→+B→+C`。链图必须保存共同父节点。

### 13.5 数组和容器

恢复：

```text
list pointer
count
entry stride
index source
最大边界
entry 是否再次解引用
分支筛选条件
```

标准表示：

```text
L = R64(container + LIST_OFF)
N = R32(container + COUNT_OFF)
E = R64(L + i*STRIDE), 0 <= i < min(N, LIMIT)
V = R32(E + FIELD_OFF)
```

`STRIDE`、`LIMIT` 和 `FIELD_OFF` 在 CSV 中应使用不同 role。

### 13.6 缓存和跨函数传播

如果读取结果写入全局或本地记录：

```text
p = R64(parent + A)
global_slot = p
```

后续函数使用 `global_slot+B` 时，只有写入者唯一且生命周期可证明，才把两段合并。否则命名为：

```text
CACHED_REMOTE_OBJECT(global_slot)
  → R64(+B)
```

并将“捕获 global_slot 写入者和值”列为动态补证要求。

## 14. Phase 9：单独恢复写链

写链比读链要求更严格。对每个 `W*` 同时做：

1. 对目的地址反向切片，必须闭合到 UE4 根、远端对象或明确的 unresolved 节点；
2. 对写入值反向切片，说明来自配置、本地计算、另一远端读取还是常量；
3. 记录宽度、循环范围、条件和失败处理；
4. 检查是否为结构体整体写入，而不是单字段写入；
5. 动态验证时默认只观测参数，不主动执行未知写入。

标准表示：

```text
src = R32(source_object + i*4)
if condition(src):
    W32(destination_object + i*4, src)
```

没有目的地址生产链时，只能报告“存在远程写实现”，不能列入“已确认 UE4 写偏移”。

## 15. Phase 10：处理由 second VM 产生的地址

当 native 反向切片停在 VM 上下文槽时：

1. 定位 main→second token wrapper 和 VM dispatcher；
2. 捕获 VM 入口的 `X0-X30、SP、PC、TPIDR_EL0`；
3. 保存记录流、上下文页、TLS、相关 heap 页和函数指针槽；
4. 静态恢复 Handler 记录长度、滚动密钥和下一 Handler 公式；
5. 将已确认 Handler 归一化为 `LOAD/STORE/XOR/ADD/SUB/外调` IR；
6. 从 VM 输出槽前向追踪到 native `R*/W*` 地址参数；
7. 用独立后续 trace 验证，不允许静态重放读取未来动态事件。

如果重放缺页，应返回结构化 `missing_memory`，不得自动补零后继续并宣称链成立。普通 second PLT stub 不进入 VM Handler 分析。

## 16. Phase 11：动态实例化和验证

### 16.1 推荐断点

优先在以下边界采集：

- UE4 maps 解析函数返回；
- 每个 `R*/W*` wrapper 入口和返回；
- libc `ioctl/syscall/pread64/pwrite64` 或直接 `SVC`；
- driver mode 初始化、PID/FD 设置；
- 动态偏移 getter；
- 缓存远端对象的全局写入；
- second VM 入口、外调出口和返回 continuation。

### 16.2 每个读事件必须记录

```json
{
  "runtime_id": "...",
  "pid": 0,
  "tid": 0,
  "backend": "ioctl|process_vm_readv|proc_mem|other",
  "wrapper": "image+offset",
  "call_site": "image+offset",
  "target_pid": 0,
  "address": "0x...",
  "size": 8,
  "result": "0x... or data_hex",
  "registers": {},
  "stack_snapshot": {},
  "maps_hash": "..."
}
```

### 16.3 静态链验证

对一条链逐跳检查：

```text
observed_address_0 == UE4_BASE + decoded_root
observed_address_1 == result_0 + member_1
observed_address_2 == result_1 + member_2
...
```

如果只命中 leaf wrapper 而没有捕获上游返回值，只能验证局部成员地址，不能声称整条链动态闭合。

### 16.4 动态不可达时的替代验证

按证据强度排序：

1. 真实入口状态 + Unicorn 执行到外调边界；
2. 独立快照上的离线请求结构验证；
3. 同构可达系统调用证明导入/外调机制；
4. 纯静态 SSA/切片；
5. 经验推断。

报告必须注明采用哪一级。模拟只能确认地址和参数构造，不能证明真实驱动成功完成访问。

## 17. 机器可读链图规范

建议 `ue4-memory-chains.json` 使用以下最小结构：

```json
{
  "schema": "reflow.ue4-memory-chains/1",
  "sample_sha256": "...",
  "images": {},
  "backends": [],
  "decoders": [],
  "chains": [
    {
      "chain_id": "chain-001",
      "root": {
        "kind": "module_fixed|module_dynamic|cached_object|function_arg|aux_mapping",
        "module": "libUE4.so",
        "base_source": "image+offset",
        "offset": "0x... or symbolic",
        "confidence": "High"
      },
      "nodes": [
        {
          "id": "n0",
          "parent": "root",
          "operation": "R64",
          "offset": "0x...",
          "index": null,
          "stride": null,
          "address_extension": "sxtw|uxtw|64",
          "wrapper": "image+offset",
          "call_site": "image+offset",
          "condition": null,
          "evidence_ids": []
        }
      ],
      "unresolved_inputs": [],
      "dynamic_validation": {
        "status": "confirmed|partial|not-observed",
        "runtime_ids": []
      }
    }
  ]
}
```

`ue4-offsets.csv` 至少包含：

```text
offset,role,decoder_id,encoded_value,storage,chain_ids,parent_node,
operation,width,use_sites,backend,confidence,evidence_ids
```

一个 offset 可以对应多个 `chain_ids`；同一数值在不同对象类型上复用时不得合并为单一语义。

## 18. REFlow 操作建议

优先使用框架原语，不创建一次性 `find_xxx.py`：

```powershell
.\reflow.ps1 --project .\profiles\<sample>.toml static index --image main
.\reflow.ps1 --project .\profiles\<sample>.toml static calls --image main --indirect
.\reflow.ps1 --project .\profiles\<sample>.toml static slice main <offset> --direction backward --window 128
.\reflow.ps1 --project .\profiles\<sample>.toml static pattern .\patterns\<definition>.toml --image main
.\reflow.ps1 --project .\profiles\<sample>.toml dynamic normalize <raw-trace> <trace.jsonl> --summary <summary.json>
.\reflow.ps1 --project .\profiles\<sample>.toml evidence add --kind static --summary "..." --path <artifact>
.\reflow.ps1 --project .\profiles\<sample>.toml evidence promote <claim-id> <confidence> --evidence <id>
.\reflow.ps1 --project .\profiles\<sample>.toml report build --output <report.md> --title "UE4 memory chains"
```

如果现有 Pattern DSL 无法表达跨基本块 SSA、调用返回值版本化或远端链图，应把它实现为 REFlow 可复用核心能力并添加单元测试，而不是在项目目录堆积临时脚本。

## 19. 常见误判清单

提交结论前逐项排除：

- 把所有大整数都当成 UE4 偏移；
- 把成员偏移、数组步长、边界和根偏移混为一类；
- 把相邻出现的偏移强行串成指针链；
- 忽略函数调用后寄存器已被覆盖；
- 将兄弟字段画成连续解引用；
- 忽略 `SXTW/UXTW`、32 位截断或高 32 位提取；
- 仅因位于 second 区就认定是 VM；
- 把字符串 XOR key 当成偏移 key；
- 把一个 decoder family 的 key 套到所有函数；
- 仅凭 ioctl request 数字命名 READ/WRITE；
- 把输入设备、网络或终端 ioctl 统计成驱动内存访问；
- 把 `/proc/<pid>/mem` 的启动期 pread 当成游戏读取；
- 把辅助 `rw-p` 映射当成 `libUE4.so` 主基址；
- 把动态配置快照中的零值当成真实游戏偏移；
- 用未来 trace 页面补静态入口快照后仍声称“仅凭入口状态预测”；
- 没有驱动实现时猜测内核内部使用的具体读写技术；
- 未观察到 `init_module` 就绝对断言样本永远不会加载模块。

## 20. 验收标准

只有满足以下条件，任务才可标记为完成：

### 20.1 偏移完整性

- 已枚举所有确认 `R*/W*` wrapper 的直接调用；
- 已审计间接调用、尾调用和 second VM 输出槽；
- 每个已知 decoder family 的表/全局使用点均已扫描；
- 明文 `MOV/MOVK/ADD` 偏移已与编码偏移合并；
- 未覆盖域单独列出。

### 20.2 链完整性

- 每条根链起于 `UE4_BASE`、动态根、缓存对象或明确 unresolved 节点；
- 每次解引用均对应真实 `R64` 或等价远端读取；
- 每个 leaf 标明操作宽度和调用点；
- 数组索引、步长、边界和条件完整；
- 写链同时闭合目的地址和数据来源。

### 20.3 验证完整性

- decoder 公式有静态测试向量；
- 每个远端后端至少完成一次参数边界验证；
- 至少一条固定根链逐跳动态验证，或明确说明设备/业务路径阻塞；
- 静态预测使用的输入与动态验证 trace 相互独立；
- 产物携带输入 hash、schema 和 runtime-id；
- REFlow 单元测试、项目 recipe 和 acceptance regression 通过。

## 21. Agent 执行顺序摘要

```text
1. doctor + hash + 地址空间登记
2. dump main/second/RW/RO + maps
3. 重构 ELF，保留原始证据
4. 解析导入和直接 SVC
5. 确认并归一化 R*/W* wrapper
6. 恢复 libUE4.so maps 解析与基址全局
7. 从 wrapper 地址参数反向恢复 decoder
8. 穷举编码和明文偏移使用点
9. 用 SSA 将读取返回值逐跳连接成图
10. 单独闭合写目的地址和数据来源
11. 对 VM 产生的地址做入口快照和 Handler 重放
12. KernelDBG 捕获地址、返回值和条件，逐跳验证
13. 输出 JSON 图、CSV 索引、报告和未覆盖域
14. 跑回归；只保留稳定结论和可复用框架能力
```

核心原则只有一句：**先把远程读写调用归一化为可识别的 sink，再从 sink 反向恢复地址、从 R64 返回值正向连接下一跳；常量表是索引，带父子关系、访问宽度和证据的地址图才是最终结果。**
