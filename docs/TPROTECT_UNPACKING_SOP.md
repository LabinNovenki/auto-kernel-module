# T-Protect 系列样本：保护原理与脱壳 SOP

版本：1.0 · 整理日期：2026-09-28 · 适用对象：后续分析 Agent

本文件基于 **Zenith0704 与 Fuzz_Cheat v3.0 两次分析**整理。本文统一用 T-Protect 指代这组样本的保护体系；实际识别字符串为 `T-Protector`。目标是获取有来源记录、可在 IDA/离线模拟器中分析的真实运行时载荷，交付内存快照、地址映射和分析 ELF。

本文整理时只读取历史材料、核验文件并进行离线重构，不重新启动样本。文中动态结果均属于历史采集，通用操作建议不等于两个样本都已逐项验证。

## 1. 先明确“完成脱壳”的含义

这两例的有效方法是：**让保护器完成载荷释放，在后续自修改和权限调整完成的可验证边界暂停，再按实际 maps 导出代码与数据，重建分析视图。** 不需要先恢复整套 VM ISA 才能取得主要代码。

区分三个交付目标：

| 目标 | 本 SOP 的要求 |
|---|---|
| 运行时脱壳 | 取得目标载荷、相关数据、maps、寄存器和证据清单；明确缺页与未覆盖范围 |
| 去混淆/去虚拟化 | 脱壳后的独立工作；恢复间接控制流、Handler、记录解码与语义 |
| 恢复可独立运行的 ELF | 额外工程；需恢复启动、重定位、导入、TLS、初始化等，不能由“IDA 能打开”推导完成 |

`analysis.elf` 是合成分析容器，不能直接称为“原程序完整修复版”。主区仍含密文、VM 记录、间接跳转或较高熵，并不自动表示脱壳失败。

## 2. 两个样本的证据基线

### 2.1 身份与版本

| 项目 | Zenith0704 | Fuzz_Cheat v3.0 |
|---|---|---|
| 原始分析对象 | 独立文件 `Zenith`；APK 负责部署/启动等 | `Fuzz_Cheat_v3.0.sh`，扩展名虽为 `.sh`，文件实际为 ELF |
| 文件头实测 | ELF64、little-endian、AArch64、ET_DYN | ELF64、little-endian、AArch64、ET_DYN |
| 原始文件大小 | 32,074,248 字节 | 46,207,256 字节 |
| 保护器版本输出 | `1.0.24` | `1.0.25-465D5718` |
| 原始 ELF `e_entry` | `0x316CC7C` | `0x3670060` |
| 解包载荷定位 | main + second + RO/RW | stage2 的 7 个最终映射 |
| 历史解包基址举例 | `0x2B0000000`、`0x770000000` 等 | 最终导出实例 `0x840000000`；另一次 trace 为 `0x6E0000000` |

2026-09-28 对现存文件重新计算的 SHA-256：

```text
Zenith
0016a2f427cfce824cbd89d3ca4469b8a03fabfb8c02bd6faedaab98ff4fff16

Fuzz_Cheat_v3.0.sh
02493866d65264261f8caee1b29e8c4baeae2f76bc05f682b1d248939dd40246

zenith-unpacked-code-main.bin
d7fdfa552dbf92e0b878d6c8f490d18653cf76789e6ac10b80a153e4fbacc701

zenith-unpacked-code-second.bin
f160e6a823bbef854a5eb30c9e86f2a052e90eea73edd9371f89617900c4bc5a

fuzz-cheat-stage2-live.elf
4a6ea286dacbe8bda4b335252a398c04fe6d1c71aa6c5f708e2d7398935ba5b7
```

版本来源：[Zenith 启动流报告](../../output/docs/current/Zenith_code-main角色与当前启动流_20260903.md)、[Fuzz 历史 stdout](../../../../Fuzz_Cheat/analysis/.work/fuzz-testcard.stdout)。版本号可作为特征，不能单独证明同版本所有样本采用相同布局或算法。

### 2.2 Zenith 的已知布局

下表使用 2026-08-19 second 导出报告的相对布局，`B = 本次 UnpackBase`，区间均为左闭右开。

| RVA 范围 | 权限 | 内容/导出情况 |
|---|---|---|
| `0x0–0xC8B000` | RX | main 原生代码、数据、字符串及嵌入模块；已有 main dump |
| `0xC8C000–0xC8E000` | RW | 小型数据区；已有 rw0 dump |
| `0xC8E000–0xCA6000` | R | 该次运行合并的 RO；已有 ro0 dump |
| `0xCA8000–0xE5E000` | RW | 大型运行时数据；已有 rw1 dump |
| `0xE60000–0x13D4000` | RX | second；已有完整 `0x574000` 字节 dump |
| `0x13D4000–0x13D6000` | RW | second 后数据，不能因主分析 ELF 未收录就忽略 |
| `0x13D9000–0x146B000` | RW | 后续状态区，按实际依赖采集 |

另一轮 maps 曾将 `0xCA1000–0xCA2000` 单独标为 RX，不能将不同轮次的权限表拼成同一快照。表中间隙也不能自动补成“真实零页”。当前合成 Zenith ELF 未覆盖表中所有区域。

main 首部是 `T-Protector\0`，不是 ELF magic；`main+0x3411A0` 才是一个内嵌 `libgyro.so` 的 ELF 起点。提取它只得到辅助模块，不等于取得主载荷。来源：[main 角色报告](../../output/docs/current/Zenith_code-main角色与当前启动流_20260903.md)、[second 导出报告](../../output/docs/history/zenith-unpacked-code-second_DUMP报告.md)。

### 2.3 Fuzz 的最终 stage2 布局

以下数据来自同一导出实例：`B = 0x840000000`，maps 文件为 `fuzz-7061.maps`。

| RVA | 大小 | 权限 | 用途分类 |
|---|---|---|---|
| `0x0` | `0xD4B000` | RX | 主代码/混合内容 |
| `0xD4B000` | `0x19000` | R | 只读数据 |
| `0xD64000` | `0x1000` | RX | 小型执行页 |
| `0xD65000` | `0x4000` | R | 只读数据 |
| `0xD69000` | `0x1A7000` | RW | 运行时数据 |
| `0xF10000` | `0xF0F000` | RX | 第二大型执行区 |
| `0x1E1F000` | `0x95000` | RW | 后续运行时数据 |

7 段总覆盖 `0x1EB4000` 字节。重构 manifest 采用 `entry_rva=0x5112C4`；这里只将其称为**既有分析 ELF 的入口设置**，不宣称它就是原始 OEP。

Fuzz 原始 stage2 首段同样以 `T-Protector\0` 开头。合成 ELF 在独立前导页放置 ELF 头，首段原始内容从文件 offset `0x1000` 开始保留；不能通过把 raw 首四字节改成 ELF magic 来完成重构。

早期 `.work/legacy-artifacts/fuzz-cheat-unpacked.manifest.json` 对应原始保护层附近的映像，`base=0x5B7B3C8000`、`entry=0x3670060`；不能把该产物当作最终 stage2。

来源：[最终 manifest](../../../../Fuzz_Cheat/analysis/output/fuzz-cheat-stage2-live.manifest.json)、[同轮 maps](../../../../Fuzz_Cheat/analysis/.work/fuzz-7061.maps)、[早期 manifest](../../../../Fuzz_Cheat/analysis/.work/legacy-artifacts/fuzz-cheat-unpacked.manifest.json)。

## 3. 基本原理：为什么运行时导出有效

### 3.1 保护层与真实载荷分离

两例可用以下模型理解，但其中具体解密/解压算法及完整重定位过程尚未全部恢复：

```text
磁盘 ELF：保护器入口、编码数据、引导控制流
  → 原始映像内部展开/匿名执行阶段
  → 为载荷建立新的映射
  → 写入或变换载荷，准备运行时指针/导入
  → 分区设置 RX / R / RW
  → 进入载荷，可能继续自修改和局部权限切换
  → 原生代码、VM Handler、外部调用共同执行
```

CPU 最终需要取得可执行指令及其输入状态。动态脱壳利用这一时刻取得真实字节，因此可以先绕开“从磁盘密文完整还原保护器算法”这项更大的任务。它不会自动消除已释放载荷中的虚拟化和字符串编码。

必须分开登记“原始保护层的匿名执行页”和“新释放的主载荷”。匿名 RX、`[anon:.bss]` 标签、大尺寸映射或字符串数量都只能作线索；最终通过内容、布局、执行 PC 和数据引用共同确认。

### 3.2 首次 RX 不等于最终稳定

Fuzz 的一份实际 trace 显示：先申请 `0x1EB5000` 字节 PROT_NONE 区域，分段启用写权限；主区与第二大区先变成 RX，随后 stage2 自身再次把部分范围切到 RWX，处理后切回 RX，最后调整 RO 与小型执行页。

该轮 `B=0x6E0000000`，关键记录见 [fuzz-mode0-key.strace](../../../../Fuzz_Cheat/analysis/.work/fuzz-mode0-key.strace)：约第 4342–4353 行为分配/初始化，12366–12391 行为执行权限与后续切换。申请大小和最终 7 段 dump 大小相差 `0x1000`，不能未经当轮 maps 核对就补出额外一页；该 trace 也不能与 `B=0x840000000` 的 dump 合并成同一运行时间线。

所以停机条件应是“所需区域已经释放、后续变换已达到当前分析目标的稳定边界”，而不是“见到一次 `mprotect(..., RX)`”。若存在按需解密，则逐路径补采不同阶段的快照，并注明覆盖范围。

### 3.3 脱壳后仍有 VM 与导入混淆

Zenith 已确认 token wrapper 选择记录流，VM2 使用 `X20` 指向记录、`X3` 保存滚动状态、`X10` 指向下一 Handler、`X12` 指向上下文。原始 ELF 内另一层历史模型使用 `X1/W16/X27/X5`，二者不能混用。Fuzz 的寄存器模型必须另行恢复。

控制转移可能是 `BR/BLR`、尾跳、返回 continuation；second 内也有普通 PLT/导入跳板。因此不能按区域名称把每条代码都解释成 VM，不能无条件以 `LR-4` 命名真实调用点。字符串 XOR、业务数据编码和 VM 滚动密钥也不能合并成“一个通用解密 key”。来源：[Zenith 内部结构报告](../../output/docs/current/Zenith_虚拟机结构与调试分析报告_内部版.md)。

## 4. Agent 开始工作前的输入与预检

### 4.1 固定输入

每轮建立独立 `runtime_id`，至少登记：

- 原始文件路径、大小、SHA-256、架构、端序、ELF 类型与入口字段；设备实际执行文件的 SHA-256。
- Android/内核版本、设备页大小、libc/linker 文件或 build-id、调试工具版本。
- PID、TID、进程启动标识、采集时间、暂停原因与是否暂停所有相关线程。
- 完整 maps、原始模块基址、解包区基址、各区域权限和地址范围。
- 样本是否修改过、是否人工改过寄存器/返回值；修改运行与原始运行分开保存。

原始样本只读保存；重新采集与重构输出使用新目录。不要为取得 dump 默认修改认证或业务判断；两例均应优先寻找业务失败之前已经存在的载荷。

### 4.2 REFlow 入口

在 `analysis_tools/REFlow` 下使用 [Agent 工作规范](AGENT_WORKFLOW.md)。以下是**执行新分析时的命令模板**，`<sample>.toml` 需替换为当前配置：

```powershell
.\reflow.ps1 --project .\profiles\<sample>.toml doctor --require static --require emulation
.\reflow.ps1 --project .\profiles\<sample>.toml doctor --require dynamic --kerneldbg
.\reflow.ps1 --project .\profiles\<sample>.toml project status
.\reflow.ps1 --project .\profiles\<sample>.toml dynamic tools --name kerneldbg_memory_read
```

只做历史材料整理时无需连接设备；计划新采集时必须验证动态端。已有 `zenith.toml` 的设备序列号、KernelDBG 发布路径、libc 偏移和索引范围均属历史配置。尤其 main 默认仅索引 `0x0:0x4000`，second 仅索引 `0x0:0xA2000`，并不是整个镜像的代码边界。

## 5. Phase A：定位真正的释放阶段

### A1. 静态初筛

1. 读取文件头与 PT_LOAD；不要按扩展名决定分析器。
2. 记录原始入口、导入、间接跳转、`mmap/mprotect/munmap` 候选，以及直接 `SVC`。
3. 搜索 `T-Protector`、版本输出、嵌入 ELF，但同时检查引用/执行证据。
4. 用已有 maps 对照原始 ELF 周围匿名页；将外层映像和后续独立载荷分开命名。

Zenith 可复核的原始映像锚点为 `0x316CC7C`、阶段点 `0x4E135C0`；它们只适用于当前 hash。`__imp_mmap` / `__imp_mprotect` 的旧命名是定位线索，仍应沿调用链确认真实目标。

### A2. 动态发现

优先从进程启动捕获，观察以下事件并保存参数和返回值：

| 事件 | 观察内容 |
|---|---|
| `mmap` 返回 | 返回基址、长度、权限、flags、文件来源；仅凭基址变化不能证明是否使用 MAP_FIXED |
| `mprotect` 入口/返回 | 地址、长度、旧/新权限、返回值、调用线程、调用来源及之后的 maps |
| 首次执行新区域 | PC、分支来源、寄存器、区域归属 |
| 已知载荷外调 | `puts/printf/write` 等参数及代码来源，证明已经进入载荷 |
| `munmap`/退出 | 防止在所需页消失后才开始导出 |

在 AArch64 函数调用边界，`mprotect(addr,len,prot)` 的前三个参数通常在 `X0/X1/X2`；直接 syscall 应核对 `X8` 和调用 ABI。只对 libc 下断可能遗漏保护层直接系统调用，应按需要观察 `SVC` 或系统调用事件。

必须区分入口命中与成功返回。`mprotect` 成功返回 0，作用于覆盖请求区间的页，起始地址须满足系统页对齐；长度不一定已经向页大小取整。返回后用 maps 确认实际范围与权限，不要直接用原始 length 当导出区间。参见 [Linux mprotect 文档](https://man7.org/linux/man-pages/man2/mprotect.2.html)。

### A3. 选择停机点

按以下优先级选择当前样本可达且能证明阶段的边界：

1. 已确认最后一轮载荷变换/权限调整之后的 continuation。
2. 新载荷稳定后首个可识别的原生函数入口或外部调用。
3. 环境错误输出之前或其外调边界，只要此时所需载荷已完整释放。

Zenith 的成功实例是在 libc `puts` 停机后导出 second：当轮 `B=0x770000000`，`X0=B+0xFADE7`，`LR=B+0x48D19C`。历史 `puts=libc_base+0x9425C` 只适用于对应 libc，当前设备必须重新解析。

暂停后检查：载荷区域存在、关键字节可读、已知入口能正确反汇编、调用参数能指向对应数据；必要时在另一个后续边界复核代码页，区分正常可变 literal 与未完成解密。仅停止一个线程不保证整个进程内存一致；若无法全线程冻结，在清单中注明一致性限制。

自动化等待必须检查当前版本对应的 `outcome/matched`、PID/TID 与 stop 标识。超时、未匹配或服务端断连不等于暂停成功；不得沿用旧 stop_id 继续读取“同一现场”、写寄存器或恢复线程。

### A4. 何时停止追求业务启动

环境检查失败、没有完整业务依赖，并不阻止已经释放的代码被导出。Zenith 输出环境异常之前已有 main/second。先完成 dump，再决定是否需要进一步分析该判断。人工改变状态获得的后续路径必须标为修改运行，不能当作原样本自然执行证据。

## 6. Phase B：统一地址空间

每条地址必须带映像名，或带 `runtime_id`。推荐记法：`original+offset`、`main+offset`、`second+offset`、`stage2+RVA`。

```text
B                   = 当前运行的载荷基址
RVA                 = runtime_address - B
runtime_address     = B + RVA
region_file_offset  = RVA - region_start_rva

Zenith second：
runtime_address     = B + 0xE60000 + second_offset
analysis_ELF_VA     = 0xE60000 + second_offset
历史 canonical VA   = 0x2B0000000 + 0xE60000 + second_offset
```

例如 `second+0x7558` 对应合成 ELF 的 `0xE67558`；在 `B=0x770000000` 时是 `0x770E67558`。这些坐标表示同一位置，不能相互直接相加。

对于标准文件映射，先根据 **maps 的文件 offset 与匹配 PT_LOAD** 求 load bias，再使用 `runtime=load_bias+ELF_VA`。不要一律减最低 `p_vaddr`，也不要一律把最小 maps 起点当通用 bias；保护器重映射可能不满足简单模型，应以入口/代码字节验证。本项目 Zenith 已有经验证的原始模块地址约定，但不能直接套用到新样本。

重构 ELF 的文件偏移由 PT_LOAD 决定：

```text
ELF_file_offset = p_offset + (ELF_VA - p_vaddr)
适用范围：p_vaddr <= ELF_VA < p_vaddr + p_filesz
```

ELF VA 与 ELF 文件偏移通常不相等。装载段还需满足文件/内存尺寸和对齐约束，参见 [ELF Program Loading](https://gabi.xinuos.com/elf/07-pheader.html)。

**跨运行合并限制：**给 IDA rebase 只能调整分析坐标，不能保证 raw dump 内的绝对指针、heap 地址、TLS 指针自动变成新运行的值。Zenith 历史 main 与 second 来自不同运行；可以按 RVA 做静态导航，不能不加说明地用于同一真实入口重放。

## 7. Phase C：导出内存与现场状态

### C1. 导出集合

至少导出目标载荷的全部 RX、相关 RO/RW、小型执行页与后续状态区。以 maps 为准逐段保存，不只取“最大的 RX”。VM 重放另需入口记录流、上下文、栈、TLS、heap 对象和被引用的可变 literal。

在同一暂停现场保存：

```text
maps + runtime_id + PID/TID/进程启动标识
PC、SP、X0–X30、PSTATE/NZCV；可用时 TPIDR_EL0
暂停点和线程冻结范围
regions：start/end、RVA、permissions、文件名、SHA-256
chunks：address、requested、bytes_read、状态、SHA-256
```

### C2. 分块读取

优先使用可报告真实 `bytes_read` 的调试器内存读取接口。Zenith second 的历史成功配置是 `kerneldbg_memory_read(method=kernel)`，每块 `0x40000`（256 KiB），共 22 块，最后 `0x34000`（212,992）字节；全部长度满足请求。块大小只是一条经过验证的实例，应服从当前接口上限。

```text
对每个 maps 区间 [start,end)：
    cursor = start
    while cursor < end:
        requested = min(chunk_limit, end-cursor)
        data, bytes_read, status = read_memory(cursor, requested)
        要求成功状态、bytes_read == requested、len(data) == requested
        保存原始块及地址/hash；cursor += requested
    按地址顺序合并；校验总长度 == end-start
```

失败时保留错误和缺口，按当前接口能力缩小块或重新采集；不允许以零填充冒充成功读取。若工具返回 hex/base64，要按其真实响应字段解码，避免把 JSON、文本换行或截断输出写入 `.bin`。

用于通用重构的每个最终区域文件名必须包含：

```text
rva-<十六进制RVA>-size-<十六进制完整maps区间大小>
例：fuzz840-rva-00f10000-size-00f0f000.bin
```

chunks 保存在子目录；区域目录顶层只放完整区域文件。当前重构器不会递归拼块，也不会为拆分块自动寻找包含它的 maps 项。

### C3. 区分恒定代码与可变数据

RX 页仍可能包含运行时指针。离线重放时，同轮入口快照应覆盖旧镜像中的可变 literal。未知读页必须报告 `missing_memory`，不能默认补零后声称重放成立。

Zenith 已遇到 TLS 缺页、带 top-byte tag 的指针以及旧运行 literal。指针 tag 处理须与当前设备语义一致，保留原值与规范化值；不要对所有 AArch64 指针无条件套 `0x00FFFFFFFFFFFFFF` 掩码。只写目标页的建模例外，也不能把尚未采集的旧内容当成真实零值。

## 8. Phase D：重建可分析 ELF

### D1. 新样本优先使用按 maps 重建的工具

工具：[rebuild_mapped_aarch64_elf.py](../tools/rebuild_mapped_aarch64_elf.py)。它为每个输入区域建立 PT_LOAD 和分析 section，保留 RVA 与 R/W/X 权限，输出 AArch64 ET_DYN。

使用前确认以下实际约束：

- 文件名的 `RVA/size`、文件实际大小、maps 中的区间必须完全匹配。
- maps 和 `--base` 必须属于同一运行；目录中不能混入其他运行的区域或重复/重叠区间。
- 代码使用 `PAGE=0x1000` 作为生成 ELF 的对齐单位；先核对当前输入满足对齐约束，不把它视为设备页大小自动检测。
- 工具按目录文件名排序，不自动审计 RVA 排序/重叠；采用统一零填充的 RVA 文件名，并检查生成的 PT_LOAD 按 VA 递增。
- 工具不恢复原始导入、动态重定位、TLS、初始化数组或真正 OEP，也不扫描绝对指针进行 rebase。
- `--flat-output` 会将区域之间的空洞填零；如使用它，必须另存有效区间表，模拟器不能把填零空洞当成真实快照。
- 输出 manifest 是布局清单，不包含完整证据 hash 与缺页状态；另建采集清单。
- 预先创建 manifest 所在目录；工具不会单独为 manifest 自动创建父目录。

### D2. Fuzz 已有证据的离线复现命令

下列命令从 `analysis_tools/REFlow` 执行，读取既有快照，不连接设备。输出到新目录，避免覆盖已交付 ELF。

```powershell
$fuzzRoot = (Resolve-Path '..\..\..\Fuzz_Cheat').Path
$reviewDir = Join-Path $PWD ('projects\fuzz-cheat\.reflow\unpack-review-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $reviewDir -Force | Out-Null

py -3.10 .\tools\rebuild_mapped_aarch64_elf.py `
  --ranges-dir (Join-Path $fuzzRoot 'analysis\.work\unpacked840-ranges') `
  --maps (Join-Path $fuzzRoot 'analysis\.work\fuzz-7061.maps') `
  --base 0x840000000 `
  --entry 0x5112c4 `
  --output (Join-Path $reviewDir 'fuzz-cheat-stage2-analysis.elf') `
  --manifest (Join-Path $reviewDir 'layout.manifest.json')

if ($LASTEXITCODE -ne 0) { throw '重构失败，请检查输入与错误输出。' }
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $reviewDir 'fuzz-cheat-stage2-analysis.elf')
```

预期：7 个 PT_LOAD、10 个 section（包含空 section 和分析元数据），文件大小 32,199,608 字节；对应现存输入与工具版本时，ELF hash 应为第 2.1 节所列 `4a6ea286...35ba5b7`。输出路径改变会改变 manifest 的路径字段，不影响 ELF 内容。新样本不能沿用上述 `--base/--entry`。

**本次文档整理已完成离线复现：**在系统临时目录用上述输入重构，独立解析 7 个 PT_LOAD，检查类型、RVA、权限、文件/内存大小、对齐和源字节，全部通过；生成 ELF 与既有交付文件逐字节一致。该验证只证明重构可复现，不补足历史采集阶段或 OEP 的证据。

若实际入口未知，可按工具默认 `--entry 0` 生成分析容器，并明确 `entry_status=unknown`；不能因为 e_entry 已填写就称其为 OEP。

### D3. Zenith 专用历史重构器的边界

[rebuild_raw_aarch64_elf.py](../tools/rebuild_raw_aarch64_elf.py) 名称虽通用，当前实现实际硬编码 Zenith 文件名、区域切分、`second_offset=0xE60000` 和一组分析符号。

它读取 main、ro0、rw1、second 四份内容，**没有读取 rw0 的真实字节，而将对应 `0x2000` 区域表示为 NOBITS/BSS**；也没有把全部 second 后 RW 区纳入载荷。故其输出适合现有项目导航，不能作为“完整原始内存快照”，更不能原封不动处理 Fuzz 或新样本。

为新样本做通用脱壳时，使用 D1 工具并保留真实 RW 字节；`.text/.rodata/.data` 命名只是按权限进行的分析分类，不能冒充原始编译器 section。需要原始数据与代码进一步分离时另做分析，不在证据 dump 上修改。

### D4. IDA 导入与最低限度修复

1. raw 导入选择 AArch64 little-endian，并写明采用的区域基址；合成 ELF 推荐保持 VA=RVA 的统一坐标。
2. 先核对已观测入口和普通调用点的机器码，再从锚点创建代码/函数。
3. 将字符串、常量池、记录流与代码分开标注；不要把 RX 的每个字节强制定义为指令。
4. 按“调用点→跳板→指针槽/解码→当前 libc 符号”恢复导入名称。
5. 内嵌 ELF 单独提取并按其头表范围验证；不要只按一个 PT_LOAD 的末端裁剪，导致遗漏需要的节表/字符串表。
6. 去花或修补仅写入派生副本，保存原位字节、替换字节、输入 hash、原因与验证结果。

## 9. Phase E：证明脱壳结果可信

### E1. 文件与布局验证

- 每个区域长度等于 maps 的 `end-start`；分块连续，无重复、无遗漏、无短读。
- 每个 PT_LOAD 的内容逐字节等于对应 raw dump，权限和 RVA 与采集清单一致。
- PT_LOAD 无意外重叠；`p_filesz <= p_memsz`；offset/VA 满足声明的对齐关系；文件边界合法。
- manifest、maps、寄存器、内存来自同一运行/暂停点；若历史合并视图存在例外，逐项列出。
- 任何补零区域、缺页、未导出区域与未知入口都显式标记。

### E2. 代码与运行证据验证

至少选择三类锚点：一个真实执行入口/continuation、一个普通原生调用点、一个数据引用点。检查现场字节与 dump 相同，反汇编与寄存器/参数一致，地址转换无偏差。

Zenith 的参考组合：main 的 `puts` 调用/字符串、second 的 `0x7558` wrapper、相邻 maps。`T-Protector` magic、正常字符串、熵值和“IDA 成功载入”只能辅助，不能替代执行锚点。

主载荷仍在变换时，报告 `partial`；只覆盖当前已释放页面时，不宣称全部延迟路径已经解开。重放成功也需注明比较了 PC/状态还是完整内存副作用。

### E3. 最小完成判据

```text
目标代码载体已通过执行/数据证据确认
AND 目标区域已按 maps 完整读取并验证
AND 地址转换、权限和来源清单可复核
AND 分析 ELF 内容与 dump 一致
AND 缺口与适用范围已说明
```

满足上述条件可交付“约定范围内的运行时脱壳结果”。完整业务启动、完整 VM 还原和独立可运行 ELF 的状态分别报告。

## 10. 工具编排：避免复用旧配方时踩坑

当前工具能力以源码和当前 `tools/list` 为准，不以历史聊天或文件名为准。

| 入口 | 当前行为 | 注意事项 |
|---|---|---|
| `reflow ... dynamic run calls.json --output result.json` | 顺序执行 `[{"tool":"...","arguments":{...}}]`；支持 `$ref/$add/$and`；等待伪调用为 `__sleep__` | `$ref` 仅引用本批前序调用已解包的结果，索引从 0 开始；先核对响应结构 |
| `reflow ... dynamic tools --name ...` | 查询 MCP 工具 schema | 新采集前核对版本和字段 |
| `tools/mcp_stdio_session.py` | 简单 stdio 调用；支持特殊 `tools/list` 和 `$sleep` | 不展开 `$ref/$add/$find_region`；不能直接运行 REFlow 动态配方 |
| 旧 `analysis_tools/kerneldbg_calls.json` 等 | 包含历史样本地址及 `$find_region` 等表达式 | 当前 `dynamic.py` 未实现 `$find_region/$read_u64`，不得直接照搬 |
| `stackplz_stop_after_zenith_rx.json` 等 | 历史 mprotect 参数过滤配置 | 不含完整启动/停机流程；文件名不能证明“返回后成功冻结” |

推荐将“启动→阶段观察→验证 maps→停机→读取→导出”按依赖组织为有界调用批次，并保存每批结果。需要计算区域选择时，用已验证的实际返回值生成后续参数，或扩展可复用原语；不要把客户端不支持的表达式原样发给服务端。

当前每次 `dynamic run/call/tools` 都会启动独立 stdio MCP 服务端进程，结束后终止它。**启动、断点设置、等待命中与内存读取等依赖操作应由同一仍存活的客户端会话编排。** 跨 CLI 调用不保证保留已连接进程、断点与暂停状态；必须拆批时，重新初始化/连接，按当前 schema 打开目标进程，复核进程启动身份、PID/TID/stop 标识和 maps，再重建参数。不能重新启动样本后沿用旧基址或断点 ID。

`dynamic run` 当前只有顺序执行和引用展开，没有条件判断或暂停状态守卫。等待后应在持久会话中检查真实结果，或先扩展明确的守卫原语，再决定后续操作。中途报错可能没有完整 `--output` 文件，关键阶段证据应及时落盘，不只依赖整批成功结束。

可复制的调用文件结构仅如下，实际工具参数须来自当前 schema：

```json
[
  {"tool": "kerneldbg_initialize", "arguments": {}},
  {"tool": "kerneldbg_device_connect", "arguments": {"serial": "替换为当前设备"}}
]
```

此示例只初始化连接，不会自动完成启动、暂停或脱壳；CLI 结束后也不提供可供下一条命令直接继承的调试会话。会话关闭不能代替明确的探针清理和线程恢复，应核对并记录实际退出状态。历史 `zenith_runtime_validation.toml` 使用保存的 trace fixture 做离线验证，也不是重新采集全新动态轨迹的命令。

## 11. 常见失败与恢复动作

| 现象 | 优先检查 | 恢复动作 |
|---|---|---|
| 导出了大量代码，却没有真正业务主体 | 是否仍在原始保护层/早期匿名映像 | 继续追踪新映射、阶段切换与真实载荷 PC |
| 初次 RX 后的 dump 与后续代码不同 | 后续 RWX→RX、自修改或延迟释放 | 在更晚的可验证边界采集，按阶段保存 |
| 硬编码断点不命中 | 样本 hash、ASLR、libc 版本、尚未映射 | 重算映像坐标和当前符号，先观察阶段 |
| 读取成功提示却得到错误文件 | bytes_read、hex/base64 解码、输出截断 | 严格逐块验证并复读，禁止把文本当二进制 |
| 只导 RX，重放在指针槽/记录处失败 | RO/RW/栈/heap/TLS 未采集 | 按实际访存依赖补采同轮现场 |
| IDA 交叉引用大量指向旧基址 | 混用不同运行的绝对指针 | 优先重采同轮数据；历史视图仅按RVA分析 |
| 内嵌 ELF 可加载，主程序仍无法分析 | 误把辅助模块当主载荷 | 回到 maps 与主业务执行地址 |
| 高熵、字符串少 | VM 记录、密文常量、混合数据 | 用真实执行锚点判断，勿单凭熵值重做 dump |
| 程序打印环境错误退出 | 载荷是否早已释放 | 在退出前导出，先完成代码获取 |
| 调试器无命中或 resource busy | 阶段错误、逻辑探针/线程扇出耗尽资源 | 缩小探针集合、分批采集并清理本次探针 |
| 连接报 Unsupported kernel ABI | 客户端、bridge 与内核组件版本不匹配 | 先匹配工具版本；不能把连接层失败归因于样本反调试 |
| 等待超时后 resume 报没有 stopped thread | 实际未命中断点，或暂停状态已经失效 | 重新查询当前状态，不沿用旧暂停令牌 |
| 离线 VM 低地址访存失败 | 是否属于异常驱动控制流 | 保存 fault/signal/恢复状态；不要一律补零或 NOP |

Zenith 的低地址异常恢复机制仍有未闭合部分；旧文档中“写回可全删”“所有流程已还原”等推断不能替代当前限定范围的验证。当前确认的去花成果只覆盖已证明的谓词族，不能推广到全部 dispatcher。

Fuzz 历史实验也表明，机械拦截退出并不能补齐启动状态，后续仍可能终止或因无效 PC 崩溃。标准流程应优先选择有效载荷已经出现的停机窗口，不把吞掉终止操作列为脱壳成功条件。

## 12. 后续 Agent 的交付结构

建议每次运行使用下列布局；稳定 SOP 留在 REFlow/docs，原始数据进入项目 `.reflow` 或归档。

```text
unpack/<runtime_id>/
  capture.manifest.json       # 身份、版本、hash、地址、停机与一致性
  maps.txt
  registers.json
  events.jsonl               # 阶段、权限变化、执行锚点
  ranges/                    # 每个完整 maps 区间一个文件
  chunks/                    # 分块读取证据与短读记录
  analysis.elf               # 合成分析容器
  layout.manifest.json       # 重构器布局输出
  validation.json            # 字节/权限/地址/锚点验证结果
  report.md                  # 完成范围、证据与剩余工作
```

`capture.manifest.json` 至少表达以下信息；这是采集约定，当前重构器不会自动生成全部字段：

```json
{
  "schema": "tprotect.unpack-capture/1",
  "sample_sha256": "填写原始文件hash",
  "runtime_id": "填写本轮唯一标识",
  "pid": 0,
  "tid": 0,
  "process_start_id": "填写",
  "unpack_base": "0x...",
  "stop_reason": "填写已验证阶段",
  "consistency": "all-threads-stopped | single-thread-stopped | live",
  "sample_modified": false,
  "maps_sha256": "填写",
  "entry_rva": null,
  "entry_status": "unknown | analysis-anchor | observed-transition",
  "regions": [
    {
      "rva": "0x...",
      "runtime_start": "0x...",
      "size": "0x...",
      "permissions": "r-xp",
      "file": "ranges/rva-...-size-....bin",
      "sha256": "填写",
      "bytes_read": 0,
      "complete": false
    }
  ],
  "missing_ranges": [],
  "limitations": []
}
```

报告中的结论用四类标签：**已观察**（原始事件/字节）、**已验证**（独立比较通过）、**推断**（有结构支持但尚未验证）、**未知**（缺失必要证据）。例如“存在匿名 RX”是观察，“这是目标载荷”需要执行/数据锚点，“完整解压算法”在没有恢复算法前应保留未知。

## 13. Agent 执行顺序与验收清单

```text
核对样本/hash/工具
  → 识别原始保护层和候选新载荷
  → 观察分配、权限、自修改与实际执行
  → 在已验证阶段暂停并记录一致性
  → 保存同轮 maps、寄存器和全部所需区域
  → 逐块验长/hash，标记缺页
  → 按 RVA+权限重构分析 ELF
  → 逐段比对字节，再核验执行/数据锚点
  → 交付证据、报告与未覆盖范围
  → 按任务需要继续去混淆/VM语义分析
```

- [ ] 当前样本与历史偏移对应，所有地址有映像名或 runtime_id。
- [ ] 没有将外层匿名映像、嵌入辅助 ELF、真正 stage2 混为一体。
- [ ] 停机点有真实事件证据，考虑了首次 RX 后继续变换的情况。
- [ ] RX、RO、RW、小执行页和需要的尾部状态区都已检查。
- [ ] 所有短读、空洞、跨运行来源和线程一致性限制已记录。
- [ ] 分析 ELF 与原始 dump 逐段一致；OEP、导入和可运行性未被过度宣称。
- [ ] 至少核验真实执行入口/continuation、原生调用和数据引用三类锚点。
- [ ] 原始文件未覆盖；新补丁、合成元数据与原始证据清楚区分。
- [ ] 后续 Agent 能仅凭交付清单重建地址转换、复现离线重构并定位缺口。

## 14. 复用入口与来源优先级

优先级为：**当前文件/原始事件与同轮 maps → 独立验证产物 → 当前报告 → 历史报告与经验推断**。历史脚本名称、注释或总结与原始结果矛盾时，保留矛盾并降低结论强度。

Zenith 部分早期 maps、分块和 trace 已移入 [原始数据归档](../../output/archive/README.md) 的 `runtime-and-raw-dumps-20260906.7z`，需要时按原相对路径提取到新的工作目录。归档中的 `analysis/zenith-stop-rx-20260903.log` 记录的是 `hook nothing`；它不能作为成功停在最终 RX 的证据。本文采用有明确采集参数和完整块记录的 `puts` 停机实例说明已验证方法。

| 来源 | 复用内容 |
|---|---|
| [REFlow Agent 规范](AGENT_WORKFLOW.md) | Profile、Recipe、证据与文件纪律 |
| [Zenith 内部结构报告](../../output/docs/current/Zenith_虚拟机结构与调试分析报告_内部版.md) | 层次、VM、快照、工具局限与证据边界 |
| [Zenith main 角色与启动流](../../output/docs/current/Zenith_code-main角色与当前启动流_20260903.md) | magic、版本、main 身份与可达外调 |
| [Zenith second dump 报告](../../output/docs/history/zenith-unpacked-code-second_DUMP报告.md) | 实际停机、分块读取、跨运行指针问题 |
| [Zenith 重构与去花报告](../../output/docs/current/Zenith_重构ELF混淆_VM2入口与UE4内存链_20260907.md) | 分析容器与去混淆的区别 |
| [Fuzz 最终 manifest](../../../../Fuzz_Cheat/analysis/output/fuzz-cheat-stage2-live.manifest.json) / [maps](../../../../Fuzz_Cheat/analysis/.work/fuzz-7061.maps) | 7 段布局与重构参数 |
| [Fuzz 分阶段权限 trace](../../../../Fuzz_Cheat/analysis/.work/fuzz-mode0-key.strace) | 首次 RX 后仍有 RWX→RX 的原始证据 |
| [通用映射重构器](../tools/rebuild_mapped_aarch64_elf.py) / [Zenith 专用重构器](../tools/rebuild_raw_aarch64_elf.py) | 已核对的真实工具行为 |
| [动态客户端](../src/reflow/dynamic.py) / [stdio 客户端](../tools/mcp_stdio_session.py) | 调用格式与表达式兼容性 |

后续需要业务链分析时再进入已有 [TProtect UE4 内存链 SOP](TPROTECT_UE4_MEMORY_CHAIN_SOP.md)；本文件负责前置的载荷取得、重构和验收。
