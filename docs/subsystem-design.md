# aidbg 功能模块与子系统规约

## 服务端脚本检查

MCP 和 Web 通过 `ScriptRun` 一次提交 TypeScript 源码或服务端文件路径。服务端分配脚本编号，保存会话导出和目标类型来源快照。独立的 `aidbg-check` 线程在首次提交时初始化 Oxc，按来源和名称去重后在本机查询 DWARF/BTF。检查期间会话线程继续处理状态查询、输入、回调和已有脚本。检查本身无需暂停目标。

类型检查、类型擦除、声明和源码映射生成均在服务端完成。执行前重新核对目标、类型查询代次和全局声明。快照失效时拒绝执行。每次最多查询 1024 个类型，生成的类型答复共限 3 MiB，JS、导出声明和源码映射各限 1 MiB。脚本等待时间从提交给 QuickJS 时开始计算。运行时异常文本保留源码摘录、行列号和调用栈。

普通请求只返回最终回包。开启审计时，检查线程在交付执行前将源码、会话声明和检查结果放入同一响应流，无需等待客户端确认。客户端无法提交编译产物。服务端收到请求后即可检查并执行脚本。连接中断时，未收到回包的脚本可能已经执行。客户端不自动重放，重连后先查询状态。

## 交互审计与动作反馈

[交互审计](audit.md)在 MCP 标准输入输出、服务端检查结果、展示前和服务端引擎四处取证。引擎的单生产者队列有界，读取和序列化独立于调试线程。审计查询只允许访问已存在的会话，不延长租约。动作反馈通过脚本输出队列发送。调用位置由源码映射取得。模型回包去重与原始事件记录相互独立。

## v0.17.1 的能力与回包边界

远程 MCP 工具在请求范围内解码 `SessionReply`。每条连接独立保存分页余项和已展示的事件序号。默认文本直接读取模型字段，仅异构工具结果、用户输入和日志扩展字段保留动态值。结构化输出在分页后序列化，大小上限为 2 MiB。`status` 报告余项但不消费它们。

GDB 通过 `DebugTarget` 查询线程、内存、源码和反汇编窗口。引擎分类步进中断，GDB 排版指令和混合源码。只有 Live 目标提供 `ExecControl`。服务端适配器维护选中线程、栈帧、调度锁、路径映射和断点编号。

非致命警告使用 `DiagnosticInfo`。工具失败通过 `ModelError` 保留错误种类、代码、提示和候选项，包括 `perf` 的参数错误。QuickJS 根据错误种类抛出 `NotSupport`。公开的 TypeSystem 契约保持不变。


设计草案，现状基线为提交 `fe06ca0`。本轮关注已有能力的状态归属、依赖方向和可验证行为。模块按职责统计，同一个源文件可能承担多项职责。功能盘点描述现状，后续规约描述本轮重构拟达到的行为。

## 功能模块盘点

| 模块 | 已有能力 | 主要实现 |
|---|---|---|
| 1. 客户端与展示 | MCP 工具、`docs` 与资源发现、GDB 兼容命令、文本与结构化回包。Windows x64 客户端经 TCP 访问 Linux 服务端。 | [`main.rs`](../crates/aidbg-client/src/main.rs)、[`mcp_text.rs`](../crates/aidbg-client/src/mcp_text.rs)、`runtime/index.js` 中的 `fmt.gdb` |
| 2. 传输与租约 | Unix socket、TCP、会话创建与恢复、心跳、过期回收、构建版本报告和断线诊断。 | [`rpc.rs`](../crates/aidbg-protocol/src/rpc.rs)、[`aidbg.proto`](../crates/aidbg-protocol/proto/aidbg.proto)、[`aidbg-server.rs`](../crates/aidbg-server/src/bin/aidbg-server.rs) |
| 3. 会话调度 | 每会话一个目标、命令排队、异步脚本提交与等待、`ask` 输入、日志与进程输出交付、后台完成通知。 | [`session.rs`](../crates/aidbg-engine/src/script/session.rs)、[`execution.rs`](../crates/aidbg-server/src/script/session/execution.rs)、[`files.rs`](../crates/aidbg-server/src/script/session/files.rs) |
| 4. Live 目标与 Linux 执行控制 | 启动、附加、暂停、恢复、单步、线程与退出跟踪、fork 策略、exec、分离与终止。 | [`trace.rs`](../crates/aidbg-engine/src/trace.rs)、[`wait.rs`](../crates/aidbg-engine/src/wait.rs)、[`launch.rs`](../crates/aidbg-engine/src/launch.rs)、[`target.rs`](../crates/aidbg-engine/src/script/session/target.rs) |
| 5. 停点、断点与观察点 | 软件和硬件断点、符号延迟绑定、软件和硬件观察点、信号与系统调用捕获、条件和回调、停点队列。 | [`breakpoint.rs`](../crates/aidbg-engine/src/breakpoint.rs)、[`software_breakpoint.rs`](../crates/aidbg-engine/src/software_breakpoint.rs)、[`events.rs`](../crates/aidbg-server/src/script/session/events.rs)、[`syscalls.rs`](../crates/aidbg-engine/src/script/session/syscalls.rs)、`target.rs`、`runtime/index.js` |
| 6. TypeScript 脚本宿主 | 编译和静态检查、源码位置映射、QuickJS 执行、`$` 导出、计时器、堆预算、文件和路径模块。 | [`compiler.rs`](../crates/aidbg-oxc/src/compiler.rs)、[`check.rs`](../crates/aidbg-server/src/script/session/check.rs)、[`runtime/index.js`](../crates/aidbg-server/src/script/session/runtime/index.js)、[`source_map.rs`](../crates/aidbg-server/src/script/session/source_map.rs)、[`heap.rs`](../crates/aidbg-server/src/script/session/heap.rs) |
| 7. 目标内存与寄存器 | 寄存器读取、标量与块读写、批量缓冲区、映射查询、字节搜索、指针和指令引用搜索。 | [`regs.rs`](../crates/aidbg-engine/src/regs.rs)、[`session/memory.rs`](../crates/aidbg-server/src/script/session/memory.rs)、[`core/memory.rs`](../crates/aidbg-engine/src/script/core/memory.rs)、`trace.rs`、`target.rs` |
| 8. 目标内执行与修改 | 临时执行区、原生函数调用、目标内系统调用、ELF 目标文件重定位和装载。 | [`inferior.rs`](../crates/aidbg-engine/src/script/session/inferior.rs)、[`regs.rs`](../crates/aidbg-engine/src/regs.rs)、[`link.rs`](../crates/aidbg-engine/src/script/session/link.rs)、`target.rs` |
| 9. 指令与机器码 | 反汇编、指令流分类、引用识别。 | [`disassembly.rs`](../crates/aidbg-engine/src/disassembly.rs)、[`instruction.rs`](../crates/aidbg-engine/src/script/session/instruction.rs) |
| 10. 快照与栈展开 | 快速采集、同步或延后补符号、寄存器与栈保存、CFI 和帧指针展开、部分结果诊断。 | [`unwind.rs`](../crates/aidbg-engine/src/unwind.rs)、[`frame.rs`](../crates/aidbg-engine/src/script/frame.rs)、`target.rs`、[`core.rs`](../crates/aidbg-engine/src/script/core.rs) |
| 11. 模块、符号与源码 | 映像识别、加载偏移和多加载实例、符号查找与消歧、独立调试文件、行号及内联帧、源码路径重映射、C++ 名称。 | [`modules.rs`](../crates/aidbg-engine/src/modules.rs)、[`symbols.rs`](../crates/aidbg-engine/src/symbols.rs)、[`symbols/inspect/cache.rs`](../crates/aidbg-engine/src/symbols/inspect/cache.rs)、[`core/images.rs`](../crates/aidbg-engine/src/script/core/images.rs)、[`cpp_names.rs`](../crates/aidbg-engine/src/cpp_names.rs) |
| 12. 类型、变量与值 | DWARF/BTF 类型导入、帧变量与表达式、合成 C 布局、`Value` 读写和格式化、C++ 预览与 RTTI、类型标注与规则。 | [`symbols/inspect.rs`](../crates/aidbg-engine/src/symbols/inspect.rs)、[`type_graph.rs`](../crates/aidbg-engine/src/symbols/inspect/type_graph.rs)、[`native_value.rs`](../crates/aidbg-server/src/script/session/native_value.rs)、`runtime/index.js`、[`debugger.d.ts`](debugger.d.ts) |
| 13. ELF 文件检查 | 稀疏文件读取、ELF 头、段、节、note、地址到文件偏移查询和分页。 | [`elf_file.rs`](../crates/aidbg-engine/src/elf_file.rs)、[`elf_inspect.rs`](../crates/aidbg-engine/src/elf_inspect.rs) |
| 14. Core 采集和离线目标 | Live 转储、覆盖范围报告、压缩和输出、离线打开、线程与寄存器恢复、稀疏内存、映像和符号补全。 | [`coredump.rs`](../crates/aidbg-engine/src/coredump.rs)、[`coredump/`](../crates/aidbg-engine/src/coredump)、`core.rs`、[`core/`](../crates/aidbg-engine/src/script/core) |
| 15. Linux 观测 | 进程与线程列表、procfs 上下文、fd 和等待资源关系、任务与 cgroup 压力、perf 采样、目标 stdout/stderr。 | [`procfs.rs`](../crates/aidbg-engine/src/procfs.rs)、[`resources.rs`](../crates/aidbg-engine/src/script/session/resources.rs)、[`perf.rs`](../crates/aidbg-engine/src/perf.rs)、[`process_io.rs`](../crates/aidbg-engine/src/process_io.rs) |
| 16. 工程与验收 | 发行构建、平台差异、声明与工具帮助、Rust/TS/会话测试、性能基准和模型评估。 | [客户端帮助生成](../crates/aidbg-client/build.rs)、[协议生成](../crates/aidbg-protocol/build.rs)、[`build/`](../build/)、[`tests/run.sh`](../tests/run.sh)、[`tests/types/`](../tests/types/)、[`debugger-benchmarks.md`](debugger-benchmarks.md)、[发布工作流](../.github/workflows/build-version.yml) |

`crates/aidbg-protocol/proto/aidbg.proto` 声明当前 gRPC 服务，`aidbg-model` 提供后端数据结构。Rust 库中的辅助操作按实际入口核对支持范围。本轮实现清理见[技术债清单](technical-debt.md)。正式接口以 MCP 工具、gRPC 服务和 TypeScript 声明为准。 [后端数据结构](../crates/aidbg-model/src/lib.rs) · [工具与脚本入口](../README.md#mcp-工具)

19 个 MCP 工具可按使用路径对照功能模块。

- 工具发现与连接包括 `docs`、`debug_args`、`connect`。
- 目标与执行控制包括 `run`、`attach`、`status`、`gdb`、`set_fork_policy`。
- 脚本与交互包括 `script_run`、`script_wait`、`reply_to_ask`、`reject_ask`。
- 离线与快照检查包括 `core_open`、`elf_info`、`snapshot`、`snapshot_symbols`。
- 系统观测与查询包括 `ps`、`perf`、`syscall_table`。

## 子系统边界草案

| 子系统 | 对应功能模块 | 拥有的状态与决策 | 对外输入与输出 |
|---|---|---|---|
| 客户端适配与传输 | 1、2 | MCP 参数和呈现、RPC 连接状态、服务端租约及兼容性判断。 | 接收用户请求，提交调试操作，呈现结构化结果与诊断。采集范围由操作参数和明确记录的默认值决定。 |
| 会话与作业调度 | 3、5 的事件队列 | 当前目标引用、会话代次、命令准入、脚本和后台作业的身份、完成与取消。事件队列管理已发布事件及消费者。 | 调用目标控制或检查接口。后台作业携带开始时的目标或地址空间身份，完成时由调度器按作业语义接纳或丢弃结果。 |
| Live 执行控制 | 4、5 的停点控制、7 的写入、8 | `Trace` 持有内核观察状态，执行控制层拥有用户暂停、临时冻结、回调控制权、断点逻辑及其绑定。 | 按目标、线程和停点身份执行请求。架构相关的寄存器、指令及断点实现通过该边界接入。暂停和恢复决策保留在 ptrace 所属线程。 |
| 目标检查 | 7 的读取、9、10 | Live/core 的内存读能力、寄存器与映射视图、已采集快照的数据和来源。指令分析消费给定的字节和上下文。 | 向展开、符号查询、值读取和反汇编提供带来源的只读视图。由 Live 执行控制处理目标内调用、内存修改和断点安装。 |
| 映像、符号与类型 | 11、12 | 映像的校验、模块加载实例与地址换算、符号和类型查询、C/C++ 布局语义。 | 消费目标视图，返回结构化帧、类型、值或部分结果。Rust 类型图传递目标记录的布局事实，脚本层负责合成布局和 `Value` 视图。 |
| ELF 与 core | 13、14 | ELF 文件解析与分页、core 采集覆盖、解压和落盘、离线内存与 note 数据。 | 采集端通过 Live 控制层取得有界停点，打开端构建可独立验证的只读目标。ELF 检查可对显式文件、已打开 core 或 Live 模块取数。 |
| 脚本宿主 | 6、12 的脚本视图 | 编译与 VM、导出、计时器、Promise、回调函数和 TypeScript 声明。 | 将 `dbg` 操作交给会话、执行控制或目标检查层。宿主把 Rust 的结构化结果映射为 JS 对象和异常。 |
| Linux 观测 | 15 | procfs 和 perf 样本、资源关联、进程输出和各自的保留预算。 | 返回时间、目标身份、范围与缺失原因。运行中的资源关联采用尽力观测语义，需要一致停点的调用显式请求。 |

依赖方向从 MCP、GDB 和脚本适配器进入会话，再到执行控制或目标检查，最后调用 Linux 与文件设施。格式化在适配器内完成，停点处理可以独立运行。Live 和 core 共享检查结果与只读能力接口，分别提供内存、寄存器、映像和缺失原因。模块 16 为各子系统提供构建与验收入口。

## 生命周期规约草案

| 身份或资源 | 有效期与转换规则 |
|---|---|
| 会话 | 租约内的短暂断线保留会话与目标。已发送命令的回包丢失时报告结果未知，避免自动重放。租约过期释放该会话持有的跟踪资源。 |
| 当前目标 | `run`、`attach`、`core_open` 成功后提交替换，失败结果应交代旧目标是否仍有效以及哪些副作用已发生。`script_run` 只针对当前会话检查和执行脚本。先调用 `run` 启动时，后续脚本检查失败仍保留原启动停点。 |
| 地址空间 | 目标替换、跟随子进程和 `exec` 都更新地址空间身份。`Value`、绝对地址绑定和依赖内存的缓存要关联该身份。按符号设置的延迟断点保留逻辑规则，在新映像中重新绑定。 |
| 线程与停点 | 线程身份包含目标归属和可区分 TID 复用的身份。`ControlledThread` 或信号回调的控制权还绑定本次停点。恢复、分离、退出或新停点到达后，过期的控制权应明确失败。 |
| 临时暂停 | 采集、读取或清理只恢复本操作临时持有且仍可恢复的线程。用户暂停、断点、信号和回调持有的停点由各自的控制路径处理。采集错误和恢复错误各自可见。 |
| 停点队列 | `status` 查看状态，断点回调处理命中，恢复是独立动作。历史队列饱和时，执行控制仍须观察关键状态转换。超过容量时优先淘汰已完成的历史，保留待完成回调和进程退出，回包给出累计丢失数。 |
| 快照与后台结果 | 快照身份绑定已采集数据与采集时间。延后补符号使用解析时映射时需要标明来源，发现地址空间已变化时保留原始证据并报告缺失。已完成的不可变采集可以服务原快照，当前目标状态只接收匹配身份的作业结果。 |
| 脚本与输出 | `$` 延续现有的会话内导出语义，显式换目标时重置。等待中的输入、事件和后台结果各有完成、超时或取消。进程输出与脚本输出使用独立的归属和保留语义。 |

会话代次管理脚本的目标归属，地址空间代次管理绑定地址的视图。fork/exec 回归在同一个脚本里分别保留父进程和 exec 前的视图，确认它们在切换后过期，并核对原脚本收到的事件及重新绑定的符号断点。[目标切换](../crates/aidbg-engine/src/script/session.rs) · [视图绑定](../crates/aidbg-server/src/script/session/runtime/index.js) · [生命周期回归](../tests/session.py)

## 跨边界结果规约草案

- **一致性。** 标明数据来自运行中观测、同一停点或已保存快照。展开使用采集时的栈与寄存器。部分帧、缺页和晚到的映像变化附在对应对象上。
- **错误。** 保留不支持、缺数据、读失败、歧义、预算耗尽、过期和执行结果未知的区分。输出渲染可以裁剪正文，错误代码、可用证据和裁剪提示继续可见。
- **预算。** 工具响应等待、目标暂停、脚本连续执行、后台作业和输出容量各自计量。等待响应到期后，作业是否仍在运行由结果明示。涉及目标修改的作业在取消后报告已发生的副作用和恢复结果。
- **兼容。** 以现有入口的有效参数、默认行为、输出含义及异常为基线。迁移内部协议时先保持 MCP 与 TypeScript 的调用契约，行为修正通过回归记录预期差异。

## 验收顺序

| 顺序 | 工作 | 可检验结果 |
|---|---|---|
| 1 | 固化目标和停点生命周期 | `exec` 后旧地址视图明确失效，延迟断点可重绑，原脚本可收到 `exec`。加入跟随子进程、TID 复用和临时暂停失败的用例。 |
| 2 | 明确调度、取消与事件背压 | 大压缩 core 打开时，同会话可查询状态。取消后回收临时文件。队列饱和时可观察退出，消费后可恢复采集。断线复测保留租约与无自动重放语义。 |
| 3 | 抽出有类型的调试操作 | 从目标状态、线程和栈帧开始核对 MCP、脚本和 GDB 的操作结果。给文本与结构化模式相同的采集参数时，两者覆盖同一现场。 |
| 4 | 统一 live/core 检查结果 | 同一夹具在停点与对应 core 上比较模块归属、符号、帧和变量。差异可追到缺页、缺符号、采集时间或后端能力。 |

已有验收入口为 `cargo test --locked`、`tests/run.sh --lease` 和 TS 声明测试。断线代理、稀疏 ELF、调试文件和 C++ 夹具可沿用。上表的新增验收项随相应边界调整落地。 [测试入口](../README.md#测试) · [会话集成测试](../tests/session.py) · [断线代理](../tests/transport_mock.py) · [稀疏 ELF](../tests/sparse_elf.py)

## v2 的脚本投影

[公共声明](debugger.d.ts) 规定脚本可见类型。[视图模型](../crates/aidbg-model/src/view.rs) 和 [QuickJS 转换](../crates/aidbg-server/src/script/session/serde_qjs.rs) 决定直接传值时的表示。[脚本入口](../crates/aidbg-server/src/script/session/runtime/dbg.js) 还负责将快照与直接读取的帧归一化。

| 来源 | 脚本字段 | 类型和缺失值 |
| --- | --- | --- |
| Module | name、path、base、size | 两个字符串、bigint、经 JsInt 检查的 number |
| SymbolInfo | address、size、name、demangledName、module、kind、annotation | address 为 bigint，size 为可选 number，module 为可选路径字符串，annotation 为可选存储位置 |
| SymbolMatch | address、offset、name、demangledName、kind、match、module、section、size、annotation | address 和 offset 为 bigint，size 为可选 number，module 为路径对象，module 与 section 可为 null。annotation 在脚本层按地址匹配 |
| StorageLocation | buildId、symbol、offset、instance | buildId 必填，symbol 可选，offset 和 instance 为可选 bigint |
| Frame | pc、lookupPc、sp、fp | bigint。没有调用点时沿用 pc，缺失 sp、fp 时返回 0n |
| Frame | symbol、demangledName、file、unwindMethod、line、offset、module、symbolMatch、missingDebugSections | 可选。line 与 offset 为 number，缺失时为 undefined。missingDebugSections 为字符串数组 |
| Frame | inlineFrames | 可选数组。每项含 symbol，缺失的 callFile 与 callLine 明确为 null |
| Frame | locals、parameters、unavailableLocals、unavailableParameters | 按变量名索引。缺少上下文时省略相应属性，空集合保留为空对象 |
| Variable | name、type、address、value、availability | address 为可选 bigint，type 和 availability 为可选字符串。不可读的 value 可为 null |
| Mapping | start、end、offset、prot、name | 前三项为 bigint，prot 为字符串，name 可缺失 |
| Instruction | address、bytes、mnemonic、opStr、byteSource、references | bigint、Uint8Array、三个字符串、引用数组 |
| InstructionRef / ImportReference / ImportBinding | address、kind、slot、requested、plt、resolved、resolvedAddress、resolvedModule、resolvedOffset | 地址、槽位和偏移为 bigint。只有识别导入或解析绑定时才有对应的附加字段 |
| 断点 | address | 尚未绑定时为 null，绑定后为 bigint |

[宿主入口](../crates/aidbg-server/src/script/session/host.rs) 为每个操作注册 QuickJS 函数，通过 `Js<A>` 解码具体参数类型，调用[引擎方法](../crates/aidbg-engine/src/script/session/target/host.rs)，再用 `Js<T>` 编码具体返回类型。无参函数跳过参数解码，计时与异常转换共用同一实现。异步符号查询和快照也直接编码各自的报告。[GDB 适配器](../crates/aidbg-server/src/script/session/gdb_adapter.rs) 直接调用引擎并读取类型图。日志和交互输入中的用户载荷可以是任意 JSON 值。

通用 Bytes 转换复制视图内的字节。同步内存读写可在本次原生调用内借用 Uint8Array 的有效范围，返回后不保存指针。需要独立拥有数据或异步保存时使用副本。VAddr 在 JSON 中是十六进制字符串，在脚本中与 u64、i64 一样是 bigint。JsInt 的有效范围是 ±(2⁵³−1)。可选值缺失时编码为 undefined，声明允许且要求保留 null 的字段单独序列化。ELF 报告中声明为字符串的地址保持原格式。

TypeSystem 的调用方式保持不变。编译器只为可稳定解析的静态查询补充类型。脚本出现 attachBtf 或 attachDwarf 的直接引用时，跳过相应来源的静态布局注入。运行时仍可捕获歧义错误。动态拼接属性名和经其他模块间接改变类型源不在检测范围内。

## v2 核查记录

拆分前基线为 5931ee5 加工作区已有修改。原 Rust 测试通过 42 项，忽略两个微基准。Linux 会话集成和 TypeScript 声明测试通过。以下按触发条件记录修复依据。未对旧程序主动触发未定义行为。

| 范围 | 触发条件与修复依据 | 回归证据 |
| --- | --- | --- |
| AArch64 regset | 内核可能写回 iov_len。读写均传可变 iovec，按实际容量检查读取长度，写入后校验长度 | breakpoint/arm64.rs 的指针和长度检查。未人为注入内核短写 |
| Linux 硬件断点 | 槽位过量、未对齐、无效长度与平台不支持的访问模式均在 ptrace 前拒绝 | bad_slots_fail_before_ptrace |
| QuickJS 异常退出 | 挂起的任务持有 JS 值。JobsGuard 在 context.with 内释放 userdata，InterruptGuard 解除回调 | jobs_unwind_before_context、install_failure_and_private_imports |
| 后台任务与目录列表 | lookup 按会话持有，任务捕获 panic。目录列表限制为 65536 项和 4 MiB | files.rs 静态核查。未注入线程故障或超限目录 |
| Linux 控制队列与目标线程 | 接收端析构遇毒锁恢复队列，丢失线程和 DWARF 注册表毒锁返回错误 | poisoned_receiver_closes_queue。线程退出竞态未逐一注入 |
| 原生调用寄存器 | 向量短于 ABI 所需长度时拒绝访问 | short_vectors_rejected |
| GDB | 反向内存读取、外层栈帧、单步循环上限、诊断排序与截断 | reverse_bytes、outer_frames_and_bounded_source_step、bounded_diagnostics |
| 输出 | 预留行不阻塞其他脚本，超软预算单行独占一页，超硬上限先拒绝，状态查询保留余页 | reserved_and_oversized_rows、status_leaves_paginated_output_in_its_session、进程输出小预算用例 |
| 类型 | 同名查询区分来源，重复查询复用结果。新加载 BTF 会改变同名布局 | type_queries_cache_by_origin_and_skip_dynamic_sources、tests/sparse_elf.py |
| 表达式 | Unicode 模板名、括号下溢、强转与加法、整数后缀 | template_offsets_are_utf8_boundaries、cast_binds_tighter_than_addition |

部分目标操作和快照仍经动态对象传递。上表及脚本投影表覆盖已迁移的主要对象。其余动态字段尚未逐一验证。TID 复用、共享映射上的 vfork 断点、压缩写入 ENOSPC、畸形 DWARF 和 perf 元数据等仍缺独立故障注入测试，不能据此认定全部 P1 清零。

### 本轮验收结果

- Linux 工作区格式检查、严格 Clippy 和 TypeScript 声明测试通过。Rust 通过 60 项，忽略两个微基准。少量多参数函数和较大的枚举使用带原因的局部 Clippy 例外。
- x86_64 Linux 的 Debug 自行构建与 musl Release 指定二进制目录两条路径均通过租约集成。AArch64 musl 默认档和 plain-ptrs 档均成功链接。默认档未上机运行。Zig 链接器提示忽略已弃用的优化设置。
- 树莓派 plain-ptrs 的原用例三轮中两轮在共享库帧查询 global_context 时触发 DWARF_LOOKUP_LIMIT。索引尚未就绪是可能原因。用例现在仅在预期存在的类型返回 undefined 时每 50 ms 重试，重试窗口为 2 s，仍校验布局大小。随后连续三轮通过。首次查询仍可能超预算。
- Windows GNU 和 MSVC 客户端发布版链接通过。MSVC 的 model、protocol、client 测试通过 8 项。未执行 Windows 到 Linux 的端到端连接测试。
