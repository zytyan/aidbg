# aidbg 功能模块与子系统规约

## 服务端脚本检查

MCP 和 Web 通过 `ScriptRun` 一次提交 TypeScript 源码或服务端文件路径。服务端分配脚本编号，保存会话导出和目标类型来源快照。独立的 `aidbg-check` 线程在首次提交时初始化 Oxc，按来源和名称去重后在本机查询 DWARF/BTF。检查期间会话线程继续处理状态查询、输入、回调和已有脚本。检查本身无需暂停目标。

类型检查、类型擦除、声明和源码映射生成均在服务端完成。执行前重新核对目标、类型查询代次和全局声明。快照失效时拒绝执行。每次最多查询 1024 个类型，生成的类型答复共限 3 MiB，JS、导出声明和源码映射各限 1 MiB。脚本等待时间从提交给 QuickJS 时开始计算。运行时异常文本保留源码摘录、行列号和调用栈。

Oxc 根据已知的 C 布局推导 `value.$toJS()`。结构体字段和数组元素变成普通 JS 值。地址指针默认返回 `bigint | null`，传入 `{pointer:"string"}` 时返回 `string | null`。字符串指针和带长度的指针分别保留字符串和数组语义。推导最多展开 24 层、4096 个节点，未知布局或超出预算的部分退回动态检查。推导不读取目标内存。

普通请求只返回最终回包。开启审计时，检查线程在交付执行前将源码、会话声明和检查结果放入同一响应流，无需等待客户端确认。客户端无法提交编译产物。服务端收到请求后即可检查并执行脚本。连接中断时，未收到回包的脚本可能已经执行。客户端不自动重放，重连后先查询状态。

## GDB 控制流和表达式字节码

[GDB 前端](../crates/aidbg-gdb/src/control.rs)先检查完整命令和线程控制权限，把分支、循环、跳出与继续降为带标签的指令，再按各 opcode 的长度计算目标位置。命令和条件操作数各自存表，控制流按字寻址，跳距相对整条指令末尾。单步挂起时保存下一条指令的位置。含循环的整批命令共享一个 250 ms 单调时钟截止时间。命令、条件和跳转各算一步，每 256 步检查时间，扩展字与表达式内部运算不另计。每次进入或离开执行器、执行普通命令以及 thread apply 切换到各线程前也会检查。赋值和条件仅在标量寄存器路径跳过额外检查，访问目标或回退到通用求值器前均检查。

[编码器](../crates/aidbg-expr/src/bytecode.rs)以 u32 为基本字，低 8 位是 opcode，其余 24 位存三个 8 位字段、一个寄存器加 16 位立即数或索引、或有符号跳距。条件分支、宽整数和带绑定信息的索引与字段访问使用第二个字。编译后指令不可变，内部格式不落盘。`aidbg-expr/wide-bytecode` 供同语义定长 8 字节对照使用。

循环中的赋值右侧和条件可编译为[寄存器运算](../crates/aidbg-engine/src/script/session/target/expression/vm.rs)。标量前缀只读立即数和已有变量槽，按表达式深度复用栈上寄存器。槽位提示只记录索引，每次重新核对名称、类型和当前值。目标上的左值、需要指针算术的表达式、依赖 typedef 的语法和复杂短路等交给原求值器。未命中时可以在任何目标读取前回退。赋值仍在每个 GDB 步骤成功时生效，便于错误报告和后续命令观察。

简单下标、点和箭头访问保留独立绑定信息。执行时在原读取作用域内检查隐式目标调用，沿用线程、帧、类型与暂停范围校验和按需位置解析。打印、批量字段读取、目标调用及执行控制沿用各自的命令处理器。

同一次 `printf` 或相邻无格式 `p` 中，若多个标量字段来自同一个便利变量，首次求值时绑定字段布局。后续执行核对表达式和类型图，重新取得基址与即时参数，只合并相邻区间，分散字段用一次向量读取，按原顺序解码。连续 `p` 还要求同页，失败时按原顺序求值并更新历史。

[循环识别](../crates/aidbg-gdb/src/control/scan.rs)只标记常量边界、单位步长、首条赋值按下标读取的顺序扫描。提前退出、改写下标或基址等保留原路径。[运行时](../crates/aidbg-engine/src/script/session/target/expression/scan.rs)在首项求值后检查暂停、类型和范围。仅对全线程受控暂停或 core 中符合条件的一维数组和指针做快照，每次最多 64 KiB。活动进程还要求数据位于单个可读私有映射，指针存储位置也需满足条件。易变、原子、类型来源不明确或批量读取失败时逐项读取。快照限于当前只读命令批次，循环再次从起点执行时重新读取。每次赋值、条件判断、输出及超时检查仍按原控制流执行。

## 暂停回调与脚本输出

`dbg` 与基础 `m` 在会话初始化时创建并冻结。每次请求的 `fmt`、`console` 共享一份原生状态，保存请求编号和目标代次。线程句柄和 `t.fmt` 共享线程状态，其中还保存线程实例标识和回调。两类状态均由 [QuickJS 原生类](../crates/aidbg-server/src/script/session/native_api.rs) 持有，脚本无法直接读写。公开句柄和共享原型均冻结，用户自建对象的行为不变。

[共享方法表](../crates/aidbg-server/src/script/session/runtime/api.js) 在模块加载时创建。`sprintf`、`hexdump`、`bytesFromHex` 可直接共享。其余输出方法采用只读的自有可枚举 getter，保留 `Object.keys(fmt)` 和对象展开。首次读取才绑定方法，重复读取返回同一函数。展开整个对象会触发全部绑定。绑定函数持有私有状态，缓存留在公开句柄上，常用的第一个绑定直接放在句柄中。

`withPauseAll` 和 `withPauseSome` 在取得暂停权时记录线程 ID 和实例标识。回调收到冻结数组，按下标首次访问时创建线程句柄。前 256 个下标复用 getter，超出部分按本次暂停创建。每份数组单独保存快照和句柄缓存。线程方法由原型共享，单独取出的方法仍绑定原句柄。回调结束后访问旧数组不能重新取得控制权，线程 ID 被复用也不会指向新线程。

GDB 在批处理期间复用变量槽，结束时向显式传入的变量对象写回各变量的最终值。`await fmt.gdb(...)` 的返回文本在回调内可用。`console.log` 在调用时保存数据快照。服务端按实际编码大小限制输出队列，取回某页时才为该页的格式化文本和控制台快照组装回包。此时无需读取目标或执行脚本。

## 交互审计与动作反馈

[交互审计](audit.md)在 MCP 标准输入输出、服务端检查结果、展示前和服务端引擎四处取证。引擎的单生产者队列有界，读取和序列化独立于调试线程。审计查询只允许访问已存在的会话，不延长租约。动作反馈通过脚本输出队列发送。调用位置由源码映射取得。模型回包去重与原始事件记录相互独立。

## 能力与回包边界

远程 MCP 工具在请求范围内解码 `SessionReply`。每条连接独立保存分页余项和已展示的事件序号。默认文本直接读取模型字段，仅异构工具结果、用户输入和日志扩展字段保留动态值。结构化输出在分页后序列化，大小上限为 2 MiB。`status` 报告余项但不消费它们。

GDB 通过 `DebugTarget` 查询线程、内存、源码和反汇编窗口。引擎分类步进中断，GDB 排版指令和混合源码。只有 Live 目标提供 `ExecControl`。服务端适配器维护选中线程、栈帧、路径映射和断点编号。

非致命警告使用 `DiagnosticInfo`。工具失败通过 `ModelError` 保留错误种类、代码、提示和候选项。QuickJS 根据错误种类抛出 `NotSupport`。

## 功能模块盘点

| 模块 | 已有能力 | 主要实现 |
|---|---|---|
| 1. 客户端与展示 | MCP 工具、`docs` 与资源发现、GDB 兼容命令、文本与结构化回包。Windows x64 客户端经 TCP 访问 Linux 服务端。 | [`main.rs`](../crates/aidbg-client/src/main.rs)、[`mcp_text.rs`](../crates/aidbg-client/src/mcp_text.rs)、[`fmt.gdb`](../crates/aidbg-server/src/script/session/runtime/format.js) |
| 2. 传输与租约 | Unix socket、TCP、会话创建与恢复、心跳、过期回收、构建版本报告和断线诊断。 | [`rpc.rs`](../crates/aidbg-protocol/src/rpc.rs)、[`aidbg.proto`](../crates/aidbg-protocol/proto/aidbg.proto)、[`aidbg-server.rs`](../crates/aidbg-server/src/bin/aidbg-server.rs) |
| 3. 会话调度 | 每会话一个目标、命令排队、异步脚本提交与等待、`ask` 输入、日志与进程输出交付、后台完成通知。 | [`session.rs`](../crates/aidbg-engine/src/script/session.rs)、[`execution.rs`](../crates/aidbg-server/src/script/session/execution.rs)、[`files.rs`](../crates/aidbg-server/src/script/session/files.rs) |
| 4. Live 目标与 Linux 执行控制 | 启动、附加、暂停、恢复、单步、线程与退出跟踪、fork 策略、exec、分离与终止。 | [`trace.rs`](../crates/aidbg-engine/src/trace.rs)、[`wait.rs`](../crates/aidbg-engine/src/wait.rs)、[`launch.rs`](../crates/aidbg-engine/src/launch.rs)、[`target.rs`](../crates/aidbg-engine/src/script/session/target.rs) |
| 5. 停点、断点与观察点 | 软件和硬件断点、符号延迟绑定、硬件观察点、信号与系统调用捕获、回调、停点队列。 | [`breakpoint.rs`](../crates/aidbg-engine/src/breakpoint.rs)、[`software_breakpoint.rs`](../crates/aidbg-engine/src/software_breakpoint.rs)、[`events.rs`](../crates/aidbg-server/src/script/session/events.rs)、[`syscalls.rs`](../crates/aidbg-engine/src/script/session/syscalls.rs)、`target.rs`、`runtime/index.js` |
| 6. TypeScript 脚本宿主 | 编译和静态检查、源码位置映射、QuickJS 执行、`$` 导出、计时器、堆预算、文件和路径模块。 | [`compiler.rs`](../crates/aidbg-oxc/src/compiler.rs)、[`check.rs`](../crates/aidbg-server/src/script/session/check.rs)、[`runtime/index.js`](../crates/aidbg-server/src/script/session/runtime/index.js)、[`source_map.rs`](../crates/aidbg-server/src/script/session/source_map.rs)、[`heap.rs`](../crates/aidbg-server/src/script/session/heap.rs) |
| 7. 目标内存与寄存器 | 寄存器读取、标量与块读写、批量缓冲区、映射查询、字节搜索、指针和指令引用搜索。 | [`regs.rs`](../crates/aidbg-engine/src/regs.rs)、[`session/memory.rs`](../crates/aidbg-server/src/script/session/memory.rs)、[`core/memory.rs`](../crates/aidbg-engine/src/script/core/memory.rs)、`trace.rs`、`target.rs` |
| 8. 目标内执行与修改 | 临时执行区、原生函数调用、目标内系统调用、ELF 目标文件重定位和装载。 | [`inferior.rs`](../crates/aidbg-engine/src/script/session/inferior.rs)、[`regs.rs`](../crates/aidbg-engine/src/regs.rs)、[`link.rs`](../crates/aidbg-engine/src/script/session/link.rs)、`target.rs` |
| 9. 指令与机器码 | 反汇编、指令流分类、引用识别。 | [`disassembly.rs`](../crates/aidbg-engine/src/disassembly.rs)、[`instruction.rs`](../crates/aidbg-engine/src/script/session/instruction.rs) |
| 10. 快照与栈展开 | 快速采集、同步或延后补符号、寄存器与栈保存、CFI 和帧指针展开、部分结果诊断。 | [`unwind.rs`](../crates/aidbg-engine/src/unwind.rs)、[`frame.rs`](../crates/aidbg-engine/src/script/frame.rs)、`target.rs`、[`core.rs`](../crates/aidbg-engine/src/script/core.rs) |
| 11. 模块、符号与源码 | 映像识别、加载偏移和多加载实例、符号查找与消歧、独立调试文件、行号及内联帧、源码路径重映射、C++ 名称。 | [`modules.rs`](../crates/aidbg-engine/src/modules.rs)、[`symbols.rs`](../crates/aidbg-engine/src/symbols.rs)、[`symbols/inspect/cache.rs`](../crates/aidbg-engine/src/symbols/inspect/cache.rs)、[`core/images.rs`](../crates/aidbg-engine/src/script/core/images.rs)、[`cpp_names.rs`](../crates/aidbg-engine/src/cpp_names.rs) |
| 12. 类型、变量与值 | DWARF/BTF 类型导入、帧变量与表达式、合成 C 布局、`Value` 读写和格式化、C++ 预览与 RTTI、类型标注与规则。 | [`symbols/inspect.rs`](../crates/aidbg-engine/src/symbols/inspect.rs)、[`type_graph.rs`](../crates/aidbg-engine/src/symbols/inspect/type_graph.rs)、[`native_value.rs`](../crates/aidbg-server/src/script/session/native_value.rs)、`runtime/index.js`、[`debugger.d.ts`](debugger.d.ts) |
| 13. ELF 文件检查 | 稀疏文件读取、ELF 头、段、节、note、地址到文件偏移查询和分页。 | [`elf_file.rs`](../crates/aidbg-engine/src/elf_file.rs)、[`elf_inspect.rs`](../crates/aidbg-engine/src/elf_inspect.rs) |
| 14. Core 采集和离线目标 | Live 转储、覆盖范围报告、压缩和输出、离线打开、线程与寄存器恢复、稀疏内存、映像和符号补全。 | [`coredump.rs`](../crates/aidbg-engine/src/coredump.rs)、[`coredump/`](../crates/aidbg-engine/src/coredump)、`core.rs`、[`core/`](../crates/aidbg-engine/src/script/core) |
| 15. Linux 观测 | 服务端 shell、procfs 上下文、fd 和等待资源关系、任务与 cgroup 压力、目标 stdout/stderr。 | [`shell.rs`](../crates/aidbg-server/src/shell.rs)、[`procfs.rs`](../crates/aidbg-engine/src/procfs.rs)、[`resources.rs`](../crates/aidbg-engine/src/script/session/resources.rs)、[`process_io.rs`](../crates/aidbg-engine/src/process_io.rs) |
| 16. 工程与验收 | 发行构建、平台差异、声明与工具帮助、Rust/TS/会话测试、性能基准和模型评估。 | [客户端帮助生成](../crates/aidbg-client/build.rs)、[协议生成](../crates/aidbg-protocol/build.rs)、[`build/`](../build/)、[`tests/run.sh`](../tests/run.sh)、[`tests/types/`](../tests/types/)、[`debugger-benchmarks.md`](debugger-benchmarks.md)、[发布工作流](../.github/workflows/build-version.yml) |

`crates/aidbg-protocol/proto/aidbg.proto` 声明当前 gRPC 服务，`aidbg-model` 提供后端数据结构。Rust 库中的辅助操作按实际入口核对支持范围。正式接口以 MCP 工具、gRPC 服务和 TypeScript 声明为准。 [后端数据结构](../crates/aidbg-model/src/lib.rs) · [工具与脚本入口](../README.md#mcp-工具)

12 个 MCP 工具按使用路径分组。

- 工具发现与连接包括 `docs`、`connect`。
- 服务端命令用 `shell`，独立进程组执行，调试线程继续处理事件。
- 目标选择和检查包括 `run`、`attach`、`core_open`、`status`、`gdb`。
- 脚本与交互包括 `script_run`、`script_wait`、`reply_to_ask`、`reject_ask`。

脚本通过 `dbg.snapshot()`、`dbg.elfInfo()` 和 `dbg.setForkPolicy()` 访问专用能力。Web 保留分阶段快照 RPC，先采集再按 ID 解析符号。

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
| Linux 观测 | 15 | procfs 数据、资源关联、进程输出和各自的保留预算。 | 返回时间、目标身份、范围与缺失原因。运行中的资源关联采用尽力观测语义，需要一致停点的调用显式请求。 |

依赖方向从 MCP、GDB 和脚本适配器进入会话，再到执行控制或目标检查，最后调用 Linux 与文件设施。格式化在适配器内完成，停点处理可以独立运行。Live 和 core 共享检查结果与只读能力接口，分别提供内存、寄存器、映像和缺失原因。模块 16 为各子系统提供构建与验收入口。

### Live 进程身份

[Trace](../crates/aidbg-engine/src/trace.rs) 在附加、启动或跟随子进程时打开进程级 `pidfd`，用启动时刻复核目标。跟随子进程时新建 `Trace`，同一进程 `exec` 时保留句柄并更新地址空间身份。内核不支持或禁止 `pidfd_open` 时，身份检查回退到 `/proc/<pid>/stat` 的启动时刻。分离后发送信号的操作需要 `pidfd`，缺少句柄时在分离前报错。

普通内存读取仍通过数字 PID 调用 `process_vm_readv`。读取后、审计和返回数据前，使用零超时 `poll` 检查原进程是否已退出。向量短读按每次实际传输检查。写入在系统调用前检查身份。进程身份检查无法保证映射不变，也无法让检查和按 PID 写入成为原子操作。

### 表达式与 TypeSystem 的读取计划

[读取计划](../crates/aidbg-engine/src/script/session/target/memory_plan.rs)只在一次观察内有效。按请求顺序拼接相邻区间，离散区间用一次 `process_vm_readv` 读取，core 按区间读取。保留重复地址，不填补空隙。指针链逐层取得地址，向量短读只重试未完成部分。多区间读取没有原子快照保证。

- [GDB 表达式](../crates/aidbg-engine/src/script/session/target/expression.rs)在执行时按所选线程的暂停归属决定普通变量名的作用域。运行态复用 `m.globalVar` 的声明和 DWARF 全局解析路径，查询失败不会暂停线程搜索局部变量。受控暂停、已有用户停点和 core 使用所选帧，局部变量优先。表达式计划单独记录寄存器依赖，读寄存器产生的临时暂停不会引入局部作用域。显式 `t.eval` 仍按指定线程和栈帧查询。
- 同一对象连续的普通 `p obj.field` 支持页内标量合并。`printf` 的简单参数和二元运算两侧的字段可以按指针依赖分轮读取。短路运算保留分支选择，不能提前读取另一支。
- [TypeSystem](../crates/aidbg-server/src/script/session/runtime/value_format.js)按当前操作的可见字段、元素数和预算生成区间。普通记录及其数组共用读取计划。自定义格式化与动态字段保留逐项求值。格式化遇到不可读区域时退回逐字段标注，严格转换仍报错。独立的 `$read()` 不共享样本。
- [对照脚本](../tests/memory_plan_bench.py)交错运行两个构建，每轮重新 attach 双线程夹具。分别统计首次表达式与后续查询，按审计的 `stopped` 到 `resumed` 计时。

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

### 线程状态与执行控制

| 状态归属 | 维护规则 |
|---|---|
| [线程控制](../crates/aidbg-engine/src/trace/control.rs) | 每个线程实例各自记录内核停点、调试器持有原因、脚本暂停授权和事件回调。线程退出时一起销毁。致命信号的全停单独覆盖进程，保留各线程之前的持有关系。 |
| [临时暂停](../crates/aidbg-engine/src/script/session/target/control.rs) | 读取只归还自己发出的中断。脚本作用域按授权编号和线程身份释放，不能顺手恢复其他用户停点。中断期间遇到断点、信号等新事件，交回事件循环。 |
| [步进任务](../crates/aidbg-engine/src/script/session/target/script_step.rs) | Web 和脚本共用每线程一个任务。每次推进处于准备、等待单步、等待系统调用退出或等待返回断点之一。结束或取消时撤销临时资源，失败的清理交给事件循环重试，旧回调立即失效。硬件断点回滚失败时按线程身份重试，恢复正确配置前禁止放行该线程。 |
| [会话](../crates/aidbg-server/src/script/session/state.rs) | 回调按线程记录所选帧。切换地址空间时统一撤销授权、帧选择和旧查询，拒绝使用旧地址。跟随子进程和 exec 保留 pending 符号规则。 |
| 等待与步进 | 暂停范围由作用域决定。持有单线程等待输入时不能开始步进，步进尚未结束也不能开始等待输入。 |
| [栈采集](../crates/aidbg-engine/src/script/session/target/snapshot.rs) | 运行中线程的脚本回溯和局部变量读取共用栈采集路径。常规查询在 JS 侧排队，最多 1024 个待处理查询，轮到执行才临时暂停。每次采集 64 KiB 至 1 MiB，按帧数调整。后台只用副本展开栈，映射和符号取自解析时，深栈或栈外数据可能缺失。已暂停线程沿用停点现场读取。 |

## 跨边界结果规约草案

- **一致性。** 标明数据来自运行中观测、同一停点或已保存快照。展开使用采集时的栈与寄存器。部分帧、缺页和晚到的映像变化附在对应对象上。
- **错误。** 保留不支持、缺数据、读失败、歧义、预算耗尽、过期和执行结果未知的区分。输出渲染可以裁剪正文，错误代码、可用证据和裁剪提示继续可见。
- **预算。** 工具响应等待、目标暂停、脚本连续执行、后台作业和输出容量各自计量。等待响应到期后，作业是否仍在运行由结果明示。涉及目标修改的作业在取消后报告已发生的副作用和恢复结果。
- **兼容。** 以现有入口的有效参数、默认行为、输出含义及异常为基线。迁移内部协议时先保持 MCP 与 TypeScript 的调用契约，行为修正通过回归记录预期差异。

## 脚本投影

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

通用 Bytes 转换复制视图内的字节。同步内存读写可在本次原生调用内借用 Uint8Array 的有效范围，返回后不保存指针。需要独立拥有数据或异步保存时使用副本。VAddr 在协议 JSON 中是十六进制字符串，在脚本中与 u64、i64 一样是 bigint。脚本的 JSON.stringify 在 toJSON 和 replacer 处理后将剩余 bigint 写成十进制字符串，首次成功转换时每个脚本提示一次。JsInt 的有效范围是 ±(2⁵³−1)。可选值缺失时编码为 undefined，声明允许且要求保留 null 的字段单独序列化。ELF 报告中声明为字符串的地址保持原格式。

检查线程用 Rust 解析顶层 `m.cdef` 并对 `m.Name`、`m["module!Name"]` 和显式来源查询生成类型图。通过检查后才发布声明。每个脚本持有自己的查询结果，回调访问类型时无需重新扫描 DWARF。动态名称用 `await m.resolve(name)`，查找候选用 `await m.findTypes(query)`。改变调试信息来源后在下一份脚本中使用静态类型。
