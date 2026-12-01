# aidbg 功能模块与子系统规约

设计草案，现状基线为提交 `fe06ca0`。本轮关注已有能力的状态归属、依赖方向和可验证行为。模块按职责统计，同一个源文件可能承担多项职责。功能盘点描述现状，后续规约描述本轮重构拟达到的行为。

## 功能模块盘点

| 模块 | 已有能力 | 主要实现 |
|---|---|---|
| 1. 客户端与展示 | MCP 工具、`docs` 与资源发现、GDB 兼容命令、文本与结构化回包。Windows x64 客户端经 TCP 访问 Linux 服务端。 | [`main.rs`](../src/main.rs)、[`mcp_text.rs`](../src/mcp_text.rs)、`runtime.js` 中的 `fmt.gdb` |
| 2. 传输与租约 | Unix socket、TCP、会话创建与恢复、心跳、过期回收、构建版本报告和断线诊断。 | [`rpc.rs`](../src/rpc.rs)、[`aidbg.proto`](../proto/aidbg.proto)、[`aidbg-server.rs`](../src/bin/aidbg-server.rs) |
| 3. 会话调度 | 每会话一个目标、命令排队、异步脚本提交与等待、`ask` 输入、日志与进程输出交付、后台完成通知。 | [`session.rs`](../src/script/session.rs)、[`execution.rs`](../src/script/session/execution.rs)、[`files.rs`](../src/script/session/files.rs) |
| 4. Live 目标与 Linux 执行控制 | 启动、附加、暂停、恢复、单步、线程与退出跟踪、fork 策略、exec、分离与终止。 | [`trace.rs`](../src/trace.rs)、[`wait.rs`](../src/wait.rs)、[`launch.rs`](../src/launch.rs)、[`target.rs`](../src/script/session/target.rs) |
| 5. 停点、断点与观察点 | 软件和硬件断点、符号延迟绑定、软件和硬件观察点、信号与系统调用捕获、条件和回调、停点队列。 | [`breakpoint.rs`](../src/breakpoint.rs)、[`software_breakpoint.rs`](../src/software_breakpoint.rs)、[`events.rs`](../src/script/session/events.rs)、[`syscalls.rs`](../src/script/session/syscalls.rs)、`target.rs`、`runtime.js` |
| 6. TypeScript 脚本宿主 | 编译和静态检查、源码位置映射、QuickJS 执行、`$` 导出、计时器、堆预算、文件和路径模块。 | [`compiler.rs`](../src/script/compiler.rs)、[`compiler/session.rs`](../src/script/compiler/session.rs)、[`runtime.js`](../src/script/session/runtime.js)、[`source_map.rs`](../src/script/session/source_map.rs)、[`heap.rs`](../src/script/session/heap.rs) |
| 7. 目标内存与寄存器 | 寄存器读取、标量与块读写、批量缓冲区、映射查询、字节搜索、指针和指令引用搜索。 | [`regs.rs`](../src/regs.rs)、[`session/memory.rs`](../src/script/session/memory.rs)、[`core/memory.rs`](../src/script/core/memory.rs)、`trace.rs`、`target.rs` |
| 8. 目标内执行与修改 | 临时执行区、原生函数调用、目标内系统调用、ELF 目标文件重定位和装载。 | [`inferior.rs`](../src/script/session/inferior.rs)、[`regs.rs`](../src/regs.rs)、[`link.rs`](../src/script/session/link.rs)、`target.rs` |
| 9. 指令与机器码 | 汇编、反汇编、指令流分类、引用识别。 | [`disassembly.rs`](../src/disassembly.rs)、[`instruction.rs`](../src/script/session/instruction.rs)、[`code.rs`](../src/code.rs) |
| 10. 快照与栈展开 | 快速采集、同步或延后补符号、寄存器与栈保存、CFI 和帧指针展开、部分结果诊断。 | [`unwind.rs`](../src/unwind.rs)、[`frame.rs`](../src/script/frame.rs)、`target.rs`、[`core.rs`](../src/script/core.rs) |
| 11. 模块、符号与源码 | 映像识别、加载偏移和多加载实例、符号查找与消歧、独立调试文件、行号及内联帧、源码路径重映射、C++ 名称。 | [`modules.rs`](../src/modules.rs)、[`symbols.rs`](../src/symbols.rs)、[`symbols/inspect/cache.rs`](../src/symbols/inspect/cache.rs)、[`core/images.rs`](../src/script/core/images.rs)、[`cpp_names.rs`](../src/cpp_names.rs) |
| 12. 类型、变量与值 | DWARF/BTF 类型导入、帧变量与表达式、合成 C 布局、`Value` 读写和格式化、C++ 预览与 RTTI、类型标注与规则。 | [`symbols/inspect.rs`](../src/symbols/inspect.rs)、[`type_graph.rs`](../src/symbols/inspect/type_graph.rs)、[`native_value.rs`](../src/script/session/native_value.rs)、`runtime.js`、[`debugger.d.ts`](debugger.d.ts) |
| 13. ELF 文件检查 | 稀疏文件读取、ELF 头、段、节、note、地址到文件偏移查询和分页。 | [`elf_file.rs`](../src/elf_file.rs)、[`elf_inspect.rs`](../src/elf_inspect.rs) |
| 14. Core 采集和离线目标 | Live 转储、覆盖范围报告、压缩和输出、离线打开、线程与寄存器恢复、稀疏内存、映像和符号补全。 | [`coredump.rs`](../src/coredump.rs)、[`coredump/`](../src/coredump/)、`core.rs`、[`core/`](../src/script/core/) |
| 15. Linux 观测 | 进程与线程列表、procfs 上下文、fd 和等待资源关系、任务与 cgroup 压力、perf 采样、目标 stdout/stderr。 | [`procfs.rs`](../src/procfs.rs)、[`resources.rs`](../src/script/session/resources.rs)、[`perf.rs`](../src/perf.rs)、[`process_io.rs`](../src/process_io.rs) |
| 16. 工程与验收 | 发行构建、平台差异、声明与工具帮助、Rust/TS/会话测试、性能基准和模型评估。 | [`build.rs`](../build.rs)、[`build/`](../build/)、[`tests/run.sh`](../tests/run.sh)、[`tests/types/`](../tests/types/)、[`debugger-benchmarks.md`](debugger-benchmarks.md)、[发布工作流](../.github/workflows/build-version.yml) |

`proto/aidbg.proto` 声明当前 gRPC 服务，`proto/backend.proto` 提供后端数据结构。Rust 库中的辅助操作按实际入口核对支持范围。本轮实现清理见[技术债清单](technical-debt.md)。正式接口以 MCP 工具、gRPC 服务和 TypeScript 声明为准。 [后端数据结构](../proto/backend.proto) · [工具与脚本入口](../README.md#mcp-工具)

19 个 MCP 工具可按使用路径对照功能模块。

- 工具发现与连接包括 `docs`、`debug_args`、`connect`。
- 目标与执行控制包括 `run`、`attach`、`status`、`gdb`、`set_fork_policy`。
- 脚本与交互包括 `script_run`、`script_wait`、`send_input`、`interrupt_input`。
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
| 当前目标 | `run`、`attach`、`core_open` 成功后提交替换，失败结果应交代旧目标是否仍有效以及哪些副作用已发生。`script_run` 带 `run` 当前会先启动目标，再做依赖该目标的类型检查，错误回包须能区分启动和脚本阶段。 |
| 地址空间 | 目标替换、跟随子进程和 `exec` 都更新地址空间身份。`Value`、绝对地址绑定和依赖内存的缓存要关联该身份。按符号设置的延迟断点保留逻辑规则，在新映像中重新绑定。 |
| 线程与停点 | 线程身份包含目标归属和可区分 TID 复用的身份。`ControlledThread` 或信号回调的控制权还绑定本次停点。恢复、分离、退出或新停点到达后，过期的控制权应明确失败。 |
| 临时暂停 | 采集、读取或清理只恢复本操作临时持有且仍可恢复的线程。用户暂停、断点、信号和回调持有的停点由各自的控制路径处理。采集错误和恢复错误各自可见。 |
| 停点队列 | `status` 查看状态，`waitStops` 消费历史，恢复是独立动作。历史队列饱和时，执行控制仍须观察关键状态转换。超过容量时优先淘汰已完成的历史，保留待完成回调和进程退出，回包给出累计丢失数。 |
| 快照与后台结果 | 快照身份绑定已采集数据与采集时间。延后补符号使用解析时映射时需要标明来源，发现地址空间已变化时保留原始证据并报告缺失。已完成的不可变采集可以服务原快照，当前目标状态只接收匹配身份的作业结果。 |
| 脚本与输出 | `$` 延续现有的会话内导出语义，显式换目标时重置。等待中的输入、事件和后台结果各有完成、超时或取消。进程输出与脚本输出使用独立的归属和保留语义。 |

会话代次管理脚本的目标归属，地址空间代次管理绑定地址的视图。fork/exec 回归在同一个脚本里分别保留父进程和 exec 前的视图，确认它们在切换后过期，并核对原脚本收到的事件及重新绑定的符号断点。[目标切换](../src/script/session.rs) · [视图绑定](../src/script/session/runtime.js) · [生命周期回归](../tests/session.py)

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
