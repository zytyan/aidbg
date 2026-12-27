# aidbg 功能模块与子系统规约

## 从请求到结果

[客户端](../crates/aidbg-client/src/main.rs)提供 MCP 工具和 Web 控制台。模型使用[默认帮助](quick-start-summary.md)和 [C 脚本指南](extended-c.md)。[协议](../crates/aidbg-protocol/proto/aidbg.proto)区分任务提交、结果查询、取消以及独立的 GDB 和 Web 操作。连接时双方核对 C 协议版本。

| 入口 | 负责什么 | 状态归属 |
|---|---|---|
| `docs`、`connect` | 取帮助、创建或恢复一个会话 | 客户端连接、服务端租约和会话身份 |
| `run`、`attach`、`core_open` | 启动、附加到已有进程或打开转储 | 每个会话保留一个目标，切换前确认没有控制冲突 |
| `status`、`gdb` | 查看状态、执行兼容命令 | 状态查询不采集新现场，GDB 维护所选线程、帧、历史和便利变量 |
| `c_run` | 提交一个 C 翻译单元 | 一次提交一个 `request_id`，确认接收后获得 `script_id` |
| `script_wait`、`script_cancel` | 查已有记录、等待新结果或请求收尾 | 有限结果历史、每个读者独立的序号游标 |
| `c_clear` | 清理脚本定义和持久存储 | 仅空闲时清理，目标自行分配的内存遵守目标的生命周期 |
| `shell` | 在服务端独立进程组执行命令 | 独立于调试器的暂停所有权，调用者负责外部命令的副作用 |

## 服务端 C 任务

1. [会话入口](../crates/aidbg-server/src/script/session.rs)接收命令和取消标记。[调度线程](../crates/aidbg-server/src/script/session/worker.rs)独占跟踪句柄，先处理内核事件、恢复和取消，再安排任务时间片。长轮询登记等待者，避免阻塞调度。
2. [任务管理](../crates/aidbg-server/src/script/session/c.rs)分配编号、校验目标和线程身份并保存收件时的占用信息。[编译线程](../crates/aidbg-server/src/script/session/c/prepare.rs)取得只读快照，准备源码、声明、符号、帧查询、ABI 和存储计划。服务端从文件读取源码时也走这条路径。编译错误不会派发原生调用。
3. [Aro 扩展](../crates/aidbg-c/aro)在预处理后识别控制块和帧变量，按需请求目标类型。[编译器](../crates/aidbg-c/src/compiler.rs)生成和优化 CLIF，并导出[寄存器字节码](../crates/aidbg-c/src/bytecode.rs)。客户端无需链接编译器或 VM。
4. [执行器](../crates/aidbg-server/src/script/session/c/driver.rs)复核占用、代次、映像和线程，提交定义或启动 `main`。一份仅作自然采集的脚本可与一份独立只读脚本并发。显式暂停、原生调用及使用共享存储的任务需要独占。控制者与读者都有独立的 VM、结果和时限。
5. [控制器](../crates/aidbg-server/src/script/session/c/control.rs)在收到 `Step::Control` 后处理等待组、暂停、选择成员和帧取值。内核事件通过[带身份的停止令牌](../crates/aidbg-engine/src/script/session/target/c_control.rs)交给对应任务。`Step::Call` 经线程和原型复核后才进入[目标调用](../crates/aidbg-engine/src/script/session/inferior.rs)。
6. [结果日志](../crates/aidbg-server/src/script/session/c/journal.rs)按脚本保留有序记录。`Done(rc)` 先确定结果，随后统一结清现场。结果页与[进程和 GDB 输出](../crates/aidbg-server/src/script/session/output.rs)分别管理。客户端遇到回包丢失时[按请求编号恢复](../crates/aidbg-client/src/connection.rs)，只重试观察操作。

详细约束见[纯 C 设计](c-script-design.md)。编译和运行的审计关系见[审计指南](audit.md)。

## GDB 控制流和表达式字节码

[GDB 前端](../crates/aidbg-gdb/src/control.rs)先检查完整命令和线程控制权限，把分支、循环、跳出与继续降为带标签的指令，再按各 opcode 的长度计算目标位置。命令和条件操作数各自存表，控制流按字寻址，跳距相对整条指令末尾。单步挂起时保存下一条指令的位置。含循环的整批命令共享一个 250 ms 单调时钟截止时间。命令、条件和跳转各算一步，每 256 步检查时间，扩展字与表达式内部运算不另计。每次进入或离开执行器、执行普通命令以及 thread apply 切换到各线程前也会检查。赋值和条件仅在标量寄存器路径跳过额外检查，访问目标或回退到通用求值器前均检查。

[编码器](../crates/aidbg-expr/src/bytecode.rs)以 u32 为基本字，低 8 位是 opcode，其余 24 位存三个 8 位字段、一个寄存器加 16 位立即数或索引、或有符号跳距。条件分支、宽整数和带绑定信息的索引与字段访问使用第二个字。编译后指令不可变，内部格式不落盘。`aidbg-expr/wide-bytecode` 供同语义定长 8 字节对照使用。

循环中的赋值右侧和条件可编译为[寄存器运算](../crates/aidbg-engine/src/script/session/target/expression/vm.rs)。标量前缀只读立即数和已有变量槽，按表达式深度复用栈上寄存器。槽位提示只记录索引，每次重新核对名称、类型和当前值。目标上的左值、需要指针算术的表达式、依赖 typedef 的语法和复杂短路等交给原求值器。未命中时可以在任何目标读取前回退。赋值仍在每个 GDB 步骤成功时生效，便于错误报告和后续命令观察。

简单下标、点和箭头访问保留独立绑定信息。执行时在原读取作用域内检查隐式目标调用，沿用线程、帧、类型与暂停范围校验和按需位置解析。打印、批量字段读取、目标调用及执行控制沿用各自的命令处理器。

同一次 `printf` 或相邻无格式 `p` 中，若多个标量字段来自同一个便利变量，首次求值时绑定字段布局。后续执行核对表达式和类型图，重新取得基址与即时参数，只合并相邻区间，分散字段用一次向量读取，按原顺序解码。连续 `p` 还要求同页，失败时按原顺序求值并更新历史。

[循环识别](../crates/aidbg-gdb/src/control/scan.rs)只标记常量边界、单位步长、首条赋值按下标读取的顺序扫描。提前退出、改写下标或基址等保留原路径。[运行时](../crates/aidbg-engine/src/script/session/target/expression/scan.rs)在首项求值后检查暂停、类型和范围。仅对全线程受控暂停或 core 中符合条件的一维数组和指针做快照，每次最多 64 KiB。活动进程还要求数据位于单个可读私有映射，指针存储位置也需满足条件。易变、原子、类型来源不明确或批量读取失败时逐项读取。快照限于当前只读命令批次，循环再次从起点执行时重新读取。每次赋值、条件判断、输出及超时检查仍按原控制流执行。

## 目标与符号

| 模块 | 保留的状态与能力 |
|---|---|
| [Linux 跟踪](../crates/aidbg-engine/src/trace.rs) | 进程身份、线程实例、ptrace 事件、启动和跟随子进程 |
| [线程控制](../crates/aidbg-engine/src/trace/control.rs) | 人工暂停、信号、作用域与事件持有者分别记录，恢复时只移除本次取得的原因 |
| [断点](../crates/aidbg-engine/src/script/session/target/breakpoints.rs)和[临时停止](../crates/aidbg-engine/src/script/session/target/control.rs) | 硬件寄存器、软件站点、暂停成员与恢复队列。部分失败按身份重试 |
| [步进](../crates/aidbg-engine/src/script/session/target/script_step.rs)和[Web](../crates/aidbg-client/src/web) | 人工交互使用既有步进任务和快照，按停止序号处理待决信号。C 脚本没有任意停止或恢复别人的接口 |
| [类型图](../crates/aidbg-engine/src/symbols/inspect/type_graph)和[变量绑定](../crates/aidbg-engine/src/symbols/inspect/binding.rs) | DWARF、BTF、布局、位置表达式、帧与入口参数。类型可跨查询缓存，当前值按现场重新读取 |
| [栈采集](../crates/aidbg-engine/src/script/session/target/snapshot.rs) | 保存采集时的寄存器、栈数据和映像信息。C 帧快照按当前停止及线程缓存，恢复或原生调用使其失效 |
| [转储](../crates/aidbg-engine/src/coredump.rs)和[离线目标](../crates/aidbg-server/src/script/session/core_open.rs) | 构建转储、解析映像和线程，按捕获范围读取。缺页、缺符号和不可用线程给出诊断 |

### Live 进程身份

[Trace](../crates/aidbg-engine/src/trace.rs) 在附加、启动或跟随子进程时打开进程级 `pidfd`，用启动时刻复核目标。跟随子进程时新建 `Trace`，同一进程 `exec` 时保留句柄并更新地址空间身份。内核不支持或禁止 `pidfd_open` 时，身份检查回退到 `/proc/<pid>/stat` 的启动时刻。分离后发送信号的操作需要 `pidfd`，缺少句柄时在分离前报错。

普通内存读取仍通过数字 PID 调用 `process_vm_readv`。读取后、审计和返回数据前，使用零超时 `poll` 检查原进程是否已退出。向量短读按每次实际传输检查。写入在系统调用前检查身份。进程身份检查无法保证映射不变，也无法让检查和按 PID 写入成为原子操作。

### 表达式与 C 脚本的读取计划

[读取计划](../crates/aidbg-engine/src/script/session/target/memory_plan.rs)只在一次观察内有效。按请求顺序拼接相邻区间，离散区间用一次 `process_vm_readv` 读取，core 按区间读取。保留重复地址，不填补空隙。指针链逐层取得地址，向量短读只重试未完成部分。多区间读取没有原子快照保证。

- [GDB 表达式](../crates/aidbg-engine/src/script/session/target/expression.rs)根据所选线程和帧解析名字。在运行态按全局对象查找，不能为找局部变量隐式暂停。已有用户停点和 core 允许按帧查询。
- 同一对象连续的普通 `p obj.field` 支持页内标量合并。`printf` 的简单参数和二元运算两侧的字段可以按指针依赖分轮读取。短路运算保留分支选择，不能提前读取另一支。
- [C 执行器](../crates/aidbg-c/src/vm.rs)只对已校验的普通对象合并读取。小对象多次加载可复用一次有界读取。密集数组扫描使用 64 KiB 窗口，宽行只取相应字段。`volatile` 逐次读取。控制切换、调用和读者代次变化使窗口失效。读者不能通过暂停补救读取失败。
- [对照程序](../tests/memory_plan_bench.py)在相同夹具交错运行两个构建。按审计记录观察实际传输和暂停，在向量读取时合并重复计数。

## 生命周期

| 身份或资源 | 有效期与转换规则 |
|---|---|
| 会话与请求 | 短暂断连后可以凭令牌找回会话。客户端失联保护、会话租约、任务时限及工具等待时间独立。提交去重只在原会话内有效 |
| 地址空间 | 切换目标、跟随子进程或 `exec` 使旧地址、帧、存储和程序计划失效。旧记录仍可按编号查询 |
| 线程和停点 | TID 附加线程身份和观察序号。旧停止的释放不能影响复用 TID 的线程或另一停止。中断请求已发出时，清理必须处理迟到的停止 |
| 等待组 | `if` 采一次，`while` 在同一观察窗口内反复采样。每次离开处理块释放当前命中。离组、异常、取消、超时均撤点。队列装不下时明确报错 |
| 显式暂停 | `one`、`some` 或 `all` 共用一个截止时间，全部取得后只进入块一次。`aidbg_thread` 只能选择已停成员。暂停跨越原生调用时仍计时 |
| 脚本存储 | 自动对象按作用域存活，持久对象按地址空间存活。两者分别占用一个有边界保护的[共享页](../crates/aidbg-engine/src/script/session/inferior/shared.rs)。私有帧快照只供本地读取 |
| 原生调用 | 派发前可取消。派发后等待已确认的返回，未知结果隔离地址空间，保留副作用记录并禁止重放 |

## 跨边界结果

- **一致性。** 标明数据来自运行中观测、同一停点或已保存快照。展开使用采集时的栈与寄存器。部分帧、缺页和晚到的映像变化附在对应对象上。
- **错误。** 保留不支持、缺数据、读失败、歧义、预算耗尽、过期和执行结果未知的区分。输出渲染可以裁剪正文，错误代码、可用证据和裁剪提示继续可见。
- **预算。** 工具响应等待、目标暂停、脚本连续执行、后台作业和输出容量各自计量。等待响应到期后，作业是否仍在运行由结果明示。涉及目标修改的作业在取消后报告已发生的副作用和恢复结果。
- **协议。** 客户端与服务端必须实现同一 C 协议。旧审计记录仍可离线复盘。面向脚本的工具和示例以当前版本为准。
