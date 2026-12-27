# `aidbg-gdb` 原生 GDB 兼容层设计文档

> 本文保留旧版本的 GDB 设计和验证范围。当前 GDB 直接走 Rust 命令层，已移除 TS 绑定和回调。当前入口见[C 脚本指南](extended-c.md)，实现和实测分别见[纯 C 设计](c-script-design.md)和[验证记录](c-script-validation.md)。

> 以下为原生命令层能力。MCP `gdb` 禁止步进，脚本 `fmt.gdb` 仅在回调明确控制选中线程时开放下文列出的步进命令。两个入口都预检整批命令，禁止中断和新建断点。Web 人工调试保留原有权限。

## 从输入到执行计划

```text
GdbFrontend::execute
  split_commands → lookup → ParseArg
  Statement  (Command, ThreadApply, If, While, Break, Continue)
  Program    (Command, ThreadApply, Test, Jump)
  GdbContext → GdbHost
```

[命令表](../crates/aidbg-gdb/src/commands.rs) 统一声明规范名、别名、子命令、参数、权限类别和帮助。宏为每个叶子生成解析函数、带类型的 `Op` 变体和对应的执行分支。`Cursor` 只在解析时使用。允许同一个词条兼有自己的参数和子命令，例如 `thread 123` 和 `thread apply all bt`。

```rust
"output" [Query] Output(fmt: Slash<PrintFmt>, expr: Prepared<'a> as borrow) => inspect::output, "[/xduotac] EXPR";
"printf" [Output] Printf(args: inspect::Printf<'a> as borrow) => inspect::printf, "FORMAT, EXPR...";
"if" @If, "EXPR; COMMANDS; [else; COMMANDS;] end";
```

[命令编译器](../crates/aidbg-gdb/src/control.rs) 先构造整批语句树，检查所有分支，包括从未进入的分支。输入最多 4096 字节，块最多嵌套 64 层。编译时将条件分支和循环降为跳转，执行时只维护程序计数器。每一层循环单独记录出口，`loop_break` 和 `loop_continue` 始终作用于最近的循环。含循环的批次共享 250 ms 时间预算，步数不限。每 256 步检查单调时钟，在访问目标、进入通用求值器或执行其他耗时命令之前额外检查。异步单步恢复时沿用并检查同一截止时间。检查不会强行中断正在执行的单条命令。

例如 `while $i < 10; p/x array[$i]; set $i++; end` 生成以下计划。

```text
0   Test     $i < 10           false → 4
1   Print    Hex, array[$i]
2   Set      i, $i + 1
3   Jump     0
4   Exit
```

### 检查边界与动态数据

- 解析别名和无歧义缩写后检查入口限制。`thread apply all` 从根表重新解析内部命令，只接收 `Query` 和 `Output`。每个线程从第 0 帧开始，共享同一份已解析操作。命令成功或出错后均恢复原线程和栈帧。
- `Probe`、`Control`、`Resume` 在块内禁用。`Resume` 在顶层必须排在最后。AI 入口的限制先于执行生效，Web、MCP 和脚本共用语法。
- `Prepared` 持有只读表达式树和原文。条件使用表达式引擎的标量真值规则。`printf` 复用格式和参数树，`find` 复用固定字节和动态值的位置。每次执行仍读取当前线程、帧、变量、寄存器和内存。依赖 typedef 的表达式在当前目标复核语法和权限。
- 参数解析失败时整批都不执行。符号是否存在、内存是否可读和需要当前现场的类型判断在运行时处理，已执行的命令不会因此回滚。执行计划只在本次请求内有效。

### 命令匹配与续读

[命令匹配](../crates/aidbg-gdb/src/lib.rs)优先匹配完整名称和别名，再按正式名称匹配唯一前缀。未知命令和歧义命令最多展示 8 个候选，`help` 最多展示 16 项。

[`x` 命令](../crates/aidbg-gdb/src/inspect.rs)成功后保存格式、单位和后端返回的下一地址。省略地址时沿用该地址，首次使用时从 `$pc` 开始。负计数只支持定长数据。例如 `x/-2xb 0x5000` 从 `0x4ffe` 读取两个字节，下次续读地址为 `0x4ffe`。`x/i` 和 `x/s` 按实际解码或读取的长度推进。

## 回调内的受控步进

原生 GDB 16.3 的 `help running`、`help until`、`help advance` 和 `help finish` 是以下语义的对照。优先考虑能在一次回调中执行完、停回同一线程并继续采样的命令。

| 命令 | 建议 | 需要保证的语义 |
|---|---|---|
| `si`、`ni` 和次数参数 | 已开放 | 直接复用受控线程的异步 `stepi`、`nexti`，支持单步后读取新 PC |
| `finish` | 已开放第 0 帧 | 用异步返回任务识别本次调用。暂不自动打印返回值或写入打印历史 |
| `s`、`n` | 已开放第 0 帧 | 结合行表、当前帧、内联帧和返回位置，区分进入调用和跨过调用。缺少行号时明确报错 |
| `until`、`until LOCATION` | 已开放第 0 帧 | 无参数时越过从函数入口到当前行结束的地址区间，有参数时在当前栈帧内匹配位置或停在调用者的返回点。递归调用中相同 PC 不能误命中 |
| `advance LOCATION` | 尚未开放 | 允许进入被调函数，在指定位置或当前帧退出时结束。仅等待某个地址不足以实现这两种命令 |
| `continue`、`detach`、`interrupt` | 维持现有入口限制 | 前两者会释放控制权，后者会增加新的暂停。回调结束时由所有者统一清理 |
| `jump`、`return`、`signal`、`queue-signal`、`handle` | 不随单步开放 | 改写控制流或信号处置，需要独立的显式权限和消费规则 |
| `run`、`start`、`starti`、`attach`、`kill` 和切换目标 | 保持在会话层 | 这些操作会改变目标或生命周期，回调不能替换其所属目标 |
| 反向执行命令 | 暂缓 | 需要有执行记录和可恢复的目标状态 |

### 受控步进仅限脚本

AI 只能在 `script_run` 的脚本内发起受控步进。MCP `gdb` 工具必须主动拒绝 `ni`、`si`、`next`、`step`、`finish`、`until` 和将来支持的同类命令。即使目标已暂停、只有一个线程或命令显式指定 TID，规则仍然生效。Web 人工入口沿用现有权限。

服务端根据可信入口和受控线程令牌授权。MCP `gdb` 的请求不能声明自己来自脚本。解析别名和缩写后，在执行第一条语句前检查整棵 AST，包括未执行分支和 `thread apply` 的子命令。拒绝时不改变选择、变量或目标状态，报错给出 `script_run` 配合 `withPauseThis` 的示例。用 `thread 1234; ni` 和 `set $i=1; if 0; si; end` 验证整批拒绝。

### 回调内的线程选择与事件处置

```ts
const run = fmt.gdb;
async function stepAndInspect() {
    await run("ni; x/i $pc");
}
await dbg.thread(tid).withPauseThis(stepAndInspect);
```

单线程暂停、断点、观察点、系统调用和信号回调自动绑定当前线程。`withPauseAll`、`withPauseSome` 起初没有步进选择，即使只暂停一个线程也要显式指定。辅助函数、Promise 和 `await` 保留选择，退出时不改变会话选择。步进批次预检每个 `thread TID` 的范围，拒绝混用 `thread apply` 或在命令块内步进。

```ts
await dbg.withPauseSome([a, b], async threads => {
    await fmt.gdb("thread " + a + "; ni");
    await threads[1].fmt.gdb("si"); // b
    await fmt.gdb("si");           // a
});
```

系统调用入口的一步用 `PTRACE_SYSCALL` 等待出口，出口的一步执行用户态指令。若已订阅出口，先交回控制权再分发出口回调，不能在入口回调里跨过待分发的出口。遇到另一个捕获点时 `finish` 仍中断。只有内核接受恢复后才清除旧停点的已处理标记。

信号必须显式处置。立即丢弃用 `hit.discardSignal()`，立即投递并单步用 `await hit.deliverSignalAndStep()`。投递可能令目标退出。`hit.setDecisionForCallbackEnd(...)` 登记的决定等回调结束时生效。三种选择共享一次消费额度，立即处置后才能在回调中继续步进。

QuickJS 补丁（旧版 `AIDBG.md`） 只传递 64 位编号，0 表示无绑定。Promise 按注册回调时的上下文捕获编号，每个作业退出时恢复上层编号。异步生成器拒绝跨上下文推进。服务端（旧版 `async_context.rs`） 在进入、步进和续执行时核验回调、目标代次与线程身份。回调结束、超时、线程退出和目标切换都会撤销权限。即使同一 TID 再次暂停，旧任务也不能借用新停点。

### 共享 TS 执行路径

GDB 只负责命令解析、位置解析和输出。将执行节点交给 TS 受控线程使用的同一套暂停与异步单步接口，共享 [任务调度和撤销](../crates/aidbg-engine/src/script/session/target/script_step.rs)、硬件槽位不足时的回退、超时和信号处理。禁止为 AI 解禁现有 [同步 GDB 路径](../crates/aidbg-engine/src/script/session/target/view.rs)，它设置 `all_stop`，可能恢复其他回调持有的线程。每次执行或续执行时临时选择绑定线程，返回时还原原有选择。未传变量包时沿用共享便利变量和打印历史。

默认只暂停指定线程。跨越软件断点所需的短暂停顿由底层按原状态恢复。任何会扩大暂停范围的调度设置都需要显式选择，不能静默改变其他线程的运行状态。回调内借用现有控制权，脚本中按 TID 建立的临时作用域只释放自己取得的暂停。不得在等候下一次工具调用时继续持有临时暂停。

执行计划在步进处保存程序计数器和剩余预算，收到同一任务的完成通知后才执行后续查询。遇到异常停点、令牌失效、超时或回调退出时放弃后续语句，沿用原回调的清理逻辑。

验收应覆盖两个线程同时命中并交错等待、同一线程新旧令牌、递归调用、硬件槽耗尽后的软件回退、致命信号中断、循环预算与断连。核对每个线程的 PC、执行顺序、临时探针清理和业务进度。

### 源码位置和步进

[位置解析](../crates/aidbg-gdb/src/linespec.rs)沿用 GDB 的行号和地址区分。`42` 表示当前文件第 42 行，`+2` 以选中帧的可见行为基准，`foo.c:42` 指定文件，`*EXPR` 是精确地址。函数断点优先跳过序言。`list` 保留原始行号，`info line` 提示空行，断点和 `until` 可以选用后续可执行行。脚本中 `t.runToAddress(pc)` 只匹配地址，`t.until(42)` 和 `t.until("foo.c:42")` 还匹配当前帧。

[行表索引](../crates/aidbg-engine/src/symbols/inspect/source_cache/stepping.rs)按编译单元缓存行记录、函数和内联范围。一个源码位置可以对应多个实例。每组断点共享一个公开编号，启用、禁用、删除和临时断点首次命中都作用于整组。安装失败时回滚已有位置。用 `bp.listLocationsNow()` 读取全部地址，用 `hit.address` 读取这次命中的地址。

[源码步进任务](../crates/aidbg-engine/src/script/session/target/script_step/source_step.rs)参考 GDB 16.3 的 `infcmd.c`、`infrun.c`、`breakpoint.c` 和 `symtab.c`。同一 PC 可以先停在内联调用行，再进入内联体。直线代码只加速到已解码的安全边界。跨调用时检查返回地址和栈指针，带位置的 `until` 同时监视调用者的返回点。缺少可靠的帧信息时拒绝按帧运行。

在 x86-64 上，回调撤销当前命中的软件断点时，若地址仍指向同一文件的只读私有可执行映射，且没有其他步进任务共用它，就地恢复原指令。参考 GDB 的非停机模式，处理恢复前已触发、恢复后才收到的陷阱。每个当时运行的线程保留记录至下一次内核停点。同一地址、映射和原指令均匹配时回退 PC，审计原因是 `removed_breakpoint`。并发 fork 复制的陷阱在交接或分离子进程前恢复。新装断点和无法确认安全的撤销仍走冻结路径。

`backtrace(n)` 展开到第 n 帧就停止，保留这一帧的符号、源码和变量上下文。步进和回溯复用经过映射和文件身份校验的 ELF 与 CFI。寄存器和变量值每次重新采集，已返回的帧不随目标继续执行而改变。

### 异常展开与非局部跳转

[运行库探针](../crates/aidbg-engine/src/script/session/target/script_step/probes.rs)优先读取 `libgcc:unwind` 和 `libc:longjmp` 的 SDT 描述。只解析明确支持的寄存器操作数。缺少探针时，使用 GCC 的 `_Unwind_DebugHook` 或可识别的 libgcc 空钩子。支持的 glibc 实现还可以在恢复栈和解码目标地址后单步执行最终跳转。探针按映射实例缓存，开始受保护的步进时重新核对映射。

正常返回时优先只设置当前线程的硬件断点。先从运行库识别可观测的跳转路径，和返回点一起分配槽位。在已验证的 x86-64 glibc 中，普通和带检查的 longjmp 在恢复寄存器前会调用同一函数。用这个入口共用一个槽位，真命中时再安装精确探针。如果已经进入该模块或无法验证入口，就使用原跳转位置。不能根据主程序的导入表排除间接调用。单步执行期间直接检查当前 PC。槽位不足时批量安装和撤销共享软件断点，运行到目标期间放行其他线程。

[运行中的步进任务](../crates/aidbg-engine/src/script/session/target/script_step/escape.rs)保留原返回点，跟随运行库到达实际落点后再检查栈帧。参考帧还在更深调用的下方时，继续处理清理函数、内部捕获和重抛。回到参考帧或已经越过它时结束步进。`finish` 的参考帧为调用者。`pthread_exit` 内部的恢复跳转仍由线程退出事件结束。调试器会在结束、取消和超时路径释放共享的临时探针。用户断点可以中断步进。

审计日志中的 `guard` 事件记录本次检测到的保护能力，`guard_armed` 标出返回点和保护探针均使用线程硬件槽位的路径，`landed` 记录实际落点。系统库版本、目标架构和可用符号会影响覆盖面。无法识别的运行库、任务开始后才加载的库或不能设置探针的位置可能绕过正常返回点，此时仍可能等到其他停点、任务超时或线程退出。

### 尾调用与返回

在 Linux x86-64 SysV 和 AArch64 上，设 A 普通调用 B，B 经一次或多次尾跳转进入 C，C 沿继承的返回地址回到 A。

| 起点 | 操作 | 预期停点 |
|---|---|---|
| A 的调用指令 | `nexti` 或 `thread.nexti()` | A 中调用后的指令，栈指针与调用前一致 |
| B 的尾跳转指令 | `nexti` 或 `thread.nexti()` | 本次跳转的目标入口 |
| B 或 C 内，可通过调用帧信息（CFI）展开到 A | `finish` 或 `thread.finish()` | A 的真实返回点，栈指针与调用前一致 |

跨过最初的调用时，硬件断点、临时软件断点和 scratchpad 都应满足上述约定。尾跳转可以是直接或间接跳转，最终返回可以使用 `ret` 或跳转到继承的返回地址。实现无需识别函数序言或预先枚举尾跳转。源码级 `next` 还受源码行变化影响。

用户断点或信号仍可中断步进。在 C 内停下且展开信息可用时，物理栈回溯应显示真实调用者 A，即使返回地址曾指向 scratchpad。缺少可靠展开信息时，不能保证 `finish` 可识别通过跳转完成的返回。

[固定汇编](../tests/session_fixture.c)中的 `step-tail` 和 `step-tail-jump` 验证步进和物理栈展开。它们提供 CFI，没有记录 B 到 C 的 DWARF 调用点，无法用来判断调试器能否重建 B。

[优化 C 用例](../tests/tail_calls.c)单独验证[逻辑尾调用帧](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Tail-Call-Frames.html)。[对照测试](../tests/session.py)检查 B 到 C 的跳转和 DWARF 5 尾调用标记，再用 `objcopy --strip-debug` 生成对照，保留机器码、符号表和 `.eh_frame`。测试直接在 C 的入口断下，不启用 scratchpad。安装了 GDB 时还检查其 `bt` 和 `info frame 1`。

本机 x86-64 和树莓派 ARM64 使用 GCC 14.2、GDB 16.3 的结果一致。带调用点信息时 GDB 显示 C → B → A，并将 B 标为尾调用帧。aidbg 当前显示 C → A，尚未利用调用点信息重建 B。剥离调试信息后两者都显示 C → A。
