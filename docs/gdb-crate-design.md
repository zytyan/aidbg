# `aidbg-gdb` 原生 GDB 兼容层设计文档

> 以下为原生命令层能力。MCP `gdb` 禁止步进，脚本 `fmt.gdb` 仅在回调明确控制选中线程时开放第 8 节列出的步进命令。两个入口都预检整批命令，禁止中断和新建断点。Web 人工调试保留原有权限。

> 命令表、类型化 AST 和扁平执行计划已实现。第 1、2、5、7 节中原型阶段的路径、依赖和迁移步骤作为历史记录保留。
> **参考原型**：`artifacts/gdb-mvp/`（已验证核心宏、词法、前缀缩写与编译速度）  
> **关联文档**：[子系统规约](subsystem-design.md) · [技术债清单](technical-debt.md) · [脚本声明](debugger.d.ts)

---

## 1. 背景与重构目标

当前 GDB 兼容命令实现在 [`src/script/session/runtime.js`](../src/script/session/runtime.js)（约 400 行正则拼接与分支），且 MCP 的 `gdb` 工具（[`src/main.rs`](../src/main.rs)）将每条命令拼成 `await fmt.gdb("...")` 通过 `ScriptRun` 发往服务端，导致以下结构性问题：

1. **执行路径过重**：每次简单的 `gdb("bt")` 都要走完整的 `tsrs` 三遍 TypeScript 编译 + QuickJS 模块加载 + JSON-over-FFI 往返。
2. **状态双写漂移**：`selectedTid`、`selectedFrame`、`schedulerLocking`、`nextFallback`、`points`、`sourcePaths` 等状态在 JS 与 Rust 之间重复保存，已出现 `reset()` 漏清 `schedulerLocking` 等缺陷。
3. **正则解析脆弱且性能差**：分号切碎引号内字符串、`p &local_var` / `p $pc == 0` 误路由到全局符号解析、`disassemble foo(int, int)` 按逗号误切、`x/s` 逐字节 RPC、源码 `step`/`next` 逐指令跨线程 `addrToLine`。
4. **演进与编译成本高**：主仓为单一 ~3.9 万行 crate，新增或调整一条 GDB 命令需要连带重编 `tsrs`、`rquickjs`、`tonic`、`gimli`、`capstone` 等重依赖。

### 核心目标与产品边界红线

- **产品定位（双轨互补）**：
  - **GDB 入口**：承接 AI 预训练中的交互式调试直觉（单步、看栈、看内存、查符号、`info`、`p`、`break`），支持 GDB 风格无歧义前缀缩写与强引导式报错。
  - **TypeScript (`script_run`) 入口**：唯一的程序化调试入口（循环、条件分支、复杂结构体视图、回调、批量采样），强制走 `tsrs` 编译期验证左移。
  - **命令块** 支持便利变量、只读条件、分支和有界循环，整批预检覆盖未执行分支。块内禁止目标执行控制和断点变更。
- **工程目标**：
  1. 拆出零第三方依赖的独立 Workspace crate：`crates/aidbg-gdb`（纯 `std`，单 crate 编译与单测 `< 1s`）。
  2. 采用**扁平非递归 `macro_rules!` 声明表**（零 proc-macro、零泛型体操、零 `Rc<RefCell<...>>`），保证严格静态类型检查与极快编译速度。
  3. 消除 JS/GDB 状态双写：所有跨入口共享状态收归 Rust `Session` 唯一持有；`runtime.js` 删除旧 GDB 模拟器，仅保留 1 行 `fmt.gdb` 透传。
  4. MCP `gdb` 工具直达服务端 `Gdb` RPC，不再绕行 `ScriptRun` 和 `tsrs` 编译器。
  5. **所有候选命令提示与帮助输出必须有界截断**，避免命令规模扩大后一次性倾倒大量候选项污染 AI 上下文。

---

## 2. Workspace 架构与所有权模型

### 2.1 Crate 依赖方向

```text
  MCP `gdb` (aidbg client) ── gRPC `Gdb` ──► aidbg-server ──► Session
                                                                 │
  TS `fmt.gdb(...)` (QuickJS) ─────────── 1 行原生桥接 ──────────┤
                                                                 ▼
                                                     Session::execute_gdb()
                                                     ├─ 私有字段: gdb: aidbg_gdb::GdbFrontend
                                                     ├─ 共享状态: view: SharedDebugState
                                                     ├─ 目标/输出: target / output
                                                     └─ 栈上借用适配器: SessionGdbAdapter<'_>
                                                                 │
                                                                 ▼  &mut dyn GdbBackend
                                                          crates/aidbg-gdb
                                                          (纯 std，零重依赖)
```

- 在根 `Cargo.toml` 启用 `[workspace]`（包含 `.` 与 `crates/aidbg-gdb`），或按成员组织；`crates/aidbg-gdb` **禁止引入** `tonic`、`rquickjs`、`tsrs_*`、`nix`、`gimli`、`capstone`、`serde_json` 等重依赖（仅依赖 `std`，如需正则可评估轻量通配/或仅保留极简依赖，优先纯 `std`）。
- 根 crate `aidbg` 仅在 Linux 服务端（`target.'cfg(target_os = "linux")'.dependencies`）依赖 `aidbg-gdb`。

### 2.2 所有权铁律（严禁 `Rc<RefCell<...>>`）

`Session`（[`src/script/session.rs`](../src/script/session.rs) 的 `State`）是唯一的聚合根，平铺拥有全部状态：

- **跨入口共享状态（归 `Session` 持有，JS 零副本）**：
  - `selected_tid: Option<i32>`
  - `selected_frame: usize`
  - `scheduler_locking: SchedulerLocking`（`Off | On | Step | Replay`，默认 `Replay`）
  - `next_fallback: NextFallback`（`Software | Scratchpad`，默认 `Software`）
  - `source_paths: Vec<(String, String)>`（`substitute-path`）
  - 断点注册表（统一收口至 `Live::points`，包括 `tbreak` 一次性标记，JS 不再维护重复的 `points` Map）
- **纯 GDB 私有状态（归 `Session` 的私有字段 `gdb: aidbg_gdb::GdbFrontend` 持有）**：
  - `examine: ExamineState { next_addr: Option<u64>, format: char, unit: char }`
  - 无挂起命令队列：命令层不等待未来停点，所有 handler 均同步完成并返回 `Result<()>`。
  - 切换目标（`run` / `attach` / `core_open` / `detach`）时，同步重置 `shared` 相关字段并调用 `self.gdb.reset()`。
- **调用方式（Split Borrow 零成本借用）**：
  - `GdbFrontend` 不持有任何 `Backend` 引用或 `Box<dyn GdbBackend>`。
  - `Session` 在执行 GDB 命令时，在栈上构造临时适配器 `SessionGdbAdapter<'a>` 借用 `target`、`output`、`shared` 等平级字段，调用 `self.gdb.execute(&mut adapter, command)`。
  - `GdbBackend` trait 本身不暴露 `GdbState`，对外保持纯粹的调试原语边界。

---

## 3. 声明式命令树 DSL 规范

### 3.1 从输入到执行计划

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

[命令编译器](../crates/aidbg-gdb/src/control.rs) 先构造整批语句树，检查所有分支，包括从未进入的分支。输入最多 4096 字节，块最多嵌套 64 层。编译时将条件分支和循环降为跳转，执行时只维护程序计数器。每一层循环单独记录出口，`loop_break` 和 `loop_continue` 始终作用于最近的循环。含循环的批次共享 4096 步和 250 ms 预算，逐步检查，不会强行中断正在执行的单条命令。

例如 `while $i < 10; p/x array[$i]; set $i++; end` 生成以下计划。

```text
0   Test     $i < 10           false → 4
1   Print    Hex, array[$i]
2   Set      i, $i + 1
3   Jump     0
4   Exit
```

### 3.2 检查边界与动态数据

- 解析别名和无歧义缩写后检查入口限制。`thread apply all` 从根表重新解析内部命令，只接收 `Query` 和 `Output`。每个线程从第 0 帧开始，共享同一份已解析操作。命令成功或出错后均恢复原线程和栈帧。
- `Probe`、`Control`、`Resume` 在块内禁用。`Resume` 在顶层必须排在最后。AI 入口的限制先于执行生效，Web、MCP 和脚本共用语法。
- `Prepared` 持有只读表达式树和原文。条件使用表达式引擎的标量真值规则。`printf` 复用格式和参数树，`find` 复用固定字节和动态值的位置。每次执行仍读取当前线程、帧、变量、寄存器和内存。依赖 typedef 的表达式在当前目标复核语法和权限。
- 参数解析失败时整批都不执行。符号是否存在、内存是否可读和需要当前现场的类型判断在运行时处理，已执行的命令不会因此回滚。执行计划只在本次请求内有效。

### 3.3 词法器与强类型参数原语（`cursor.rs` / `args.rs`）

1. **多命令切分（`split_commands`）**：
   - 按 `;` 和 `\n` 切分，但严格跳过单/双引号字符串及反斜杠转义（修复 `p "a;b"` 被误切的问题），未闭合引号明确报 `Syntax` 错误。
2. **统一 `Slash<T>` 修饰符解析**：
   - 同时兼容紧贴动词（`p/x 209`、`x/16xb $sp`、`disassemble/m main`）和空格后前置（`p /x 209`、`x /16xb $sp`、`disassemble /m main`）。
   - 孤立的 `/` 后接空白（如 `p / x 209`）视为空格式（`Slash(None)`），将后续 `x 209` 交给后续参数（如 `Expr`），与原生 GDB 语义一致。
   - **未声明 `Slash<T>` 的叶子命令或命令组**收到 `/spec`（如 `info/x th`、`bt/x`）时，在 `cursor.finish()` 或进入子命令组前立即报错。
3. **核心 `ParseArg<'a>` 原子类型集合**：
   - `Slash<T>`（`PrintFmt`、`ExamineSpec`、`DisasMode`）
   - `Expr<'a>`（消费剩余整段非空表达式）
   - `Location<'a>`（地址/符号/`file:line`/`$reg+offset`）
   - `Word<'a>`（单个空白分隔词）
   - `DisasRange<'a>`（括号/尖括号感知的 `START[, END | , +LEN]` 解析，不切碎 `foo(int, int), +32` 或 `ns::bar<int, long>`）
   - `IdRanges`（解析 `1 3-5 8`，限制单段跨度 `<= 4096` 与正整数边界）
   - `Kw<const WORD: &'static str, T>` / `OptKw<const WORD: &'static str>`（如 `break [LOC] [thread TID]`、`bt [full] [N]`）
   - `Rest<Word<'a>>`（如 `info registers rax rbx`）
   - `Option<T>`（空余输入时为 `None`）
   - 枚举型参数（如 `SchedulerLocking`、`NextFallback`）：同样复用无歧义前缀匹配（例如 `set sch rep`）。

### 3.4 推荐模块划分（`crates/aidbg-gdb/src/`）

| 文件 | 职责 |
|---|---|
| `lib.rs` | `GdbFrontend`、`GdbContext`、`CommandEntry`、查找、帮助和测试 |
| `commands.rs` | `gdb_table!`、`ROOT` 和子命令声明、类型化 `Op` |
| `cursor.rs` | `split_commands`、`Cursor<'a>`、`ParseArg`、`ParseSlash`、`Slash<T>` |
| `args.rs` | 通用参数原语（`Expr`、`Location`、`Word`、`PrintFmt`、`ExamineSpec`、`DisasMode`、`DisasRange`、`IdRanges`、`Kw`、`OptKw`、`Rest`） |
| `error.rs` | 结构化 `Error`、AI 友好错误格式化、**有界候选截断格式化器** |
| `backend.rs` | `GdbBackend` trait、输入/输出纯数据类型（`FrameInfo`、`RegValue`、`EvalValue`、`SymbolMatch`、`DisasOutput`、`StepRequest` 等） |
| `info.rs` | `info` 子命令树（`threads`、`registers`、`args`、`locals`、`frame`、`files`、`sharedlibrary`、`proc mappings`、`line`、`breakpoints`、`symbol`、`address`、`functions`、`variables`） |
| `set_show.rs` | `set` / `show` 子命令树（`scheduler-locking`、`next-fallback`、`substitute-path`） |
| `inspect.rs` | `p`/`ptype`/`whatis`、`x`、`bt`/`frame`/`up`/`down`、`list` |
| `disasm.rs` | `disassemble` |
| `breakpoint.rs` | `break`/`tbreak`/`hbreak`/`delete`/`disable`/`enable` |
| `exec.rs` | `thread`（含 `thread apply all bt`）、`continue`/`interrupt`/`resume`/`step`/`next`/`si`/`ni`/`until`/`finish`/`detach` |
| `script_guard.rs` | 拦截外部脚本、宿主命令与用户命令定义 |
| `control.rs` | 解析语句树，检查控制权限，生成和执行扁平跳转计划，管理循环预算和逐线程查询 |

---

## 4. 前缀匹配、AI 友好报错与有界候选规范（重点）

### 4.1 匹配规则（全树逐级生效）

在任意一层 `table: &[CommandEntry]` 上查找 `token`：

1. **精确匹配优先**：`e.name == token || e.aliases.contains(&token)`。
   - 保证 `p` 精确命中 `print`（不与 `ptype`/`print-object`/`printf` 冲突）；
   - 保证 `print` 精确命中 `print`（不被更长的 `print-object`/`printf` 干扰）；
   - 保证 `b` 精确命中 `break`（不与 `backtrace` 冲突）。
2. **唯一前缀匹配**：筛选所有 `e.name.starts_with(token)` 的条目（注意：仅按规范名 `name` 做前缀匹配，避免短别名制造意外歧义）。
   - 命中 1 项 → 唯一确定并进入；
   - 命中 0 项 → 返回 `Error::UnknownCommand`；
   - 命中 ≥ 2 项 → 返回 `Error::AmbiguousCommand`。

### 4.2 候选列表有界截断规范（强制要求）

> **核心原则**：随着 GDB 兼容命令不断增加（未来可能达数十上百条），无论在**歧义报错**、**未知命令提示**、**缺少子命令提示**还是 **`help` 输出**中，**绝不允许无上限地把全部候选一股脑打印出来**。必须只展示一小部分代表性候选，并明确告知剩余候选数量。

定义统一常量与有界格式化工具（位于 `error.rs`）：

```rust
/// 单次报错中最多展示的候选命令条数
pub const MAX_ERROR_CANDIDATES: usize = 8;
/// `help` 默认单页最多展示的条目数（或按分类摘要展示）
pub const MAX_HELP_ITEMS: usize = 16;
```

**统一渲染规则**：

1. **当候选数 `total <= limit`**：按字母顺序（或表内顺序）完整列出：
   - `Ambiguous command "s": symbol, system.`
2. **当候选数 `total > limit`**：仅截取前 `limit` 项，并在末尾明确标出剩余个数 `more = total - limit` 与下一步收敛建议：
   - **歧义命令**：
     `Ambiguous command "s": set, sharedlibrary, show, si, signal, source, step, stepi (and 114 more; type a longer prefix or run "help").`
   - **未知命令**（优先给出同首字母或前缀相近的候选，再按 `MAX_ERROR_CANDIDATES` 截断）：
     `Unknown command "foo". Try: backtrace, break, continue, disassemble, frame, info, print, x (and 24 more; run "help").`
   - **缺少子命令**（如单独输入 `info` 或 `set`）：
     `"info" requires a subcommand, e.g.: args, breakpoints, files, frame, functions, line, locals, proc (and 6 more; run "help info").`
   - **`help` / `help <group>`**：
     - 当表项数 `<= MAX_HELP_ITEMS`：逐行输出 `name  help (aliases: ...)`；
     - 当表项数 `> MAX_HELP_ITEMS`：只打印前 `MAX_HELP_ITEMS` 条并追加 `... and N more commands. Use "help <prefix>" to narrow down.`（同时支持 `help <prefix>` 按前缀过滤展示最多 `MAX_HELP_ITEMS` 条！）。
3. **结构化错误字段必须保留完整计数**：
   - `Error::AmbiguousCommand { path: Vec<&'static str>, prefix: String, shown: Vec<&'static str>, total: usize }`
   - `Error::UnknownCommand { path: Vec<&'static str>, token: String, shown: Vec<&'static str>, total: usize }`
   - 这样后端实现、MCP 文本渲染和单元测试都能直接断言 `shown.len() <= MAX_ERROR_CANDIDATES` 且 `total` 准确，**防止后端把全量候选塞进 `String` 爆掉 LLM 上下文**。

### 4.3 AI 纠偏导向规则

- **参数错误自动附带 `Usage`**：叶子命令中任意 `ParseArg` 或 `cursor.finish()` 失败时，外层分发器统一拼入 `Usage: <entry.help>`，让 AI 下一轮直接照抄正确格式。
- **命令块** 使用 `if EXPR; …; else; …; end` 或 `while EXPR; …; end`。遇到不完整的块立即报错，避免等待下一次请求。循环批次共享 4096 步、250 ms 预算。`define`、`commands`、`source`、`python` 和 `shell` 保持禁用。
- **避免原生 GDB 自身 Bug**：如 `pr/x 32` 必须先剥离 `/x` 再对 `"pr"` 做前缀解析，清晰输出 `Ambiguous command "pr": print, print-object, printf.`，绝不输出原生 GDB 那种空白候选列表。

---

## 5. `GdbBackend` SPI 与主仓集成设计

### 5.1 窄原语 `GdbBackend` 设计原则

- **GDB 命令编排逻辑留在 `aidbg-gdb` 内部**：`x/` 的多元素循环/反向地址/格式化、`bt full`、`thread apply all bt`（含异常时恢复原选中线程/帧）、`up`/`down` 帧号计算、`finish` 取调用帧、`info` 各子命令文本排版，全部放在 `aidbg-gdb` 内部实现。
- **`GdbBackend` 只暴露稳定的调试原语与共享状态读写**：

| 分类 | 原语方法（建议签名为纯 Rust 结构体，非 `serde_json::Value`） |
|---|---|
| **共享状态读写** | `selected_tid() -> Result<i32>`、`set_selected_tid(tid)`、`selected_frame() -> usize`、`set_selected_frame(idx)`、`scheduler_locking()` / `set_scheduler_locking(...)`、`next_fallback()` / `set_next_fallback(...)`、`add_substitute_path(from, to)` |
| **线程与栈帧** | `threads() -> Result<Vec<i32>>`、`frames(tid, limit) -> Result<Vec<FrameInfo>>`、`frame_variables(tid, frame, kind) -> Result<Vec<VarInfo>>` |
| **寄存器与内存** | `registers(tid) -> Result<Vec<RegEntry>>`、`read_memory(addr, len) -> Result<Vec<u8>>`、`read_c_string(addr, max_len) -> Result<Vec<u8>>`（一次前缀读，取代旧版逐字节 RPC）、`mappings() -> Result<Vec<MappingInfo>>` |
| **符号、行号与类型** | `resolve_symbol(expr) -> Result<u64>`、`symbol_at(addr) -> Result<Option<SymbolMatch>>`、`line_to_addr(file, line) -> Result<Option<u64>>`、`addr_to_line(addr) -> Result<Option<SourceLine>>`、`search_symbols(filter, limit) -> Result<SymbolPage>`、`type_layout(name_or_var, tid, frame) -> Result<String>`、`describe_address(addr) -> Result<String>`、`list_source(addr) -> Result<Option<SourceListing>>` |
| **求值与反汇编** | `eval(tid, frame, expr) -> Result<EvalValue>`、`disassemble(req: DisasRequest) -> Result<DisasOutput>`（`DisasOutput { text: String, next_addr: u64 }`，精确返回最后一条指令后的下一地址） |
| **断点管理** | `add_breakpoint(req: BreakRequest) -> Result<u32>`、`manage_breakpoints(op: BreakOp, ids: &[u32]) -> Result<()>`、`breakpoint_status() -> Result<String>` |
| **执行控制** | `step_instruction(req: StepRequest) -> Result<StepOutcome>`、`resume_execution(locked_tid: Option<i32>) -> Result<()>`（`c`/`continue`/`resume` 共用，恢复成功即返回，不等待未来停点）、`interrupt() -> Result<()>`、`detach() -> Result<()>` |
| **输出** | `emit(text: &str)` |

### 5.2 `x` 续读地址精确计算规则

`ExamineState` 的更新**禁止用 `count.unsigned_abs() * unit_size` 粗略推算**，且**仅在整条 `x` 命令执行成功后才写回 `ExamineState`**（失败不得污染上次格式与地址）：

- **定长正向（`count > 0`，非 `i`/`s`）**：`next_addr = start + count * unit_size`；
- **定长反向（`count < 0`，如 `x/-2xb 0x5000`）**：读取 `[start - |count| * unit_size, start)`，并按原生 GDB 语义将 `next_addr` 设为 `start - |count| * unit_size`（例如 `0x4ffe`），保证连续输入 `x` 时语义与本机 GDB 一致；
- **负计数 + 变长格式（`i` 或 `s`）**：**明确拒绝**（如 `x/-4i main`、`x/-2s $rdi` 直接报 `Syntax` 错误：反向检查仅支持定长数据格式），且验证失败后 `ExamineState` 不变；
- **变长指令（`x/i`，`count > 0`）**：使用 `DisasOutput.next_addr`（反汇编器实际解码的末条指令结束地址）；
- **变长字符串（`x/s`，`count > 0`）**：按 `read_c_string` 实际消耗的字节数（含终止 `\0`）推进 `next_addr`。

若选择将 `examine` 封装为单一后端调用，也可直接令其返回 `ExamineOutput { text: String, next_addr: u64 }`，前端只在 `Ok(out)` 后保存 `out.next_addr`、`format`、`unit`。

### 5.3 同步不等待语义与复合命令预检

- **整体命令层约定：GDB 命令不挂起等待未来停点**，所有 handler 签名保持最简 `Result<()>`，无需 `ExecOutcome::Pending`、`pending_commands` 或任务续等接口：
  - `c`、`continue`、`resume` 共用同一恢复语义：将目标恢复执行成功即立即返回（失败则报错），不卡住等待未来停点。
  - `gdb` MCP 工具与 `await fmt.gdb("c")` 语义完全一致；需要等待下一次停点时，由调用方通过 `status` 查看停点。
  - 对于 `next`、`until`、`finish` 等可能涉及内部临时断点或多次步进的命令，同样遵守**不无限阻塞事件循环**原则：要么在短有界预算内完成，要么移交 `Session` 接管后续步进与临时断点清理并通过事件报告最终停点/错误。
- **恢复/续跑命令末位预检（执行前整行校验）**：
  - **`Effect::Resume` 的统一判定标准**：**命令成功返回时，目标仍可能在运行**（涵盖 `c`/`continue`/`cont`/`resume`，以及可能将后续步进移交 `Session` 的 `step`/`s`、`next`/`n`、`nexti`/`ni`、`until`/`u`、`finish`）。
  - 任何 `Effect::Resume` 的命令**只能出现在复合命令行的最后一段**，禁止在后面继续拼接其他命令。
  - 执行前对整行拆出的所有命令段做动词解析（含别名与前缀缩写）预检：
    - `b main; c`、`b main; n` → 合法；
    - `b main; c; bt`、`b main; n; bt` → **在执行 `b main`（设置任何断点）之前直接整行报错**，明确提示该命令返回时目标仍可能在运行，请待目标停下后再执行 `bt`（杜绝部分执行副作用或竞态不确定性）。

### 5.4 主仓 RPC 与 JS 宿主改造

遵循 [`AGENTS.md`](../AGENTS.md) 约定（常规接口不保留旧别名，同步更新文档、参数与测试）：

1. **新增原生 `Gdb` RPC（[`proto/aidbg.proto`](../proto/aidbg.proto)）**：
   - 新增 `message GdbRequest { string command = 1; }`（不设 `result_wait_ms` 超时）与 `rpc Gdb (GdbRequest) returns (ToolReply);`。
   - [`src/main.rs`](../src/main.rs) 的 MCP `gdb` 工具直接调用 `self.client.gdb(...)`，彻底移除 `format!("await fmt.gdb({});", ...)` 绕道 `ScriptRun` 和 `tsrs` 的逻辑，并同步更新工具说明（明确 `c`/`continue`/`resume` 均为恢复后立即返回）。
   - [`src/bin/aidbg-server.rs`](../src/bin/aidbg-server.rs) 与 [`src/script/session.rs`](../src/script/session.rs) 新增 `Command::Gdb`，直接调用 `Session::execute_gdb`。
2. **清理 [`src/script/session/runtime.js`](../src/script/session/runtime.js)**：
   - 删除 `L336–828` 中的 `fmt.gdb` 解析器、`examine`、`addressOf`、`numberText`、`selectedTid`、`selectedFrame`、`schedulerLocking`、`nextFallback` 等重复状态与实现。
   - `fmt.gdb(command)` 改为 1 行调用 Rust 原生桥接（共享 `Session::execute_gdb`），保留 TS 脚本调用 `fmt.gdb(...)` 的能力（与 [`docs/debugger.d.ts`](debugger.d.ts) 保持同步，同时确保 `fmt.bt/frame/registers/modules` 读取的也是 Rust 侧共享的 `selected_tid`/`selected_frame`）。
   - `b`/`tbreak`/`hbreak`/`delete`/`disable`/`enable` 统一以 `Live::points` 为唯一真相源，确保 GDB 与 `dbg.*Breakpoint` 互相可见、互相启停与删除。

---

## 6. 现有 GDB 命令全量迁移清单

实现阶段须完整覆盖当前 [`runtime.js`](../src/script/session/runtime.js#L595-L828) 已支持的所有命令，并同步修复已知缺陷：

| 类别 | 命令与别名 | 目标模块 | 迁移时同步修复 / 注意点 |
|---|---|---|---|
| **帮助** | `help [TOPIC]` | `lib.rs` | 自动从静态表生成，超 `MAX_HELP_ITEMS` 时有界截断并报剩余数量 |
| **求值与类型** | `print` (`p`) `[/xduotac] EXPR`、`ptype EXPR`、`whatis EXPR` | `inspect.rs` | 修复 `p &local_var`、`p $pc == 0` 误走全局符号的问题；支持 `p /x 209` 与 `p/x 209`；支持外层栈帧字段求值 |
| **内存检查** | `x [/[COUNT][xduotacfis][bhwg]] [ADDR]` | `inspect.rs` | 修复 `x/s` 逐字节 RPC 改为 `read_c_string` 一次前缀读；支持反向负数计数与状态延续 |
| **反汇编** | `disassemble` (`disas`) `[/r\|/b\|/m\|/s] [START[,END\|,+LEN]]` | `disasm.rs` | 修复 C++ 签名含逗号被切碎的问题（如 `disassemble foo(int, int)`） |
| **栈与帧** | `backtrace` (`bt`, `where`) `[full] [N]`、`frame` (`f`) `[N]`、`up [N]`、`down [N]` | `inspect.rs` | 读写 Rust 共享 `selected_frame`，与 JS `fmt.frame()` 一致 |
| **线程** | `thread TID`、`thread apply all bt [full] [N]`、`thread apply all info locals`、`thread apply all p/x $pc` | `control.rs` | 混合节点，`thread apply all` 执行完毕或报错均须恢复原 `selected_tid`/`selected_frame` |
| **信息查询** | `info` (`i`) `threads` / `registers` (`r`) `[REG...]` / `args` / `locals` / `frame` / `files` / `sharedlibrary [PAT]` / `proc mappings` / `line [LOC]` / `breakpoints` / `symbol ADDR` / `address ADDR` / `functions [PAT]` / `variables [PAT]` | `info.rs` | 全部自动支持无歧义前缀缩写（如 `i th`、`i reg`、`i sh`、`i sym`）；多候选时按 `MAX_ERROR_CANDIDATES` 有界截断 |
| **源码** | `list` (`l`) `[LOCATION]` | `inspect.rs` | 复用 Rust `source_paths` 重映射 |
| **断点** | `break` (`b`, `br`) / `tbreak` / `hbreak` `[LOC] [thread TID]`、`enable` / `disable` / `delete` (`del`) `ID...` | `breakpoint.rs` | 统一落入 `Live::points`，`tbreak` 命中自动移除，与 JS 断点 ID 完全同步 |
| **执行控制** | `continue` (`c`, `cont`, `resume`)、`interrupt`、`step` (`s`) `[N]`、`next` (`n`) `[N]`、`stepi` (`si`) `[N]`、`nexti` (`ni`) `[N]`、`until` (`u`) `[LOC]`、`finish`、`detach` | `exec.rs` | `c`/`continue`/`resume` 统一为即时恢复不等待且只能位于命令行末尾（`b main; c; bt` 执行前直接整行报错）；源码 `step`/`next` 在 Rust 内推进，不阻塞事件循环 |
| **配置** | `set` / `show` `scheduler-locking` (`off\|on\|step\|replay`)、`set` / `show` `next-fallback` (`software\|scratchpad`)、`set substitute-path FROM TO` | `set_show.rs` | 修复原 `reset()` 漏清 `schedulerLocking` 的 bug；枚举值支持前缀缩写 |
| **进程** | `info proc [cmdline/cwd/exe/status/stat/files/mappings/all]`、`show args` | `info.rs`、`gdb_adapter.rs` | 只查当前在线目标的进程信息。core 仅使用已保存的映射。`show args` 显示启动时的参数 |
| **变量和历史** | `set $i=0`、`set $i++`、`show convenience`、`show values`、`p $`、`p $$`、`p $1` | `bindings.rs`、`set_show.rs` | 默认按目标隔离，显式 JS 记录单独绑定。保留最近 64 项 |
| **输出** | `echo`、`output`、`printf` | `inspect.rs`、`gdb_adapter.rs` | 支持拼接片段，不计入打印历史 |
| **命令块** | `if` / `else` / `while` / `loop_break` / `loop_continue` / `end` | `control.rs` | 分支和有界循环 |
| **脚本拦截** | `define` / `commands` / `python` / `document` | `script_guard.rs` | 显式拒绝并导流至 `script_run`（TypeScript） |

---

## 7. 分阶段实施与验收标准

### Phase 1：基础骨架 + 有界截断 + 精确 `x` + 末位预检（先立规矩，再扩命令表）
- 搭建 Workspace 与 `crates/aidbg-gdb`（纯 `std`，无重依赖）。
- **扩充命令表前优先完成三项底座**：
  1. 统一有界候选截断与帮助限长（`MAX_ERROR_CANDIDATES` / `MAX_HELP_ITEMS`），覆盖未知命令、歧义、缺子命令和 `help`，并用 >20 条命令的测试表验收集成截断；
  2. `x` 的精确 `next_addr` 语义（覆盖正向、`x/-2xb 0x5000` 反向、`x/i`、`x/s`，明确拒绝 `x/-N` 与 `i`/`s` 组合，且失败不污染 `ExamineState`）；
  3. 复合命令执行前预检：`Effect::Resume`（命令成功返回时目标仍可能在运行，含 `c`/`continue`/`resume` 及 `step`/`next`/`ni`/`until`/`finish` 等）仅允许出现在命令行末尾，`b main; c` 合法，`b main; c; bt` 与 `b main; n; bt` 在执行任何一段（如设断点）前即整行报错。
- 完成 `gdb_table!`、词法与全部 `ParseArg` 原子类型、脚本化关键字拦截及第 6 节全部命令模块。
- 使用 `FakeBackend` 编写完整单元测试，必须覆盖：
  1. `p / x 209`、`p /x 209`、`p/x 209`、`pr/x 32`、`pri/x 32`、`prin/x 32`、`print/x 32`；
  2. `info t`、`info th`、`info ta`、`info tas`、`info s`、`i sym main`；
  3. **大量候选截断测试**：构造包含 >20 条同前缀命令的测试表，验证 `AmbiguousCommand`、`UnknownCommand`、缺子命令及 `help` 均只打印前 `limit` 条并精确报告 `and N more`；
  4. 引号内分号、`disassemble foo(int, int), +32`、未声明 `Slash` 报错、静态命令树无重名/无别名冲突；
  5. `x` 状态递推（含 `x/-2xb 0x5000` 续读 `0x4ffe`、`x/i`、`x/s`、`x/-4i`/`x/-2s` 拒绝且不覆盖旧状态）、`thread apply all` 出错恢复原选中线程、`b main; c` 合法 vs `b main; c; bt` 和 `b main; n; bt`（覆盖别名）零副作用预检拒绝、脚本关键字导流报错。

### Phase 2：共享状态收口 + 非阻塞 `c` 验收 + 原生 `Gdb` RPC
- 在 `Session`（`src/script/session.rs`）建立 `SharedDebugState`，实现 `SessionGdbAdapter` 对接 `Target`（Live 与 Core 均可正常工作，不支持的操作返回清晰 `NotSupport`）。
- 更新 `proto/aidbg.proto`（`GdbRequest { string command = 1; }`）、`src/bin/aidbg-server.rs`、`src/main.rs`，让 MCP `gdb` 直连 `Gdb` RPC（跳过 `tsrs`）。
- **核心非阻塞验收**：让目标持续运行，验证 `c` 在目标仍在运行时即刻返回，随后 `status` 与 `interrupt` 均能正常响应；同时验证 `b main; c; bt` 在执行 `b main` 前即拒绝。
- 统一断点注册表（GDB 设的断点可在 `script_run` 中可见/操控，反之亦然）。

### Phase 3：清理 `runtime.js` 旧实现与全量回归
- 删除 `runtime.js` 中旧 GDB 模拟器与重复状态变量，`fmt.gdb` 改为 1 行原生桥接。
- 同步更新 `docs/quick-start.md`、`docs/debugger.d.ts`、`README.md`（若工具描述有变）及 `tests/session.py`：
  - 新增跨入口状态同步测试（GDB `frame 1` / `b` / `disable` / `set scheduler-locking` 后，在 `script_run` 中校验同一状态）；
  - 新增原 GDB 缺陷回归（`p &local_var`、`p $pc == 0`、`disassemble` 含逗号 C++ 签名、切目标后 `scheduler-locking` 复位）。

### 验收命令

```bash
# 1. 独立 crate 极速单测（目标：增量编译 + 测试 < 1s）
cargo test -p aidbg-gdb

# 2. 全仓 Rust 单元测试与零告警编译
cargo test --locked

# 3. 会话与租约集成回归
bash tests/run.sh --lease

# 4. TypeScript 声明测试
npm --prefix tests/types test
```

## 8. 回调内的受控步进

原生 GDB 16.3 的 `help running`、`help until`、`help advance` 和 `help finish` 是以下语义的对照。优先考虑能在一次回调中执行完、停回同一线程并继续采样的命令。

| 命令 | 建议 | 需要保证的语义 |
|---|---|---|
| `si`、`ni` 和次数参数 | 已开放 | 直接复用受控线程的异步 `stepi`、`nexti`，支持单步后读取新 PC |
| `finish` | 已开放第 0 帧 | 用异步返回任务识别本次调用。暂不自动打印返回值或写入打印历史 |
| `s`、`n` | 已开放第 0 帧 | 结合行表、当前帧、内联帧和返回位置，区分进入调用和跨过调用。缺少行号时明确报错 |
| `until`、`until LOCATION` | 已开放第 0 帧 | 无参数时越过从函数入口到当前行结束的地址区间，有参数时在当前栈帧内匹配位置或停在调用者的返回点。递归调用中相同 PC 不能误命中 |
| `advance LOCATION` | 与 `until` 共用位置解析 | 允许进入被调函数，在指定位置或当前帧退出时结束。仅等待某个地址不足以实现这两种命令 |
| `continue`、`detach`、`interrupt` | 维持现有入口限制 | 前两者会释放控制权，后者会增加新的暂停。回调结束时由所有者统一清理 |
| `jump`、`return`、`signal`、`queue-signal`、`handle` | 不随单步开放 | 改写控制流或信号处置，需要独立的显式权限和消费规则 |
| `run`、`start`、`starti`、`attach`、`kill` 和切换目标 | 保持在会话层 | 这些操作会改变目标或生命周期，回调不能替换其所属目标 |
| 反向执行命令 | 暂缓 | 需要有执行记录和可恢复的目标状态 |

### 8.1 受控步进仅限脚本

AI 只能在 `script_run` 的脚本内发起受控步进。MCP `gdb` 工具必须主动拒绝 `ni`、`si`、`next`、`step`、`finish`、`until` 和将来支持的同类命令。即使目标已暂停、只有一个线程或命令显式指定 TID，规则仍然生效。Web 人工入口沿用现有权限。

服务端根据可信入口和受控线程令牌授权。MCP `gdb` 的请求不能声明自己来自脚本。解析别名和缩写后，在执行第一条语句前检查整棵 AST，包括未执行分支和 `thread apply` 的子命令。拒绝时不改变选择、变量或目标状态，报错给出 `script_run` 配合 `withPauseThis` 的示例。用 `thread 1234; ni` 和 `set $i=1; if 0; si; end` 验证整批拒绝。

### 8.2 回调内的线程选择与事件处置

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

[QuickJS 补丁](../vendor/rquickjs-sys/AIDBG.md) 只传递 64 位编号，0 表示无绑定。Promise 按注册回调时的上下文捕获编号，每个作业退出时恢复上层编号。异步生成器拒绝跨上下文推进。[服务端](../crates/aidbg-server/src/script/session/async_context.rs) 在进入、步进和续执行时核验回调、目标代次与线程身份。回调结束、超时、线程退出和目标切换都会撤销权限。即使同一 TID 再次暂停，旧任务也不能借用新停点。

### 8.3 共享 TS 执行路径

GDB 只负责命令解析、位置解析和输出。将执行节点交给 TS 受控线程使用的同一套暂停与异步单步接口，共享 [任务调度和撤销](../crates/aidbg-engine/src/script/session/target/script_step.rs)、硬件槽位不足时的回退、超时和信号处理。禁止为 AI 解禁现有 [同步 GDB 路径](../crates/aidbg-engine/src/script/session/target/view.rs)，它设置 `all_stop`，可能恢复其他回调持有的线程。每次执行或续执行时临时选择绑定线程，返回时还原原有选择。未传变量包时沿用共享便利变量和打印历史。

默认只暂停指定线程。跨越软件断点所需的短暂停顿由底层按原状态恢复。任何会扩大暂停范围的调度设置都需要显式选择，不能静默改变其他线程的运行状态。回调内借用现有控制权，脚本中按 TID 建立的临时作用域只释放自己取得的暂停。不得在等候下一次工具调用时继续持有临时暂停。

执行计划在步进处保存程序计数器和剩余预算，收到同一任务的完成通知后才执行后续查询。遇到异常停点、令牌失效、超时或回调退出时放弃后续语句，沿用原回调的清理逻辑。

验收应覆盖两个线程同时命中并交错等待、同一线程新旧令牌、递归调用、硬件槽耗尽后的软件回退、致命信号中断、循环预算与断连。核对每个线程的 PC、执行顺序、临时探针清理和业务进度。

### 8.4 源码位置和步进

[位置解析](../crates/aidbg-gdb/src/linespec.rs)沿用 GDB 的行号和地址区分。`42` 表示当前文件第 42 行，`+2` 以选中帧的可见行为基准，`foo.c:42` 指定文件，`*EXPR` 是精确地址。函数断点优先跳过序言。`list` 保留原始行号，`info line` 提示空行，断点和 `until` 可以选用后续可执行行。脚本中 `t.runToAddress(pc)` 只匹配地址，`t.until(42)` 和 `t.until("foo.c:42")` 还匹配当前帧。

[行表索引](../crates/aidbg-engine/src/symbols/inspect/source_cache/stepping.rs)按编译单元缓存行记录、函数和内联范围。一个源码位置可以对应多个实例。每组断点共享一个公开编号，启用、禁用、删除和临时断点首次命中都作用于整组。安装失败时回滚已有位置。用 `bp.listLocationsNow()` 读取全部地址，用 `hit.address` 读取这次命中的地址。

[源码步进任务](../crates/aidbg-engine/src/script/session/target/script_step/source_step.rs)参考 GDB 16.3 的 `infcmd.c`、`infrun.c`、`breakpoint.c` 和 `symtab.c`。同一 PC 可以先停在内联调用行，再进入内联体。直线代码只加速到已解码的安全边界。跨调用时检查返回地址和栈指针，带位置的 `until` 同时监视调用者的返回点。缺少可靠的帧信息时拒绝按帧运行。

在 x86-64 上，回调撤销当前命中的软件断点时，若地址仍指向同一文件的只读私有可执行映射，且没有其他步进任务共用它，就地恢复原指令。参考 GDB 的非停机模式，处理恢复前已触发、恢复后才收到的陷阱。每个当时运行的线程保留记录至下一次内核停点。同一地址、映射和原指令均匹配时回退 PC，审计原因是 `removed_breakpoint`。并发 fork 复制的陷阱在交接或分离子进程前恢复。新装断点和无法确认安全的撤销仍走冻结路径。

`backtrace(n)` 展开到第 n 帧就停止，保留这一帧的符号、源码和变量上下文。步进和回溯复用经过映射和文件身份校验的 ELF 与 CFI。寄存器和变量值每次重新采集，已返回的帧不随目标继续执行而改变。

### 8.5 异常展开与非局部跳转

[运行库探针](../crates/aidbg-engine/src/script/session/target/script_step/probes.rs)优先读取 `libgcc:unwind` 和 `libc:longjmp` 的 SDT 描述。只解析明确支持的寄存器操作数。缺少探针时，使用 GCC 的 `_Unwind_DebugHook` 或可识别的 libgcc 空钩子。支持的 glibc 实现还可以在恢复栈和解码目标地址后单步执行最终跳转。探针按映射实例缓存，开始受保护的步进时重新核对映射。

正常返回时优先只设置当前线程的硬件断点。先从运行库识别可观测的跳转路径，和返回点一起分配槽位。在已验证的 x86-64 glibc 中，普通和带检查的 longjmp 在恢复寄存器前会调用同一函数。用这个入口共用一个槽位，真命中时再安装精确探针。如果已经进入该模块或无法验证入口，就使用原跳转位置。不能根据主程序的导入表排除间接调用。单步执行期间直接检查当前 PC。槽位不足时批量安装和撤销共享软件断点，运行到目标期间放行其他线程。

[运行中的步进任务](../crates/aidbg-engine/src/script/session/target/script_step/escape.rs)保留原返回点，跟随运行库到达实际落点后再检查栈帧。参考帧还在更深调用的下方时，继续处理清理函数、内部捕获和重抛。回到参考帧或已经越过它时结束步进。`finish` 的参考帧为调用者。`pthread_exit` 内部的恢复跳转仍由线程退出事件结束。调试器会在结束、取消和超时路径释放共享的临时探针。用户断点可以中断步进。

审计日志中的 `guard` 事件记录本次检测到的保护能力，`guard_armed` 标出返回点和保护探针均使用线程硬件槽位的路径，`landed` 记录实际落点。系统库版本、目标架构和可用符号会影响覆盖面。无法识别的运行库、任务开始后才加载的库或不能设置探针的位置可能绕过正常返回点，此时仍可能等到其他停点、任务超时或线程退出。
