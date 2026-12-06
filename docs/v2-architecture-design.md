# `aidbg` 架构大改总设计文档（v2 Workspace 蓝图）

> **状态**：**已定稿（Approved）** — 已合入 [v2 架构审阅稿](v2-architecture-review.md)（已归档）全部修订意见  
> **基线**：`v0.14.1` 冻结作为稳定版本继续使用，不再发中间过渡版；本次重构遵循 [`AGENTS.md`](../AGENTS.md) 约定（常规内部/线缆接口不保留旧别名，同步更新文档、声明与测试；`TypeSystem` 单独评估并保持兼容），一次性完成终态架构收口。  
> **关联文档**：[子系统规约](subsystem-design.md) · [原生 GDB 设计](gdb-crate-design.md) · [技术债清单](technical-debt.md) · [脚本声明](debugger.d.ts)

---

## 1. 为什么要做这次大改

经全仓静态审计与架构复盘，`v0.14.1` 核心产品范式（单二进制原生引擎 + `tsrs` 编译期验证左移 + QuickJS 可编程调试 + GDB 交互直觉）已经成型，但单 crate 演进至 ~4.5 万行后积累了 5 类系统性架构债：

1. **全链路 Stringly-Typed（JSON 裸奔）**：`QuickJS ↔ Rust` 走 `JSON.stringify`/`JSON.parse` + 773 行 `match op: &str`；`ToolReply` 在 Protobuf 里夹带 8 个裸 `bytes *_json`；`mcp_text.rs` 硬编码几十个混用 `camelCase`/`snake_case` 的字符串 key；`Box<dyn Error>` 抹平了结构化 `Diagnostic`。
2. **展示层反向渗透服务端**：客户端通过 `aidbg-presentation: text` metadata 遥控 `session.rs` 往 `script_output` 里注入假行 `{"kind":"session_presentation"}`，非文本模式又在 `aidbg-server.rs` 逐条反序列化过滤，直接诱发了输出队列被预留项阻塞的 bug。
3. **超大单体与 Live/Core 双轨漂移**：`target.rs`（5,018 行）、`runtime.js`（3,631 行）、`inspect.rs`（2,446 行）、`session.rs`（2,316 行）、`symbols.rs`（1,944 行）、`core.rs`（1,698 行）、`main.rs`（1,140 行）、`mcp_text.rs`（1,025 行）；`aidbg-gdb` 第一轮落地时因缺少共享领域模型，被迫退化为 26 分支 `Operation<'a> -> String` + 811 行厚适配器。
4. **重依赖混编与构建负担**：Windows 客户端与 Linux 服务端共处单 crate；仅服务 1 个几乎无调用的 `dbg.assemble` API 却拖着 4.3 MB Keystone 0.9.2 C++ 源码包与 `CMake`/`Ninja`/`Clang` C++ 静态构建逻辑。
5. **一批底层 P0/P1 隐患与 CI 缺失**：包括 AArch64 `PTRACE_SETREGSET` UB、QuickJS unwind UAF、全局 lookup 线程无 `catch_unwind`、`CommandReceiver::drop` 毒锁双 panic、attach 实时信号死锁、环状 DWARF 栈溢出、UTF-8 切片 panic、Zstd 零块炸弹、Core 负缓存占满 32 槽等。

### 核心设计原则：**浅而硬（Shallow & Hard）**

- **浅（Shallow）**：依赖图最多 3 层，调用链直白平铺，**拒绝**多级工厂转发、Blanket Impl 转换链、GAT 泛型体操和 `Rc<RefCell<...>>`。
- **硬（Hard）**：跨 crate 边界全部使用强类型 struct、关键 Newtype、`dyn`-safe 能力 Trait 和独立小 crate 的毫秒级离线单测，把错误拦在编译期和 0.5 秒单测内。

### 明确的范围边界与兼容性拍板

- **本次纳入**：7-Crate Workspace 拆分、`aidbg-model`、`aidbg-protocol`、`aidbg-client`、`aidbg-gdb` 逻辑归位、`aidbg-engine`、`aidbg-ts`、`aidbg-server`（含 `serde_qjs` 与 `runtime/*.js` ESM）、下线 Keystone 与 `proto/backend.proto`、前移 CI 并清零全部已确认 P0/P1 缺陷。
- **`TypeSystem` 兼容性（已拍板）**：完全保持 `TypeSystem`（`m.*` 与 `Value.*`）现有公开契约不变，仅清理 `dbg.assemble` 与 `typeOfVar` 无区别冗余重载。
- **暂不迁移 / 保持现状**：
  - `aidbg-ts` 暂留服务端（拆成独立 crate 为将来验证 Windows 兼容后无缝迁至客户端留好接口，本次不强行搬迁）；
  - TCP gRPC 保持明文传输（内网信任环境有意设计），但移除旧版非 strict 隐式建会话并补全连接/并发防护与跨会话隔离。

---

## 2. 7-Crate Workspace 依赖拓扑

```mermaid
flowchart TD
    subgraph SHARED["跨平台公共层 (Linux + Windows)"]
        MODEL["aidbg-model (lib)\n值类型 / 六大领域模型 / ModelError\nInspectView & ExecControl Trait"]
        PROTO["aidbg-protocol (lib)\naidbg.proto + gRPC Stub\nrpc 传输 / 强类型 SessionReply / script_source"]
    end

    subgraph CLIENT["客户端二进制 (Linux + Windows)"]
        CLI["aidbg-client (bin: aidbg)\nMCP Server / CLI / 连接租约\nmcp_text 呈现与会话余项缓冲"]
    end

    subgraph LINUX["Linux 服务端分层 (Linux-only)"]
        GDB["aidbg-gdb (lib)\n声明式命令树 DSL / 前缀缩写 / 有界截断\n地址表达式 / 全部排版 / step 源码循环"]
        ENGINE["aidbg-engine (lib)\nLive / Core / Symbols / DWARF / BTF\nDisassembly / Coredump / Perf / Procfs"]
        TS["aidbg-ts (lib, 编译防火墙)\ntsrs 两遍编译检查 / AST 改写 / SourceMap\n(不依赖 engine，未来可随时迁客户端)"]
        SRV["aidbg-server (bin: aidbg-server)\ngRPC 服务端 / Session & Worker\nserde_qjs / QuickJS & runtime/*.js ESM"]
    end

    PROTO --> MODEL
    CLI --> MODEL
    CLI --> PROTO

    GDB --> MODEL
    ENGINE --> MODEL
    TS --> MODEL

    SRV --> MODEL
    SRV --> PROTO
    SRV --> GDB
    SRV --> ENGINE
    SRV --> TS
```

### 依赖红线

| Crate | 平台 | 允许的核心依赖 | 严禁引入 |
|---|---|---|---|
| `aidbg-model` | 跨平台 | `std`, `serde` | `serde_json`, `rquickjs`, `tokio`, `nix`, `gimli`, `regex` |
| `aidbg-protocol` | 跨平台 | `aidbg-model`, `tonic`, `prost`, `serde_json`, `sha2` | `rquickjs`, `rmcp`, 任何 Linux-only crate |
| `aidbg-client` | 跨平台 | `aidbg-model`, `aidbg-protocol`, `rmcp`, `clap`, `tokio`, `getrandom`, `schemars` | `aidbg-gdb`, `aidbg-engine`, `aidbg-ts`, `rquickjs` |
| `aidbg-gdb` | 纯 `std`（服务端用） | `aidbg-model` | `serde_json`, `regex`, `rquickjs`, proc-macro |
| `aidbg-engine` | Linux-only | `aidbg-model`, `nix`, `gimli`, `object`, `capstone`, `zstd`, `cpp_demangle`, `crc32fast`, `regex`, `memchr`, `glob`, `num-bigint`, `signal-hook-registry` | `rquickjs`, `tsrs_*`, `tonic`, `rmcp`, Keystone C++ |
| `aidbg-ts` | Linux-only | `aidbg-model`, `tsrs_*`, `serde_json` | `aidbg-engine`, `rquickjs`, `tonic` |
| `aidbg-server` | Linux-only | 以上全部 + `rquickjs`, `tokio`, `tempfile` | `rmcp` |

---

## 3. 各 Crate 详细职责与关键边界

### 3.1 `crates/aidbg-model`（全仓通用语，编译 `< 0.3s`）

全 crate 仅拆 4 个模块（`id.rs`、`error.rs`、`data.rs`、`view.rs`），约 500–700 行：

#### `id.rs` — 关键值对象与 `Addressable`
- `VAddr(pub u64)`：`#[repr(transparent)]`；`Display` 为 `0x{:x}`；提供 `checked_add`/`checked_sub`/`checked_add_signed`/`saturating_sub`/`parse_hex_or_dec`（同时支持 `0x`/`0X`）。
  - **双模态 `Serialize`/`Deserialize`**：利用 `serializer.is_human_readable()`，在 `serde_json`（`true`）下序列化为 `"0x..."` 十六进制字符串，在 `serde_qjs`（`false`）下走 `serialize_u64` 生成 QuickJS 原生 **`BigInt`**。
- `JsInt(i64)`：私有字段 Newtype，构造期强制校验 `-(2^53 - 1)..=(2^53 - 1)`，**越界返回结构化错误、严禁静默舍入**（未来 Rust 稳定 Pattern Types 时可零破坏替换内部表示）。在 `serde` 中使用显式 newtype 名称（如 `serialize_newtype_struct("aidbg::JsInt", ...)`）与普通 `i64` 严格区分，使 `serde_qjs` 无歧义地编码为 JS `Number`。
- `Tid(pub i32)`、`ThreadKey { pub tid: Tid, pub identity: u64 }`（防 TID 复用）、`PointId(pub u32)`、`AddrSpaceGen(pub u64)`（地址空间代次，防 `fork`/`exec` 后读过期视图）、`Arch`（`X86_64 | Aarch64`）、`TargetKind`（`Live | Core`）。
- `Bytes(pub Vec<u8>)`：通用拥有所有权的字节容器，利用 `serialize_bytes` / `deserialize_bytes` 在 `serde_qjs` 下映射为 QuickJS **`Uint8Array`**。
- `pub trait Addressable { fn vaddr(&self) -> VAddr; }`（`VAddr`/`Frame`/`SymbolMatch`/`Mapping`/`BreakpointInfo`/`Instruction` 一行实现）。

#### `error.rs` — 结构化错误与编译诊断
- `ErrorKind`: `NotSupport`, `NoTarget`, `NotFound`, `Ambiguous`, `SourceUnavailable`, `Unavailable`, `InvalidInput`, `Timeout`, `Stale`, `Backend`。
- `ModelError { pub kind: ErrorKind, pub code: Option<String>, pub message: String, pub hint: Option<String>, pub candidates: Vec<String> }` + `pub type Result<T> = std::result::Result<T, ModelError>;`（使用 `Option<String>` 支持跨 RPC 反序列化任意错误码）。
- `CompileDiagnostic` 与 `Range`（原 `src/script_types.rs` 中的纯诊断与源码位置结构）一并收归 `aidbg-model`，确保 `aidbg-ts`、`aidbg-protocol`、`aidbg-server`、`aidbg-client` 共享同一类型而无反向依赖（源码行摘录逻辑留在编译器/呈现侧）。
- 取代全局 `Box<dyn Error>` 与 `"NotSupport: "` 字符串前缀匹配；跨 RPC 完整保留 `kind`/`code`/`hint`/`candidates`。

#### `data.rs` — 全仓六大领域模型（严禁 `serde_json::Value`）
1. **目标与系统**：`TargetInfo { kind, pid, arch, executable }`、`CoredumpKind`、`ProcessRow`、`ElfSummary`。
2. **内存与模块**：`Mapping { start, end, offset, prot, name }`、`Module { path, base, size, build_id }`、`StorageLocation`。
3. **符号、源码与指令**：
   - `SymbolKind`（`Text | Data | Other`）、`MatchKind`（`Exact | Within | Nearest | Module`）、`SymbolMatch`、`SymbolFilter<'a> { pattern, kind: Option<SymbolKind>, limit }`；
   - `SourceLine`、`SourceListing`；
   - `ByteSource`（`Live | Core | Executable`）、`InstructionRef`、`Instruction`（含 `bytes: Bytes`）、`DisasWindow { instructions, gaps, next_addr }`——让 `aidbg-gdb`、`dbg.disassemble`、`fmt.disassemble` 共用同一结构化指令流。
4. **栈帧、变量与快照**（统一取代原半 JSON 化的 [`SessionFrame`](../src/script/frame.rs)）：
   - `InlineFrame`、`Availability`（`OptimizedOut | ReadFailed | MissingPage | Other(String)`）、`VarValue`（`Text(String) | Unavailable(Availability)`）、`Variable`；
   - `Frame`（`pc`/`lookup_pc`/`sp`/`fp: VAddr`、`symbol`/`demangled_name`/`file`/`line`/`offset`/`module_path`、`symbol_match`、`missing_debug_sections`、`unwind_method`、`inline_frames`、`parameters`/`locals: Option<Vec<Variable>>`——用 `Option` 保留“缺少帧上下文时省略变量字段”的语义）；
   - `ThreadSnapshot`、`IncompleteStage`、`Snapshot`。
5. **停点事件与断点**：`BreakpointKind`、`BreakpointInfo`（待解析断点的 `address: Option<VAddr>`）、`BreakRequest`、`BreakAction`、`StopKind`、`StopEvent`、`PausedStop`、`SignalReport`、`ProcessOutputChunk`。
6. **求值、寄存器与步进**：`RegValue`（`Int(u64) | Bytes(Bytes)`）、`RegEntry`、`EvalValue { ty, text, int_value }`、`DataAddressInfo`、`SchedulerLocking`、`NextFallback`、`StepKind`、`StepRequest`、`StepOutcome`。

#### 脚本对象投影规则（领域模型 → [`debugger.d.ts`](debugger.d.ts)）
领域模型保持自然、简洁的 Rust 结构；脚本可见的对象形状由 `aidbg-server` 绑定层按 [`docs/debugger.d.ts`](debugger.d.ts) 做薄投影（不靠盲目 `rename_all = "camelCase"` 糊弄），迁移前须补全完整字段对照表，重点约束：

| 脚本字段 | 绑定与投影要求 |
|---|---|
| `Module.size`、`SymbolInfo.size?`、`SymbolMatch.size?` | JS `number`（`JsInt` 校验范围），保留可选性 |
| `StackFrame.pc / lookupPc / sp / fp` | JS `bigint`（`VAddr`） |
| `StackFrame.line?`、`StackFrame.offset?` | JS `number`，不按同名字段一刀切推断 |
| `EventLocation.sequence`、`EventLocation.hitCount?`、`BreakpointHit.hitCount` | JS `number`，严格按声明区分必填与可选 |
| `StackFrame.locals / parameters / unavailableLocals / unavailableParameters` | 四个按变量名索引的可选对象；由绑定层将 `Frame` 的变量列表按可用性分组，缺少帧上下文时省略字段 |
| `null` vs `undefined` vs 省略字段 | 逐字段显式区分（例如待解析断点的地址允许为 `null`，用独立 wrapper 类型或显式序列化表达） |

#### `view.rs` — 4 个 `dyn`-safe 能力 Trait + 单参数 Supertrait
- **全部保持 `dyn`-safe，零 GAT、零 Blanket 转换链**：
  - `MemoryView`：`read_into(&mut self, addr: VAddr, dst: &mut [u8]) -> Result<()>`、`read_prefix(addr, max_len)`、`mappings()`。
  - `ModuleView`：`modules(libraries_only, pattern)`、`module_at(addr)`、`symbol_at(addr)`、`resolve_symbol(name)`、`search_symbols(filter)`、`source_line(addr)`、`line_to_addr(file, line)`、`list_source(addr)`、`data_at(addr)`。
  - `ThreadView`：`target_info()`、`threads()`、`frames(tid, limit)`、`registers(tid)`、`step_pc(tid)`、`eval(tid, frame, expr)`、`type_layout(expr, tid, frame, full)`、`disassemble(req) -> Result<DisasWindow>`。
  - **`ExecControl`（极薄，~7 个通用控制原语）**：`continue_threads(locked)`、`pause_all()`、`detach()`、`step(req)`、`add_breakpoint(req)`、`manage_breakpoints(ids, action)`、`breakpoints()`、（可选 `write_memory(addr, src: &[u8])`）。
- **单参数 Supertrait 组合**（避免双 `&mut` 借用冲突与 `RefCell`，依托 Rust 1.100 Trait Upcasting）：
  - `pub trait InspectView: MemoryView + ModuleView + ThreadView {}`（`Live` 与 `Core` 均自动满足，编译期隔离只读检查与执行控制）；
  - `pub trait DebugTarget: InspectView { fn control(&mut self) -> Option<&mut dyn ExecControl>; }`（`Live` 返回 `Some`，`Core` 返回 `None`）。
- **自由组合函数**：如 `module_offset(modules: &mut dyn ModuleView, item: &impl Addressable) -> Result<Option<(Module, u64)>>`。
- **明确禁止**：绝不在 `aidbg-model` 定义大而全的 `trait Live`；`ptrace` 事件循环、`inferior_call`、`link_obj_at`、`coredump`、`perf`、`process_io`、`resources` 全部保留为 `aidbg_engine::Live` 的具体方法。

---

### 3.2 `crates/aidbg-protocol`（跨平台线缆契约）

- `proto/aidbg.proto` + `build.rs`：
  - 删除废弃的 `proto/backend.proto`；
  - 彻底移除 `aidbg-presentation: text` metadata 和 `script_id: 0, kind: "session_presentation"` 假脚本输出行；服务端完全 presentation-agnostic；
  - `RunScriptRequest` 改用 `oneof source`、`Heartbeat` 用独立 `HeartbeatReply`、`GdbRequest { string command = 1; }` 无 `wait_ms`。
- `reply.rs`（强类型 `SessionReply`）：
  - 完整纳入现有回复所需的结构化字段：目标及执行状态、待处理事件（含渲染所需详细字段）、**输入处理器到脚本 ID 的映射**（同一脚本可同时存在多个输入请求，禁止仅传脚本 ID 列表）、脚本执行结果、输出丢弃计数、`has_more_output` 标志、`PausedStop`、`SignalReport`、`ProcessOutputChunk`、`ElfSummary`、`ModelError`；
  - 复杂载荷在 `aidbg-protocol` 内部用 `serde_json` 编解码为强类型 `aidbg_model::*`，对外**绝不暴露 `serde_json::Value`**；仅用户脚本 `console.log` / `ask()` 保留动态 JSON 载荷。
- **服务端/客户端输出分页交接规则（防出队丢行）**：
  1. **服务端按字节分页，跳过预留行**：出队时跳过属于等待中脚本的预留行，保持其余可读行的相对顺序；队列中仅剩预留行时，服务端 `has_more_output` 必须为 `false`。
  2. **客户端按会话缓存未展示余项**：客户端按会话 ID 暂存已收到但超出本次展示预算的余项；下一次展示先消费本地余项再取下一页；服务端 `has_more_output == true` 或客户端仍有余项时均提示可继续读取；**切换会话严禁串用缓存**。
  3. **单行超限规则**：单行超过软预算时单独交付，确保翻页始终有进展；超过 RPC 或展示硬上限时显式报告截断或拒绝，**严禁静默丢弃**。
- `rpc.rs`：修复 `unix://{path}` 特殊字符 URI 问题（改用 `tower::service_fn` + `UnixStream::connect(path)`）；集中管理 `MAX_RPC`、session header 与版本校验。
- `script_source.rs`（64 KiB `.ts` 安全读取 + 完整单测）；`CompileDiagnostic` / `Range` 直接复用 `aidbg-model` 并由协议层负责编解码。

---

### 3.3 `crates/aidbg-client`（轻量跨平台 `bin: aidbg`）

- 拆解原 1,140 行 [`src/main.rs`](../src/main.rs) 为 `main.rs`、`cli.rs`、`connection.rs`、`tools.rs`、`mcp_text.rs`、`presentation.rs`：
  - `build.rs`：原 `build/help.rs`，仅在内容变化时写入 `OUT_DIR/mcp_help.rs`，返回描述性 `Result` 替代 `assert!`。
  - `connection.rs`：
    - 用 `getrandom` 在内存中生成 32 字节 CSPRNG session token，彻底摆脱在 `/tmp` 创建真实文件（`tempfile` 移出跨平台依赖）；
    - 修复心跳 `Connection::verify` 持 `health.lock().await` 跨 2s 网络请求阻塞前台工具调用、以及 `call_tool` 在判断 `local` 前先等 `connection.lock().await` 的并发锁缺陷。
  - `tools.rs`：全部 19 个 MCP 工具参数补齐 `#[serde(deny_unknown_fields)]`（`elf_info` 改用显式 `ElfInfoArgs`）；`ToolRouter` 用 `OnceLock` 缓存。
  - `mcp_text.rs` + `presentation.rs`：拆解 462 行 `render()`；直接消费强类型 `SessionReply` 与 `aidbg-model`；实现按会话缓存的余项翻页；保留 `ModelError` 的 `code`/`hint`/`candidates` 完整呈现（删除原 `mcp_text.rs:213` 死代码）。

---

### 3.4 `crates/aidbg-gdb`（纯 `std` + `aidbg-model`，`< 0.5s` 编译）

- **彻底删除 `Operation<'a> -> Result<String>`**，在 `aidbg-gdb` 内定义 `pub trait GdbHost: aidbg_model::DebugTarget`（追加 `selected_tid`/`selected_frame`/`scheduler_locking`/`next_fallback`/`add_substitute_path`/`emit`）。
- 全部 GDB 逻辑归位 `crates/aidbg-gdb`：
  - `address.rs`：纯 GDB 地址表达式（`*`、`+`/`-`、`0x`/`0X`/`-0x`、`$pc`/`$sp`/`$reg`、`file:line`、`&local`/`&sym`）+ 词边界 `$reg` 展开（不误伤 `foo$bar` 或裸 `$`）；
  - `format.rs`：基于 `InspectView` 与 `aidbg-model` 完成 `number`、`frame`、`variables`、`backtrace`、`registers`、`mappings`、`modules`、`symbol`、`address`、`disassemble`（消费 `DisasWindow`）与 `source` 全部纯排版；
  - `inspect.rs`：`examine` 定长正/反向字节解码（`x/-2xb 0x5000` 读 `[0x4ffe, 0x5000)` 续读 `0x4ffe`）、`x/s` 前缀读、`x/i` 消费 `DisasWindow.next_addr`、拒绝 `x/-N` 配 `i`/`s` 且失败不污染 `ExamineState`；`bt` 支持有符号 `Option<isize>`（支持 `bt -N` / `bt full -N`，拒 `0`）；
  - `exec.rs`：源码 `step`/`next` 128 步循环与 `scheduler-locking` 判定；`c`/`continue`/`resume` 即时恢复不等待 + 复合命令 `resumes_target` 末位预检；
  - `error.rs`：有界候选截断（`MAX_ERROR_CANDIDATES = 8`、`MAX_HELP_ITEMS = 16`）、候选按字母序稳定排序、修复顶层 `run help )` 尾空格与 `bounded()` 硬编码 `COMMAND`；
  - `script_guard.rs`：仅在顶层 `path.is_empty()` 拦截 GDB 脚本关键字并导流至 `script_run`。
- **同步清零上一轮 5 项缺陷**：`info system`/`info target` 走 `target_info()`、`bt -N`、`info functions`/`variables` 先按 `SymbolKind` 过滤再截断并优先显示 `demangled_name`、词边界 `$reg` 与 `0X`/`-0x`、报错文案收尾。

---

### 3.5 `crates/aidbg-engine`（Linux-only 纯原生引擎）

- **拆解 5,018 行 `target.rs`**：
  - `live/{mod,lifecycle,breakpoints,stepping,inferior,link,dwarf,syscalls,snapshot,symbol_lookup}.rs`（`Live` 实现 `InspectView + ExecControl + DebugTarget`，Live 专属重能力留作具体方法）；
  - `core/{mod,notes,images,memory}.rs`（`Core` 实现 `InspectView + DebugTarget`，`control()` 返回 `None`）；
  - `target.rs`：薄 `pub enum Target { Live(Live), Core(Core) }` 实现 `DebugTarget`。
- **统一 Live / Core 检查路径与拆解大文件**：
  - 统一 4 套漂移的符号解析路径到 `symbols::index::get` + 统一零长度汇编符号语义 + 统一十六进制偏移；
  - `script_page::live`、`code_start`、`breakpoint_line`、`resolve_module_offset`、`Target::frame_metadata` 走缓存；`Core::inspect` 按需惰性加载共享库 DWARF；
  - `search_live` 复用 `coredump` 的 `smaps` `VmFlags`（`io/pf/um/ui`）安全页过滤与缺页记录，并修复 `scan_pattern` `budget < pattern.len()` 分页死循环；
  - 拆解 `symbols/inspect.rs`（2,446 行 → `eval`/`scope`/`value`/`live`）与 `symbols.rs`（1,944 行 → `debug_file`/`imports`/`line`）；
  - `ElfFile` 追加区封装成不可删改的专用 Arena 类型 + RAII 预算回滚守卫 + 读盘不持锁；缓存淘汰由 `BTreeMap::pop_first()` 改为 LRU/Clock，清理 `symbols/index.rs` 失效 `Weak` 项。

---

### 3.6 `crates/aidbg-ts`（Linux-only `tsrs` 两遍编译器防火墙）

- 拆自 `src/script/compiler.rs`、`src/script/compiler/session.rs`、`src/script/session/source_map.rs`；
- 只依赖 `aidbg-model`（含 `CompileDiagnostic` / `Range`）+ `tsrs_*`（不依赖 `aidbg-engine` 与 `aidbg-protocol`），完整 `TypeGraph` 留在 `aidbg-engine`；
- **类型查询回调契约与非阻断降级规则（已拍板，保护 `TypeSystem` `try/catch` 兼容）**：
  - 回调签名：`lookup(source: TypeOrigin, name: &str, alias_prefix: &str) -> Result<TypeTsDef>`（`TypeTsDef { ty: String, definitions: String }`），编译器按脚本 ID + 源码位置生成唯一 `alias_prefix`，同一轮复用相同查询结果；
  - **动态加载源过期保护（查询与缓存复用前判定）**：在执行 `fromBtf` / `fromDwarf` 编译期查询及复用前，先检测当前脚本是否可能改变对应类型源（如调用 `attachBtf` / `attachDwarf` 等）；若该类型源在脚本执行期可能变化，**跳过该来源的编译期布局注入**（直接按 `Type.Base<unknown>` 检查），绝不将旧 BTF/DWARF 的过期布局硬注入给后续新加载的同名类型；
  - **查询失败不作为编译期硬错误**：无论 `Ambiguous`（同名歧义）、`NotFound` 还是 `SourceUnavailable`，编译期均不阻断脚本执行，统一退化为 `Type.Base<unknown>`，保留脚本运行期 `try/catch` 捕获并回退到模块限定名（如 `"libfoo.so!Type"`）的合法用法；必要时仅附带非阻断提示（warning/候选模块），绝不卡死合法脚本。
- 顺手修复 3 处编译期缺陷：补齐 `Layouts::ty` 对链式调用（`.be()/.le()/.bitfield()/.enum()/.nullTerminate()/.pack()/.align()/.refine()`）及 `m.char()/m.cStr()/m.opaque()/...m.anonymous()` 的支持并按作用域区分 `layouts.variables`；避免合成别名触发 TS4023 私有名称导出冲突；修复 `compiler.rs` `release` 失败缓存失步、`lib.es5.d.ts` 脆 `expect()` 及 `source_map.rs:111` 中止回溯。

---

### 3.7 `crates/aidbg-server`（Linux-only `bin: aidbg-server`）

- **gRPC 服务端（`main.rs`）**：移除非 strict 隐式建会话；Session Map 以 `Sha256::digest(token)` 为 key；增加 Tonic 并发流/连接限制与存活 `Worker` 信号量上限；校验 `perf` 参数前不派生 `Worker`；Unix socket 核对 `SO_PEERCRED`；内部错误日志落 `stderr` 不暴露原始 panic payload。
- **会话调度（`session/`）**：拆解 2,316 行 `session.rs` 为 `worker.rs`、`state.rs`、`events.rs`、`execution.rs`、`check.rs`、`core_open.rs`、`proc_list.rs`、`gdb_adapter.rs`（~250 行纯薄桥接，零排版代码）；移除 `text_output: bool` 呈现分叉；`CommandReceiver::drop` 消除 `.lock().unwrap()`；`core_open.rs` 改用独立 `Arc<AtomicBool>` 取消令牌。
- **QuickJS 宿主与 `serde_qjs`（`js/`）**：
  - **`js/serde_qjs.rs`（~250 行定制 `serde` 后端）**：
    - `is_human_readable() == false`；
    - 映射规则：`VAddr`/`u64`/`i64` ⇄ `BigInt`；`JsInt`（独立 newtype 路径，越界报错）/`u32`/`i32`/`f64` ⇄ `Number`；`Bytes(Vec<u8>)` ⇄ `Uint8Array`（通用序列化采用拥有所有权的复制，保持安全简单）；区分省略、`undefined` 与显式 `null`；可选 `freeze` 模式；
    - 提供 `struct Js<T>(pub T)` 实现 `rquickjs::FromJs` / `IntoJs`；复杂脚本对象（如 `StackFrame` 4-map 变量分组）由薄投影 struct 转换后再交 `serde_qjs`；
    - 回调（`Function<'js>`）、`Promise<'js>`、`CompactValue`（[`native_value.rs`](../src/script/session/native_value.rs)）继续走原生 `rquickjs` 绑定。
  - **`js/memory.rs`**：`readBytes` / `readBytesInto` / `writeBytes` / `readPrefix` 在**同步内存绑定**中尝试借用 QuickJS `Uint8Array` 底层切片（配合 `MemoryView::read_into(&mut [u8])` / `write_bytes(&[u8])`），并严守“借用期间不得重入 JS、不得跨异步挂起点、不得失效底层缓冲区”，无法证明安全时回退复制；彻底消灭大数组 JSON 化和 `push(...chunk)` 爆栈。
  - **`js/files.rs`**：`Jobs<'js>` 与 `runtime.set_interrupt_handler` 全部通过 `context.with(...)` 内 RAII drop guard 清理；全局 `aidbg-lookup` 改为会话级 + `catch_unwind`；`readdir` 加条目数与总字节上限。
  - **`js/runtime/*.js`（QuickJS 内置 ES Modules）**：
    - 拆为 `index.js`、`bridge.js`、`timers.js`、`console.js`、`memory.js`、`dbg.js`、`format.js`、`types.js`、`value.js`、`value_format.js`、`stl_previews.js`、`dwarf_types.js`（另保留 `fs.js`/`fs_promises.js`/`path.js`）；
    - 生产入口与 [`native_value/tests.rs`](../src/script/session/native_value/tests.rs) 共用同一个 `runtime::install(&ctx)`：返回前完成模块求值和全局 API 注册，初始化异常直接上报，只约束有依赖关系的初始化顺序，用户脚本严禁导入内部模块前缀；
    - 所有 JS 侧零散可变状态收进单一 `createJsState()` 原子重置；限制 `dbg.iterSymbols` 去重集合上限；`fmt.gdb(cmd)` 保持 1 行透传至 `aidbg-gdb`。

---

## 4. 彻底下线的历史遗产与发布构建约束

- **下线 Keystone 汇编器**：删除 `vendor/keystone-0.9.2.tar.gz`、`vendor/README.md`、`build/engines.rs`、`src/code.rs`、`src/code/ffi.rs`、`dbg.assemble`（同步更新 `docs/debugger.d.ts`、`README.md`）。代码注入统一收口为 `dbg.linkObjAt` 与 `dbg.memory.writeBytes`。
- **构建工具清理红线**：
  - **必须保留 `zig`**（[`.cargo/config.toml`](../.cargo/config.toml) 为两个 musl 目标配置的 `build/aarch64-musl-cc` 等脚本仍调用 `zig cc`）；
  - `cmake`、`ninja-build`、`clang`、`libstdc++.a` 逐项核实无其他使用方后再从 CI 移除。
- **Workspace 二进制与特性透传**：
  - 根 `Cargo.toml` 须保证不设 `AIDBG_TEST_BIN_DIR` 时 `cargo build --bins` 仍能选中 `aidbg`（`aidbg-client`）和 `aidbg-server`（`aidbg-server`），二进制名与输出目录保持不变，兼容 [`tests/run.sh`](../tests/run.sh#L7)；
  - 明确配置并验证 [`build-version.yml`](../.github/workflows/build-version.yml#L18) 中 `plain-ptrs` 特性的归属与透传路径（`aidbg-server/plain-ptrs` → `aidbg-ts/plain-ptrs` → `tsrs_core/plain-ptrs`）。
- **下线 `proto/backend.proto`** 与 `docs/debugger.d.ts` 中 `typeOfVar` 无区别冗余重载。

---

## 5. 缺陷核查与清零清单

> **处理纪律**：P0 问题**必须前移到 Milestone 0 逐项核查**，记录触发条件、受影响平台、修前失败/修后通过的证据或等价证明；能独立修复的先修再搬迁文件；未复现项保留待核查状态，**禁止仅凭重构或现有单测通过标记已修复**。

| 级别 | 阶段 | 模块 | 问题与修复要求 |
|---|---|---|---|
| **P0** | **M0** | `breakpoint/arm64.rs` | `PTRACE_SETREGSET` 传不可变 `&iov as *const` 属 Rust UB → 改 `let mut iov` 传 `&mut iov` 并校验 `iov_len`；补全 x86_64/arm64 硬件断点校验 |
| **P0** | **M0** | `js/files.rs` + `session` | `Jobs<'js>` 存 `Runtime` userdata 导致 panic unwind UAF → `context.with` 内 RAII guard 移除 `Jobs` 与 `interrupt_handler`；全局 `aidbg-lookup` 改会话级 + `catch_unwind`；`readdir` 加容量上限 |
| **P0** | **M0** | `session` / `inferior.rs` | `CommandReceiver::drop` 消除 `.lock().unwrap()` 防双 panic 强杀全服；`inferior.rs` 读写 `working[512]` 与向量切片前校验长度；清理生产路径 `RwLock::unwrap()` 与 `threads[&tid]` 裸索引 |
| **P1** | **M2** | `client/connection.rs` | `getrandom` 内存 token；消除 `verify`/`call_tool` 网络锁阻塞；修复 `unix://` 路径编码 |
| **P1** | **M3** | `trace.rs` / `launch.rs` | `wait_for_task` 统一 `libc::waitpid` 支持 attach 实时信号；`Trace::close` 撤除 `redirected`；处理 `vfork` 软断点；`freeze_checked` `seize` 后复检防 TID 复用；`launch.rs` 迁移 `< 3` fd + `EINTR` 重试 |
| **P1** | **M3** | `type_graph.rs` / `cpp_names.rs` / `inspect.rs` / `expression.rs` | 环状 DWARF visited 与预算上限、`size.min(16).next_power_of_two()`、`checked_add`、`wchar_t` 偏移；`cpp_names::template` UTF-8 切片防护与括号下溢；嵌套 `DW_TAG_subprogram`（C++ lambda）；强转优先级与 `0X`/整型后缀 |
| **P1** | **M3** | `core.rs` / `core/images.rs` / `coredump.rs` / `perf.rs` / `process_io.rs` / `wait.rs` | Zstd 零块逻辑上限 + `elf_info` 取消检查；负缓存独立存储不占 32 槽；`coredump.rs` 不掩盖压缩线程 `ENOSPC`；`perf.rs` 校验 `page >= 1056` / `ring.size >= page`、AArch64 PAC、跳过无用外置 debug；`process_io.rs` 防小预算饿死；`wait.rs` 防部分初始化 |

---

## 6. 分阶段里程碑与验收标准

### Milestone 0 · 建立基线、前移 CI、核查 P0、验证脚本契约（拆 crate 之前）

| 工作 | 通过条件 |
|---|---|
| **建立可重复基线 & 前移 PR CI** | 记录基线提交、工作区状态、工具链与平台；运行现有 Rust、Linux 集成与 TS 类型测试并记录现状；新增 `.github/workflows/ci.yml`（PR / `main` 触发 `cargo clippy --all-targets -- -D warnings`、`cargo test --locked`、`tests/run.sh --lease`、`tsd`）并在 `rust-toolchain.toml` 加入 `clippy` |
| **逐项核查并修复 P0** | 覆盖 AArch64 `PTRACE_SETREGSET`、QuickJS unwind `Jobs` UAF、毒锁 `Drop`、`inferior.rs` 短缓冲；已确认项均附修前失败/修后通过用例或等效证据，未解决的安全问题阻止对应模块迁移 |
| **验证 `serde_qjs` 脚本契约** | 用 1 个栈帧 + 1 次内存读写贯通 Rust、QuickJS 与 TS，运行时断言变量按名可读、不可用变量单列、地址为 `bigint`、行号为 `number`；覆盖安全整数边界及越界报错、空数组与带偏移子数组（`subarray`） |
| **固化字段对照表** | 补全 `aidbg-model` ↔ [`docs/debugger.d.ts`](debugger.d.ts) 字段与 `null`/`undefined` 对照清单，记录 `memory.rs` 零拷贝适用范围与回退边界 |

### Milestone 1 · `aidbg-model`、`aidbg-gdb` 归位与 Keystone 下线
- 新建 `crates/aidbg-model`；删除 Keystone（保留 `zig`）与 `proto/backend.proto`；重构 `crates/aidbg-gdb` 删 `Operation<'a>`、逻辑全量归位并修清上一轮 5 项缺陷。
- **通过条件**：`FakeHost` 离线单测（`< 0.5s`）真测 `x/-2xb` 字节解码、`bt -N`、源码 `step` 循环、有界截断无尾空格与排序；Live/Core 共用检查用例、Core 拒绝执行控制；删除 Keystone 后 x86_64 与 AArch64 两个 musl 目标仍可成功链接。

### Milestone 2 · `aidbg-protocol` 与 `aidbg-client` 拆出
- 新建 `crates/aidbg-protocol` 与 `crates/aidbg-client`；移除 `session_presentation` 假行与 `aidbg-presentation` metadata；落地输出分页与客户端会话余项缓冲、`getrandom` token 与网络锁修复。
- **通过条件**：文本与结构化回复均无假脚本行；覆盖队首预留、全部预留、单行超软预算、单行超硬上限、连续翻页及切换会话不串缓存；输入请求映射与丢弃提示完整；Windows 独立测试客户端三件套（`aidbg-model`、`aidbg-protocol`、`aidbg-client`）。

### Milestone 3 · `aidbg-engine` 与 `aidbg-ts` 拆出 + 引擎 P1 清零
- 新建 `crates/aidbg-engine`（拆 5,018 行 `target.rs`、`symbols.rs`、`inspect.rs`，统一 Live/Core 路径）与 `crates/aidbg-ts`（实现类型源动态变化保护与 `Layouts::ty` 修复）。
- **通过条件**：类型查询覆盖别名冲突、同名模块歧义运行期 `try/catch` 兼容、重复查询复用，以及 **BTF A 已加载 + 脚本先加载含同名异构类型的 BTF B 再 `fromBtf`** 的回归用例（验证不注入过期布局）；引擎缺陷逐项关联回归单测，架构相关路径（如 AArch64 断点/PAC）在对应平台验证。

### Milestone 4 · `aidbg-server`、`serde_qjs`、`runtime/*.js` ESM 与终验
- 新建 `crates/aidbg-server`（拆 `session.rs`、~250 行薄 `gdb_adapter.rs`、硬化租约与并发上限）；落地 `serde_qjs` + `Js<T>` + `runtime/*.js` ESM + `runtime::install` 统一入口；补齐 TCP 端到端测试；同步更新全部文档。
- **通过条件**：生产与 `native_value/tests.rs` 共用 `runtime::install`，覆盖初始化失败、内部模块导入被拒、会话重置和异常清理；完成全量脚本字段审计。

### 终验命令与发布矩阵

```bash
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
bash tests/run.sh --lease
npm --prefix tests/types test
```

终验还须按发布矩阵完成构建校验：
- `x86_64-unknown-linux-musl`、`aarch64-unknown-linux-musl`（默认与 `--features plain-ptrs` 两档）、`x86_64-pc-windows-msvc`（客户端）；
- Linux 分别验证 `tests/run.sh` 自行构建（根目录 `cargo build --bins`）和指定 `AIDBG_TEST_BIN_DIR` 两条路径；
- 本机缺失架构或跳过的检查项在验收报告中显式单列为“未验证”。

## 7. Runtime 类型检查与符号查询契约

本节是独立试点，不改变第 6 节的验收范围。保留手写 Rust 模型和公开 TS 声明。只给符号查询相关的 JS 接上类型检查，并用真实 QuickJS 测试核对宿主输出。

第一批三个模块已接入 [runtime 检查配置](../tests/types/tsconfig.runtime.json)。运行 `npm --prefix tests/types test` 同时检查公开声明和实现。只检查实现可用 `npm --prefix tests/types run check:runtime`。[符号查询契约测试](../crates/aidbg-server/src/script/session/runtime/symbol_tests.rs) 用固定的强类型宿主结果运行实际 JS 模块和 QuickJS 转换，可用 `cargo test --locked -p aidbg-server --lib symbol_at_public_contract` 单独运行。

### 7.1 定义归属与取舍

[aidbg-model](../crates/aidbg-model/src/view.rs) 定义引擎数据、数值范围和序列化方式。[debugger.d.ts](debugger.d.ts) 面向脚本调用者，定义 JS 加工后的结果，包括用户标注、只读属性和空值。公开声明不添加内部生成标记。

临时实验中，符号名改名涉及 8 处 Rust 和 7 处 JS 用法。手动修改 Rust 定义后，rustc 已能找到前 8 处。后 7 处由 JS 类型检查发现。生成器额外省去一次定义修改，并能防止忘改 Rust 定义，但需要新增生成、同步和过期检查流程。

本次不引入任何方向的代码生成，不生成 trait 或绑定，不为类型对齐引入通用三态序列化。若以后频繁发生共享字段漂移，再单独评估从 Rust 导出纯数据声明片段。JS 添加的行为与 TypeSystem 继续由公开声明描述。

### 7.2 优先给 runtime 开启 TS 检查

先在 `dbg.js`、`format.js`、`bridge.js` 开启 `@ts-check`。用专用 tsconfig 解析现有模块名，将 `aidbg:contract` 映射到公开声明，开启 `strictNullChecks` 和 `noEmit`。

在已受检查的 [dbg.js](../crates/aidbg-server/src/script/session/runtime/dbg.js) 中，给 `create_dbg()` 添加 `/** @returns {import("aidbg:contract").Debugger} */`。若 `Object.freeze` 影响方法参数的类型推断，先用 `@type` 声明局部变量并用对象字面量初始化，再冻结并返回。让 `index.js` 的 `const dbg = create_dbg()` 继承返回类型。只标注调用方无法检查工厂实现。

已开启检查的文件禁止用 `@ts-ignore`、`@ts-nocheck`、`any` 或整体类型断言消除诊断。对外部值未经验证的类型假设只允许放在 `host.*` 或原生 `jsState.*` 的返回处，范围限于单次调用，并由 QuickJS 测试核对。业务函数可以引用公开类型标注参数和返回值，赋值与返回表达式仍须通过检查。

例如 `symbolAt` 直接调用原生 `jsState.inspect.symbolAt(address)`，查无结果时返回 `undefined`。局部标注须保留这种可能，公开方法再将其转换为 `null`。给符号格式化函数的参数标注相应类型，避免跨函数传递时丢失检查。

### 7.3 QuickJS 绑定与验证边界

沿用 rquickjs 和 `serde_qjs` 的强类型转换。同步宿主操作直接注册为 QuickJS 函数，复用异常处理和计时。少量且顺序明确的参数按位置传入，每项用 `Js<T>` 解码。多种输入按语义保留枚举分支，复杂选项或顺序易混的字段使用参数结构体，无需维护统一的请求和响应枚举。

| 问题 | 处理方式 |
|---|---|
| JS 字段拼写、分支收窄、可能为空的返回值 | 优先用 TS 检查，引用公开声明，避免重复定义 |
| 宿主自行生成的标签、展示字段、标注和冻结行为 | 用代表性测试核对。Rust 可以用 String 表示 TS 的字符串字面量并集，无需仅为类型一致增加枚举或逐次校验 |
| 脚本输入影响内存访问、寄存器写入或进程控制 | 在执行前校验地址范围、长度与溢出、缓冲区有效性、目标状态等。影响操作选择的非法标签必须拒绝 |

以 `symbolAt` 为例，保留地址的 bigint 转换和输入范围检查。匹配关系由引擎生成，测试覆盖 exact、within、nearest、module，以及查无结果时的 null。可选字段按公开契约处理，不引入通用三态封装。

### 7.4 维护与验收

共享字段变化时同步修改 Rust 模型和公开声明。JS 检查并入现有类型测试流程，锁定 TypeScript 版本。普通 Cargo 构建与检查不依赖 Node。

验收要求已启用检查的 JS 文件通过类型检查，QuickJS 契约测试和原有回归测试通过。测试同时覆盖合法结果与非法输入。允许低风险差异在测试阶段发现。若同类错误反复出现，再评估是否值得增加静态约束。

在临时副本分别验证两端。让 `symbolAt` 在查无结果时直接返回 `undefined`，TS 应在 `dbg.js` 报错。将格式化函数读取的符号字段拼错，TS 应在读取处报错。恢复后检查通过，不规定诊断数量。
