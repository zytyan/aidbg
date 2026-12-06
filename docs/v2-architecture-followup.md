# `aidbg` v2 架构收口任务书（Follow-up）

> **状态**：已在 `v0.17.1` 落实（基于 `v0.17.0` / `b3494ba` 现状审计）
> **定位**：紧接 [v2 架构设计](v2-architecture-design.md) 完成剩余 ~15–20% 的“半收口接缝”清理。**不做推倒重来，不引入重型抽象，只把已经立起的 7-crate 强类型骨架真正打通到底。**
> **规则约束**：遵循 [`AGENTS.md`](../AGENTS.md)（常规内部接口不保留旧别名，同步更新文档与测试；`TypeSystem` 公开契约保持不变；不做批量格式化）。

---

## 0. 背景与硬红线

`v0.17.0` 已经完成了 7-crate 拓扑拆分、Keystone 下线、QuickJS 强类型宿主直连（`serde_qjs` + `Js<T>` + 位置参数）、ESM 模块化与 `@ts-check` 试点、以及大部分 P0/P1 安全加固。

但全仓核查后，存在 4 处**“外层换了强类型、内层仍在绕旧壳”**的残留接缝：
1. **客户端绕一圈 JSON**：`tools.rs` 刚用 `SessionReply::decode` 解出强类型，下一行立刻 `json!({...})` 拍回 `serde_json::Value` 塞进 `CallToolResult.structured_content` 穿过 `rmcp::ToolRouter`，再交给 1,149 行的 `mcp_text.rs` 用字符串 key 拆箱渲染。
2. **错误体系三轨并存**：`aidbg_model::ModelError`、旧 `aidbg_engine::Diagnostic`、以及全仓 26 处 `"NotSupport: "` 字符串前缀并存，三处重复 `downcast_ref` 转译胶水。
3. **能力 Trait 缩水导致 `GdbHost` 与 `gdb_adapter.rs` 依然胖耦合**：`InspectView`/`ExecControl` 过于单薄，`GdbHost` 另起炉灶 20+ 个裸 `u64` 方法，`gdb_adapter.rs` 直接穿透读取 `live.trace.threads` 并在服务端拼反汇编字符串。
4. **局部工程残留与热路径开销**：服务端 `reply.rs` 先转 `Value` 再取字段、`aidbg-engine` 残留 Windows 条件编译、`serde_qjs` 编解码 `JsInt`/`BigInt` 存在无谓临时对象/字符串分配、`runtime/*.js` 仅 3/12 开启 `@ts-check`。

### 执行红线（严禁再走捷径）
- **禁止“解完强类型又拍回 `serde_json::Value` 透传”**：默认 `text` 主路径不得把 `SessionReply` / `SessionState` / `ModelError` / `ProcessOutput` / `ElfSummary` / `PausedStop` / `SignalReport` / `WaitingEvent` 转成 `Value` 再渲染。
- **禁止新增 `"NotSupport: "` 字符串前缀或新的 `downcast_ref::<crate::Diagnostic>`**：跨 crate 错误必须走 `aidbg_model::ModelError`。
- **禁止把内部排版或引擎私有状态继续堆在 `aidbg-server` 胶水层**。

---

## 1. 任务一（P0）：打直客户端强类型管道，消除 `serde_json::Value` 绕圈与拆解 `mcp_text.rs`

### 1.1 现状根因
1. [crates/aidbg-client/src/tools.rs](../crates/aidbg-client/src/tools.rs#L38-L75) 调用 `SessionReply::decode(&result)` 后，立即拼成 `json!({...})` 放入 `CallToolResult.structured_content`。
2. 这样做的直接诱因是：16 个远程工具挂在 `#[tool_router] impl Connection` 上，返回类型被 `rmcp` 锁死为 `CallToolResult`，而外层 [crates/aidbg-client/src/main.rs](../crates/aidbg-client/src/main.rs#L484-L532) 的 `Mcp::call_tool` 又在路由返回之后统一做 `connection.observe`、`report_versions` 和 `presentation.render`，迫使 `structured_content: Option<Value>` 充当了内部传参口袋。
3. 导致 [crates/aidbg-client/src/mcp_text.rs](../crates/aidbg-client/src/mcp_text.rs) 膨胀至 1,149 行（其中 `Presentation::render` 单函数超 550 行），通篇硬编码 `data["session"]["moreOutput"]`、`row["value"]["kind"]`、`data["error_code"]` 等字符串 key。
4. 服务端 [crates/aidbg-server/src/script/session/reply.rs](../crates/aidbg-server/src/script/session/reply.rs#L122-L139) 同样残留了“先把 `TargetStatus` 转成 `serde_json::Value`，再读 `target["pid"].as_i64()` 和 `target["state"].as_str()` 填进 `SessionState`”的无意义绕圈。

### 1.2 目标设计
1. **在 `aidbg-protocol` 补全完整的强类型客户端回包 `ClientReply`（或扩充 `SessionReply`）**
   - 将 `ToolReply` 解码为单一强类型结构，涵盖：
     - `session: Option<SessionState>`
     - `diagnostic: Option<ModelError>`
     - `error: Option<String>` / `target_error: Option<String>`
     - `paused_threads: Vec<i32>` / `paused_stops: Vec<PausedStop>`
     - `waiting_events: Vec<WaitingEvent>` / `signals: Vec<SignalReport>`
     - `process_output: Option<ProcessOutput>` / `elf: Option<ElfSummary>`
     - `running_scripts: Vec<u64>` / `pending_events: u32` / `event_queue_full: bool` / `dropped_events: u64` / `dropped_signals: u64` / `output_dropped: bool`
     - `waiting_inputs: Vec<DecodedWaitingInput>`（仅 `payload: serde_json::Value` 保留动态用户载荷）
     - `script_output: Vec<DecodedScriptOutput>`（包含 `script_id: u64`、`control: bool` 与区分已知控制帧/动态日志的结构体或枚举，如 `ScriptOutputItem::ScriptComplete | StopSummary | OperationResult | Diagnostic | CallbackError | Raw(Value)`）
     - `result: serde_json::Value`（仅保留各工具本身异构的 `result` 载荷，如 `snapshot`/`ps`/`perf`/`elf_info`/`gdb` 文本）
   - 显式携带客户端本地控制错误类型（`ClientError { code: ClientErrorCode, message: String, ... }`），消除 [connection.rs](../crates/aidbg-client/src/connection.rs#L94-L104) 通过 `result["error_code"].as_str()` 反向窥探 `SESSION_LOST` / `TRANSPORT_ERROR` 的脆弱写法。

2. **打破 `rmcp::ToolRouter` 的 `CallToolResult` 卡口**
   - 保留 `#[tool_router]` 用于 MCP `tools/list` schema 生成和参数反序列化，但**不要隔着 `CallToolResult.structured_content` 传递未渲染数据**。
   - 推荐做法：在调用 `Connection::router().call(...)` 之前，将本次请求上下文（如 `structured: bool`、`tool_name`、`path: Option<String>`）交给 `Connection` 的轻薄请求上下文或内部封装方法，让 `tools.rs` 内的 `finish_reply(&self, tool, path, structured, response)` 直接消费强类型 `ClientReply`：
     - 就地更新 `Connection` 健康态（替代事后读 `data["error_code"]`）；
     - 持有 `self.presentation.lock().await` 对强类型 `ClientReply` 做分页与余项缓存；
     - `structured == false`（默认主路径）：**直接从强类型 struct 渲染文本**，返回 `CallToolResult::success/error(vec![ContentBlock::text(...)])`，**全程不构造整包 `serde_json::Value`**；
     - `structured == true`：才按公开 MCP JSON 契约序列化为 `serde_json::Value` 放入 `structured_content` 并校验 `STRUCTURED_BUDGET`。
   - 备选做法（同样可接受）：仅用 `rmcp` 生成 schema，`Mcp::call_tool` 直接按工具名分派到强类型 `async fn(&Connection, Args) -> Result<ClientReply, RpcError>`，统一收口到强类型 `Presentation::render(&mut self, reply: ClientReply, ...)`。

3. **拆解 1,149 行 `mcp_text.rs`**
   - 拆分为职责单一的小模块（例如）：
     - `output_buffer.rs`：会话级余项队列（`VecDeque` 缓冲、按预算切页、切换会话隔离、`more_output` 合并）；
     - `render.rs`：强类型 `SessionState`、`StopEvent`、`ModelError`、`PausedStop`、`SignalReport`、`ProcessOutput`、`ElfSummary`、`WaitingInput` 与 `ScriptOutputItem` 的文本渲染；
     - `presentation.rs`：保留通用的截断裁剪（`clip`/`limited_blocks`/`readable`）与异构 `result`（`snapshot`、`elf_page`、`table`）格式化。
   - 目标：所有来自 `aidbg-model::session` / `ModelError` 的字段均通过 Rust 字段访问，不再在 `mcp_text` / `render` 中用字符串索引读取它们。

4. **顺手清理服务端 `reply.rs` 绕圈代码**
   - 修改 [crates/aidbg-server/src/script/session/reply.rs](../crates/aidbg-server/src/script/session/reply.rs#L122-L155)：直接 `match &self.target` 提取 `(Option<i32>, String)` 填充 `SessionState { pid, state, ... }`，删除无意义的 `TargetStatus -> serde_json::Value -> as_i64/as_str` 转换。

### 1.3 验收标准
- `crates/aidbg-client/src/tools.rs` 不再将 `SessionReply` 拼回 `json!({...})` 后交给 `Presentation::render`。
- `crates/aidbg-client/src/connection.rs` 不再通过 `result["error_code"]` 字符串判断连接健康状态。
- `crates/aidbg-server/src/script/session/reply.rs` 不再构造中间 `TargetStatus` `Value`。
- `crates/aidbg-client/src/` 中 `Presentation` 渲染逻辑单文件不超过 ~450 行，且针对强类型 `ClientReply` 补齐离线单元测试（覆盖预留行分页、余项消费、切换会话隔离、`ModelError` 的 `code`/`hint`/`candidates` 渲染、`structured` 与 `text` 双向一致）。
- `bash tests/run.sh --lease` 全量通过，外部 MCP `text` 和 `structured` 输出契约无回归。

---

## 2. 任务二（P0）：错误与警告模型收口，清零 `"NotSupport: "` 与旧 `Diagnostic`

### 2.1 现状盘点
1. `aidbg_engine::Diagnostic`（[crates/aidbg-engine/src/lib.rs](../crates/aidbg-engine/src/lib.rs#L58-L90)）同时充当两种角色：
   - 非致命警告列表项（`coredump.rs`、`elf_inspect.rs`、`disassembly.rs`、`core/open.rs`、`core/memory.rs` 等）；
   - `Err(Diagnostic::new(...).into())` 抛出的错误对象。
2. 全仓残留 **26 处 `"NotSupport: "` 硬编码字符串**（分布在 `aidbg-engine` 20 处、`aidbg-server` 4 处、`aidbg-gdb` 2 处），[host.rs](../crates/aidbg-server/src/script/session/host.rs#L8-L16) 仍然用 `message.strip_prefix("NotSupport: ")` 给 QuickJS 抛 `NotSupport` 异常。
3. [target/view.rs](../crates/aidbg-engine/src/script/session/target/view.rs#L3-L13)、[gdb_adapter.rs](../crates/aidbg-server/src/script/session/gdb_adapter.rs#L2-L13)、[reply.rs](../crates/aidbg-server/src/script/session/reply.rs#L97-L108) 三处都在重复写 `downcast_ref::<ModelError>` + `downcast_ref::<crate::Diagnostic>` 转译逻辑。
4. [crates/aidbg-server/src/bin/aidbg-server.rs](../crates/aidbg-server/src/bin/aidbg-server.rs#L244-L248) 的 `perf` 参数错误只设置了 `ToolReply.error`，未编码 `ToolReply.diagnostic`。

### 2.2 目标设计
1. **彻底分离“非致命警告”与“错误”**
   - 将 [aidbg-model/src/session.rs](../crates/aidbg-model/src/session.rs#L140-L145) 的 `DiagnosticInfo` 提升（或重导出）为跨仓通用的警告结构（保留 `code: String`、`message: String`、`hint: Option<String>`，补辅助构造 `DiagnosticInfo::new(code, message, hint)`）；
   - 删除 [crates/aidbg-engine/src/lib.rs](../crates/aidbg-engine/src/lib.rs#L58-L90) 中的旧 `pub struct Diagnostic`；
   - 所有非致命警告列表改用 `aidbg_model::DiagnosticInfo`；
   - 所有原本 `return Err(Diagnostic::new(...).into())` 的错误分支改用 `ModelError`（带准确的 `ErrorKind`、`code`、`hint`，为 `ModelError` 增加流式构造器如 `.with_code(...)` / `.with_hint(...)` / `ModelError::not_support(...)`）。

2. **清零 26 处 `"NotSupport: "` 字符串前缀**
   - `aidbg-engine`、`aidbg-server` 全部改用 `ModelError::new(ErrorKind::NotSupport, reason)`（不含 `"NotSupport: "` 文本前缀）；
   - `aidbg-gdb` 中两处（[inspect.rs](../crates/aidbg-gdb/src/inspect.rs#L73)、[info.rs](../crates/aidbg-gdb/src/info.rs#L26)）改为返回 `Error::Target(Box::new(ModelError::new(ErrorKind::NotSupport, ...)))` 或专用变体；
   - [crates/aidbg-server/src/script/session/host.rs](../crates/aidbg-server/src/script/session/host.rs#L8-L16) 改为直接检测 `err.downcast_ref::<ModelError>()` 是否 `kind == ErrorKind::NotSupport`（不再对错误文案做 `strip_prefix("NotSupport: ")`）。若 `aidbg-gdb` 或文本日志需要展示 `"NotSupport: ..."` 前缀，统一在最终展示格式化处按 `ErrorKind::NotSupport` 拼装，不把前缀污染进内部错误消息。

3. **收敛重复的错误转译胶水**
   - 提供单一的辅助函数（例如在 `aidbg-engine` 提供 `pub fn into_model_error(err: Box<dyn Error + Send + Sync>) -> ModelError`），供 `target/view.rs`、`gdb_adapter.rs`、`reply.rs` 复用，删除三处重复的 `downcast_ref` 逻辑。
   - 修复 [aidbg-server.rs](../crates/aidbg-server/src/bin/aidbg-server.rs#L244-L248) 中 `perf` 校验失败时同时写入 `ToolReply.diagnostic`（`ErrorKind::InvalidInput` / `ErrorKind::Unavailable`）。

> **范围说明**：`aidbg-engine` 内部大量 `io::Error` / `nix::Errno` / `gimli::Error` 传播不必一次性把所有函数签名从 `Box<dyn Error>` 改掉；**硬性要求是删除旧 `crate::Diagnostic`、清零所有 `"NotSupport: "` 前缀检测、以及所有带结构化语义的错误一律走 `ModelError`**。

### 2.3 验收标准
- `grep -rn "NotSupport:" crates/` 结果为 **0**（测试断言如检查格式化输出文本可例外，但业务代码与错误构造必须为 0）。
- `grep -rn "crate::Diagnostic" crates/` 结果为 **0**。
- `crates/aidbg-server/src/script/session/host.rs` 的 `throw()` 通过 `ModelError::kind == ErrorKind::NotSupport` 构造 JS `NotSupport` 异常，[symbol_tests.rs](../crates/aidbg-server/src/script/session/runtime/symbol_tests.rs#L50) 同步改为返回 `ModelError::new(ErrorKind::NotSupport, ...)` 并通过。
- `perf` 非法参数调用返回包含结构化 `diagnostic` 的 `ToolReply`。

---

## 3. 任务三（P1）：补齐 `aidbg-model` 能力边界，给 `GdbHost` 与 `gdb_adapter.rs` 瘦身

### 3.1 现状盘点
1. [crates/aidbg-model/src/view.rs](../crates/aidbg-model/src/view.rs#L133-L156) 的 4 个能力 Trait 严重缩水：`MemoryView` 仅 2 方法、`ModuleView` 4 方法、`ThreadView` 3 方法、`ExecControl` 仅 `pause_all` + `write_memory` 2 个方法。
2. 结果 [crates/aidbg-gdb/src/host.rs](../crates/aidbg-gdb/src/host.rs#L16-L55) 另起炉灶定义了 20+ 个绕开 `DebugTarget` 的方法，几乎全部退回裸 `u64`（而非 `VAddr`）。
3. [crates/aidbg-server/src/script/session/gdb_adapter.rs](../crates/aidbg-server/src/script/session/gdb_adapter.rs) 仍有 329 行，并存在三处越界耦合：
   - 第 208 行直接访问引擎私有字段 `live.trace.threads.get(&peer)` 判断停点类型；
   - 第 292–329 行自己在 server 侧写了 `type_layout` 排版逻辑；
   - 第 112–122 行在 server 侧调用 `gdb_listing` 把反汇编拼成 `(String, u64)` 传回 `aidbg-gdb`，尽管 [crates/aidbg-gdb/src/disassembly.rs](../crates/aidbg-gdb/src/disassembly.rs) 已经实现了基于 `aidbg_model::disassembly::DisasWindow` 的纯排版！

### 3.2 目标设计
1. **补齐 `aidbg-model` 的 `InspectView` 与 `ExecControl`（保持 `dyn`-safe，零泛型体操）**
   - `MemoryView` 追加：`mappings(&mut self) -> Result<Vec<Mapping>>`；
   - `ModuleView` 追加：`line_to_addr(&mut self, file: &str, line: u64) -> Result<Option<VAddr>>`、`list_source(&mut self, at: VAddr, source_paths: &[(String, String)]) -> Result<Option<SourceListing>>`、`data_type(&mut self, at: VAddr) -> Result<Option<String>>`；
   - `ThreadView` 追加：`registers(&mut self, tid: i32) -> Result<BTreeMap<String, String>>`（或强类型 `RegEntry`）、`eval(&mut self, tid: i32, frame: u32, expr: &str) -> Result<EvalValue>`、`step_pc(&mut self, tid: i32) -> Result<VAddr>`、`disassemble(&mut self, req: DisasRequest) -> Result<DisasWindow>`；
   - `ExecControl` 追加：`continue_threads(&mut self, locked: Option<i32>) -> Result<()>`、`detach(&mut self) -> Result<i32>`、`step(&mut self, req: &StepRequest) -> Result<StepOutcome>`、`add_breakpoint(&mut self, req: BreakpointAdd) -> Result<u32>`、`manage_breakpoints(&mut self, ids: &[u32], action: BreakpointAction) -> Result<()>`、`breakpoint_status(&mut self) -> Result<String>`（或结构化 `Vec<BreakpointInfo>` 由 `aidbg-gdb` 排版）。
   - `DisasWindow` / `Instruction` / `InstructionRef`（[crates/aidbg-model/src/disassembly.rs](../crates/aidbg-model/src/disassembly.rs)）字段地址统一改用 `VAddr`（或保持语义一致并与 `VAddr` 对齐）。

2. **让 `aidbg-gdb` 直接消费 `DebugTarget` 与 `DisasWindow`**
   - `GdbHost` 删除所有已被 `DebugTarget`（`InspectView` + `ExecControl`）覆盖的重复方法，只保留 GDB 会话态独有方法（`view`、`selected_tid`、`selected_frame`、`select`、`locking`、`fallback`、`paths`、`emit`、`type_layout`、`next_point_id` 等）；
   - `aidbg-gdb` 内所有地址参数统一使用 `VAddr`；
   - `aidbg-gdb` 的 `disassemble` 与 `x/i` 直接向 `view()` 请求 `DisasWindow`，然后调用 `aidbg-gdb` 自己已有的 [disassembly.rs](../crates/aidbg-gdb/src/disassembly.rs) 完成排版（`aidbg-server/src/script/session/disassembly_view.rs` 中专供 GDB 拼字符串的 `gdb_listing` 随之退场或大幅瘦身）。

3. **消除 `gdb_adapter.rs` 对 `live.trace` 私有字段的穿透**
   - 将“中断停点属于 `breakpoint`/`syscall`/`signal`”的分类判定下沉到 `aidbg-engine` 的 `Target::inspect_step` / `ExecControl::step` 返回值中（直接产出 `StepOutcome::Interrupted(tid, StopReason)`），`gdb_adapter.rs` 不再触碰 `live.trace.threads`。
   - `type_layout` 排版移至 `aidbg-engine`（与 `type_graph` 同模块）或通过结构化摘要交给 `aidbg-gdb` 排版，不再留在 `gdb_adapter.rs`。

### 3.3 验收标准
- `crates/aidbg-server/src/script/session/gdb_adapter.rs` 瘦身至 **≤ 150 行**，且不包含任何 `live.trace` 直接字段访问或 `type_layout` 字符串拼装。
- `crates/aidbg-gdb/src/host.rs` 中 `GdbHost` trait 方法数显著收缩（仅会话状态 + 少量 GDB 独有能力），所有执行控制调用均通过 `view()?.control()`（Core 目标自然统一拒绝）。
- `aidbg-gdb` 的 `FakeHost` 离线单测覆盖 `disassemble` / `x/i` 消费 `DisasWindow`、Live/Core 共用检查与 Core 拒绝执行控制。

---

## 4. 任务四（P2）：清理边界残留、`serde_qjs` 热路径优化与 `@ts-check` 扩面

按顺手可清、低风险原则完成以下 4 项：

1. **清理 `aidbg-engine` 残留外壳**
   - 删除 [crates/aidbg-engine/src/lib.rs](../crates/aidbg-engine/src/lib.rs#L1-L17) 中已无消费方的 `#[cfg(target_os = "windows")]` 条件编译和 `compile_error!` 中关于 Windows 客户端的过时判断（Windows 客户端已独立在 `aidbg-client`，不依赖 `aidbg-engine`）。
   - 核查 [crates/aidbg-engine/Cargo.toml](../crates/aidbg-engine/Cargo.toml) 中 `serde_json`、`sha2`、`tempfile` 是否均有真实调用方，无用依赖直接移除。

2. **梳理 `aidbg-model` 中 `requests.rs` 历史遗留字段**
   - 核查 [crates/aidbg-model/src/requests.rs](../crates/aidbg-model/src/requests.rs) 中已无调用方的结构体与字段（如 `target_id`、`run_id`、以及不再使用的请求结构），删除死字段；`match_mode: i32` 改为强类型 `SymbolMatch` 枚举。

3. **优化 `serde_qjs` 热路径无谓分配**
   - [crates/aidbg-server/src/script/session/serde_qjs.rs](../crates/aidbg-server/src/script/session/serde_qjs.rs#L112-L119)：`serialize_newtype_struct("aidbg::JsInt", v)` 不再先序列化成临时 QuickJS `BigInt` 再转 `i64` → `f64`，改用轻量零分配内部 `Serializer` 提取 `i64` 后直接输出 JS `Number`。
   - [crates/aidbg-server/src/script/session/serde_qjs.rs](../crates/aidbg-server/src/script/session/serde_qjs.rs#L312-L320)：`Decoder` 解码 `BigInt` 优先走原生数值提取（避免对每个 64 位地址都经 `Coerced::<String>` 分配字符串再 `str::parse`），仅在需要兼容超大范围检测时回退，保持对 `< 0`、`>= 2^64`、`i64::MIN`、`u64::MAX` 的现有单测行为 100% 一致。

4. **扩大 JS Runtime `@ts-check` 覆盖范围**
   - 在已有 `dbg.js`、`format.js`、`bridge.js`（3/12）的基础上，为剩余低耦合模块补齐 `// @ts-check`：优先 `memory.js`、`timers.js`、`console.js`、`dwarf_types.js`、`index.js`，保持 `npm --prefix tests/types test` 零错误且不引入 `@ts-ignore` / `any`。

---

## 5. 明确不做的事项（控制改动半径）

以下内容**不在本次收口范围内**，避免过度设计与无谓震荡：
- **不强拆 `StopEvent` 宽表**：目前 `StopEvent` 是 36 个 `Option` 字段的扁平 struct，直接服务于事件序列化与测试，强拆成大型 tagged enum 改动面大而收益有限，保持现状即可。
- **不迁移 `aidbg-ts` 到客户端**：保留在服务端，维持现有编译防火墙边界。
- **不引入任何 Rust ↔ TS 代码生成器**：继续坚持手写强类型模型 + `@ts-check` + 真 QuickJS 契约测试。
- **不做目录大搬家**：不强行重命名 `crates/aidbg-engine/src/script/session/target/` 等已有路径，避免制造无意义的 git 噪音。

---

## 6. 建议实施顺序与最终验收

建议按 4 个独立、可回归的提交依次推进，每完成一步即运行全套检查：

1. **Commit 1（任务二）**：收口 `ModelError` 与 `DiagnosticInfo`，清零 26 处 `"NotSupport: "` 与旧 `aidbg_engine::Diagnostic`，修复 `perf` 诊断字段。
2. **Commit 2（任务一）**：打直客户端 `ClientReply` 强类型管道，拆解 `mcp_text.rs`，清理服务端 `reply.rs` 的 `TargetStatus` JSON 绕圈。
3. **Commit 3（任务三）**：补齐 `aidbg-model` 的 `InspectView`/`ExecControl`，收窄 `GdbHost`，`aidbg-gdb` 直接消费 `DisasWindow`，瘦身 `gdb_adapter.rs`。
4. **Commit 4（任务四）**：清理 `aidbg-engine`/`aidbg-model` 残留、`serde_qjs` 热路径优化、扩大 `runtime/*.js` `@ts-check` 覆盖。

### 最终验收命令（全部必须通过）

```bash
# 1. 静态检查与单元测试
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked

# 2. 机械红线核查（均须为 0 命中）
grep -rn "NotSupport:" crates/aidbg-engine crates/aidbg-gdb crates/aidbg-server/src/script/session/host.rs crates/aidbg-server/src/script/session/gdb_adapter.rs
grep -rn "crate::Diagnostic" crates/

# 3. 端到端会话与集成测试
bash tests/run.sh --lease

# 4. TypeScript 公开声明与 runtime @ts-check
npm --prefix tests/types test
```
