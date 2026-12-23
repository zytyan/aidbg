# aidbg

aidbg 是面向 Agent 的 Linux 调试器。客户端通过 MCP stdio 接收请求，通过明文 gRPC 访问服务端。服务端支持 Linux x86-64 和 AArch64，调试与服务端架构一致的 64 位目标。客户端也支持 Windows x64。

客户端、服务端使用 model、protocol、gdb、engine 和 oxc 中各自所需的 crate。旧版 aidbg-ts 保留用于离线对照。根目录的 `cargo build --bins` 构建客户端和服务端。Windows 只需构建 `aidbg-client`。客户端与服务端请使用同一版本，本次 gRPC 变更不兼容旧版。

脚本输出分批返回。结构化回复中的 `session.moreOutput` 为真时，可以继续用 `script_wait` 收取脚本输出。`status` 只查询状态。客户端暂存的余页属于当前连接，超过 16 MiB 或 65536 行会丢弃最旧的行并报告 `output_dropped`。

## 会话审计和动作反馈

使用 `aidbg mcp --audit-log ./case.jsonl` 记录一次调试，用 `aidbg audit report ./case.jsonl` 离线查看回包、暂停和异常摘要。默认关闭。请使用新文件，分享前检查源码、目标内存和进程输出中的敏感信息。完整格式、关联方式和缺口处理见[审计说明](docs/audit.md)。

脚本对目标有明显影响的操作会返回动作反馈，包括探针变更、内存和寄存器写入、多线程暂停、信号决定、暂停期间解析符号和等待回复。结构化回包中查看 `output[].value.kind == "action"`。同一会话按源文件、原始 TS 行号和动作去重，保留最近 4096 个位置，内联脚本各自独立。重复操作仍被审计。提示描述发生过的动作，当前状态看 `status`。只读查询和普通 `dbg.ask` 不产生动作提示。

## 下载

GitHub Release 分别提供客户端 `aidbg-client-*` 和服务端 `aidbg-server-*`。Windows x64 提供客户端 ZIP，Linux x86-64 和 AArch64 提供客户端和服务端的 tar.gz。AArch64 统一使用 `linux-aarch64` 包。服务端使用 [aidbg-oxc](crates/aidbg-oxc/README.md) 检查 TypeScript 子集并擦除类型，再用 QuickJS 运行脚本。

## 启动

在 Linux 调试主机上构建并启动服务端。

```sh
cargo build --release --locked -p aidbg-server
state_dir="$(mktemp -d)"
target/release/aidbg-server --state-dir "$state_dir" --socket "$state_dir/aidbg.sock"
```

`script_run` 将内联源码或客户端文件内容提交给服务端。使用 `server` 时服务端直接读取文件。开启审计后，客户端会收到完整源码和检查记录。请仅允许可信客户端访问调试服务。

在 MCP 客户端配置中，将 `command` 设为 `aidbg` 可执行文件的绝对路径，`args` 设为 `["mcp"]`。启动后调用 MCP 工具 `connect`，传入 `{"socket": "/absolute/path/to/aidbg.sock"}`。跨主机或从 Windows 连接时，在服务端使用 `--listen HOST:PORT`，再向 `connect` 传入 `{"endpoint": "http://HOST:PORT"}`。明文服务应仅绑定可信网络或通过 SSH 转发访问。`aidbg help mcp` 提供两种服务端启动方式。

### Web 界面（客户端侧）

客户端内置轻量 Web 驾驶舱（HTTP + SSE），支持多人同时围观同一个客户端会话，并与 MCP 共用服务端的 Oxc 脚本检查器，默认监听高位端口 `127.0.0.1:28765`：

```sh
# 伴随 MCP 启动（不干扰 MCP stdio，自动捕获 AI 调试轨迹并支持 ask() 交互）
aidbg mcp --web

# 独立 Web 客户端（不启 MCP，直接连接调试服务端）
aidbg web --socket "$state_dir/aidbg.sock"

# 局域网多人围观：非回环地址默认只读；需要写入时显式启用 --writable 或 --token
aidbg web --listen 0.0.0.0:28765 --endpoint http://HOST:PORT --token YOUR_TOKEN
```

回环地址默认可交互（可用 `--readonly` / `--web-readonly` 锁定为只读）；非回环地址默认只读（需显式传 `--writable` / `--web-writable` 或 `--token` / `--web-token` 允许写操作）。被动刷新只调用保留缓冲区的只读 `status`，不会截胡 MCP 的脚本输出或停点事件。

每个调试会话拥有一个调试目标。连接地址按显式参数、当前连接地址、`AIDBG_SERVER` 的顺序选取。Unix 上还可使用已存在的 `~/.aidbg/aidbg.sock`。服务端需通过 `--socket` 或 `--listen` 监听对应地址。客户端通过心跳维持会话，短暂断线后自动恢复原目标。服务端连续 1 小时未收到客户端请求或心跳后释放目标。目标函数尚未返回时会话自动续租。客户端重启后，可在租约内传回 `connect` 返回的 `session` 令牌来恢复会话。已过期的令牌会收到明确错误。需要新建会话时可传 `new_session: true`。显式指定新令牌时也需传该选项，并使用 24 至 128 个 ASCII 字母、数字、连字符或下划线组成的未使用令牌。调用响应在断线中丢失时，先用 `status` 核对结果。 `connect` 和 `status` 均显示 client/server 的构建版本。

## MCP 工具

工具默认在 MCP `content` 中返回可读文本。编译错误也会在 `structuredContent` 中返回错误代码和源码范围。需要完整的结构化工具响应时，可传入 `output_format: "structured"`。脚本内继续使用结构化的 `dbg` 和 `Value` API 处理数据。

| 工具 | 参数和用法 |
| --- | --- |
| `connect` | 连接服务端。填写 `socket` 或 `endpoint`，也可使用当前地址或 `AIDBG_SERVER`。用 `session` 恢复已有会话，用 `new_session: true` 新建。 |
| `docs` | MCP 初始化的 `instructions` 和 `docs({})` 共用一份 [Quick Start 示例](docs/quick-start-summary.md)，不超过 8 KiB。工具参数 `section` 列出可选主题。`docs({section: "guide"})` 返回更多示例和主题索引，`docs({section: "all"})` 返回完整 TypeScript 声明。可在连接前调用。 |
| `shell` | 在服务端执行命令，例如 `shell({command:"ps -eo pid,ppid,comm,args"})`。可指定工作目录 `cwd` 和超时 `timeout_ms`，默认 10000 ms。 |
| `run` | `path` 是服务端程序的绝对路径，`arg` 是可选字符串数组。默认停在 exec 后首条用户态指令前，布置断点后用 `continue` 放行。传 `pause:false` 立即运行。 |
| `attach` | 用 `attach({pid})` 检查运行中的服务。只归还附加取得的暂停，保留独立停点。短暂采样用 `withPauseThis`。 |
| `core_open` | `path` 是服务端上的 ELF core 或 zstd 压缩的 core，可指定 `executable`、`debug_symbols` 和与 core 匹配的 `btf` 文件。后台解压和建索引期间可用 `status` 查看当前目标，打开成功后才切换。 |
| `script_run` | 在 `src`（内联 TypeScript）、`client`（MCP 客户端的 `.ts` 路径）、`server`（调试服务端的 `.ts` 路径）中选一个。相对路径基于对应进程的工作目录，文件须为 UTF-8。需要启动新进程时先单独调用 `run({path})`。脚本提交后默认等 90 秒收集结果。`result_wait_ms: 0` 提交后收集当前进度。等待超时后可用返回的 `script_id` 继续等待。 |
| `script_wait` | 按 `script_id` 等待已提交的脚本，默认等 90 秒。`wait_timeout` 时脚本继续执行。`waiting_input` 时按 `waiting_inputs` 的 handler 回复或拒绝。 |
| `status` | 查看会话、目标、线程、暂停原因、断点、观察点、信号策略、运行中的脚本、输入请求和待处理事件。查询保留目标状态和待收集的输出。停点历史和信号报告各保留至多 4096 条已完成记录，溢出计数见 `dropped_events` 和 `dropped_signals`。 |
| `gdb` | 执行支持的 GDB 指令。传入 `command`，例如 `bt`、`info locals` 或 `disassemble main`。 |
| `reply_to_ask` | 向正在通过 `ask()` 等待回复的 `handler` 传入字符串 `data`。 |
| `reject_ask` | 向指定 `handler` 抛出异常，可传入消息 `msg`。 |

`shell` 每次启动独立的 `/bin/sh -c`，继承 aidbg-server 的权限和环境，无终端，标准输入关闭。无需选择调试目标。服务端以 root 运行时命令也有 root 权限，请仅向可信客户端开放连接。超时会终止命令进程组。结构化结果包含 `exit_code`、`signal`、`timed_out`、`elapsed_ms` 以及 `stdout` 和 `stderr`，每路保留前 64 KiB，超限时对应的 `stdout_truncated` 或 `stderr_truncated` 为真。开启审计时命令和返回内容会写入日志。

MCP 普通调试文本响应上限为 32 KiB，`docs` 直接返回所选文档。响应会标明展示截断、还有缓冲数据或已发生缓冲区丢失。脚本仍在运行、输出待领取或有待回复的请求时，文本和结构化响应的 `prompts` 会给出带实际 ID 的后续调用。显式结构化响应的上限为 2 MiB。完整声明可用 `docs({section: "all"})` 或 MCP resource 获取。

脚本可用 `fmt.status()`、`await fmt.snapshot()`、`await fmt.frame()`、`await fmt.registers()`、`await fmt.address(addr)` 和 `fmt.disassemble(addr)` 直接输出调试信息。需要继续处理数据时，使用 `await dbg.snapshot()`、`dbg.symbolAt(addr)`、`dbg.disassemble(addr, count)` 和 `value.$toJS()`。`fmt.printf`、`fmt.sprintf`、`fmt.hexdump`、`fmt.bytesFromHex` 接管原调试输出辅助方法。

`value.$format()` 和模板插值使用有界输出，默认沿普通指针解引用两层，并标记循环和局部读失败。`Type.withFormatter()` 返回带自定义格式化函数的新类型。`$asType(type)` 创建同地址视图。`$toJS()` 保留已知视图的循环关系，把空指针转换为 `null`，将无效 UTF-8 字节替换为 U+FFFD。传入 `{pointer: "string"}` 可将地址值转换为十六进制字符串，64 位整数仍是 `bigint`。读取失败、缺少终止符或超出转换预算会抛出错误。`fmt.diff(before, after)` 可比较包含循环引用的普通数据。

栈回溯复用已验证调试镜像的 DWARF 数据。源码行号和内联帧按镜像内地址缓存，可在后续回溯中复用。

GDB 兼容指令与脚本共享目标和断点。MCP `gdb` 与未传变量对象的 `fmt.gdb` 还共享当前目标的便利变量和打印历史，例如先执行 `set $p=&packet`，下次执行 `p $p->length; p $`。支持单批提交的 [条件和有界循环](docs/quick-start.md#gdb-convenience-variables--set-p--printf)。

支持 `bt`、`thread apply all bt`、`thread TID`、`frame`、`up`、`down`、常用 `info` 查询、`delete`、`disable`、`enable`、`c`、`detach` 和 `disassemble`。`p` 和 `ptype` 接受当前帧的变量名。`x` 支持默认的十六进制字和显式 `x/16xb`。源代码重映射可通过 `set substitute-path FROM TO` 或 `dbg.substitutePath(from, to)` 注册。用 `show substitute-path [PATH]` 列出全部规则或查询指定路径首个匹配的规则。`list` 读取重映射后的路径。

`info threads` 每行显示 TID、线程名、栈顶 PC，以及可解析的函数和源码行。当前线程以 `*` 标记，线程名缺失时显示 `?`。用 `info locals ^req` 或 `info args ^arg` 按名称正则过滤当前帧的变量或参数。

首次 `list` 显示当前帧源码及前后各 5 行。`list` 或 `list +` 从上一页末尾继续，`list -` 向前翻一页。`list .` 回到所选帧，`list LOCATION` 跳到指定位置。翻页保留源码路径重映射。

`info source` 显示所选帧的源码行、重映射后的路径，以及 DWARF 中可用的编译单元、编译目录、语言、编译器和 DWARF 版本。`unset substitute-path FROM` 删除起点完全相同的规则，省略 `FROM` 清空所有规则。

`info scope LOCATION` 按函数名、地址或可解析的 `文件:行号` 列出该位置作用域中的参数、局部变量、类型和 DWARF 存储描述，同名外层声明标为 `(shadowed)`。可以查询尚未执行到的位置；优化后缺少位置描述时会显示不可用。

用 `info sources [REGEXP]` 搜索 DWARF 源文件路径，用 `info types [REGEXP]` 搜索类型名并显示所属模块。每次最多打印 512 项。`clear LOCATION` 删除解析地址上的执行断点，省略位置时删除当前帧所在源码行上的执行断点。

`find/b packet,+16,3,0` 在 16 字节内查找字节序列。也可指定包含在范围内的结束地址。数字支持十进制和十六进制整数，宽度可选 `b/h/w/g`（1/2/4/8 字节，小端），默认 4 字节，超出 32 位的整数用 8 字节。双引号字符串支持 JSON 转义，按 UTF-8 加结尾零字节匹配，包括引号中的逗号。可用 `find/b10` 将结果限制为 10 处。单次最多扫描 64 MiB，显示 512 处。显式指定位宽时也可搜索当前帧中可求值的整数表达式。

`p`、`ptype`、`whatis` 等查询遇到符号、类型或数据读取错误时打印 `Error:` 并继续下一条命令，适用于 MCP 的 `gdb` 和脚本中的 `fmt.gdb`。命令语法错误和断点操作失败仍会报错。

用 `apropos REGEXP` 按命令路径、别名和简要帮助搜索，忽略大小写，最多显示 16 项。例如 `apropos ^info .*frame` 可查找帧信息命令。`apropos -v REGEXP` 还会列出别名。

调试器用 `*` 标记事件和警告。异步脚本报告脚本 ID 和运行或等待状态，完成时会通知。断点回调结束后自动放行。先返回采样数据，再用 `dbg.ask()` 等待输入。使用 `status` 可重新查看待处理事件，该查询保留事件和未收集的输出。

`run` 捕获 stdout 和 stderr，工具收集到新输出时会按捕获顺序标注所属流。缓冲区溢出和分批返回会有各自的提示。脚本可用 `await dbg.process.waitOutput({timeoutMs:1000})` 从独立游标读取输出及退出或超时信息。目标切换后，可用 `await dbg.process.waitOutput({pid, timeoutMs:0})` 按旧 PID 查询保留的输出。live 和 core 共用 TypeScript 声明，core 中的执行控制和写入操作会抛出 `NotSupport`。

`run` 和 `attach` 首次取得目标时默认准备 scratchpad。传 `scratchpad:false` 跳过自动分配，重复附加同一目标时省略该选项会保持原设置。回包以 `scratchpad`、`scratchpad_skipped` 和 `scratchpad_error` 表示可用性、主动跳过和失败原因。`await dbg.preloadDwarf()` 只预热调试信息，`await dbg.prepareScratchPad()` 可显式启用并重试。

`run` 和 `attach` 用于调试。注入函数内部的私有 fork 子进程如果从最外层注入函数返回，会以该返回值作为退出状态。普通 fork 默认跟踪父进程，脚本可调用 `dbg.setForkPolicy("child")` 切换。用 `dbg.elfInfo({module:"main"})` 检查主程序，详见 [ELF 查询](docs/core-workflow.md#inspect-elf-metadata)。

`dbg.findThread(tid)` 未找到时返回 `undefined`。`t.existsNow()` 检查原线程身份。`bp.listMatchingThreadIdsNow()` 返回当前符合断点筛选条件的线程 ID 快照，实际命中线程由 `hit.thread.tid` 给出。

`dbg.onSignal` 优先于默认策略。aidbg 在信号到达时读取目标当前的 `SigCgt` 和 `SigIgn`，自动放行有处理函数或被显式忽略的信号。默认忽略的信号、作业控制信号与正常关闭请求（`SIGTERM`、`SIGINT`、`SIGHUP`）也交给系统处理。`SIGKILL` 无法拦截。

其它默认会终止进程的信号触发全停。状态无法确认时只保留接收线程。用 `status` 找到信号线程，再用 `await dbg.thread(tid).backtrace(8)` 检查现场。`continue` 不会代替信号决策。`dbg.thread(tid).deliverSignalAndResume()` 或分离会投递信号，可能终止进程。`t.discardSignalAndStayPaused()` 丢弃信号并保持暂停，`t.discardSignalAndResume()` 丢弃并恢复。信号回调里每次只能选择一种处置。需要步进时，用 `hit.discardSignal()` 立即丢弃，或用 `await hit.deliverSignalAndStep()` 投递并单步，后者可能终止进程。也可以用 `hit.setDecisionForCallbackEnd(action)` 登记 `"deliverAndResume"`、`"discardAndStayPaused"` 或 `"discardAndResume"`，回调结束时才生效。最后一个决定完成后恢复此前运行的其它线程。未修复故障就继续可能再次触发同一信号。

## TypeScript

脚本成功完成后，可通过同一会话的 `$` 使用其具名导出。切换调试目标会重置导出。

- `console.log({address: 0x1234n})` 可直接输出含 BigInt 的对象。需要 JSON 文本时用 `dbg.stringify(value)`，其中 BigInt 保留为十进制字符串。控制台会标出循环引用和数组、对象或字符串的显示裁剪。脚本直接输出的字符串会按原文呈现。大批脚本输出会分次返回，缓冲区丢失另行报告。
- 在线排查先用 `attach({pid})` 和 `await dbg.snapshot()`。单次采样用 `const bp = dbg.hardwareBreakpointOnce("target_fn", hit => console.log(hit.thread.tid))` 和 `if (!await bp.waitHit(1000)) console.log("timeout")`。四种 Once 探针均在回调前撤点，等待到回调完成后返回，回调异常向外抛出，超时自动撤销未命中的探针。重复采样用 `const done = createCompletion()` 创建一次性通知，在回调里读取 `hit.thread` 并调用 `done.complete()`，回调外用 `if (!await done.wait(1000)) console.log("timeout")` 处理超时。
- `const regs = await t.readRegisters()` 读取一份快照，`await t.readFullRegisters()` 还包含向量寄存器。只有受控线程可以用 `await t.writeRegisters({...})` 写指定字段。步进后重新读取。
- `await dbg.backtraceAll()` 从一次全线程快照读取调用栈。快照可在 live 目标运行时采集，`incomplete` 报告未完成的阶段。
- `dbg.list(frame, 5, [{from: "/build/project", to: "/srv/src/project"}])` 按第一条匹配规则替换 DWARF 路径前缀。路径在调试服务端解析。`frame.inlineFrames` 显示 DWARF 为当前指令记录的逻辑内联调用。
- 全局变量用 `const p = await m.globalVar("packet")`。缺少 DWARF 时可以在顶层声明 `m.cdef("struct Packet { int length; }; extern struct Packet packet; int sum(int,int);")`。脚本和 GDB 优先使用手写声明，与 DWARF 不一致时在声明时警告。显式调用目标函数用 `const sum = await t.function("sum")` 后执行 `await sum(1,2)`，或在选定线程上单独发送 `call sum(1,2)`。调用可能改变目标状态。
- 已知类型名直接用 `m.Packet.at(address).length.$read()`，动态类型名用 `const T = await m.resolve(name)`。缺少调试信息时用顶层 `m.cdef("struct Point { int x, y; };")`，同一会话的后续文件和脚本可直接用 `m.Point`。
- `await m.typeOfVar(name)` 支持运行时字符串。`await m.findTypes("Node", {exact: true, module: "app"})` 可限定类型名及模块。可在断点回调里用 `if (hit.thread.tid !== dbg.pid) return` 筛选命中，`m.setPrettyPrinter(type, fn)` 可格式化同一类型描述符的调试值。

AI 可直接调用 MCP 的 `docs` 工具获取 `script_run` 的完整 TypeScript 声明，包括 `aidbg` 模块、会话全局对象和内置文件及路径模块。调用 `docs` 无需先连接调试服务。编译时，目标的 DWARF 或 BTF 信息和本会话已导出的值可提供额外的类型信息。

MCP 资源 `aidbg://debugger.d.ts` 提供调试器接口，`aidbg://node.d.ts` 提供文件和路径模块接口。脚本以 TypeScript 模块的顶层作用域执行，宿主能力限于声明中的全局对象和模块。文件模块支持同步及 Promise 读操作，二进制读取返回 `Uint8Array`，单次读取上限为 16 MiB。相对路径基于 aidbg 服务端工作目录。完整声明见 [debugger.d.ts](docs/debugger.d.ts) 和 [node.d.ts](crates/aidbg-protocol/src/node.d.ts)。

对运行中的目标，先在短回调里采集数据，离开回调后再分析。

```ts
const frames = await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8));
console.log(frames);
```

`dbg.withPauseSome([tid1, tid2], fn)` 按传入顺序提供线程数组，`dbg.withPauseAll(fn)` 提供全部线程。只有回调里的受控线程可以步进。回调结束或失败时恢复本次暂停的线程，保留原有停点。禁止嵌套、定时器、睡眠、等待事件以及 GDB 执行控制。暂停预算为 750 ms，跨 `await` 累计，底层清理可能额外耗时。

`await t.evalAllowTargetCalls("counted()")` 和 Type System 的 C 函数调用都让所选线程直接运行至专用返回停点。目标调用耗时记入审计，暂停预算在返回后接着用。一次只允许一个调用，不能同时持有其他线程的暂停。调用可能产生副作用或永久阻塞。若工具等待超时，用 `status({})` 查看进度、`script_wait({script_id})` 获取原结果，避免重复执行。

优先在回调外调用 `dbg.ask(data)`。只有 `withPauseThis` 提供需要显式确认风险的 `PausedThread.dangerHoldThreadAndAsk`。输入等待单独计时，期间保持该线程暂停，可能阻塞整个服务。带 watchdog 的现场请避免此操作。

顶层脚本至少要有一项执行操作，例如调用函数或读取可能触发 getter 的属性。仅声明或导出的脚本可在开头使用 `"I know this is a no-op script"`。顶层 Promise 调用应使用 `await` 或 `.then()` 处理，可用 `"I intentionally allow unawaited Promises"` 显式豁免。

`await m.typeOfVar("variable")` 从当前顶层栈帧查询 DWARF 类型描述符。Live 目标中，`dbg.catchSyscall(tid, "entry" | "exit" | "both", callback?)` 捕获系统调用，使用 `"all"` 选择整个进程，使用 `null` 作为阶段取消该范围的捕获。命中处理结束后自动放行，省略回调也会放行。系统调用捕获要求 Linux 支持 `PTRACE_GET_SYSCALL_INFO`（Linux 5.3 起）。成功 exec 后会产生 `exec` 停点。

合成类型按目标 GCC 的布局规则计算，支持位域、枚举、匿名成员、字节序、对齐及 packing。`Type.offsetOf()` 查询静态偏移，`Type.layout()` 展示布局，`Type.$readBytes(addr)` 和 `Type.$writeBytes(addr, bytes)` 同步访问静态存储。终止指针用 `$deref()` 读取序列，用 `$writeContents()` 写入序列和终止元素。写入超过原序列范围时，结果包含 `warning`。

`await m.findTypes("Packet")` 查询 DWARF 类型及模块。异步 `await dbg.attachDwarf(file, position?)` 可加载额外的 ELF 调试文件。`position` 支持 ELF 加载偏移或节起始地址映射，省略时要求唯一匹配模块。加载后可在下一次 `script_run` 中用 `m.fromDwarf("Packet")` 获取静态类型检查。省略位置且 Build ID 唯一匹配运行模块时，可从调试文件的符号表补充静态数据符号。仅借用另一构建的布局时，先核对布局，再用 `(await dbg.loadDwarfTypes(file).fromDwarf("Packet")).at(address)`，地址仍从目标获取。调用栈提供 `missingDebugSections` 以标识缺少的符号和 DWARF 节。

`await dbg.addrToLine(addr)` 在后台查询源码行，找不到行号时返回 `null`。`await dbg.requireSymbol(name)` 在后台查找符号，找不到时抛错。可选符号用 `await dbg.findSymbol(name)`，找不到时返回 `null`。两者遇到同名歧义都会抛错。

在暂停作用域和回调外使用 `await dbg.coredump(path, "minimal")` 将压缩 core 写到服务端路径。采集结束即归还临时暂停，随后完成压缩和输出。使用 `core_open` 可以重新打开它。Linux 内核 core 可在打开时提供 `btf`，或在打开后用 `dbg.attachBtf(file)` 加载类型，再用 `m.fromBtf("struct task_struct")` 查看布局。TypeScript 中地址与寄存器为 `bigint`，MCP 文本通常以十六进制显示地址与寄存器。

观察点只使用硬件槽位，槽位不足时安装失败。原生函数调用支持整数、指针和浮点 ABI。动态链接的 ELF 目标文件需使用受支持的重定位，并放入调用者提供的可写映射。

Web 人工调试的 GDB 源码单步从寄存器取指令地址，逐条检查行号，到新行后才展开栈帧。`next` 跨函数调用、`until` 和能确定调用者的 `finish` 优先借用当前线程的空闲硬件执行断点。跨函数时还会核对栈指针，避免提前停在递归调用中。开启系统调用捕获后仍使用临时断点，以 `PTRACE_SYSCALL` 恢复执行。仅命中所选阶段才会中断步进。硬件槽位不足时，默认对已知返回地址尝试临时软件断点，仅限私有、不可写的文件代码页，保留原始返回地址。软件断点会暂时改写该处指令，目标若读取自己的代码可能观察到变化。任意地址的 `until` 不自动写代码。无法设置临时断点或需要逐条跟踪时回退到单步。同时开启系统调用捕获时会报错以免漏报。单次底层步进请求限时 750 毫秒。信号和用户断点仍可中断步进。

`continue` 始终恢复所有可恢复的线程。MCP 的 `gdb` 禁止步进。脚本的 `fmt.gdb` 在 `withPauseThis`、断点、观察点、系统调用回调以及立即处置信号后支持 `si [N]`、`ni [N]` 和第 0 帧的 `finish`。例如 `await dbg.thread(tid).withPauseThis(async () => { await fmt.gdb("ni; x/i $pc"); })`。辅助函数和 `await` 保持当前回调的线程绑定，回调结束即失效。

在 `withPauseAll` 和 `withPauseSome` 里，先用 `await fmt.gdb("thread " + tid + "; ni")` 选择本次暂停的线程，后续批次沿用该选择。也可以用 `await t.fmt.gdb("si")` 仅绑定本次调用。系统调用入口的单步运行到出口，已订阅的出口回调在入口回调结束后分发，出口处再单步执行用户态指令。

MCP 和脚本都禁用 `interrupt`、`break`、`tbreak` 和 `hbreak`，包括别名和无歧义缩写。`step`、`next` 和 `until` 与指令步进一样，需要在脚本受控回调中使用。模型思考期间持续暂停可能触发 watchdog 重启。命令串中只要包含禁用命令，整串都会在执行前被拒绝，错误信息会给出 `script_run` 示例。已有停点可通过 `status` 查看，`continue` 和 `detach` 仍可在回调外使用。

Web 人工调试的 GDB 命令默认采用 [all-stop](https://sourceware.org/gdb/current/onlinedocs/gdb.html/All_002dStop-Mode.html) 的调度规则。执行步进时放行同一进程内的其它线程，步进结束或出现用户停点时暂停全进程。其它线程先命中断点时会切换到该线程。活动回调持有的线程和待处理信号不会被强行恢复。

脚本用 `await dbg.thread(tid).withPauseThis(t => t.nexti())` 跨过一条指令。需要暂停指定的其它线程时，使用 `withPauseSome` 或 `withPauseAll`。所有入口的 `show scheduler-locking` 均报告 `off`，兼容接受 `set scheduler-locking off` 和 `replay`。`on` 和 `step` 会在命令执行前被拒绝。

脚本里的 `stepi`、`nexti`、`runToCall`、`runToAndEnterCall`、`runToBranch`、`finish` 和 `until` 按线程异步执行。同一线程一次只能有一个请求。其它线程命中断点时照常执行回调。当前线程遇到其它断点或信号仍可中断步进。所有受控线程都在运行并等待临时断点时，等待时间不计入 750 ms 暂停预算。每次脚本步进另有 3 秒执行上限。

脚本的 `finish`、跨调用的 `nexti` 和 `until` 优先用线程硬件断点。槽位耗尽时默认尝试在私有、不可写的文件代码页上设置临时软件断点，`until` 请传入准确的指令地址。相同地址共享一处补丁，装卸和跨过原指令时短暂冻结其它线程。Web 原生 GDB 跨调用使用临时软件断点时仍暂停其它线程。

多线程竞争严重时，可以为当前目标设置 aidbg 扩展命令 `set next-fallback scratchpad`。用 `show next-fallback` 查看，用 `set next-fallback software` 恢复默认。切换目标后恢复默认。它只影响 `next`、`nexti` 和脚本 `thread.nexti()`。也可用 `await thread.nexti(1, "scratchpad")` 仅覆盖本次调用。硬件断点仍优先，线程调度仍遵循上表。

scratchpad 后备路径单步执行调用，在被调函数第一条指令前核对返回地址。Linux x86-64 SysV 替换 `call` 压入的 `[RSP]`，AArch64 替换 `BL` 或 `BLR` 写入的 `LR`。无需解析序言、建立额外栈帧或修改共享调用点。正常返回命中陷阱后，aidbg 将 PC 恢复到真实返回地址。

中途遇到断点、信号或超时，返回地址可能已被复制、转存或签名。aidbg 将该陷阱改为跳回真实地址的指令，继续执行或分离后仍可返回。aidbg 在线回溯和快照展开会将这样的返回地址还原为真实调用点。原始寄存器和内存仍按目标实际内容显示。

每次在函数内部中断会保留一个 16 字节的返回入口，正常返回可复用入口。为避免悬空地址，分离时保留用过这些入口的一个可执行页，直到目标退出或 exec。入口用尽（4 KiB 页可保留 254 个）、缺少 scratchpad、入口校验失败或检测到返回栈保护时，退回单步。开启系统调用捕获而无法安全单步时会报错。

运行中的目标沿帧指针链可以继续访问前面的帧，但会读到一个 scratchpad 地址。依赖真实返回地址、DWARF 异常展开、非局部跳转或切换栈的代码应保留默认策略。

在调用指令上执行 `nexti` 会跨过整条尾调用链。在尾跳转指令上执行 `nexti` 则停在跳转目标入口。详见[尾调用与返回](docs/gdb-crate-design.md#尾调用与返回)。

每个会话使用独立线程检查和编译 TypeScript。检查期间，运行中的目标可继续执行，QuickJS 继续处理已有脚本、回调和输入。新脚本与切换目标的请求按提交顺序处理。若检查期间目标、调试类型来源或已导出的类型声明发生变化，脚本会报错，可在状态稳定后重新提交。脚本自身的同步操作仍占用会话线程。

脚本每次连续执行按墙钟计时，core 默认 180 秒，live 默认 2 秒。`result_wait_ms` 单独控制工具响应等待时间，范围为 0–300000 毫秒。更多示例见 [Quick Start](docs/quick-start.md)。

## 测试

```sh
cargo test --locked
bash tests/run.sh --lease
npm --prefix tests/types ci
npm --prefix tests/types test
```

debug 构建单独为 QuickJS 的 `rquickjs-sys` 使用 `opt-level = 2`，aidbg 仍可增量编译。ARM64 musl 可用 `cargo build --locked --bins --target aarch64-unknown-linux-musl`。本机可用 `AIDBG_TEST_BIN_DIR=target/debug bash tests/run.sh` 验证 debug 版。

集成测试使用本机 Unix 套接字及 ptrace。GCC 编译 DWARF 4 fixture，有 Clang 时同时编译 DWARF 5 版本。加上 `--lease` 会断开客户端 31 秒，检查空闲会话与目标调用的恢复。服务端单元测试模拟空闲 1 小时并检查目标已被释放。

运行 `python3 tests/benchmark.py run` 可按 commit 保存本机 release 性能基准和阶段计时。查看历史、固定对比版本和复测旧 commit 的方法见[性能基准](docs/debugger-benchmarks.md#本机-release-性能基准)。

当前会话 API 的集成入口是 `tests/run.sh`。官方 dsh 的手动评测在 `tests/dsh/`。

设计文档见[子系统规约](docs/subsystem-design.md)、[GDB 命令与步进](docs/gdb-crate-design.md)和[表达式与目标调用](docs/expr-design.md)。
