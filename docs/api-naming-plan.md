# AI 调试接口命名与实施计划

本文记录设计决定和待实施的接口。下文的候选名和示例用于评审，当前可执行的写法见 [Quick Start](quick-start.md) 和 [脚本声明](debugger.d.ts)。

评审以模型读完默认帮助后实际写出并运行的脚本为准。检查它能否判断**哪条线程会停、停在哪里、谁负责恢复**，能否区分一次查询和持续更新的对象。只看名字猜含义可以发现歧义，不能代替示例回归。优先消除误读，不为缩短一两个 token 牺牲语义。每个行为最终只选一个公开拼法。

## 已实现

- 当前 MCP 的 `run` 和 `attach` 都接受 `pause`，默认值都是 `false`。首次启动或附加时已经会尝试准备 scratchpad。短暂停顿分别使用 `thread.withPauseThis`、`dbg.withPauseSome` 和 `dbg.withPauseAll`。
- 目标已捕获或显式忽略的信号默认放行。脚本的 `dbg.onSignal` 优先。未处理的致命信号会冻结所有线程，等待明确决定。`passToTarget(false)` 目前会丢弃信号并保持接收线程暂停。
- 脚本的 `step`、`next`、`nextCall`、`nextBranch`、`finish`、`until` 已按线程异步执行。默认调度下，A 等待返回时，B 可以命中同一入口并执行自己的回调。硬件槽位耗尽时，多个等待者可以共享同一处软件断点。
- 每次脚本步进有 3 秒执行上限。所有受控线程都在运行并等待临时断点时，等待时间不消耗 750 ms 暂停预算。回调结束后取消未完成的步进。Web 原生 GDB 保留原有调度行为。
- MCP `gdb` 和脚本 `fmt.gdb` 在执行前整批拒绝会跨调用留停的中断、步进和断点命令，报错提供脚本替代示例。保留 `continue`、`detach` 和 Web 人工调试能力。

### 断点回调和等待（已实现）

断点和观察点已去掉 `condition`、`hitCount` 和 `waitHits()`。保留安装时的线程筛选 `{tid}`。其它条件用回调中的 `if (...) return` 表达。旧条件参数即使通过了结构类型检查，也会在安装前报错，防止无意间拦截所有调用。

- 等第 N 次符合条件的**进入**，在过滤后、首次 `await` 前递增计数。等第 N 次**成功返回**，在 `await hit.thread.finish()` 成功后计数。多线程下这两个顺序可以不同。
- 全局 `createCompletion()` 创建一次性通知。回调采集完数据后调用 `done.complete()`，外层检查 `await done.wait(timeoutMs)`，在 `finally` 删除探针。首个通知的时间决定是否超时。回调清理完再唤醒等待者和到期的外层 `sleep`。超时不会撤销探针，也不会消费通知。
- 只采集命中线程时用 `dbg.traceHits()`。按顺序返回 `{tid}`，次数看 `hits.length`。达到上限、超时或目标提前退出都会结束采样，后两种情况可以取到部分结果。引擎内部保留原生停点统计。

完整示例见 [按条件采样](quick-start.md#collect-breakpoint-results) 和 [采集返回值](quick-start.md#capture-a-return-value)。

## 待实施清单

| 范围 | 尚未完成的工作 |
|---|---|
| 启动和附加 | 删除 `attach.pause`，将 `run.pause` 和 `script_run.run.pause` 默认值改为 `true`。 |
| 准备工作 | 增加 `scratchpad:false` 和准备结果，拆分 `dbg.prepare()`。 |
| 信号和长暂停 | 拆分信号决定，补齐丢弃后恢复。区分普通提问、持有线程等回答和暂停期间解析符号。 |
| 脚本和工具命名 | 确认步进、断点线程范围和信号登记的最终拼法。补充线程存活查询，明确输出归属、工具等待时限和 core 帮助入口。 |
| 诊断和帮助 | 可选交互审计、按调用位置去重的风险提示、以类型读取为先的默认示例和轻量脚本检查器。 |

以下各节均为设计稿。表格中标明的当前接口仍以脚本声明和 MCP 工具参数为准。

## 启动和附加（拟议）

按[目标用户画像](../AGENTS.md)，模型可能只看工具列表就开始调用。`run` 和 `attach` 的名字本身说不清默认状态，拟把这两句放到对应工具描述的开头。

- `attach` — Attach without leaving the service paused. No `continue` needed. Scratchpad is enabled by default. Set `scratchpad:false` to skip allocation.
- `run` — Start paused at exec. Set breakpoints, then `continue`. Use `pause:false` to run immediately. Scratchpad is enabled by default. Set `scratchpad:false` to skip allocation.

| MCP 调用 | 回包时的目标状态 | 下一步 |
|---|---|---|
| `attach({pid})` | 归还附加期间的临时暂停，保留已有独立停点 | 直接读内存。需要寄存器时用 `withPauseThis` 短暂采样。 |
| `run({path})` 或 `run({path, pause:true})` | 默认停在 `exec` 入口，回包标明 `reason: "exec"` | 先布置断点，再用 `continue` 启动。 |
| `run({path, pause:false})` | 准备结束后立即运行 | 直接收集输出或等待退出，适用于无需观察启动过程的任务。 |

已有服务可能正在处理请求、持锁或给 watchdog 发心跳。AI 的 `attach` 删除 `pause` 参数，不增加改名后的全停选项。传入旧参数时拒绝执行，提示改用 `attach({pid})` 和 `await dbg.thread(tid).withPauseThis(t => t.backtrace(8))`。

新启动的进程还没执行目标程序的初始化代码。若先放行再等下一轮工具调用，构造函数和首个请求可能已经跑完，短命程序甚至已经退出。保留 `run.pause`，默认设为 `true`。帮助中的启动首例用 `run({path})`，接着在 `script_run` 里布置断点并放行。

```ts
dbg.softwareBreakpoint("main", hit => console.log(hit.thread.backtrace(4)));
await fmt.gdb("continue");
```

### 首次获得目标时准备 scratchpad

MCP 在首次 `run` 或 `attach` 拿到 live 目标时默认准备 scratchpad，复用启动或附加已有的停顿。单独的 `connect` 尚无目标，打开 core 也无需准备。重复连接同一目标复用已准备的区域。

- 两个工具都接受 `scratchpad:false`。显式关闭后，启动、附加、预热调试信息和后续普通操作都不自动分配。确实依赖 scratchpad 的操作说明缺少的条件，由调用者显式执行 `await dbg.prepareScratchPad()` 开启并准备。
- 保留幂等的 `dbg.prepareScratchPad()` 供显式准备或重试。将 `dbg.prepare()` 拆开，`dbg.preloadDwarf()` 只预热 DWARF。常规帮助首例无需任何准备调用。
- 回包区分准备成功、显式跳过和准备失败。失败时给出原因，仍按上表归还临时暂停或保留启动停点，允许继续只读检查。

## 信号处理（拟议）

信号回调内只登记决定，回调外才直接执行。原来的 `passToTarget(boolean)` 由以下三种显式决定取代。

| 回调内登记，结束时生效 | 回调外，在 `dbg.thread(tid)` 上立即执行 | 结果 |
|---|---|---|
| `hit.setSignalDecision("deliverAndResume")` | `t.deliverSignalAndResume()` | 投递给目标并恢复，默认致命动作可能终止进程。 |
| `hit.setSignalDecision("discardAndStayPaused")` | `t.discardSignalAndStayPaused()` | 丢弃信号，保持接收线程暂停，便于检查和修复现场。 |
| `hit.setSignalDecision("discardAndResume")` | `t.discardSignalAndResume()` | 丢弃信号并恢复该线程，无需另发全局 `continue`。 |

只想观察目标处理的信号时，把决定放在回调末尾。例如，记录收到子进程状态通知的线程，再让目标照常处理。

```ts
dbg.onSignal("SIGCHLD", hit => {
    console.log(hit.thread.tid);
    hit.setSignalDecision("deliverAndResume");
});
```

`setSignalDecision` 返回时，接收线程仍停着。异步回调要等返回的 Promise 结束才应用决定，不能在登记后等待该线程推进。未作决定时保留信号，`continue` 不替代决策。最后一个致命信号处理完毕后，只恢复被此次全停临时冻结的其它线程，保留原有独立停点。

遇到崩溃时，帮助首例先检查栈和故障地址。`Resume` 表示请求恢复执行，无法保证业务恢复。未修复的同步访问故障即使丢弃信号，也可能在原指令立即重现。

## 耗时操作和交互等待（拟议）

用 `danger` 标记会把耗时工作或外部等待放在业务线程暂停期间的选项。普通异步等待、同步返回和停住目标分别说明。

### 符号解析

- 默认使用 `await dbg.snapshot()`，捕获寄存器和栈后先归还临时暂停，再解析符号。`dbg.backtraceAll()` 和 `fmt.backtraceAll()` 同样默认先恢复，去掉内部隐式的 `syncSymbols:true`。
- 需要在同一停点完成解析时，脚本显式传 `{dangerResolveSymbolsWhilePaused:true}`，MCP 传 `{danger_resolve_symbols_while_paused:true}`，分别取代 `syncSymbols` 和 `sync_symbols`。大体积调试信息或慢存储会延长全停时间，调用处提示 watchdog 风险。
- 保留 `snapshotSync()` 表示同步返回、占用 JS 会话线程。默认仍先归还采样引入的暂停。已有的启动、信号或回调停点由各自的持有者释放。

### ask

帮助首例先取出普通数据，离开暂停作用域后再提问。以下示例用于运行中的服务。

```ts
const frames = await dbg.thread(tid).withPauseThis(t => t.backtrace(4));
const answer = await dbg.ask({ tid, depth: frames.length, question: "还需要采集哪些线程？" });
console.log(answer);
```

| 等待场景 | 拟议接口和提示 |
|---|---|
| 目标运行中、分析 core，或尚未放行新进程的启动停点 | 用 `dbg.ask(payload, timeoutMs)`。普通提问无需危险确认。启动停点仍显示为等待首次 `continue`。 |
| 已有致命信号等独立停点 | 回包持续显示实际暂停原因和处理方式。回答或取消问题都不处理信号，也不释放已有停点。 |
| `withPauseThis` 内确实需要保留现场等回复 | 仅回调线程提供 `t.dangerHoldThreadAndAsk(warning, payload, timeoutMs)`，取代 `t.ask`。保留确认字符串 `"I understand this thread will remain paused while I think"`。回包显示 TID 和持锁风险。即使进程有很多线程，也可能只有该线程能推进业务。 |
| `withPauseSome`、`withPauseAll` 或命中回调内 | 禁止等待输入。提示先返回数据，再在回调外调用 `dbg.ask`。不按线程数量放宽限制。 |

MCP 用 `reply_to_ask({handler, data})` 和 `reject_ask({handler, msg})` 替代 `send_input` 和 `interrupt_input`。前者让脚本取得回答，后者让等待中的 Promise 被拒绝。两者都不直接恢复线程。单线程回调在收到回复、被拒绝或超时后继续执行或抛错，离开作用域时归还它取得的暂停。等待过程中若新出现致命信号，后续回包按实际停点提示。

## 减少 GDB 用户容易猜错的名字

以下修改只涉及脚本接口和工具参数，保留现有 GDB 限制。

| 当前接口 | 候选接口 | 含义 |
|---|---|---|
| `t.step(n)` / `t.next(n)` | `t.stepi(n)` / `t.nexti(n)` | 按机器指令步进。遇到调用时前者进入，后者跨过。 |
| `t.nextCall(n, false)` / `t.nextCall(n, true)` | `t.runToCall(n)` / `t.stepIntoCall(n)` | 前者停在匹配的调用指令上，后者执行这条调用并停在被调入口。 |
| `t.nextBranch(n)` | `t.runToBranch(n)` | 停在匹配的分支指令上。跳转、调用和返回都计数。保留 `finish()` 和 `until(at)`。 |
| `bp.tid` | `bp.listMatchingTidsNow()` | 每次调用取得当前符合断点线程筛选条件的 TID 快照。安装时仍用 `{tid}`，实际命中用 `hit.thread.tid`。 |
| `dbg.thread(tid)` | 补充 `dbg.findThread(tid)` 和 `t.existsNow()` | 当前即使线程不存在也会返回对象，`if (!t)` 无效。查找失败返回 `undefined`。每次检查原线程身份，返回后线程仍可能退出。 |
| `dbg.waitOutput(tid)` | `dbg.process.waitOutput({timeoutMs:1000})` | 等当前进程的 stdout、stderr 或结束状态。迁移前须保留按 PID 读取已释放进程剩余输出的能力。 |
| `script_run` / `script_wait` 的 `wait_ms` | `result_wait_ms` | 限制本次工具等待脚本结果的时间。`script_run` 在检查和提交后开始计时。到期不取消脚本，用 `script_id` 继续查询。 |
| `docs({section:"core"})` | `docs({section:"core_dump"})` | 直接指向 core 文件分析。 |

### 用同一条调用指令检查步进名称

从当前 PC 开始匹配，`n` 默认是 1。当前指令如果满足条件，就算第 1 次。假设 PC 正在一条直接调用指令上，以下各行从同一位置独立执行。

| 回调内的调用 | 正常完成后，回调看到的 PC |
|---|---|
| `await t.runToCall()` 或 `await t.runToBranch()` | 仍在原调用指令，尚未执行它。 |
| `await t.stepIntoCall()` 或 `await t.stepi()` | 刚进入被调函数。 |
| `await t.nexti()` | 这次调用返回后的下一条指令。 |

从普通指令开始，`stepi()` 只走一条，`stepIntoCall()` 会继续找到调用并进入。要在命中后再找下一处，先执行当前指令，或明确指定第 2 次匹配。这些方法都要在受控回调中逐次 `await`。每次调用只完成一次步进请求，不留下持久断点。控制权随回调结束归还。

### 断点的线程范围

`bp.listMatchingTidsNow(): readonly number[]` 返回一份只读数组。`Matching` 指线程筛选条件，`Now` 表明每次调用重新查询。只查询线程范围，不暂停目标、不采集栈，也不保证这些线程将来都会命中。断点的启用和地址绑定状态另行判断。

```ts
const before = bp.listMatchingTidsNow();
await sleep(100); // 在回调外等待，目标继续运行。
const now = bp.listMatchingTidsNow();
console.log(now.filter(tid => !before.includes(tid)));
```

全线程断点每次重新枚举当前线程，已返回的数组保持不变。限定单线程时只匹配安装时的线程身份。原线程退出后返回空数组，即使内核把同一个 TID 分给新线程。删除断点或切换目标后也返回空数组。

## 尚待定名的三处接口

前文沿用第一轮设计稿。后续在隔离构建中配合示例试过下列拼法。两列都未在正式接口中提供，实施时只保留一套。

| 第一轮设计稿 | 示例试用名 | 需要用脚本验证的区别 |
|---|---|---|
| `bp.listMatchingTidsNow()` | `bp.listMatchingThreadIdsNow()` | 返回此刻匹配的线程 ID。模型应能区分安装条件、实际命中线程和两次查询结果。 |
| `t.stepIntoCall(n)` | `t.runToAndEnterCall(n)` | 从普通指令出发会先查找调用，再进入被调函数。对照 `runToCall` 和 `stepi` 检查最终 PC。 |
| `hit.setSignalDecision(action)` | `hit.setDecisionForCallbackEnd(action)` | 登记后仍在回调内，接收线程尚未恢复。试用版只包含投递并恢复、丢弃并保持暂停，第三种 `discardAndResume` 仍待实现和验证。 |

## 候选名的取舍

与 Gemini 4 Neon 做了四轮命名评审。先只给行为征集名字，再用独立会话只看调用猜行为，最后用当前 PC 已在调用指令上、信号回调尚未结束等反例复核。下表记录需要在模型回归中验证的误读风险。备选名不作为兼容别名。

| 备选名 | 容易产生的误读 | 选择依据 |
|---|---|---|
| `bp.snapshotTargetTids()`、`bp.getFilterTids()` | 前者与采栈的 `dbg.snapshot()` 撞名，后者像读取安装时的配置。 | `listMatchingTidsNow()` 强调这次查询匹配到的线程。 |
| `runToNextCall()`、`untilCall()` | 当前 PC 已在调用指令上时，容易猜成会越过它。 | `runToCall()` 到达调用指令，`stepIntoCall()` 执行调用并进入。 |
| `stopBeforeCall()`、`stepBeforeCall()` | 前者像设置长期拦截规则，后者可能被读成停在调用的前一条指令。 | 用 `runTo` 表达一次运行到指定指令的动作，在帮助中给出 PC 对照。 |
| `hit.deliverSignalAndResume()`、`hit.onExitDeliverSignalAndResume()` | 前者像立即恢复，后者像等目标进程退出。 | `setSignalDecision` 表示只登记决定。外部直接执行的方法保留动作名。 |
| `reply_wait_ms`、`max_block_ms` | 前者像等模型回答问题，后者没说明谁会被阻塞。 | `result_wait_ms` 只限制工具等待结果的时间。提问超时仍由 `ask` 的 `timeoutMs` 控制。 |
| `askDetached()`、`dangerAskWhilePaused()` | 前者像要先分离调试器，后者只描述提问时的状态，没说等回答时仍然持有线程。 | 普通提问保留 `dbg.ask(data)`，危险路径写出 `HoldThread`。 |
| `dangerHoldForSymbols` | 没说清楚是阻塞 JS、保留符号缓存还是暂停目标。 | `dangerResolveSymbolsWhilePaused` 写清在哪段工作期间停着。 |
| `preloadDebugInfo()` | 容易预期它会准备所有符号来源和暂存区。 | `preloadDwarf()` 限定到实际预热的调试信息。 |

## 实施与验收

实现时用以下场景检验默认行为和名称是否一致。

| 场景 | 验收条件 |
|---|---|
| 启动短命程序，构造函数写入标记 | 默认回包时标记尚未写入。此时安装的断点能捕获第一次调用。`pause:false` 无需另发 `continue` 就能退出。 |
| 附加有心跳的服务 | 在下一次工具调用前心跳持续推进。分别验证 scratchpad 成功、关闭和失败。显式关闭后普通读操作不会触发补分配。 |
| 三种信号决定 | 用可安全丢弃的测试信号验证处理器执行次数、接收线程进度和独立停点。验证异步回调登记决定后、结束前，接收线程仍暂停。另测回调外立即决策。 |
| 慢符号解析与等待回复 | 记录解析和等候期间的业务心跳。普通 `dbg.ask` 不增加暂停，单线程危险操作标明 TID。覆盖回复、拒绝、超时和期间发生致命信号。 |
| 工具等待超时 | 用比脚本执行时间短的 `result_wait_ms` 提交任务，再用 `script_wait` 取得原脚本结果。确认没有取消、重放或提前拒绝 `ask`。 |
| 从同一条直接调用指令开始步进 | 分别核对原 PC、被调入口和返回地址。另从普通指令起步，确认按指令走一步和查找调用再进入的区别。 |
| 创建、退出和复用线程 ID | 连续两次查询能看到线程范围变化，旧数组不变。限定线程的断点不跟随复用的 TID。 |

### 诊断与脚本检查（待实施）

- **交互审计**。拟提供 `--audit-log <path>`，默认关闭。按 JSONL 在本地记录工具定义、帮助原文、请求、脚本、结果、错误、截断信息，以及线程暂停和恢复的时间与原因。用会话、调用、脚本和线程身份关联事件。保留模型实际收到的回包，区分原始结果和展示截断。过滤连接凭据，提示日志可能包含源码和目标数据。现有 `debug_args` 只回显参数。
- **调用时提示**。在确实会持有暂停的危险操作开始时，说明涉及的线程、可能延长停顿的原因以及如何释放。按会话、原脚本文件和源码行去重，同一行在循环或高频回调中只提示一次。不同调用位置分别提示。普通 `dbg.ask` 不报警。错误、超时和未处理信号仍逐次报告。
- **轻量脚本检查器**。计划用自写的小型检查器替换现有 TypeScript 检查路径，复用一次解析结果，避免二次编译。先支持基本类型、trait 组合和 `any`，按真实脚本需求评估联合类型。优先检查成员、参数、回调签名、返回值和遗漏的 `await`，用现有类型用例及模型误调用做对照。动态输入仍需运行时校验，尤其要在安装探针和暂停目标前拒绝危险参数。

### 迁移和回归

1. 优先处理会让目标保持暂停的接口，再迁移其它名称。每批同步更新运行时、声明、MCP 参数、帮助、报错示例及测试。常规接口不留旧别名。错误提示给出可执行替代写法。
2. 默认帮助至少七成展示正确用法，留少量篇幅说明常见错误及修正。首例从 `attach({pid})` 后无需暂停的读取开始。有类型时优先展示 `m.fromDwarf`、`.at(address)` 和字段的 `$read()`，没有类型时再展示裸地址读取。示例覆盖等待时限、结果检查和异常清理。
3. 日常运行可执行示例和[多线程回归](../tests/session.py)。仅在发版前且有面向模型的文案变更时，按 [AGENTS.md](../AGENTS.md) 做真实模型回归。优先 DeepSeek Flash Low，再用 Gemini Hydrogen Low，两者开启思考，High 只作对照。本地 Qwen 35B A3B 只考核现场安全。
4. 使用[带 watchdog 的 nginx 和 memcached 场景](../tests/real-projects/live/)，提供无 Git 差异的目标源码。在新会话里让模型从默认帮助开始自行操作。记录定位结果、错误调用在检查期还是运行时被拦截、业务心跳、最长暂停、工具调用间的状态和最终恢复情况。任何模型都不能因照抄帮助挂住或杀死服务。
