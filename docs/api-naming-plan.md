# AI 调试接口命名与实施计划

本文供设计评审。除“已实现”一节外，候选名称和行为都还没有落地。当前可用接口见 [Quick Start](quick-start.md) 和 [脚本声明](debugger.d.ts)。

## 已实现

- `attach({pid})` 默认让服务继续运行。短暂停顿分别使用 `thread.withPauseThis`、`dbg.withPauseSome` 和 `dbg.withPauseAll`。保留这三个名字，让调用者直接看出会持有哪些线程。
- 脚本的 `step`、`next`、`nextCall`、`nextBranch`、`finish`、`until` 已按线程异步执行。默认调度下，A 等待返回时，B 可以命中同一入口并执行自己的回调。硬件槽位耗尽时，多个等待者可以共享同一处软件断点。
- 每次脚本步进有 3 秒执行上限。所有受控线程都在运行并等待临时断点时，等待时间不消耗 750 ms 暂停预算。回调结束后取消未完成的步进。Web 原生 GDB 保留原有调度行为。

## 先让名字说清楚谁会停、何时恢复

按 [目标用户画像](../AGENTS.md) 审查每个调用。假设模型熟悉 GDB，只复制帮助里的第一个例子，也不会打开声明文件。只看调用这一行，能否判断操作对象、调用结束后谁还停着、超时后什么仍在运行？

| 当前接口 | 优先方案 | 需要同时处理的行为 |
|---|---|---|
| `attach({pid, pause:true})` | 从 AI 的 `attach` 移除 `pause` | 旧参数直接报错并给出短暂停顿示例。若仍需保留跨调用全停能力，备选名为 `leave_all_paused`。 |
| `run({path, pause:true})` | `run({path, leave_paused:true})` | 保留可销毁测试进程的启动停点。帮助首例保持运行。 |
| `passToTarget(true)` | `deliverSignalAndResume()` | 信号回调和线程对象一起改。回调内的决定在回调结束时生效。 |
| `passToTarget(false)` | `discardSignalAndStayPaused()` | 丢弃信号后仍暂停。未作决定时保留待投递信号。 |
| `syncSymbols` / `sync_symbols` | `resolveSymbolsWhilePaused` / `resolve_symbols_while_paused` | 保留 `snapshotSync()` 表示同步返回。将“阻塞 JS”和“保持目标暂停”分开表达。 |
| `dbg.backtraceAll()` | 保留名称，默认先恢复再解析 | 当前内部传入 `syncSymbols:true`。需要同一停点的符号和局部变量时显式使用快照选项。 |

## 减少 GDB 用户容易猜错的名字

以下是候选方案。优先选一套短而明确的名字，不同时保留多套拼法。

| 当前接口 | 候选接口 | 含义 |
|---|---|---|
| `t.step(n)` / `t.next(n)` | `t.stepi(n)` / `t.nexti(n)` | 按机器指令步进，后者跨过调用。备选为 `stepInstruction` / `stepOverInstruction`。 |
| `t.nextCall(n, false)` / `t.nextCall(n, true)` | `t.runToNextCall(n)` / `t.stepIntoNextCall(n)` | 前者停在调用指令前，后者进入被调用函数。 |
| `t.nextBranch(n)` | `t.runToNextBranch(n)` | 停在分支指令前。保留 `finish()` 和 `until(at)`。 |
| `bp.tid` | `bp.targetTids` | 断点覆盖的线程数组。实际命中的线程仍用 `hit.thread.tid`，安装时的单线程选项仍用 `tid`。 |
| `dbg.thread(tid)` | 补充 `dbg.findThread(tid)` 和 `t.exists` | 当前即使线程不存在也会返回对象，`if (!t)` 无效。查找失败返回 `undefined`，已有句柄仍须防止 TID 复用。 |
| `dbg.waitOutput(tid)` | `dbg.process.waitOutput(timeoutMs)` | 读取进程输出。迁移前确认如何按 PID 读取已经退出的进程的剩余输出。 |
| `dbg.prepare()` | 拆为 `preloadDebugInfo()` 和已有的 `prepareScratchPad()` | 分开预热 DWARF 与准备目标进程内的暂存区。 |
| `send_input` / `interrupt_input` | `reply_to_ask` / `reject_ask` | 与 `ask` 配对，区别于写入目标 stdin 和 GDB 中断。同步修改返回的操作提示。 |
| `script_run` / `script_wait` 的 `wait_ms` | `reply_wait_ms` | 等待回包超时后脚本仍可运行，保留 `script_id` 继续查询。 |
| `docs({section:"core"})` | `docs({section:"core_dump"})` | 直接指向 core 文件分析。 |

## 断点只提供事件和线程控制

拟删除 `BreakpointOptions.condition` 和 `bp.waitHits()`，倾向同时删除回调上的 `hitCount`。目前条件判断已经在 JS 中执行，过滤前的命中序号和过滤后成功完成的次数又有两套口径。让脚本自行选择在哪里过滤、什么时候计数。

下面用当前接口采集 AArch64 函数的返回值。每次调用的局部变量保存各自的入参，计数放在成功返回之后。

```ts
import type { ARM64Registers } from "aidbg";

let completed = 0;
const bp = dbg.softwareBreakpoint("fixture_sum", async hit => {
    const t = hit.thread;
    const r = t.registers as ARM64Registers;
    const arg = r.x0;
    if (arg === 0n) return;
    await t.finish();
    console.log(++completed, t.tid, arg, r.x0);
});
try { await sleep(1000); } finally { bp.remove(); }
```

要等第 N 次处理完成，可以在回调里判断并兑现脚本自己的 Promise。外层负责超时和清理。不增加 `waitRemoved`、`onReturn` 或特殊的 `return false` 约定。

迁移时先改 `traceHits` 内部对 `waitHits` 和 `hitCount` 的依赖，再迁移测试、帮助和 GDB 禁用命令的报错示例。单独评估 `traceHits` 的返回字段。保留底层事件序号和审计统计，便于排查漏报与并发问题。

## 实施与验收

1. **先记录交互。** 拟提供显式开启的 `--audit-log <path>`，按 JSONL 写入工具定义、帮助原文、完整请求和脚本、结果、错误、截断信息，以及线程暂停和恢复的时间与原因。用会话、调用、脚本和线程身份关联事件。记录模型实际收到的回包，区分原始数据与展示截断。日志默认关闭，仅写本地，避免记录连接凭据。现有 `debug_args` 只回显参数。
2. **先改会留停的接口，再改步进和断点。** 每批同步更新运行时、声明、MCP 参数、帮助、报错示例及测试。常规接口不留旧别名。重点验证过期写法能得到可执行的替代示例，不能静默忽略危险参数。
3. **帮助先展示运行中读取。** 第一屏用 `attach({pid})`、`readPointer`、`readUint32`、`readCString` 展示数据查询，再展示链表、符号、反汇编、栈采样和断点。正确用法约占 75%，常见错误及修正约占 15%，必要语义说明约占 10%。
4. **用实际行为验收。** 日常跑可执行示例和[多线程回归](../tests/session.py)。在发版前且有面向模型的文案变更时，按 DeepSeek Flash、Gemini Hydrogen、本地 Qwen 35B A3B 的顺序，用[带 watchdog 的真实程序场景](../tests/real-projects/live/)做新会话对照。提供无 Git 差异的源码。检查业务心跳、最长连续停顿、模型两次调用之间的停留状态和最终恢复情况。弱模型可以未定位根因，但不能因照抄帮助而挂住或杀死服务。
