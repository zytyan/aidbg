# aidbg Quick Start

aidbg debugs Linux processes and core dumps. Connect to aidbg-server with
`connect({socket: "/absolute/path/to/aidbg.sock"})` or supply its HTTP endpoint.
With `AIDBG_SERVER` configured, call `connect({})`. Use the address and
returned `session` token after a client restart. The session expires after one hour without a request or heartbeat. A stale token returns a
session error. Use `connect({new_session: true})` to start a fresh session.
Find a PID with `shell({command:"ps -eo pid,ppid,comm,args"})` and use
`attach({pid})` to keep the service running. Submit this with `script_run`
to read a global declared as `struct Packet packet`. Replace `packet` with the variable name from your source.

```ts
const packet = await m.globalVar("packet");
console.log(packet.length.$read(), packet.tail[1].$read());
```

`m.globalVar` returns a live Value for an `extern` declaration or a fixed-address DWARF global.
Qualify ambiguous names with `await m.globalVar("libapp.so!packet")`.
The checker infers fields and function signatures for fixed names.
Dynamic names resolve at runtime. If only the layout has DWARF, use
`m.cdef("extern struct Packet packet;");` before the same read.
Declare missing layouts with `m.cdef` as shown in **C declarations and saved type rules**.

Use `shell({command:"tail -n 40 error.log", cwd:"/srv/app", timeout_ms:3000})`
for server files. Commands run as the server user via `/bin/sh -c` with no
terminal or stdin. Each call starts a fresh shell. Check `timed_out`,
`exit_code` and `signal`. Timeout (default 10000 ms) kills the command process
group. Structured responses retain the first 64 KiB each of `stdout` and
`stderr` and flag truncation. Use `core_open` for postmortem debugging.

- Use `attach({pid})` for an existing service. No `continue` needed.
  Keep the server and session. Run `script_run({client:"setup.ts"})` once,
  then `script_run({client:"probe.ts"})` as often as needed. Use `server`
  for files on the target host. A new session cannot attach to a traced PID.
  Use `dbg.findThread(tid)` to look up a worker. Check `t.existsNow()` before
  reusing a saved thread. A reused TID does not revive an old handle.
- `run({path})` starts a new process paused at exec. In a separate
  `script_run` call, set probes and call `await fmt.gdb("continue")`.
  If the script fails type checking, fix it and retry `script_run` on the
  same process. Use `run({path, pause:false})` to start running immediately.
- `attach` and `run` prepare scratchpad by default. `scratchpad:false` skips automatic
  allocation. `await dbg.preloadDwarf()` warms debug info only. Explicitly
  enable scratchpad with `await dbg.prepareScratchPad()` when needed.
- For output use `const out = await dbg.process.waitOutput({timeoutMs:1000})`.
  Check `out.timedOut` before using `out.stdout` or `out.stderr`. Supply `pid`
  in the same object to read retained output from a released process.

Use `status` to check target state and pending requests, `await dbg.snapshot()` to sample
threads, and `withPauseThis` in scripts for a short inspection. The `gdb`
tool and `fmt.gdb` disable commands that leave the target stopped while the
model thinks. A watchdog could restart the service and erase the evidence.
Use `script_run({src: "..."})`
for TypeScript. Both `script_run` and `script_wait` default to 90 seconds and
accept `result_wait_ms` from 0 through 300000. A script input request returns early
so you can use `reply_to_ask({handler, data})` or `reject_ask({handler, msg})`. If the wait expires, pass the returned
`script_id` to `script_wait`. Each continuous JS turn has a wall-clock limit of 180 seconds
on a core and 2 seconds on a live target. Follow reported stops and requests.
Snapshot sampling can temporarily stop threads and may report partial results.

Signals caught or explicitly ignored by the target pass through silently.
Job control, normal shutdown (`SIGTERM`, `SIGINT`, `SIGHUP`) and signals ignored
by default also pass through. `SIGKILL` cannot be intercepted.
Use `dbg.onSignal("SIGUSR1", hit => { console.log(hit.thread.tid); hit.setDecisionForCallbackEnd("deliverAndResume"); })`
to observe a signal and forward it. Choose at most one action per hit.
`setDecisionForCallbackEnd` applies on return. It also accepts
`"discardAndStayPaused"` and `"discardAndResume"`. To step in a signal
callback, choose one immediate action instead.

- Discard a known unwanted signal, then step · `hit.discardSignal(); await fmt.gdb("si; x/i $pc");`
- Deliver and inspect the handler · `await hit.deliverSignalAndStep(); await fmt.gdb("bt 3");`

Delivery may terminate the target. An unchanged fault can recur after discard.
A second decision throws and preserves the first.
Remove the override with `dbg.onSignal("SIGUSR1", null)`.

Other signals whose default action would terminate the process freeze all
threads until a decision. If the disposition cannot be read, only the
receiving thread is held. Check `status` and inspect `await dbg.thread(tid).backtrace(8)`
using the reported TID. A watchdog can still kill a frozen service.
`continue` leaves the signal pending. `dbg.thread(tid).deliverSignalAndResume()`
or detach delivers it and may terminate the process.
`dbg.thread(tid).discardSignalAndStayPaused()` discards it and keeps that thread
stopped. `dbg.thread(tid).discardSignalAndResume()` discards it and resumes
that thread. Previously running peers resume after the last decision. Resuming
at an unchanged faulting instruction can immediately repeat the fault.

To act on the exact signal you inspected, capture it before any asynchronous
work. This example discards a pending `SIGUSR1` on the main thread and resumes it.

```ts
const pending = dbg.thread(dbg.pid).pendingSignal();
if (pending && pending.signalName === "SIGUSR1") pending.discardAndResume();
```

Only one of `deliverAndResume()`, `discardAndStayPaused()` or
`discardAndResume()` can succeed for that stop. A saved handle cannot
resolve a later signal, even on the same thread.

`await dbg.snapshot()` resolves symbols in a worker after restoring temporary stops. Other JS tasks can run while it resolves. The saved registers and stack
belong to the original capture. Live module mappings are read when resolving,
so a library loaded or unloaded in between can change the result. Capture with
`{dangerResolveSymbolsWhilePaused:true}` when both must come
from the same stop. This keeps temporary stops through symbol resolution.
`await dbg.snapshot({threadLimit:1})` stops at most one thread. A subset is
`best-effort`. Optional process context is sampled after temporary stops are released.
On a live service prefer `await dbg.backtraceAll()` or `await fmt.backtraceAll()`.
Both release temporary stops before resolving symbols. A new quick capture
replaces the previous ID. Use `await dbg.snapshotSymbols(sample.snapshotId)` to resolve it again.

The server checks a TypeScript subset and erases types before execution.
Use plain functions, interfaces, type aliases and `import type` for aidbg types.
Use `dbg`, `m` and `fmt` directly. Runtime imports support `node:fs`,
`node:fs/promises` and `node:path`. Await concurrent operations together, e.g.
`const [sym, sample] = await Promise.all([dbg.requireSymbol("packet"), dbg.snapshot()]);`
`const samples = []; for (const t of dbg.threads()) samples.push(t.backtrace(3)); await Promise.all(samples);`
`Promise.race` leaves the other operations running. For a one-shot probe use
`await point.waitHit(1000)` outside its callback. Addresses and 64-bit integers use `bigint`.
Named exports from successful scripts become available on `$` until the target
changes. Start with `fmt` for variables, stack frames, memory and disassembly.
Use structured `dbg` results when JavaScript needs to filter, compare or
calculate with the data. Use MCP `output_format: "structured"` when the
client needs a structured tool response.
Text responses distinguish display truncation, buffered output, and buffer loss.
To collect more buffered script output,
call `script_wait({script_id, result_wait_ms:0})` on the same connection.
`status` shows pending work without consuming the output. Output is shared
across scripts, so check the script ID on each row.
With structured output, `result.status` is `waiting_input` when a script
requests a reply. Check `waiting_inputs` for the handler. On `wait_timeout`
the tool stopped waiting. Keep the same script ID and check again.

### Read a script reply

```js
script_wait({script_id, result_wait_ms:0, output_format:"structured"})
```

- `accepted` or `wait_timeout` means the script may still run. Poll the same ID.
- `waiting_input` means the script asked a question. Use the handler from
  `waiting_inputs` with `reply_to_ask({handler, data:"yes"})` or
  `reject_ask({handler, msg:"cancel"})`.
- `check_failed` means this script did not run. Apply the fix in
  `result.diagnostics` and retry `script_run` in the same session. If threads
  were paused, check the stop reason in `status`. The rejected script could
  not resume them. Probes from earlier scripts can still be active.
- On `failed`, inspect the error and existing effects before retrying.
- On `completed`, check `running_scripts`, `paused_threads` and active probes.
  Installed probes can outlive their installing script.
- `output[].value.kind === "action"` describes an operation. Repeated actions
  from the same source line are summarized once. Use `status` to verify
  the current state. When `session.moreOutput` is true, collect the next page
  on the same connection.

## Inspect a stopped target

Use your target's symbol names and addresses. The next example assumes
`main` is a defined symbol and its code is mapped. Locals and arguments also
require usable DWARF and an appropriate stopped frame.

```ts
fmt.status();
await fmt.backtraceAll();
await fmt.address("main");
fmt.disassemble("main", 16);
```

### Registers and C expressions in a breakpoint callback

Use `const t = hit.thread` inside the callback. For a caller with a local
`struct Packet local` whose `uint32_t length` is 17, these expressions give
the following results.

| GDB | TypeScript | Result |
|---|---|---|
| `p/x $rdi` on x86-64 | `(await t.readRegisters() as X86Registers).rdi` | `bigint` |
| `p/x $x0` on AArch64 | `(await t.readRegisters() as ARM64Registers).x0` | `bigint` |
| Caller’s local | `const local = await t.localVar("local", {frame: 1})` | Read-only snapshot, e.g. `local.length.$read()` |
| `frame 1; p local.length` | `const r = await t.eval("local.length", {frame: 1})` | `EvalResult` |
| C type, when available | `r.type` | `"uint32_t"` |
| Scalar value | `r.value` | `17` (`number`) |
| Formatted value | `r.text` | `"17"` (`string`) |
| Address in the caller | `(await t.eval("&local", {frame: 1})).value` | `bigint` |

Import register types with `import type { X86Registers, ARM64Registers } from "aidbg"`.
`await t.localVar("name")` looks up only locals and arguments in frame 0 by default.
The thread and program counter determine the type at runtime. For a running thread,
aidbg copies registers and a bounded stack window during a temporary stop, then
resumes it before unwinding and reading DWARF. A stop you already hold remains yours.
Missing, optimized-out or uncaptured values reject the promise. The snapshot holds
up to 64 KiB, has no target address and remains readable after resume.
For a pointer, `$read()` returns the captured address. Use `$deref()` inside the
stop callback if you need to read the pointee before resume.

`await t.eval("local.length")` uses frame 0. Use `(await t.eval("$rdi")).value` on x86-64 or
`(await t.eval("$x0")).value` on AArch64 for a single register.
`const regs = await t.readRegisters()` captures one immutable register set.
`await t.readFullRegisters()` includes local copies of vector bytes. Read again after stepping.
Only a controlled thread can write specified fields with `await t.writeRegisters(patch)`.
On a running thread, each `eval` read can pause that thread. The warning appears
once per source line. Group related reads in one short `withPauseThis` callback.

### GDB commands and disassembly

`const text = await fmt.gdb("p/x &packet; p packet.length")` prints the output
and returns the same command's text as a string. Multiple results are joined
with newlines. A silent command returns `""`. A failed query can produce an
`Error:` line alongside successful results. The return value marks truncation
after 1 MiB.

While the selected thread is running, GDB expressions look up ordinary variable names
as globals. Use `p packet.length`, `set $p = &packet` or `printf "%u", packet.length`
without pausing. Values can change between reads. For a local, use
`await t.localVar("name")` or `await t.eval("local.length")` on the intended thread.
At a held stop or in a core, the selected frame's locals and arguments take precedence.
Reading a register such as `$pc` can briefly stop a running thread. That temporary
stop keeps global lookup for ordinary names in the same command batch.

`info proc cmdline; info proc cwd; info proc exe` · live target
`info proc status; info proc files; info proc mappings` · process and resources
`show args` · arguments supplied to `run`

### GDB convenience variables · set $p · printf

```ts
const vars = {};
await fmt.gdb("set $p = &packet; p $p->length", vars);
const t = dbg.thread(dbg.pid);
const r = await t.eval("$p->length", {locals: vars});
console.log(r.type, r.value, r.text);
await fmt.gdb('printf "length=%u", $p->length', vars);
```

With an explicit record, `set $p` updates `vars.p` only. Even `{}` isolates the call.
Without a record, `fmt.gdb` and the `gdb` tool share variables and print history
until the target changes.

```ts
await fmt.gdb("set $p = &packet");
await fmt.gdb("p $p->length; p $ + 1; show values");
await fmt.gdb("set $i=0; while $i<3; if $p->tail[$i]; p $p->tail[$i]; end; set $i=$i+1; end");
await fmt.gdb("show convenience");
```

- `p $` shows the last print result, `p $$` the previous one, `p $1` the first.
  The last 64 results are retained. For structures and arrays the saved result is display text.
- `x/3uh &packet.tail[0]; p $_; p $__` shows the last examined address and integer word.
  `find/h &packet.tail[0], +6, 9; p $numfound; p $_` shows the count and last match.
- Send a complete `if … else … end` or `while … end` block in one request.
  `loop_break` and `loop_continue` apply to the innermost loop. A batch containing loops has
  a shared 250 ms time budget. Split long scans into smaller batches.
  Blocks nest up to 64 levels. All branches are parsed before execution.
  Execution control and breakpoint changes are unavailable inside blocks.
- `thread apply all info locals`, `thread apply all info registers` and
  `thread apply all p/x $pc` inspect frame 0 and restore the original selection.
  Use `help thread apply all` for supported queries.
- `set $i++` and `set $i += 2` update debugger variables. `set pagination off`,
  `set confirm off` and `set may-call-functions off` match the fixed session settings.

Pass JS values explicitly, e.g. `await fmt.gdb("p conns[$i]->rbytes", {i: 1})`.
A failed assignment stops the batch and keeps earlier successful assignments.
GDB registers are read-only. Stepping preserves the script's pause scope.
To hold peers for one step, use `await dbg.withPauseAll(async ts => { await ts.find(t => t.tid === dbg.pid)!.stepi(); });`
`show scheduler-locking` reports `off`. Only `off` and `replay` are accepted.
Finish each step before asking for input. Prefer `await dbg.ask(payload)` after leaving the callback.

`t.eval`, GDB `p` and `whatis` are read-only. Use `whatis counted()` to inspect
the return type. To intentionally execute a function at live frame 0, use
`await t.evalAllowTargetCalls("counted()")` or the typed API below.
In GDB, select `thread TID` first if multiple threads are live. Send
`call counted()` as a standalone MCP command or use `await fmt.gdb("call counted()")`.
Only read-only arguments are accepted. Use one
call at a time with no other threads held by the callback. A call can change
the process, deadlock or exit. The debugger waits for its return without a
deadline. Native call time counts toward elapsed time only. The debugger stays
with the parent during a call and restores the fork policy on return. Only
call functions that return normally on the calling thread. On `wait_timeout`,
use `status({})` and `script_wait({script_id,result_wait_ms:5000})`. Never retry
a call whose outcome is unknown.

`await t.injectSyscall(nr, ...args)` waits for syscall exit on the selected thread.
An injection can wait for an existing timed syscall to finish first.
Both forms can block indefinitely. Use a C wrapper for process creation.
If a private fork child returns from the injected outer function, it exits
with the return value as its status. A synchronous unhandled memory or
arithmetic fault in the injected code fails the call and restores caller
registers. Memory writes and other side effects remain.
Run `await dbg.coredump(path, "standard")` outside callbacks and pause scopes.

Use the `gdb` tool with `help` to list supported commands. For instructions use
`x/80i main` or `disassemble /m main`. Inspect memory with `x/16xb $sp`,
libraries with `info sharedlibrary`, and combine commands with
`frame 0; info locals; info args; info line`. Search symbol names with
`info functions ^main$` or `info variables settings`. If no function matches,
search the source for a known field or string to find the enclosing function.
Use `ptype NAME` for local
variables or named DWARF types. Use `frame 1; p header.length` to read a
field from a caller. In `script_run`, use `dbg.disassemble("main")` for
instruction objects or `fmt.disassemble("main")` to print them. Omitting
`count` decodes the whole named function when its symbol has a known size.
Automatic function disassembly is limited to 16 KiB and 2048 instructions,
including in `gdb`. For larger functions, pass a starting address and
an explicit instruction count. An address or a symbol with no function size
defaults to 16 instructions.
Formatted disassembly labels recognized PLT targets as `<puts@plt>` and prints
resolved bindings as `resolved: puts@libc.so.6+0x5678<0x12345678>`. Instruction
objects expose the destination through `resolvedAddress`, `resolvedModule`, and
`resolvedOffset`.

Use `tools/list` to discover tools. In breakpoint callbacks call
`await hit.thread.backtrace()`. The callback releases its own stop. Use
`console.log(value)` to print. Use `dbg.pid` or `await dbg.waitExit()`
for the target process.

List same-name symbols with `await fmt.symbols({pattern: "open", all: true})`.
Select one with `await dbg.requireSymbol("libapp.so!app::open(int)")`.
For optional symbols, `await dbg.findSymbol(name)` returns `null` on a miss.
Both methods throw on ambiguity.
Find type candidates with `await m.findTypes("Header")` and select one with
`m.fromDwarf("libapp.so!app::Header")`.

For a stripped module with a matching debug file, run
`await dbg.attachDwarf("/srv/symbols/libapp.so.debug")` once. A unique build ID match
also supplies local data symbols from the debug file's symbol table.

For another build with a verified compatible layout, import types only.
Addresses come from the live module. File types are checked at runtime.

```ts
const types = dbg.loadDwarfTypes("/srv/build/libapp.so");
const sym = await dbg.requireSymbol("libapp.so!packet");
const packet = (await types.fromDwarf("Packet")).at(sym.address);
console.log(packet.length.$read());
```

In aidbg, `JSON.stringify({pc: 0x1000n})` returns `'{"pc":"4096"}'`.
Use `BigInt(row.pc)` after parsing. Mapping bounds are `start` and
`end`. Check nullable symbol lookups, then use the address inside the guard.
Step inside `await dbg.thread(tid).withPauseThis(async t => { await t.stepi(); })`.
Use `import type { BreakpointHit } from "aidbg"` for explicit annotations.
Share declarations using `export const Loop = ...` and read `$.Loop` in later
scripts on the same target. After `await dbg.kill()` or `await dbg.detach()`,
the target is released. Use `status` before issuing another target operation.

## GDB stepping in script_run

```ts
const tid = dbg.pid; // main thread
async function stepAndInspect() {
    await fmt.gdb("ni; x/i $pc");
}
await dbg.thread(tid).withPauseThis(stepAndInspect);
```

Use `s [N]`, `n [N]`, `until [LOCATION]`, `si [N]`, `ni [N]` or `finish` at frame 0 inside `withPauseThis`, a breakpoint,
watchpoint or syscall callback, or after an immediate signal decision. Helpers and `await` keep the same thread.
Await each batch before starting another. Steps are silent. Append `x/i $pc` or
`p/x $pc` to see the result. The binding expires when the callback ends.

| At frame 0 | Controlled thread |
|---|---|
| `step`, `next 2` | `await t.step()`, `await t.next(2)` |
| `until`, `until 42` | `await t.until()`, `await t.until(42)` |
| `until foo.c:42` | `await t.until("foo.c:42")` |
| `until *$pc+16` | `await t.fmt.gdb("until *$pc+16")` |
| Run to an address across frames | `await t.runToAddress(address)` |

`until LOCATION` stops in this invocation or on its return. Bare `until` uses
machine-code order, so the displayed line number may decrease. If the current
PC has no line information, use `si` or `ni`.

```ts
const fn = await dbg.requireSymbol("fixture_stop");
const site = await dbg.addrToLine(fn.address);
if (site) {
    const bp = dbg.softwareBreakpointOnce(`${site.file}:${site.line}`, hit => console.log(hit.address));
    console.log(bp.listLocationsNow());
    if (!await bp.waitHit(1000)) console.log("timeout");
}
```

One breakpoint may cover multiple template or inline instances. A blank
line can move to the next executable line. Check `info line foo.c:42`.

In `withPauseAll` or `withPauseSome`, select a member even for a one-thread list.

- Select for this callback · `await fmt.gdb("thread " + tid + "; ni; x/i $pc");`
- Step the selected thread again · `await fmt.gdb("si");`
- Step a specific handle without changing selection · `await threads[0].fmt.gdb("ni");`

At syscall entry, `si` or `ni` runs to the matching exit. Inspect the result
register there. If an exit callback is registered, return to dispatch it before
stepping again. At exit, one step advances a user instruction. A syscall catch
can interrupt `finish`. The MCP `gdb` tool rejects all steps, even with `thread TID`.

## Other GDB execution controls

The following restrictions also apply to aliases and unambiguous prefixes.
If any command is disabled, the entire batch is rejected before it runs.

| Disabled command | Use in `script_run` |
|---|---|
| `interrupt` | `console.log(await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8)))` |
| `tbreak` | [`dbg.softwareBreakpointOnce` or `dbg.hardwareBreakpointOnce`](#collect-breakpoint-results) |
| `break`, `hbreak` | [`dbg.hardwareBreakpoint` for repeated hits, `dbg.softwareBreakpoint` if slots run out](#repeated-hits) |

Replace `dbg.pid` with the worker TID if needed. Replace `fixture_stop` with
your own low-frequency symbol. For existing stops, check `status`. GDB
`continue` and `detach` remain available outside callbacks.

Inside a controlled callback, `await t.runToCall()` stops on the call instruction.
`await t.runToAndEnterCall()` finds the call and enters the callee.
`await t.runToBranch()` counts jumps, calls and returns. The current PC counts
if it matches. Pass `2` to find the second match.

## Short pauses

```ts
const frames = await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8));
console.log(frames);
```

Choose `dbg.withPauseSome([tid1, tid2], fn)` for distinct TIDs in a specified
order or `dbg.withPauseAll(fn)` for every thread. Both pass a readonly array.
Thread control expires on callback exit. Existing stops stay owned by their
original cause. Internal operations may briefly stop peers and restore them.
The 750 ms pause budget covers acquisition and time holding stops. Waiting
for a temporary breakpoint with all controlled threads running is excluded.
Each script step has a 3 second execution limit. Cleanup can take longer
for a thread blocked in the kernel.

Return plain data and let the script finish before thinking. If a script needs
a reply, call `dbg.ask(data)` **after** the scope returns. Even one thread can
hold a lock the whole service needs. Keep input, timers, sleeps, nested pauses
and GDB continue/detach outside pause and hit callbacks. Only `withPauseThis`
exposes `t.dangerHoldThreadAndAsk(warning, data, timeoutMs)`. This explicitly
keeps that thread stopped while waiting for input. Avoid it on live services.

## Inspect typed memory

For a global `struct Header global_context`, read fields by name. The view
reads current memory each time you call `$read()`. Capture the first value
before waiting. Keep the wait outside pause and breakpoint callbacks.

```ts
const s = await dbg.requireSymbol("global_context");
const header = m.Header.at(s.address);
const before = header.length.$read();
await sleep(100);
console.log(before, header.length.$read());
fmt.pType(m.Header);
fmt.print(header.$format());
```

When you need just the type, use
`const type = await m.typeOfVar("global_context")`. It checks the selected
frame for locals first and searches loaded modules for globals. It reports
ambiguous definitions and returns `undefined` when the type is unavailable.

`console.log`, `fmt.print` and `dbg.stringify` show a live C view by address.
Use `header.$format()` for its contents. Debugger output skips JS getters and proxy traps.
`$format()` provides bounded display and marks unreadable memory inline.
String concatenation uses the same formatter. For example,
`fmt.print("length = " + header.length)` displays the field. Read a scalar
with `$read()` before using it in arithmetic.

Only when you intend to change target memory, use `header.length.$write(8)`.
The debugger also accepts `header.length = 8` and `header.tail[1] = 22` on
writable C fields and elements. Both write immediately. Assigning to a local
variable just rebinds it. For a read followed by a write, use explicit
`$read()` and `$write()` calls. This pair is not atomic. Compound assignments
and increments on C fields are rejected.

`deref` defaults to 2 pointer hops. `maxElements` limits sequences and
`maxFields` limits structure and union fields.
`$read()` and `$toJS()` read strictly. `$toJS()` returns ordinary JS data,
including bigint and supported shared or cyclic references. `$toJson()` returns
JSON text. Setting `pointer: "string"` only changes address-valued pointers.

```ts
const pointer = m.pointer(m.u32()).value(0n);
const counter = m.u64().value(42n);
console.log(pointer.$toJS()); // null
console.log(pointer.$toJson()); // JSON text containing "0x0"
console.log(counter.$toJS({pointer: "string"})); // 42n
console.log(counter.$toJson()); // JSON text containing "42"
```

Use `value.$toJson()` for the original `Value` and `JSON.stringify(data)` for
plain data. After `toJSON` and the replacer, aidbg writes remaining bigint
values as decimal strings and reports this once per script. For cyclic data,
`dbg.stringify(data)` marks cycles as `"[Circular]"`. If serialization reaches
its node limit, select a smaller range or serialize only the fields you need.

`m.cStr().at(address)` reads a pointer slot. If you have the address of
the first character, use `dbg.memory.readCString(address, maxLen)`.

Use `m.Packet` for a fixed name and `m["libapp.so!app::Header"]` for a qualified name.
Use `await m.findTypes("Header")` to list DWARF candidates and
`const T = await m.resolve(name)` for a runtime string. Resolve before taking
a temporary pause. Use `m.fromDwarf("Packet")` or `m.fromBtf("struct task_struct")`
to select a source explicitly. Submit a new script after attaching debug information. For
standard-library templates, use the full name for a custom allocator. For
recognized libstdc++ and libc++ layouts, `$format()` displays strings and
string views (including wide and UTF aliases), arrays, vectors, deques, lists,
sets and maps. Linked and segmented containers honor the element and node
budgets. Ordered maps and sets follow key order. Tuples show fields in tuple
index order, and variants show the active index and value. Optional values
show `nullopt` when empty. Shared and unique pointers honor the pointer
dereference limit. Weak pointers display the stored address. Unknown layouts
use field formatting.

## C declarations and saved type rules

When debug information is missing, copy the C declarations into a top-level
`m.cdef`. Use a literal string or a constant template without substitutions.

```ts
m.cdef(`
	struct Node { struct Node *next; int32_t value; };
	typedef struct { struct Node *head; uint32_t count; } List;
	extern struct Node nodes[2];
	int fixture_sum(int a, int b);
`);
console.log(m.List.layout(), m.Node.offsetOf("next"));
```

In a later file, read the first element of a global `struct Node nodes[]`
with the same type. Once the loader has relocated pointers, use
`node.next.$deref()` to follow a non-null link.

```ts
const node = (await m.globalVar("nodes"))[0];
console.log(node.value.$read());
```

The same session declarations drive field checks, runtime reads, casts, GDB
`ptype`, `p nodes[0].value` and `whatis fixture_sum(7,12)`. Automatic lookup
uses handwritten declarations first, then debug information. A unique DWARF
definition with a conflicting layout or signature triggers a warning when
the declaration is accepted. Check the discrepancy before calling or writing.
Use `m.fromDwarf` to request the original type explicitly. Symbols must resolve
uniquely on the current target. A declaration neither allocates storage nor
creates a function. Frame locals still shadow globals in expressions.

To intentionally call a verified function on the main thread, bind it first.
Only the second line runs target code.

```ts
const sum = await dbg.thread(dbg.pid).function("fixture_sum");
console.log((await sum(7, 12)).$read());
```

The declaration batch becomes visible when the script passes checks and is
accepted. Reuse `m.List` and `m.Node` in later scripts or files for this target.
An identical declaration is safe to repeat. Conflicting handwritten declarations reject the whole batch.
An execution error after acceptance leaves declarations available.
Pure C declarations persist for the session. If any declaration imports a
target type, changing the address space or attaching new debug information
clears the C namespace. Submit the declarations again for the new target.

Use C structs, unions, typedefs, fixed arrays, pointers, integer bitfields,
enums and scalar function prototypes. Use `struct Name;` for a forward
declaration. An unresolved field tag such as `struct conn *p;` can refer to
a target type. Local declarations take priority. Use `m["struct Name"]`
when a tag collides with a debugger method. Omit includes and macros.
Check sizes and offsets against the target before using a hand-written layout.

Keep packing directives on their own lines inside the same `m.cdef` call.

```ts
m.cdef(`
    #pragma pack(push, 2)
    struct WireHeader { uint8_t kind; uint32_t length; };
    #pragma pack(pop)
    struct CacheEntry { uint8_t kind; _Alignas(16) uint32_t length; };
`);
console.log(m.WireHeader.offsetOf("length"), m.WireHeader.$size); // 2 6
console.log(m.CacheEntry.offsetOf("length"), m.CacheEntry.$size); // 16 32
```

- `#pragma pack(n)` caps member alignment at 1, 2, 4, 8 or 16 bytes, including explicit field alignment. `pack()` and `pack(0)` reset the cap.
- `pack(push)` saves the cap. `pack(push, n)` also sets it. Nest pairs as needed. `pack(pop)` restores the last saved cap. Named pairs such as `pack(push, wire, 1)` and `pack(pop, wire)` are supported. Each call starts with natural alignment and an empty stack.
- On a field, `_Alignas(uint64_t)` uses the type’s alignment. A numeric alignment must be a power of two up to 4096 and at least the natural alignment. `_Alignas(0)` has no effect. Bitfields cannot use `_Alignas`.
- GCC `__attribute__((packed))` and `__attribute__((aligned(16)))` are also supported. A packed record can still give an individual field stronger alignment.

To prepare an address rule, use `m.storageLocation(address)` on a verified ELF
mapping. Save its build ID and offset in a TypeScript file, or use the build ID
and exact symbol name with an optional byte offset. For example, a rule file
can call `m.annotate({buildId, symbol:"global_context"}, Header)`, where the
file defines the recorded build ID and the Header descriptor. Supply an
instance base when disambiguating several loaded copies of a build.
`m.storageAt(address)` reads the effective type. `await fmt.address(address)` shows
the annotation and the available DWARF type.

For a field refinement, inspect `m.dwarfIdentity(original)` when authoring the
rule and save that identity as a literal. On replay call
`m.refineType(original, savedIdentity, fields)`. The identity includes the
ELF build ID and the DWARF type record. The session checks field layout before
applying the refinement. Load the reviewed module explicitly with
`script_run({client:"./rules.ts", result_wait_ms:5000})` after selecting the target.
Use `server` for a file on the debugger server or `src` for inline TypeScript.
Supply one of these arguments. Relative paths use the working directory of
the process that reads the file. The debugger server checks the module and runs it in QuickJS.

For a live polymorphic C++ object, pass a primary or secondary base subobject
address to `dbg.rtti(address)`. The result includes the dynamic type name,
the complete object address and the signed `offsetToTop`. This query requires
recognizable 64-bit Itanium ABI vtable and typeinfo symbols. When application
symbols have been stripped, pass `{allowStripped:true}` to verify the class
through the C++ runtime's typeinfo vtable, the type name and the complete
object's primary vptr. The recovered name appears in `typeName`, and
`vtable` is null when the symbol for the entire table group is unavailable.
Unverified layouts return `null`.

## Linux resources and timing

Use `dbg.resources.fd(3)` to inspect one fd, or `dbg.resources.fds()` to list
descriptors and collection issues. `dbg.resources.thread(tid)` samples thread
state, the kernel wait point and the current syscall. `mapping(address,
{pages:true})` on the same resources object adds smaps counters.
`dbg.resources.context()` includes credentials, limits and namespaces.
Pass an earlier `dbg.resources.pressure(tid)` sample as the second argument
to calculate changes in thread counters. When taskstats is available, these
include CPU, synchronous block I/O, swap-in and reclaim delay in nanoseconds.
Check `issues` for missing data. The cgroup counters cover the group.

`dbg.resources.locks(fd)` matches kernel file locks by device and inode.
Holders and their waiters share an ID within the sample. An end of `"EOF"`
means the range extends to the end of the file. `dbg.resources.ipc()` lists
shared memory segments, message queues and semaphore sets visible in the
target IPC namespace, using the kernel's column names and numeric strings.

`dbg.monotonicMs()` returns elapsed milliseconds on the server.
`dbg.measure(operation)` returns `{value, elapsedMs}` for a synchronous
operation. Await it for an asynchronous operation. Exceptions and rejected
promises propagate to the caller.

## Collect breakpoint results

### tbreak FUNCTION · first matching thread

```ts
const point = dbg.softwareBreakpointOnce("fixture_stop", async hit => {
    await hit.thread.finish();
    console.log(hit.thread.tid, await hit.thread.readRegisters());
});
if (!await point.waitHit(1000)) console.log("timeout");
```

All five `Once` methods remove every location before the first callback.
Call `waitHit(ms)` outside the callback. It returns true after the callback
finishes, rethrows its error, or returns false on timeout, removal or process
exit. A timeout removes an unhit probe. The deadline includes callback time.
Use integer milliseconds from 0 to 86400000. Zero checks immediately.
An unawaited probe stays armed until a hit or removal.
Use `hardwareBreakpointOnce` to leave code bytes unchanged, or
`pendingBreakpointOnce` for a symbol that may load later.

### watch VARIABLE · first write

```ts
const point = dbg.hardwareWatchpointOnce("watched", hit => {
    console.log(hit.thread.tid, hit.address, hit.before, hit.after);
}, {length: 4, access: "write"});
if (!await point.waitHit(1000)) console.log("timeout");
```

For repeated writes use `dbg.hardwareWatchpoint` with the same arguments and
remove it in `finally`. Watchpoints require a free hardware slot.

### Repeated hits

Prefer `dbg.hardwareBreakpoint` for repeated hits. If hardware slots run out,
use `dbg.softwareBreakpoint` at a low-frequency site. For a library that may
load later use `dbg.pendingBreakpoint`. All three stay installed until removed.
Use `{tid}` to select a thread. `point.listMatchingThreadIdsNow()` returns a
fresh snapshot of matching thread IDs. Read `hit.thread.tid` for the actual hit. Filter calls in the callback and keep the
counter outside it. This example captures the second call on the main thread.

```ts
const done = createCompletion();
let calls = 0;
const point = dbg.hardwareBreakpoint("fixture_stop", async hit => {
    if (++calls !== 2) return;
    console.log(await hit.thread.backtrace(4));
    done.complete();
}, {tid: dbg.pid});
try {
    if (!await done.wait(500)) console.log("timeout", calls);
} finally {
    point.remove();
}
```

For a disposable fixture launched with `run({path})`, install
the point and use `await fmt.gdb("continue")` before waiting, in the same
script. Use `await dbg.detach()` to release a target. Only use `await dbg.kill()`
to terminate a disposable process you intend to destroy.

### Capture a return value

For an AArch64 function returning a scalar in x0, save the argument before
`finish()`. Each read returns a new register snapshot.
This example waits for the first three successful returns.

```ts
import type { ARM64Registers } from "aidbg";
const done = createCompletion();
let returns = 0;
const point = dbg.hardwareBreakpoint("fixture_sum", async hit => {
    if (returns >= 3) return;
    const t = hit.thread;
    const arg = (await t.readRegisters() as ARM64Registers).x0;
    await t.finish();
    if (returns >= 3) return;
    console.log(t.tid, arg, (await t.readRegisters() as ARM64Registers).x0);
    if (++returns === 3) done.complete();
});
try {
    if (!await done.wait(1000)) console.log("timeout", returns);
} finally {
    point.remove();
}
```

Call the global `createCompletion()` once per observation. The first
`complete()` wakes all waiters after stop cleanup. Later calls have no
effect. Use `await done.wait(timeoutMs)` outside pause and hit callbacks.
It returns `true` for an on-time or earlier completion, `false` on timeout.
`wait(0)` checks immediately. Timing out leaves the object usable.
The deadline applies to the notification, so cleanup can delay the reply.

Await one step at a time per thread. With default scheduling, another
thread hitting the same point gets its own callback. A signal or another
breakpoint on the stepping thread can interrupt its step.

## Inspect a core without symbols

Call `docs({section: "core_dump"})` for custom layouts, bulk reads and BTF.

## Reuse declarations across scripts

Run this script first.

```ts
m.cdef("struct ContextHeader { uint32_t type, length; };");
```

Then run this script in the same session, before switching targets.

```ts
const symbol = await dbg.findSymbol("global_context");
if (symbol) fmt.print(m.ContextHeader.at(symbol.address).$format());
```
