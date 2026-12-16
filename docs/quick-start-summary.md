# aidbg Quick Start

Use `script_run({src: "..."})` for the TypeScript snippets below. **Start with
`fmt` for backtraces, variables, memory and disassembly.** Use structured
`dbg` results or a value's `$read()` when JavaScript needs to filter, compare
or calculate with the data. Each snippet runs at the top level.

**Avoid `JSON.stringify` on aidbg `Value` objects and on their `$toJS()`
results.** Use `value.$toJson()` for a `Value`, or `dbg.stringify(data)` for
data already converted with `$toJS()`.

## Inspect a running service

Connect with `connect({})` when `AIDBG_SERVER` is set, or use
`connect({socket: "/absolute/path/to/aidbg.sock"})`. Find the PID with `ps`.
Use **`attach({pid})`**. Leave the service running while you think.
The `gdb` tool and `fmt.gdb` disable `interrupt`, stepping and breakpoint
creation. A watchdog may restart the service if it stays stopped while you
think. Use short script callbacks for stepping and observing hits. Check
`status` for existing stops. Pending signals need a separate decision.
Read a known global without pausing. Replace the symbol, type and field with
names from the target source.

```ts
const symbol = await dbg.getSymbol("packet");
if (symbol) {
    const packet = m.fromDwarf("Packet").at(symbol.address);
    console.log(packet.length.$read());
}
```

For a new program, `run({path})` stops at exec. Set probes, then use
`await fmt.gdb("continue")`. Use `run({path, pause:false})` to start immediately.

For stacks, use `snapshot` and `snapshot_symbols` or run this script.

```ts
const sample = await dbg.snapshot();
console.log(sample.threads.map(t => [t.tid, t.frames[0]?.symbol]));
```

For a closer look, collect data in one short callback. This example picks
the main thread. Use the TID from your sample to inspect a worker.

```ts
const frames = await dbg.thread(dbg.pid).withPauseThis(t => t.backtrace(8));
console.log(frames);
```

`dbg.withPauseSome([tid1, tid2], fn)` passes threads in that order.
`dbg.withPauseAll(fn)` holds every thread. Use the narrowest scope you need.
Only controlled threads have `stepi()` and `nexti()`. Await them inside
the callback. Returning or throwing releases just the pauses you acquired.
An existing stop stays stopped. Even one paused thread can block progress.

## Observe a recurring event

For a count, use `const sample = await dbg.traceHits("fixture_stop", {limit: 3, timeoutMs: 1000})`
and read `sample.hits.length`. Filter or count specific calls in your own callback.
Pick a low-frequency function and remove probes promptly. Repeated stops in
a hot loop can starve the service. Replace `fixture_stop` with your symbol.
Call `complete()` when you have the data. Wait outside the callback.

```ts
const done = createCompletion();
const point = dbg.softwareBreakpoint("fixture_stop", hit => {
    console.log(hit.thread.tid, hit.thread.backtrace(4));
    done.complete();
});
try {
    if (!await done.wait(1000)) console.log("timeout");
} finally {
    point.remove();
}
```

Completion wakes all waiters after stop cleanup. It stays complete even
if you call `wait` later. Create a new one for the next observation.

Pause and hit callbacks have a shared 750 ms budget per scope, including
time across awaits. Native step waits with all controlled threads running
are excluded (3 s per step). Explicit `dangerHoldThreadAndAsk` can hold a
thread beyond this budget while awaiting input. Avoid it on services.
Keep timers, sleeps, event waits, `dbg.ask` and GDB execution
commands outside. Return plain data before asking for input. Answer with
`reply_to_ask({handler, data})` or `reject_ask({handler, msg})`.

Signals caught or ignored by the target pass through automatically.
An unhandled fault normally freezes all threads. If the signal disposition
is unknown, only the receiving thread is held. Check `status` and inspect
`dbg.thread(tid).backtrace(8)` using the reported faulting TID.
`continue` cannot resolve it. `deliverSignalAndResume()` on that thread or detach
delivers the signal and may terminate the target. `discardSignalAndStayPaused()`
discards it and keeps that thread paused. `discardSignalAndResume()` discards
and resumes. An unchanged fault can recur immediately.

Action messages describe what a script did, including probe changes and
writes. Repeated actions on the same source line can be silent. Use
`status` for current stops and active probes.

## When the first path stalls

- For a hang, start with `snapshot` and pass its `snapshotId` to
  `snapshot_symbols` as `snapshot_id`. Compare thread stacks before
  selecting a live stop. For a crash dump, use `core_open({path})` and
  `fmt.backtraceAll()` to pick the frame and address to inspect.
- For ambiguous symbols, try
  `await fmt.symbols({pattern: "open", all: true})` and use a qualified name
  such as `"libapp.so!app::open(int)"`. For an expected library that has yet
  to load, keep the handle from `dbg.pendingBreakpoint("open", null, {module: "libapp.so"})` and remove it in `finally`.
- `result_wait_ms` limits tool waiting (default 90000 ms). It never cancels the script. If a wait expires, use
  the returned `script_id` with `script_wait`. Collect buffered script output with
  `script_wait({script_id, result_wait_ms:0})`. `status` leaves output queued.
  For `waiting_input`, answer or reject the reported handler.
  If a call loses its response, check `status` before retrying. Use
  `tools/list` to discover actual MCP tools and their arguments.

See `docs({section: "guide"})` for more examples and the topic index,
`docs({section: "core_dump"})` for core analysis, or `docs({section: "all"})` for
the full declarations. For signatures, use `docs({section:"breakpoints"})` or choose
`debugger`, `events`, `format`, `types`, `value` or `elf`.
