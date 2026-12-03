# aidbg Quick Start

Use `script_run({src: "..."})` for the TypeScript snippets below. **Start with
`fmt` for backtraces, variables, memory and disassembly.** Use structured
`dbg` results or a value's `$read()` when JavaScript needs to filter, compare
or calculate with the data. Each snippet runs at the top level.

**Avoid `JSON.stringify` on aidbg `Value` objects and on their `$toJS()`
results.** Use `value.$toJson()` for a `Value`, or `dbg.stringify(data)` for
data already converted with `$toJS()`.

## Reproduce a stop and trace the caller

1. Connect with `connect({socket: "/absolute/path/to/aidbg.sock"})`, or use
   `connect({})` when `AIDBG_SERVER` is set. Launch the program with
   `run({path: "/absolute/path/to/fixture", arg: ["frame-fields"], pause: true})`.
   This example uses `tests/session_fixture.c` compiled with debug info.
   Substitute your own program, arguments and symbols. For an existing
   process use `ps` to find it and `attach({pid, pause: true})` to inspect it.
2. Set a breakpoint at the point of interest. Wait for the stop and use its
   backtrace to choose the thread and frame to inspect.

```ts
const point = dbg.softwareBreakpoint("fixture_stop");
const stop = await dbg.continueForStop("all", {pausedOnly: true, timeoutMs: 5000});
if (stop.kind !== "breakpoint" || stop.breakpointId !== point.id) {
    throw new Error("Expected fixture_stop, got " + stop.kind);
}
fmt.backtrace(stop.tid);
await fmt.gdb("thread " + stop.tid);
```

3. Look at the caller's variables and code together. Here frames 1 and 2
   each have a `local.length`. Check the values in their own frames before
   deciding which one explains the behavior.

```ts
await fmt.gdb("frame 1");
fmt.locals();
await fmt.gdb("p local.length");
fmt.disassemble("frame_inner", 24);
await fmt.gdb("frame 2; p local.length");
```

The fixture shows `17` in `frame_inner` and `42` in `frame_outer`. For your
target, record the stop location, thread, frame and relevant values. If a
branch or call is unclear, use its instruction address in
`fmt.disassemble(address, 16)`. For a named function, omitting the count
uses its known symbol range within the automatic disassembly limits.

4. When you want to label a typed value, concatenate it with a string. Use
   the raw value when the script needs a calculation.

```ts
const packet = await dbg.getSymbol("packet");
if (packet) {
    const length = m.fromDwarf("Packet").at(packet.address).length;
    fmt.print("packet.length = " + length);
    fmt.print("packet.length + 1 = " + (length.$read() + 1));
}
```

5. Resume the fixture and check the exit code against the expected outcome.
   For an attached process, `await dbg.detach()` releases debugger control.

```ts
dbg.resumeAll();
const exit = await dbg.waitExit(5000);
if (exit.kind !== "exit") throw new Error("Expected exit, got " + exit.kind);
if (exit.reason === "code") fmt.print("Exit code " + exit.code);
else if (exit.reason === "signal") fmt.print("Exit signal " + exit.signal);
else fmt.print("Exit status unavailable");
```

The fixture exits with code `23` after both calls return.

## When the first path stalls

- For a hang, start with `snapshot` and pass its `snapshotId` to
  `snapshot_symbols` as `snapshot_id`. Compare thread stacks before
  selecting a live stop. For a crash dump, use `core_open({path})` and
  `fmt.backtraceAll()` to pick the frame and address to inspect.
- For ambiguous symbols, try
  `await fmt.symbols({pattern: "open", all: true})` and use a qualified name
  such as `"libapp.so!app::open(int)"`. For an expected library that has yet
  to load, use `dbg.pendingBreakpoint("open", null, {module: "libapp.so"})`.
- Script tools wait up to 90 seconds by default. If a wait expires, use
  the returned `script_id` with `script_wait`.
  If a call loses its response, check `status` before retrying. Use
  `tools/list` to discover actual MCP tools and their arguments.

See `docs({section: "guide"})` for more examples and the topic index,
`docs({section: "core"})` for core analysis, or `docs({section: "all"})` for
the full declarations.
