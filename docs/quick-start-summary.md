# aidbg Quick Start

Connect with `connect({socket: "/absolute/path/to/aidbg.sock"})` or
`connect({endpoint: "http://HOST:PORT"})`. With `AIDBG_SERVER` set, call
`connect({})`. A client with an existing connection uses the same session
for empty calls. After a client restart, supply the address and returned
`session` token to resume within the 30-second server lease. If the session
was lost, call `connect({new_session: true})` and select the target again.
If a command reply was lost in transit, check `status` before retrying it.

1. Use `ps` to find a PID, `run({path, arg, pause: true})` to launch,
   `attach({pid, pause: true})` to stop an existing process, or `core_open({path})`
   to inspect a core file on the server. Without `pause: true`, live targets
   continue running after launch or attach.
2. Use `status` for target state, active scripts, pending stops, and input
   requests. Use `snapshot` to sample the target and `snapshot_symbols`
   with its `snapshotId` to resolve the captured frames.
3. Use `gdb({command: "bt"})` for a backtrace, `gdb({command: "help"})` for
   syntax, or `gdb({command: "x/16xb $sp"})` to examine memory. Use
   `disassemble /m main` for source and disassembly, `info sharedlibrary`
   for modules, and `info locals` for locals with suitable debug information.
4. Use `elf_info` for ELF headers, segments, sections, notes, and address
   lookup. With no path it uses the current core. Pass `module: "main"` for
   the live executable or use an absolute server `path` to inspect a file.

## TypeScript scripts

Use `script_run({src: "fmt.backtraceAll()"})`. Top-level code runs automatically.
For a TypeScript file use `client` for a path on the MCP client or `server` for a path on the debugger server. Supply one of `src`, `client`, or `server`.
Await Promise-returning operations whose result you need. Addresses and
64-bit values use `bigint`. Exports survive on `$` until the target changes.
Use `fmt` for readable output and `dbg` for values you want to compute with.

```ts
const main = await dbg.getSymbol("main");
if (main) {
    await fmt.address(main.address);
    fmt.disassemble(main.address, 8);
}
```

`script_run` returns a `script_id` when the wait expires. Use `script_wait`
to collect the result. Follow pending input and stop prompts. Use
`dbg.resumeAll()` to resume threads, `await dbg.detach()` to detach,
or `await dbg.kill()` to terminate the target.

For structured MCP results use `output_format: "structured"`. Use
`debug_args` to check which JSON keys and values reached aidbg.

Read `docs({section: "guide"})` for the full worked examples,
`docs({section: "core"})` for core analysis, or select a topic below.
