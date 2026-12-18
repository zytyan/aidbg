# aidbg Quick Start

## MCP · attach to a running service · leave it running

`connect({})` (AIDBG_SERVER) or `connect({socket: "/absolute/path/to/aidbg.sock"})`
→ `ps({})` → `attach({pid})` → `status({})`

## MCP · TypeScript at module scope · p packet.length · no pause

`script_run({src: "const s = await dbg.requireSymbol('packet'); console.log(m.fromDwarf('Packet').at(s.address).length.$read());"})`

## script_run · p packet.tail[1]

```ts
const s = await dbg.requireSymbol("packet");
const packet = m.fromDwarf("Packet").at(s.address);
console.log(packet.length.$read());
console.log(packet.tail[1].$read());
```

## Use GDB in scripts · prints and returns a string

`const text = await fmt.gdb("ptype Packet; p packet.length; x/16xb &packet");`

`const vars = {}; await fmt.gdb("set $p = &packet; p $p->length", vars);`
`const r = dbg.thread(dbg.pid).eval("$p->length", {locals: vars});`
`await fmt.gdb('printf "length=%u", packet.length');`

## tbreak FUNCTION or main.c:42 · p/x $rdi or $x0 · frame 1; p local.length

```ts
import type { X86Registers, ARM64Registers } from "aidbg";

const done = createCompletion();
const point = dbg.softwareBreakpointOnce("fixture_stop", hit => {
    try {
        const t = hit.thread;
        const regs = t.registers;
        const arg = dbg.arch === "x86_64"
            ? (regs as X86Registers).rdi
            : (regs as ARM64Registers).x0;
        console.log(arg, typeof arg); // bigint

        const r = t.eval("local.length", {frame: 1}); // EvalResult, caller's local
        console.log(r.type, r.value, typeof r.value, r.text); // "uint32_t", 17, "number", "17"
    } finally {
        done.complete();
    }
});
try {
    if (!await done.wait(1000)) console.log("timeout");
} finally {
    point.remove();
}
```

`Once` removes all locations before the callback. Keep `finally` for timeout.

## break · second hit

```ts
const done = createCompletion();
let n = 0;
const bp = dbg.hardwareBreakpoint("fixture_stop", hit => {
    if (++n !== 2) return;
    console.log(hit.thread.tid);
    done.complete();
});
try {
    if (!await done.wait(1000)) console.log("timeout", n);
} finally { bp.remove(); }
```

No slots → `dbg.softwareBreakpoint`. watch → `dbg.hardwareWatchpointOnce` / `dbg.hardwareWatchpoint`.

## p packet.node->value

```ts
const s = await dbg.requireSymbol("packet");
const packet = m.fromDwarf("Packet").at(s.address);
if (packet.node.$read() !== 0n) console.log(packet.node.$deref().value.$read());
```

## p *(struct Node *)addr · read a pointer from its storage address

```ts
const s = await dbg.requireSymbol("packet");
const slot = m.fromDwarf("Packet").at(s.address).node.$address();
const addr = dbg.memory.readPointer(slot);
if (addr !== 0n) console.log(m.fromDwarf("Node").at(addr).value.$read());
```

## x/16xb packet · x/wu packet · x/gx packet

```ts
const s = await dbg.requireSymbol("packet");
const addr = s.address;
console.log(fmt.hexdump(dbg.memory.readBytes(addr, 16)));
console.log(dbg.memory.readUint32(addr), dbg.memory.readUint64(addr));
console.log(m.u32().at(addr).$read(), m.u64().at(addr).$read());
```

## ptype struct Packet · p packet · JSON

```ts
const s = await dbg.requireSymbol("packet");
const Packet = m.fromDwarf("Packet");
fmt.pType(Packet);
const packet = Packet.at(s.address);
fmt.print(packet);
console.log(packet.$toJson());
console.log(dbg.stringify(packet.$toJS()));
```

## info functions · info address · disassemble

```ts
const fn = await dbg.findSymbol("fixture_stop");
if (fn) console.log(fn.address);
await fmt.symbols({pattern: "fixture_stop", functionsOnly: true, limit: 10});
await fmt.address("main");
fmt.disassemble("main", 8);
```

## thread apply all bt · snapshot

```ts
const sample = await dbg.snapshot();
for (const t of sample.threads) console.log(t.tid, t.frames);
```

`snapshot({})` → `snapshot_symbols({snapshot_id: snapshotId})`

## thread TID · bt 8 · temporary pause, 750 ms callback budget

```ts
const tid = dbg.pid; // main thread
const frames = await dbg.thread(tid).withPauseThis(t => t.backtrace(8));
console.log(frames);
```

## Short pauses · no sleep, wait or ask inside

- Selected threads · `await dbg.withPauseSome([tid1, tid2], ts => ts.map(t => t.backtrace(4)))`
- GDB si / ni / finish · `await dbg.thread(tid).withPauseThis(async () => { await fmt.gdb("ni; x/i $pc"); })`
- Step one of several paused threads · `await dbg.withPauseSome([tid1, tid2], async ts => { await ts[0].fmt.gdb("ni"); })`
- Source step / next / until · `await dbg.thread(tid).withPauseThis(t => t.fmt.gdb("next; info line"))`
- stepi · `await dbg.thread(tid).withPauseThis(t => t.stepi())`
- nexti · `await dbg.thread(tid).withPauseThis(t => t.nexti())`
- finish in a breakpoint callback · `await hit.thread.finish()`

## Pending signal · inspect before deciding

`status({})` → `const t = dbg.thread(tid); console.log(t.pendingSignal()?.signalName, t.backtrace(8));`

## MCP · new process or core

- Stop at exec → continue · `run({path})` → `script_run({src: 'await fmt.gdb("continue")'})`
- Start running · `run({path, pause: false})`
- Core · `core_open({path})` → `script_run({src: "fmt.backtraceAll()"})`

## MCP · script still running or waiting for input

- Wait timeout · `script_wait({script_id, result_wait_ms: 1000})`
- Buffered output · `script_wait({script_id, result_wait_ms: 0})`
- Ask after releasing pauses · `reply_to_ask({handler, data})` or `reject_ask({handler, msg})`
- Lost reply · `status({})` → `script_wait({script_id})`

## Shell tool · source and logs

`rg -n "fixture_stop" src/` · `tail -n 20 logs/client.log`

## MCP · examples and signatures

- Examples · `docs({})` · `docs({section: "guide"})` · `docs({section: "core_dump"})`
- Symbols, threads, memory · `docs({section: "debugger"})`
- DWARF and C values · `docs({section: "types"})` · `docs({section: "value"})`
- Probes and events · `docs({section: "breakpoints"})` · `docs({section: "events"})`
- Formatting and ELF · `docs({section: "format"})` · `docs({section: "elf"})`
- All declarations · `docs({section: "all"})`
