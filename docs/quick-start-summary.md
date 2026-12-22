# aidbg Quick Start

## MCP · inspect a running service · leave it running

`connect({})` → `shell({command:"ps -eo pid,comm,args"})` → `attach({pid})` → `status({})`

TypeScript · top-level await · reuse one connection and attachment · `script_run({client:"probe.ts"})` → `script_run({src:"console.log(dbg.pid)"})`
Resume within 1 hour of inactivity with `connect({session:previousToken})`. To skip scratch allocation use `attach({pid,scratchpad:false})`.

## Symbols · DWARF · memory · no pause

```ts
const s = await dbg.requireSymbol("packet"); // or "libapp.so!packet" · findSymbol returns null on a miss
const p = m.fromDwarf("Packet").at(s.address);
console.log(p.length.$read(), p.tail[1].$read());
if (p.node.$read() !== 0n) console.log(p.node.$deref().value.$read());
fmt.print(p.$format());
console.log(dbg.stringify(p.$toJS()));
console.log(dbg.memory.readUint64(s.address)); // bigint
console.log(fmt.hexdump(dbg.memory.readBytes(s.address, 16)));
```

## GDB · MCP gdb({command}) or inside scripts

```ts
// Prints directly. DO NOT console.log(text).
const text = await fmt.gdb("ptype Packet; p packet.length; x/16xb &packet; disassemble fixture_stop");
```

## C → Type System · without DWARF

```ts
const BufferT = m.struct({                 // struct Buffer {
    length: m.u32(),                       //     uint32_t length;
    flags: m.u16(),                        //     uint16_t flags;
    tag: m.array(m.u8(), 8),               //     uint8_t tag[8];
    next: m.pointer(m.self()),             //     struct Buffer *next;
    data: m.pointer(m.u8(), b => b.length) //     uint8_t *data;  // length bytes
});                                        // };
const b = BufferT.at((await dbg.requireSymbol("sample_buffer")).address);
console.log(BufferT.$size, BufferT.offsetOf("data"), b.tag[0].$read());
if (b.length.$read() && b.data.$read()) console.log(b.data[0].$read());
```

## tbreak · registers · caller's locals

```ts
const hit = await dbg.hardwareBreakpointOnce("fixture_stop", async ({thread: t}) => {
    const arg = await t.eval(dbg.arch === "x86_64" ? "$rdi" : "$x0");
    const local = await t.eval("local.length", {frame: 1});
    console.log(arg.value, local.type, local.value, local.text);
}).waitHit(1000);
if (!hit) console.log("timeout");
```

`waitHit(ms)` waits for callback completion, removes an unhit probe on timeout and rethrows callback errors.

- No execution breakpoint slots · `dbg.softwareBreakpointOnce` · source location · `"main.c:42"`
- Shared library · `dbg.pendingBreakpointOnce`
- Watch · `dbg.hardwareWatchpointOnce("counter", callback, {length:4, access:"write"})` · repeated · `dbg.hardwareWatchpoint`

## break · third hit

```ts
const done = createCompletion();
let n = 0;
const bp = dbg.hardwareBreakpoint("fixture_stop", hit => {
    if (++n !== 3) return;
    console.log(hit.thread.tid);
    done.complete();
});
try {
    if (!await done.wait(2000)) console.log("timeout", n);
} finally { bp.remove(); }
```

## Threads · short pauses · wait outside

```ts
const sample = await dbg.snapshot();
console.log(sample.threads.map(t => t.tid));
const t = dbg.thread(dbg.pid);
const state = await t.withPauseThis(async t => ({
    regs: await t.readRegisters(), stack: await t.backtrace(8)
}));
console.log(state);
```

- `dbg.withPauseSome([tid1, tid2], callback)` · `dbg.withPauseAll(callback)`
- Step inside a controlled callback · `await t.nexti()` · `await t.finish()` · `await t.fmt.gdb("next; info line")`
- Pending signal · `t.pendingSignal()` · inspect before `t.deliverSignalAndResume()` or `t.discardSignalAndResume()`

## MCP · lifecycle

- Launch paused · `run({path})` → install probes → `gdb({command:"continue"})`
- Launch running · `run({path, pause:false})` · core · `core_open({path})`
- Wait · `script_wait({script_id, result_wait_ms:1000})` · drain output · `result_wait_ms:0`
- Answer · `reply_to_ask({handler, data})` or `reject_ask({handler, msg})`

## More

`docs({section:"guide"})` · `docs({section:"all"})`
