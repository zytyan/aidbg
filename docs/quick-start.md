# aidbg Quick Start

**Avoid `JSON.stringify` on aidbg `Value` objects and on their `$toJS()`
results.** Use `value.$toJson()` for a `Value`, or `dbg.stringify(data)` for
data already converted with `$toJS()`.

aidbg debugs Linux processes and core dumps. Connect to aidbg-server with
`connect({socket: "/absolute/path/to/aidbg.sock"})` or supply its HTTP endpoint.
With `AIDBG_SERVER` configured, call `connect({})`. Use the address and
returned `session` token after a client restart. A stale token returns a
session error. Use `connect({new_session: true})` to start a fresh session.
Use `ps` to find a PID, `run` to launch a program, `attach` to inspect an
existing process, or `core_open` for postmortem debugging. Both `run` and
`attach` leave the live target running by default. Set `pause: true` to inspect
a stopped target immediately.

Use `status` to check target state and pending requests, `snapshot` to sample
threads, and `gdb` for common debugger commands. Use `script_run({src: "..."})`
for TypeScript. Both `script_run` and `script_wait` default to 90 seconds and
accept `wait_ms` from 0 through 300000. A script input request returns early
so you can respond with `send_input`. If the wait expires, pass the returned
`script_id` to `script_wait`. Each continuous JS turn has a wall-clock limit of 180 seconds
on a core and 2 seconds on a live target. Follow reported stops and requests.
Snapshot sampling can temporarily stop threads and may report partial results.

For a quick sample, call `snapshot` and keep its `snapshotId`. Call
`snapshot_symbols` with that ID in `snapshot_id` for symbols, source locations
and available variables. In scripts `await dbg.snapshot()` resolves symbols in a worker after restoring temporary stops. Other JS tasks can run while it resolves. Use `dbg.snapshotSync()` to block the script until the same result is ready. Both accept the same options. The saved registers and stack
belong to the original capture. Live module mappings are read when resolving,
so a library loaded or unloaded in between can change the result. Capture with
`sync_symbols: true` (script option `syncSymbols: true`) when both must come
from the same stop. A new quick capture replaces the previous ID.

Scripts execute as TypeScript modules at the top level. A function executes
when called. Await Promise-returning operations at the top level when the
script needs their result. Addresses and 64-bit integers use `bigint`.
Named exports from successful scripts become available on `$` until the target
changes. Start with `fmt` for variables, stack frames, memory and disassembly.
Use structured `dbg` results when JavaScript needs to filter, compare or
calculate with the data. Use MCP `output_format: "structured"` when the
client needs a structured tool response.
Text responses distinguish display truncation, buffered output, and buffer loss.
Use `ps` offsets for more processes, or another collecting call such as
`status` to read buffered output.

## Inspect a stopped target

Use your target's symbol names and addresses. The next example assumes
`main` is a defined symbol and its code is mapped. Locals and arguments also
require usable DWARF and an appropriate stopped frame.

```ts
fmt.status();
fmt.backtraceAll();
await fmt.address("main");
fmt.disassemble("main", 16);
```

Use the `gdb` tool with `help` to list supported commands. For instructions use
`x/80i main` or `disassemble /m main`. Inspect memory with `x/16xb $sp`,
libraries with `info sharedlibrary`, and combine commands with
`frame 0; info locals; info args; info line`. Use `ptype NAME` for local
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
`hit.thread.backtrace()`. Use `dbg.resumeAll()` to resume and
`console.log(value)` to print. Use `dbg.pid` or `await dbg.waitExit()`
for the target process.

List same-name symbols with `await fmt.symbols({pattern: "open", all: true})`.
Select one with `await dbg.getSymbol("libapp.so!app::open(int)")`.
Find type candidates with `m.findTypes("Header")` and select one with
`m.fromDwarf("libapp.so!app::Header")`.

Script results can contain bigint addresses. Print them with `console.log(value)`
or serialize them with `dbg.stringify(value)`. Mapping bounds are `start` and
`end`. Check nullable symbol lookups, then use the address inside the guard.
Acquire stepping control with `const thread = await dbg.pauseThread(tid)`.
Use `import type { BreakpointHit } from "aidbg"` for explicit annotations.
Share declarations using `export const Loop = ...` and read `$.Loop` in later
scripts on the same target. After `await dbg.kill()` or `await dbg.detach()`,
the target is released. Use `status` before issuing another target operation.

Use `c`, `continue` or `resume` to resume immediately. Check `status` or await
`dbg.waitStops()` for a stop. Place resume and stepping commands last, e.g.
`b main; c`. Use `interrupt` to pause all threads and `detach` to release the target.

## Inspect typed memory

The example looks up a global with this layout. Use a symbol and field layout
from your target. `typeOfVar` checks the selected frame for locals first and searches loaded modules for globals. It reports ambiguous definitions and returns `undefined` when the type is unavailable.

```ts
const Header = m.struct({type: m.u32(), length: m.u32(), data: m.pointer(m.void())});
fmt.pType(Header);
const symbol = await dbg.getSymbol("global_context");
if (symbol) {
    const header = Header.at(symbol.address);
    fmt.print(header);
    console.log(header.$toJS({pointer: "string"}));
}
const type = m.typeOfVar("global_context");
if (type !== undefined) fmt.pType(type);
```

`$format()` provides bounded display and marks unreadable memory inline.
String concatenation uses the same formatter. For example,
`fmt.print("length = " + header.length)` displays the field. Read a scalar
with `$read()` before using it in arithmetic.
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

Use `value.$toJson()` to serialize the original `Value`. To serialize the
converted data, including any changes you made in JavaScript, use
`dbg.stringify(data)`. It writes bigint values as decimal strings and
marks cycles as `"[Circular]"`. If serialization reaches its node limit,
select a smaller range or serialize only the fields you need.

`m.cStr().at(address)` reads a pointer slot. If you have the address of
the first character, use `dbg.memory.readCString(address, maxLen)`.

`m.fromDwarf(name)` accepts runtime strings and qualified C++ names. For
standard-library templates, use the full name for a custom allocator. For
recognized libstdc++ and libc++ layouts, `$format()` displays strings and
string views (including wide and UTF aliases), arrays, vectors, deques, lists,
sets and maps. Linked and segmented containers honor the element and node
budgets. Ordered maps and sets follow key order. Tuples show fields in tuple
index order, and variants show the active index and value. Optional values
show `nullopt` when empty. Shared and unique pointers honor the pointer
dereference limit. Weak pointers display the stored address. Unknown layouts
use field formatting.

Use `m.self()` for a pointer to the enclosing structure. `withFormatter()`
returns a new descriptor of the same type.

```ts
const Node = m.struct({next: m.pointer(m.self()), value: m.i32()});
const FormattedNode = Node.withFormatter(node => String(node.value.$read()));
console.log(FormattedNode.layout());
```

## Templates and saved type rules

`m.class(fields, {name})` uses the aggregate layout rules. A template accepts
type descriptors in argument order. Its instances support `layout()`, `at()`
and `fromField(path, memberAddress)`. The last method returns the containing
value for a statically located member.

```ts
const Pair = m.template((T, U) => m.class({first:T, second:U}, {name:"Pair"}));
fmt.pType(Pair, Pair.of(m.i32(), m.u64()));
```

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
`script_run({client:"./rules.ts", wait_ms:5000})` after selecting the target.
Use `server` for a file on the debugger server or `src` for inline TypeScript.
Supply one of these arguments. Relative paths use the working directory of
the process that reads the file. The client checks and compiles TypeScript, including source sent from a server file. QuickJS executes the resulting JavaScript on the debugger server.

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

## Run to a breakpoint

On a paused live target, install a breakpoint for a symbol the program will
execute after resuming. A breakpoint callback temporarily stops its thread.
Here `hit.pause()` keeps it paused. A wait can also return a timeout or exit.

```ts
export const breakpoint = dbg.softwareBreakpoint("main", hit => hit.pause());
console.log(await dbg.continueForStop("all", {pausedOnly: true, timeoutMs: 5000}));
```

For repeated hits, `await dbg.traceHits("main", {limit: 1, timeoutMs: 5000})`
collects hits while allowing execution to continue. Use `await dbg.detach()`
to release a target or `await dbg.kill()` to terminate it.

## Inspect a core without symbols

Call `docs({section: "core"})` for custom layouts, bulk reads and BTF.

## Reuse declarations across scripts

Run this script first.

```ts
export const Header = m.struct({type: m.u32(), length: m.u32()});
```

Then run this script in the same session, before switching targets.

```ts
const symbol = await dbg.getSymbol("global_context");
if (symbol) fmt.print($.Header.at(symbol.address));
```
