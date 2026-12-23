import { expectError, expectType } from "tsd";
import { createCompletion, dbg, fmt, m } from "../../docs/debugger";
import type { Completion, ControlledThread, DebugSnapshot, Instruction, PendingSignal, SymbolInfo, Thread, Type, Value } from "../../docs/debugger";

expectType<Promise<any>>(m.globalVar("packet"));
expectType<Promise<any>>(dbg.thread(1).localVar("local", {frame: 1}));
expectType<Promise<any>>(dbg.thread(1).function("fixture_sum"));
expectError(dbg.thread(1).function(1));
expectError(m.globalVar(1));
expectError(dbg.thread(1).localVar("local", {frame: "1"}));
expectType<Promise<SymbolInfo>>(dbg.requireSymbol("main"));
expectType<Promise<SymbolInfo | null>>(dbg.findSymbol("main"));
expectError(dbg.getSymbol("main"));
expectError(dbg.findSymbol(0n));
expectError(dbg.requireSymbol(0n));

const done = createCompletion();
expectType<Completion>(done);
expectType<void>(done.complete());
expectType<Promise<boolean>>(done.wait(1000));
expectError(done.wait());
expectError(done.wait("1000"));
expectError(done.complete(true));
expectError(done.reset());
expectError(dbg.createCompletion());

expectType<Instruction[]>(dbg.disassemble("main", 3));
expectType<void>(fmt.disassemble("main", 3));
expectType<Promise<{ file: string; line: number } | null>>(dbg.addrToLine(1n));
expectType<Promise<void>>(fmt.address("main"));
expectType<Promise<string>>(fmt.gdb("p/x $pc"));
expectError(dbg.disassemble("main", { count: 3 }));
expectError(fmt.disassemble("main", { count: 3 }));
expectType<Promise<void>>(fmt.symbols({pattern: "open", all: true}));
expectError(fmt.symbols({pattern: /open/, all: true}));

expectType<Type.EndianInteger<number>>(m.u32());
expectType<Type.EndianInteger<number>>(m.u32().be().le());
expectType<bigint>(m.i64().value(-1n).$read());
expectError(m.u64().value(1));
expectType<Promise<DebugSnapshot>>(dbg.snapshot({ dangerResolveSymbolsWhilePaused: true }));
dbg.snapshot().then(sample => {
    expectType<"deferred" | "synchronized" | "resolved">(sample.symbolStatus);
    expectType<number | undefined>(sample.symbolsTimestamp);
    expectType<Promise<DebugSnapshot>>(dbg.snapshotSymbols(sample.snapshotId));
});
expectError(dbg.snapshotSync());
expectError(dbg.thread(17).registers);
expectError(dbg.thread(17).fullRegisters);
expectError(dbg.thread(17).writeRegisters({rax: 0n}));
expectError(dbg.softwareWatchpoint);
expectError(dbg.softwareWatchpointOnce);
dbg.thread(17).withPauseThis(async t => {
    const r = await t.readRegisters();
    if ("rax" in r) expectError(r.rax = 0n);
    await t.writeRegisters({rax: 0n});
    expectError(t.writeRegisters({rax: 0}));
});
expectType<Thread>(dbg.thread(17));
const pending = dbg.thread(17).pendingSignal();
expectType<PendingSignal | undefined>(pending);
if (pending) {
    expectType<string>(pending.signalName);
    expectType<number>(pending.signalNumber);
    expectType<void>(pending.discardAndStayPaused());
}
expectType<Thread | undefined>(dbg.findThread(17));
expectType<boolean>(dbg.thread(17).existsNow());
expectType<readonly number[]>(dbg.softwareBreakpoint("main").listMatchingThreadIdsNow());
dbg.softwareBreakpoint("main.c:42");
dbg.softwareBreakpointOnce("main.c:42", hit => expectType<bigint>(hit.address), {tid:1}).remove();
dbg.hardwareBreakpointOnce("main", async hit => { await hit.thread.finish(); }, 1);
dbg.pendingBreakpointOnce("entry", hit => expectType<number>(hit.thread.tid), {module:"plugin.so"});
dbg.hardwareWatchpointOnce("x", hit => expectType<number | undefined>(hit.length), {length:4,access:"write"});
dbg.hardwareWatchpointOnce("x", hit => expectType<number | undefined>(hit.length), {length:4,access:"read"});
expectType<Promise<boolean>>(dbg.softwareBreakpointOnce("main", () => {}).waitHit(1000));
expectType<Promise<boolean>>(dbg.pendingBreakpointOnce("main", () => {}).waitHit(0));
expectType<Promise<boolean>>(dbg.hardwareWatchpointOnce("x", () => {}, {length:4,access:"write"}).waitHit(100));
expectError(dbg.hardwareBreakpointOnce("main", () => {}).waitHit());
expectError(dbg.hardwareWatchpointOnce("x", () => {}, {length:4,access:"write"}).waitHit("100"));
expectError(dbg.hardwareBreakpoint("main").waitHit(1000));
expectError(dbg.softwareBreakpointOnce("main"));
expectError(dbg.hardwareBreakpointOnce("main", null));
expectError(dbg.hardwareWatchpointOnce("x", () => {}));
dbg.hardwareBreakpoint("ns::method");
expectError(dbg.softwareBreakpoint({file:"main.c",line:42}));
expectError(dbg.softwareBreakpoint("main").tid);
expectError(dbg.thread(17).passToTarget(true));
expectError(dbg.thread(17).fmt.gdb("si"));
dbg.withPauseAll(ts => expectType<Promise<string>>(ts[0].fmt.gdb("si")));
dbg.onSignal("SIGUSR1", hit => expectType<void>(hit.discardSignal()));
dbg.onSignal("SIGUSR1", hit => { expectType<Promise<void>>(hit.deliverSignalAndStep()); });
expectError(dbg.waitOutput(17));
expectError(dbg.prepare());
expectError(dbg.snapshot({syncSymbols:true}));
expectType<Promise<void>>(dbg.preloadDwarf());
dbg.onSignal("SIGUSR1", hit => {
    expectError(hit.passToTarget(false));
    expectError(hit.setDecisionForCallbackEnd("discard"));
    expectType<void>(hit.setDecisionForCallbackEnd("discardAndResume"));
});

expectType<Promise<number>>(dbg.thread(17).withPauseThis(t => t.tid));
expectType<Promise<void>>(dbg.withPauseSome([17, 19], async ([t]) => { await t.stepi(); }));
expectType<Promise<readonly ControlledThread[]>>(dbg.withPauseAll(threads => threads));
expectError(dbg.softwareBreakpoint("main").waitHits(2));
expectError(dbg.hardwareBreakpoint("main", null, {condition: () => true}));
expectError(dbg.softwareBreakpoint("main", hit => console.log(hit.hitCount)));
expectError(dbg.traceHits("main"));
dbg.thread(17).withPauseThis(t => { expectError(t.recordBranch()); });
expectError(dbg.memory.readAsType(0n, m.fromDwarf("Packet")));
expectError(fmt.log(1));
expectError(dbg.pauseThread(17));
expectError(dbg.pauseAll());
expectError(dbg.thread(1).withPause(() => 0));
expectError(dbg.waitStops());
expectError(dbg.continueForStop());
expectError(dbg.thread(1).nexti());
expectError(dbg.thread(1).step());
expectType<Promise<void>>(dbg.thread(1).withPauseThis(async t => {
    await t.next(2);
    await t.step();
    await t.until("main.c:42");
    await t.runToAddress(1n);
    expectError(t.until(1n));
}));
expectError(dbg.thread(1).dangerHoldThreadAndAsk);
dbg.thread(1).withPauseThis(t => {
    expectType<Promise<void>>(t.step());
    expectType<Promise<void>>(t.next());
    expectError(t.nextCall(1, true));
    expectError(t.nextBranch());
    expectError(t.ask);
    expectType<Promise<void>>(t.runToCall());
    expectType<Promise<void>>(t.runToAndEnterCall());
    expectType<Promise<void>>(t.runToBranch());
    expectError(t.dangerHoldThreadAndAsk("yes", {}));
    expectType<Promise<string>>(t.dangerHoldThreadAndAsk("I understand this thread will remain paused while I think", {}, 100));
});
dbg.withPauseAll(([t]) => { expectError(t.dangerHoldThreadAndAsk); });
dbg.withPauseSome([1], ([t]) => { expectError(t.dangerHoldThreadAndAsk); });
dbg.softwareBreakpoint("main", hit => {
    expectError(hit.pause);
    expectError(hit.thread.dangerHoldThreadAndAsk);
    expectError(hit.breakpoint.nextHit);
});
expectType<bigint>(dbg.memory.readPointer(1n));
expectError(dbg.memory.readPointer(1));

expectType<void>(m.cdef("struct Layout { uint32_t size; uint8_t *ptr; uint16_t flags[3]; };"));
expectType<Promise<Type.Base<any>>>(m.resolve("Layout"));
expectError(m.struct({size:m.u32()}));
declare const Layout: Type.Aggregate<{size:Type.Integer<number>, ptr:Type.Pointer<Type.Integer<number>>, flags:Type.Array<Type.Integer<number>>}>;
const layout = Layout.at(0n);
expectType<Uint8Array>(Layout.$readBytes(0n));
expectType<void>(Layout.$writeBytes(0n, new Uint8Array()));
expectError(Layout.$readBytes(0));
expectType<number>(Layout.offsetOf("flags[2]"));
expectType<Type.Array<Type.Integer<number>>>(m.opaque(32));
expectType<string>(m.cStr().at(0n).$deref());
expectType<string[]>(m.pointer(m.cStr()).nullTerminate().at(0n).$deref());
expectType<number[]>(m.pointer(m.u32()).nullTerminate().at(0n).$deref());
expectType<Value.Scalar<number>>(layout.size);
expectType<number>(layout.flags[0].$read());
expectType<bigint>(layout.ptr.$read());
expectError(layout.other);
expectError(Layout.refine({ missing: m.u8() }));
expectType<void>(layout.size.$write(9));
expectError(layout.size.$write(9n));

declare const call: Value.Fn<[Type.Integer<bigint>, Type.Integer<number>], Type.Integer<number>>;
expectType<Promise<Value.Scalar<number>>>(call(1n, m.u32().value(1)));
expectError(call(1, 1));
expectError(call(1n));
declare const variadic: Value.Fn<[Type.Integer<number>], Type.Base<void>, true>;
expectType<Promise<void>>(variadic(1, m.f64().value(1)));
expectError(variadic(1, 2));

dbg.hardwareWatchpoint(1n, hit => {
    expectType<number | undefined>(hit.length);
}, { access: "write", length: 1 });
dbg.onSignal("SIGUSR1", null);

dbg.elfInfo({module:"main", instance:42n, view:"address", address:"0x2a"});
dbg.elfInfo({module:"main", instance:"0X2A", view:"address", address:42n});
expectError(dbg.elfInfo({module:"main", instance:"42"}));
expectError(dbg.elfInfo({view:"address", address:"42"}));
expectError(dbg.elfInfo({view:"address", address:42}));
