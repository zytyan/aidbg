use rquickjs::{CatchResultExt, Context, Function, Object, Promise, Runtime};

#[test]
fn lazy_thread_lists_preserve_snapshot_and_callback_ownership() {
    let rt = Runtime::new().unwrap();
    super::super::files::install(&rt);
    let context = Context::full(&rt).unwrap();
    context.with(|ctx| {
        let api = super::install(&ctx).catch(&ctx).unwrap();
        super::super::native_value::install(&ctx, &api).unwrap();
        let inspect: Object = ctx.eval(r#"({ threadStatus: () => "Paused" })"#).unwrap();
        api.get::<_, Function>("installInspection").unwrap().call::<_, ()>((inspect,)).unwrap();
        use super::super::native_api::THREAD_COUNT;
        THREAD_COUNT.set(0);
        ctx.globals().set("handles", Function::new(ctx.clone(), || THREAD_COUNT.get()).unwrap()).unwrap();
        let host: Object = ctx.eval(r#"
            let binding, next = 0, ended = 0;
            const identity = new Map([[11, 101n], [22, 102n], [33, 9007199254740993n]]);
            const log = [];
            function check(ok, message) { if (!ok) throw Error(message); }
            ({
                identity: tid => identity.get(tid),
                checkedIdentity: tid => identity.get(tid),
                beginPause({tids = [11,22,33]}) {
                    return {id:++next, tids:[...tids], identities:tids.map(t => identity.get(t))};
                },
                openContext: ({tid, pause}) => pause,
                runInContext(key, fn) { binding = key; return fn(); },
                contextId: () => binding,
                closeContext() { binding = undefined; },
                endPause() { ended++; },
                registers: (tid, full) => ({tid, full}),
                isProxy: () => false,
                gdb: ({tid}) => ({text:String(tid ?? "all"), changes:[{name:"out",value:42}]}),
                bindingKeys: () => [[], ["out"]],
                logConsole: (id, row) => log.push(row),
                logFmt: (id, text) => log.push(text),
            })
        "#).catch(&ctx).unwrap();
        let generation = Function::new(ctx.clone(), || 1).unwrap();
        api.get::<_, Function>("initialize").unwrap()
            .call::<_, ()>((host, crate::regs::ARCH, generation)).unwrap();
        ctx.eval::<Promise, _>(r#"(async () => {
            const [console, fmt] = __aidbgOutput(2, 1);
            const result = await dbg.withPauseAll(() => fmt.gdb("p 1"));
            check(result === "all" && handles() === 0 && ended === 1, "unused list");
            let saved, read;
            await dbg.withPauseSome([11,22,33], async list => {
                saved = list;
                check(Array.isArray(list) && Object.isFrozen(list) && list.length === 3, "frozen list");
                console.log(list);
                check(handles() === 0 && log[0][1] === '[[{"tid":11},{"tid":22},{"tid":33}]]', "preview");
                const t = list[2];
                check(handles() === 1 && t === list[2] && Object.isFrozen(t) && t.tid === 33, "lazy index");
                check(!("dangerHoldThreadAndAsk" in t), "group capability");
                read = t.readRegisters;
                check(read === t.readRegisters && (await read()).tid === 33, "extracted method");
                check(Object.getPrototypeOf(t) === Object.getPrototypeOf(list[1]), "shared prototype");
                const vars = {};
                const {gdb} = t.fmt;
                check(t.fmt === t.fmt && Object.isFrozen(t.fmt) && gdb === t.fmt.gdb, "stable thread output");
                check(!Reflect.setPrototypeOf(t,null) && !Reflect.set(t,"extra",1), "fixed thread");
                const fmtGetter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(t),"fmt").get;
                for (const other of [dbg.thread(22), Object.create(t), fmt]) {
                    let rejected = false;
                    try { fmtGetter.call(other); } catch (_) { rejected = true; }
                    check(rejected, "borrowed getter cannot grant control");
                }
                check(await gdb("p 1",vars) === "33" && vars.out === 42, "immediate writeback");
                console.log(vars);
                vars.out = 43;
                fmt.printf("%d", vars.out);
                check(log[1][1] === '[{"out":42}]' && log[2] === "43", "output snapshot");
                console.log("x".repeat(240001));
                check(log[3][1] === undefined && log[3][0].includes("truncated"), "truncated snapshot");
                const key = binding;
                binding = -1;
                let wrong;
                try { await gdb("p 1"); } catch (e) { wrong = e; }
                binding = key;
                check(wrong?.message.includes("another callback"), "wrong binding");
            });
            identity.set(11, 999n);
            check(saved[0].status === "Unexists", "never bind recycled TID");
            check(JSON.stringify(saved) === log[0][1].slice(1, -1), "post-resume JSON");
            console.log(saved[2]);
            check(log.at(-1)[1] === '[{"tid":33}]', "inert thread preview");
            let expired;
            try { await read(); } catch (e) { expired = e; }
            check(expired?.message.includes("no longer controls"), "stale method");
            check(!("fmt" in dbg.thread(22)), "ordinary capability");
            let failed;
            try {
                await dbg.thread(22).withPauseThis(t => {
                    check(typeof t.dangerHoldThreadAndAsk === "function" && t.tid === 22, "single capability");
                    throw Error("callback failure");
                });
            } catch (e) { failed = e; }
            check(failed?.message === "callback failure" && ended === 3 && !binding, "cleanup");
            const ids = Array.from({length:257}, (_,i) => i + 1);
            identity.set(257, 500n);
            await dbg.withPauseSome(ids, list => {
                const index = arr => Object.getOwnPropertyDescriptor(arr, "0").get;
                check(index(list) === index(saved), "shared list getter");
                check(list[256].tid === 257 && list[256] === list[256], "large list");
                check(list[0] !== saved[0], "pause isolation");
            });
        })()"#).catch(&ctx).unwrap().finish::<()>().catch(&ctx).unwrap();
    });
}

#[test]
fn native_output_bindings_are_lazy_frozen_and_request_scoped() {
    let rt = Runtime::new().unwrap();
    super::super::files::install(&rt);
    let context = Context::full(&rt).unwrap();
    context.with(|ctx| {
        let api = super::install(&ctx).catch(&ctx).unwrap();
        super::super::native_value::install(&ctx, &api).unwrap();
        let host: Object = ctx.eval(r#"
            let current = 9007199254740995n;
            const events = [];
            function check(ok, message) { if (!ok) throw Error(message); }
            function rejects(fn, message) {
                try { fn(); } catch (e) { if (e.message.includes(message)) return; throw e; }
                throw Error("expected " + message);
            }
            ({
                logConsole(id, row) { events.push([id, row[1]]); },
                logFmt(id, text) { events.push([id, text]); },
                ownsReleasedOutput({id, generation}) { return id === 1n && generation === current - 1n; },
                isProxy: () => false,
                gdb({id, generation}) { return {text:String(id) + "/" + generation}; },
            })
        "#).catch(&ctx).unwrap();
        let generation: Function = ctx.eval("() => current").unwrap();
        api.get::<_, Function>("initialize").unwrap()
            .call::<_, ()>((host, crate::regs::ARCH, generation)).unwrap();
        ctx.eval::<Promise, _>(r#"(async () => {
            const [a, f] = __aidbgOutput(1n, current);
            const [b, g] = __aidbgOutput(2n, current);
            for (const obj of [a,b,f,g]) {
                check(Object.isFrozen(obj) && Object.isFrozen(Object.getPrototypeOf(obj)), "frozen");
                check(!Reflect.setPrototypeOf(obj, null) && !Reflect.set(obj, "extra", 0), "fixed shape");
                check(!("id" in obj || "generation" in obj), "private state");
            }
            const user = {};
            check(Reflect.setPrototypeOf(user, null) && Reflect.set(user, "x", 1), "ordinary JS");
            const keys = "print printf sprintf hexdump bytesFromHex pType status snapshot backtrace backtraceAll locals args frame registers address memory disassemble modules symbols diff gdb";
            check(Object.keys(f).join(" ") === keys && Object.keys(a).join() === "log", "own keys");
            const getter = Object.getOwnPropertyDescriptor(f, "gdb").get;
            check(getter === Object.getOwnPropertyDescriptor(g, "gdb").get, "shared getter");
            rejects(() => getter.call(a), "invalid API handle");
            const bind = Function.prototype.bind;
            let log, printf;
            try {
                Function.prototype.bind = () => { throw Error("user bind invoked"); };
                ({log} = a);
                ({printf} = g);
            } finally { Function.prototype.bind = bind; }
            const copy = {...g};
            check(Object.keys(copy).every(k => typeof copy[k] === "function" && copy[k] === g[k]), "stable spread");
            check(f.sprintf === g.sprintf && f.gdb !== g.gdb && log !== b.log, "binding scope");
            check(await copy.gdb("p 1") === "2/" + current, "exact generation");
            printf.call(f, "%d", 42);
            log.call(b, 7);
            check(events[0][0] === 2n && events[0][1] === "42" && events[1][0] === 1n && events[1][1] === "[7]", "output routing");
            current++;
            rejects(() => printf("expired"), "debugger target changed");
            rejects(() => b.log("expired"), "debugger target changed");
            f.print("released");
            log("released");
            check(events.length === 4 && events[2][1] === "released", "released owner");
            globalThis.savedOutput = copy;
            globalThis.savedLog = log;
        })()"#).catch(&ctx).unwrap().finish::<()>().catch(&ctx).unwrap();
    });
    rt.run_gc();
    context.with(|ctx| {
        ctx.eval::<(), _>(r#"
            savedLog("still alive");
            check(events.at(-1)[0] === 1n, "extracted binding survives GC");
            rejects(() => savedOutput.printf("expired"), "debugger target changed");
        "#).catch(&ctx).unwrap();
    });
}
