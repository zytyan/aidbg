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
        let host: Object = ctx.eval(r#"
            let binding, next = 0, ended = 0, handles = 0;
            const identity = new Map([[11, 101n], [22, 102n], [33, 9007199254740993n]]);
            const log = [];
            const define = Object.defineProperty;
            Object.defineProperty = (obj, key, descriptor) => {
                if (key === "toJSON") handles++;
                return define(obj, key, descriptor);
            };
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
            check(result === "all" && handles === 0 && ended === 1, "unused list");
            let saved, read;
            await dbg.withPauseSome([11,22,33], async list => {
                saved = list;
                check(Array.isArray(list) && Object.isFrozen(list) && list.length === 3, "frozen list");
                console.log(list);
                check(handles === 0 && log[0][1] === '[[{"tid":11},{"tid":22},{"tid":33}]]', "preview");
                const t = list[2];
                check(handles === 1 && t === list[2] && Object.isFrozen(t) && t.tid === 33, "lazy index");
                check(!("dangerHoldThreadAndAsk" in t), "group capability");
                read = t.readRegisters;
                check(read === t.readRegisters && (await read()).tid === 33, "extracted method");
                check(Object.getPrototypeOf(t) === Object.getPrototypeOf(list[1]), "shared prototype");
                const vars = {};
                const {gdb} = t.fmt;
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
        })()"#).catch(&ctx).unwrap().finish::<()>().catch(&ctx).unwrap();
    });
}
