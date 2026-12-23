use super::{CompactValue, extra_bytes, install};
use rquickjs::{CatchResultExt, Context, Ctx, Function, Object, Runtime, Value, class::JsCell};
use std::{cell::Cell, time::Instant};

fn initialize<'js>(ctx: &Ctx<'js>, api: &Object<'js>, operation: Function<'js>) {
    let inspect = Object::new(ctx.clone()).unwrap();
    super::super::inspection::bind_symbol_at(&inspect, |_| Ok(None)).unwrap();
    api.get::<_, Function>("installInspection").unwrap().call::<_, ()>((inspect,)).unwrap();
    let generation = Function::new(ctx.clone(), || 1).unwrap();
    let adapter: Function = ctx.eval(r#"
        host => {
            const read = name => args => {
                const input = {...args, address:'0x'+args.address.toString(16)};
                const row = JSON.parse(host(name, JSON.stringify(input)));
                return Array.isArray(row) ? Uint8Array.from(row) : row;
            };
            const readPlan = ([address,ranges,format]) => {
                const result = [];
                for (let i=0; i<ranges.length; ++i) {
                    const [offset,size] = ranges[i];
                    let length = size;
                    while (ranges[i+1]?.[0] === offset+length) length += ranges[++i][1];
                    const part = read("read")({address:address+BigInt(offset),length,format});
                    if (part.unreadable !== undefined) return part;
                    result.push(...part);
                }
                return Uint8Array.from(result);
            };
            return {read:read("read"), readPrefix:read("readPrefix"), readPlan};
        }
    "#).unwrap();
    let wrapped: Object = adapter.call((operation.clone(),)).unwrap();
    wrapped.set("isProxy", Function::new(ctx.clone(), |v:Value<'js>| v.is_proxy()).unwrap()).unwrap();
    api.get::<_, Function>("initialize")
        .unwrap()
        .call::<_, ()>((wrapped, crate::regs::ARCH, generation))
        .unwrap();
    let mut ns = super::super::target::cdef::Namespace::default();
    ns.define("
        struct Single { int x; };
        struct Record { unsigned a,b; };
        struct Cycle { struct Cycle *next; unsigned value; };
        struct Node { struct Node *next, *alias; unsigned data; };
        struct Bad { struct Node *pointer; char *str; unsigned gap, tail; };
        struct Edge { unsigned first,second; };
        union U { struct {struct Node *p;} nested; uint64_t bytes; };
        struct Anon { union { struct {struct Node *p;} nested; uint64_t bytes; }; };
        struct Custom { unsigned custom, data; };
        struct Known {struct Known *next; void *alias; uint64_t count;};
    ",None).unwrap();
    let rows = ["Single","Record","Cycle","Node","Bad","Edge","U","Anon","Custom","Known"]
        .map(|name|("c",name,ns.get(name).unwrap(),()));
    api.get::<_,Function>("prepareTypes").unwrap().call::<_,()>((1,super::super::serde_qjs::Js(rows))).unwrap();
    ctx.eval::<(),_>("globalThis.C = __aidbgOutput(1,1)[2]").catch(ctx).unwrap();
    let binary_read: Function = ctx
        .eval(
            r#"
        host => (address, length) => Uint8Array.from(
            JSON.parse(host("read", JSON.stringify({address:'0x'+address.toString(16), length, format: false})))
        )
    "#,
        )
        .unwrap();
    let writer:Function=ctx.eval("host => (address, bytes) => host('write', JSON.stringify({address:'0x'+address.toString(16),bytes:Array.from(bytes)}))").unwrap();
    let write: Function = writer.call((operation.clone(),)).unwrap();
    let read: Function = binary_read.call((operation,)).unwrap();
    api.get::<_, Function>("installMemory")
        .unwrap()
        .call::<_, ()>((read, (), (), write))
        .unwrap();
}

fn setup(ctx: &Ctx<'_>) {
    let api: Object = super::super::runtime::install(ctx).catch(ctx).unwrap();
    install(ctx, &api).unwrap();
    let storage = Cell::new([7u8, 0, 0, 0]);
    let operation = Function::new(ctx.clone(), move |op: String, args: String| {
        let args: serde_json::Value = serde_json::from_str(&args).unwrap();
        match op.as_str() {
            "read" => {
                serde_json::to_string(&storage.get()[..args["length"].as_u64().unwrap() as usize])
                    .unwrap()
            }
            "write" => {
                storage.set(serde_json::from_value(args["bytes"].clone()).unwrap());
                "null".into()
            }
            _ => panic!("unexpected operation {op}"),
        }
    })
    .unwrap();
    initialize(ctx, &api, operation);
    eval(
        ctx,
        r#"
        globalThis.t = m.i32();
        globalThis.items = new Array(10000).fill(null);
        globalThis.addr = 0x100000000n;
        globalThis.v = t.at(addr, 13);
        globalThis.imm = t.value(7);
        globalThis.obj = C.Single.at(addr, 13);
        globalThis.arr = m.array(t,16).at(addr, 13);
        globalThis.read = v.$read;
        globalThis.readImm = imm.$read;
        globalThis.write = v.$write;
        globalThis.writeImm = imm.$write;
    "#,
    );
}

fn rust_bytes(ctx: &Ctx<'_>) -> usize {
    // rquickjs 0.12.2 boxes a repr(C) ClassCell containing a vtable pointer and JsCell.
    #[repr(C)]
    struct CellLayout<T> {
        vtable: *const (),
        data: T,
    }
    let items: rquickjs::Array = ctx.globals().get("items").unwrap();
    let cell = size_of::<CellLayout<JsCell<'_, CompactValue<'_>>>>();
    items
        .iter::<Value>()
        .map(|value| cell + extra_bytes(&value.unwrap()))
        .sum()
}

fn eval(ctx: &Ctx<'_>, script: &str) {
    ctx.eval::<(), _>(script).catch(ctx).unwrap();
}

fn measure_memory(runtime: &Runtime, context: &Context, expression: &str) -> (f64, f64) {
    const COUNT: f64 = 10_000.0;
    context.with(|ctx| {
        eval(
            &ctx,
            &format!("{{ const i = 0; items[0] = {expression}; items[0] = null; }}"),
        )
    });
    runtime.run_gc();
    let before = runtime.memory_usage();
    let rust_bytes = context.with(|ctx| {
        eval(
            &ctx,
            &format!("for (let i=0;i<items.length;i++) items[i] = {expression};"),
        );
        rust_bytes(&ctx)
    });
    runtime.run_gc();
    let retained = runtime.memory_usage();
    context.with(|ctx| eval(&ctx, "items.fill(null);"));
    runtime.run_gc();
    let released = runtime.memory_usage();
    assert_eq!(
        released.obj_count, before.obj_count,
        "objects survived GC for {expression}"
    );
    (
        (retained.malloc_size - before.malloc_size) as f64 / COUNT,
        rust_bytes as f64 / COUNT,
    )
}

fn measure_time(runtime: &Runtime, context: &Context, expression: &str) -> f64 {
    const COUNT: u32 = 30_000;
    let mut samples = [0.; 7];
    context.with(|ctx| {
        let run: Function = ctx.eval(format!(
            "(n) => {{ let result; for (let i=0;i<n;i++) result = ({expression}); return result; }}"
        )).catch(&ctx).unwrap();
        let _: Value = run.call((COUNT / 10,)).catch(&ctx).unwrap();
        for sample in &mut samples {
            let start = Instant::now();
            let result: Value = run.call((COUNT,)).catch(&ctx).unwrap();
            *sample = start.elapsed().as_nanos() as f64 / f64::from(COUNT);
            std::hint::black_box(result);
        }
    });
    runtime.run_gc();
    samples.sort_by(f64::total_cmp);
    samples[samples.len() / 2]
}

#[test]
fn native_value_memory_and_collection() {
    let runtime = Runtime::new().unwrap();
    super::super::files::install(&runtime);
    let context = Context::full(&runtime).unwrap();
    context.with(|ctx| setup(&ctx));
    context.with(|ctx| {
        eval(
            &ctx,
            r#"
            const high = 0xffffffffffffffffn;
            if (t.at(high).$address() !== high) throw Error("u64 address was truncated");
            const child = obj.x;
            if (child.$parent !== obj || child.$tid !== 13) throw Error("parent or tid");
            obj.$tid = 21;
            if (child.$tid !== 21) throw Error("inherited tid");
            child.$tid = 8;
            if (child.$tid !== 8) throw Error("child tid");
            const read = child.$read;
            if (read !== child.$read || read() !== 7) throw Error("bound read");
            const bytes = imm.$readBytes();
            bytes[0] = 19;
            if (imm.$read() !== 7) throw Error("bytes alias");
            imm.$writeBytes(bytes);
            bytes[0] = 23;
            if (imm.$read() !== 19) throw Error("write bytes alias");
            obj.x = t.value(23);
            if (read() !== 23) throw Error("typed field assignment");
            arr[1] = t.value(7);
            if (read() !== 7) throw Error("typed index assignment");
        "#,
        )
    });
    for expression in [
        "t.at(addr + BigInt(i))",
        "t.value(7)",
        "obj.x",
        "arr[i & 15]",
    ] {
        let (js, rust) = measure_memory(&runtime, &context, expression);
        println!("{expression}: {js:.1} B QuickJS + {rust:.1} B Rust");
    }
}

#[test]
#[ignore = "microbenchmark"]
fn benchmark_native_value() {
    let runtime = Runtime::new().unwrap();
    super::super::files::install(&runtime);
    let context = Context::full(&runtime).unwrap();
    context.with(|ctx| setup(&ctx));
    for (label, expression) in [
        ("address root", "t.at(addr + BigInt(i))"),
        ("immediate", "t.value(7)"),
        ("struct child", "obj.x"),
        ("array child", "arr[i & 15]"),
        (
            "root with cached read",
            "((v) => (v.$read, v))(t.at(addr + BigInt(i)))",
        ),
    ] {
        let (js, rust) = measure_memory(&runtime, &context, expression);
        println!("memory {label}: {js:.1} + {rust:.1} = {:.1} B", js + rust);
    }
    for (label, expression) in [
        ("create address root", "t.at(addr + BigInt(i))"),
        ("create immediate", "t.value(i)"),
        ("get type", "v.$type"),
        ("get size", "v.$size"),
        ("get cached read", "v.$read"),
        ("get address and call", "v.$address()"),
        ("struct field", "obj.x"),
        ("array index", "arr[i & 15]"),
        ("read field via Rust JSON bridge", "obj.x.$read()"),
        ("read via Rust JSON bridge", "read()"),
        ("write via Rust JSON bridge", "write(i)"),
        ("read immediate", "readImm()"),
        ("write immediate", "writeImm(i)"),
    ] {
        let time = measure_time(&runtime, &context, expression);
        println!("time {label}: {time:.0} ns/op");
    }
}

#[test]
fn conversion_batches_reads_and_preserves_cycles() {
    use std::rc::Rc;

    let runtime = Runtime::new().unwrap();
    super::super::files::install(&runtime);
    let context = Context::full(&runtime).unwrap();
    let reads = Rc::new(Cell::new((0usize, 0usize)));
    context.with(|ctx| {
        let api: Object = super::super::runtime::install(&ctx).catch(&ctx).unwrap();
        install(&ctx, &api).unwrap();
        let mut memory = vec![0u8; 256 * 1024];
        memory[..8].copy_from_slice(&0x1000u64.to_le_bytes());
        memory[8..12].copy_from_slice(&7u32.to_le_bytes());
        memory[0x2fff0..0x2fff8].copy_from_slice(&0x31000u64.to_le_bytes());
        memory[0x30000..0x38000].fill(b'a');
        let counter = reads.clone();
        let operation = Function::new(ctx.clone(), move |op: String, args: String| {
            assert!(matches!(op.as_str(), "read" | "readPrefix"));
            let args: serde_json::Value = serde_json::from_str(&args).unwrap();
            let offset = u64::from_str_radix(&args["address"].as_str().unwrap()[2..], 16)
                .unwrap() as usize - 0x1000;
            let length = args["length"].as_u64().unwrap() as usize;
            let (calls, bytes) = counter.get();
            counter.set((calls + 1, bytes + length));
            serde_json::to_string(&memory[offset..offset + length]).unwrap()
        }).unwrap();
        initialize(&ctx, &api, operation);

        eval(&ctx,r#"
            globalThis.large = m.array(m.u32(), 32768).at(0x1000n);
            globalThis.records = m.array(C.Record, 16384).at(0x1000n);
            globalThis.pointers = m.array(m.pointer(m.void()), 16384).at(0x1000n);
            globalThis.text = m.cStr(65536).at(0x30ff0n);
            globalThis.formatted = Array.from({length:512},(_,i) => m.u32()
                .withFormatter(value => "value=" + value.$read()).value(i));
            const node = C.Cycle.refine({next:m.pointer(C.Cycle,1)}).at(0x1000n);
            const data = node.$toJS();
            if (data.next[0] !== data || data.value !== 7) throw Error("cycle did not preserve identity");
            if (!dbg.stringify(data).includes("[Circular]")) throw Error("cycle serialization");
            const nested = m.array(m.array(m.u8().withFormatter(() => "x"), 128), 128).at(0x1000n);
            try { nested.$toJson(); throw Error("large JSON did not hit the node limit"); }
            catch (err) {
                if (!(err instanceof RangeError) || !String(err).includes("node limit")) throw err;
            }
            const fmt = m.u32().withFormatter(value => "[" + value.$format() + "]");
            const value = fmt.value(1);
            if (String(value) !== "[1]" || value.$toJS() !== 1) throw Error("format recursion");
            if ("value=" + value !== "value=[1]" || value + "!" !== "[1]!") throw Error("default conversion");
            try { Number(fmt.value(1)); throw Error("implicit numeric conversion"); }
            catch (err) { if (!(err instanceof TypeError)) throw err; }
        "#);
    });
    for (name, source, expected) in [
        (
            "scalar array format",
            "if (!large.$format({maxElements:4}).includes('32764 more')) throw Error('crop');",
            (1, 16),
        ),
        (
            "scalar array conversion",
            "if (large.$toJS().length !== 32768) throw Error('array');",
            (8, 131072),
        ),
        (
            "record array conversion",
            "if (records.$toJS()[1].a !== 7) throw Error('record');",
            (8, 131072),
        ),
        (
            "pointer array conversion",
            "if (pointers.$toJS()[0] !== 0x1000n || pointers.$toJS()[2] !== null) throw Error('pointer');",
            (16, 262144),
        ),
        (
            "string conversion",
            "if (text.$toJS().length !== 32768) throw Error('string');",
            (10, 36872),
        ),
        (
            "repeated formatting and conversion",
            "for (let i=0; i<3; i++) { large.$format({maxElements:4}); large.$toJS(); }",
            (27, 393264),
        ),
        (
            "custom formatters",
            "for (const value of formatted) if (!value.$format().startsWith('value=')) throw Error('formatter');",
            (0, 0),
        ),
    ] {
        reads.set((0, 0));
        super::VALUE_ALLOCATIONS.with(|count| count.set(0));
        runtime.run_gc();
        let before = runtime.memory_usage().malloc_size;
        let start = Instant::now();
        context.with(|ctx| eval(&ctx, source));
        let elapsed = start.elapsed();
        let after = runtime.memory_usage().malloc_size;
        let values = super::VALUE_ALLOCATIONS.with(Cell::get);
        assert_eq!(reads.get(), expected, "{name}");
        assert_eq!(values, 0, "{name}");
        println!(
            "{name}: {elapsed:?}, QuickJS allocation delta={} B, reads={}, bytes={}, temporary Values={values}",
            after - before,
            expected.0,
            expected.1
        );
    }
}

#[test]
fn bounded_formatting_keeps_siblings_and_strict_conversion() {
    use std::rc::Rc;

    let runtime = Runtime::new().unwrap();
    super::super::files::install(&runtime);
    let context = Context::full(&runtime).unwrap();
    let reads = Rc::new(Cell::new(0usize));
    context.with(|ctx| {
        let api: Object = super::super::runtime::install(&ctx).catch(&ctx).unwrap();
        install(&ctx, &api).unwrap();
        let mut memory = [0u8; 128];
        for (index, next, alias, data) in [(0, 0x1018u64, 0x1018u64, 1u32),
                                          (24, 0x1030, 0, 2),
                                          (48, 0x1048, 0, 3),
                                          (72, 0x1000, 0, 4)] {
            memory[index..index+8].copy_from_slice(&next.to_le_bytes());
            memory[index+8..index+16].copy_from_slice(&alias.to_le_bytes());
            memory[index+16..index+20].copy_from_slice(&data.to_le_bytes());
        }
        memory[96..104].copy_from_slice(&0xdeadbeefu64.to_le_bytes());
        memory[104..112].copy_from_slice(&0x1078u64.to_le_bytes());
        memory[120..128].copy_from_slice(b"partial!");
        let calls = reads.clone();
        let operation = Function::new(ctx.clone(), move |ctx: Ctx<'_>, op: String, args: String| {
            let args: serde_json::Value = serde_json::from_str(&args).unwrap();
            let address = u64::from_str_radix(&args["address"].as_str().unwrap()[2..], 16).unwrap();
            calls.set(calls.get() + 1);
            let start = address.checked_sub(0x1000).unwrap() as usize;
            let len = args["length"].as_u64().unwrap() as usize;
            assert!(matches!(op.as_str(), "read" | "readPrefix"));
            let end = match op.as_str() {
                "readPrefix" => (start + len).min(memory.len()),
                _ => start + len,
            };
            if let Some(bytes) = memory.get(start..end).filter(|_| !((start..end).contains(&112))) {
                return Ok(serde_json::to_string(bytes).unwrap());
            }
            if args["format"] == true {
                return Ok(r#"{"unreadable":"EFAULT"}"#.into());
            }
            Err(rquickjs::Exception::throw_message(&ctx, "EFAULT"))
        }).unwrap();
        initialize(&ctx, &api, operation);

        eval(&ctx, r#"
            const check = (condition, text) => { if (!condition) throw Error(text); };
            const Node = C.Node;
            const node = Node.at(0x1000n);
            const plain = node.$format({deref:0});
            check(!plain.includes("->"), plain);
            const shallow = node.$format({maxDepth:1,deref:4});
            check(shallow.includes("max depth") && !shallow.includes("data: 2"), shallow);
            const formatted = node.$format();
            check(formatted.includes("data: 3") && !formatted.includes("data: 4"),formatted);
            check(formatted.split("data: 2").length === 3, formatted);
            const deep = node.$format({deref:4,maxDepth:8});
            check(deep.includes("0x1000 <cycle>") && deep.includes("data: 4"),deep);
            const limited = node.$format({maxNodes:3});
            check(limited.includes("node budget exhausted") && limited.includes("more fields"), limited);
            const fields = node.$format({maxFields:1,deref:0,maxElements:16});
            check(fields.includes("2 more fields"), fields);
            const array = m.array(m.u32(),5).at(0x1000n).$format({maxFields:0,maxElements:1});
            check(array.includes("4 more elements"),array);
            const Bad = C.Bad.refine({str:m.cStr(64)});
            const edge = C.Edge.at(0x107cn);
            const cropped = edge.$format();
            check(cropped.includes("first: ") && cropped.includes("second: <unreadable: EFAULT @ 0x1080>"),cropped);
            let rejected = false;
            try { edge.$toJson(); } catch (error) { rejected = error.message === "EFAULT"; }
            check(rejected,"strict summary across a hole");
            const bad = Bad.at(0x1060n);
            const partial = bad.$format();
            check(partial.includes("0xdeadbeef <unreadable: EFAULT>") &&
                partial.includes('"partial!" <unreadable @ 0x1080>') &&
                partial.includes("gap: <unreadable: EFAULT @ 0x1070>") &&
                partial.includes("tail:"),partial);
            let strict = false;
            try { m.u32().at(0x1070n).$toJS(); } catch (error) { strict = error.message === "EFAULT"; }
            check(strict, "strict conversion");
            const U = C.U;
            const union = U.at(0x1060n).$format({deref:5});
            check(union.includes("union") && union.includes("p: 0xdeadbeef") && !union.includes("unreadable"),union);
            const anonymous = C.Anon.at(0x1060n).$format();
            check(anonymous.includes("<union member>") && anonymous.includes("p: 0xdeadbeef") &&
                !anonymous.includes("unreadable"),anonymous);
            const overflow = m.pointer(m.u32()).value(0xffffffffffffffffn).$format();
            check(overflow.includes("0xffffffffffffffff <unreadable: address range overflow>"), overflow);
            const printer = m.u32().withFormatter(() => { throw Error("custom"); });
            const formattedFields = C.Custom.refine({custom:printer}).at(0x100cn).$format();
            check(formattedFields.includes("formatter error: custom") && formattedFields.includes("data: 1"),formattedFields);
            const Known = C.Known.refine({next:m.pointer(C.Known,1)});
            const normal = Known.at(0x1048n).$toJS();
            const strings = Known.at(0x1048n).$toJS({pointer:"string"});
            check(normal.alias === null && strings.alias === null && typeof strings.count === "bigint", "scalar types");
            check(strings.next[0].alias === "0x1018", "recursive pointer policy");
            const terminated = m.pointer(m.pointer(m.void())).nullTerminate(2).at(0x1000n);
            check(terminated.$toJS()[0] === 0x1030n &&
                terminated.$toJS({pointer:"string"})[0] === "0x1030", "terminated pointers");
            check(node.$toJS().next === 0x1018n && node.$toJS({pointer:"bigint"}).next === 0x1018n, "default");
        "#);
        reads.set(0);
        eval(&ctx, r#"
            const large = m.array(m.u32(),32).at(0x1000n);
            if (!large.$format({maxNodes:2}).includes("31 more elements")) throw Error("node count");
        "#);
        assert_eq!(reads.get(), 1, "only the allowed element is read");
    });
}
