use aidbg_model::{TypeOrigin, TypeTsDef};
use aidbg_oxc::compiler::{Compiler, Report};
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

#[path = "../../aidbg-protocol/src/script_types.rs"]
mod script_types;

fn compiler() -> Compiler {
    Compiler::new(&format!(
        "{}\n{}",
        script_types::declarations(),
        script_types::NODE_DECLARATIONS
    ))
    .unwrap()
}
// Compiler fixture for the Rust layout provider, including a recursive edge.
fn layouts(q:&[(TypeOrigin,String,String)])->Result<Vec<Option<TypeTsDef>>,Box<dyn std::error::Error+Send+Sync>>{
    Ok(q.iter().map(|(origin,name,k)|{
        if !matches!(origin,TypeOrigin::Auto|TypeOrigin::Global){return None}
        let fields=match name.as_str(){
            "packet" if *origin==TypeOrigin::Global=>"length:Type.Integer<number>, next:Type.Pointer<SELF>",
            "Record"=>"fd:Type.Integer<number>, next:Type.Pointer<Type.Integer<bigint>>",
            "Header"=>"type:Type.Integer<number>, length:Type.Integer<number>, data:Type.Pointer<Type.Base<void>>",
            "Display"=>"name:Type.Pointer<Type.Char>, buf:Type.Pointer<Type.Integer<bigint>,number>, tag:Type.Bitfield<number>, next:Type.Pointer<SELF>",
            "Nested"=>"child:Type.Aggregate<{n:Type.Integer<bigint>}>, s:Type.Pointer<Type.Char>, items:Type.Array<Type.Integer<number>>",
            "Node"=>"n:Type.Integer<number>, count:Type.Integer<number>, array:Type.Array<Type.Integer<bigint>>, next:Type.Pointer<SELF>",
            "Flags"=>"tag:Type.Enum<number,'Ready'|'Busy'>, n:Type.EndianInteger<number>",
            "Settings"=>"reqs_per_event:Type.Integer<number>",
            _=>return None
        };
        Some(TypeTsDef{ty:k.clone(),definitions:format!("type {k} = Type.Aggregate<{{{}}}>;",fields.replace("SELF",k))})
    }).collect())
}
fn check(src: &str) -> Report {
    compiler().check(src, layouts).unwrap()
}
fn pass(src: &str) -> String {
    let r = check(src);
    assert!(r.diagnostics.is_empty(), "{:?}", r.diagnostics);
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    let js = r.erased.unwrap();
    let a = Allocator::default();
    let parsed = Parser::new(&a, &js, SourceType::mjs()).parse();
    assert!(parsed.diagnostics.is_empty(), "{js}\n{:?}", parsed.diagnostics);
    js
}
fn reject(src: &str, code: &str) {
    let r = check(src);
    assert!(
        r.diagnostics.iter().any(|d| d.code == code),
        "{src}\n{:?} {:?}",
        r.diagnostics,
        r.skipped
    );
}

#[test]
fn global_variable_inference() {
    pass(r#"const p=await m.globalVar("packet"); const n:number=p.next.$deref().length.$read();"#);
    reject(r#"const p=await m.globalVar("packet"); console.log(p.lenght.$read());"#,"2339");
    reject(r#"const p=await m.globalVar("packet"); const n:bigint=p.length.$read();"#,"2322");
    reject(r#"const p=m.globalVar("packet"); console.log(p.length.$read());"#,"2339");
}

#[test]
fn explicit_register_operations_and_hardware_watches() {
    pass("await dbg.thread(1).withPauseThis(async t => { await t.writeRegisters({rax:42n}); await t.writeRegisters({x0:42n}); });");
    pass("await dbg.thread(1).withPauseThis(async t => { const key = 'rax'; await t.writeRegisters({[key]:42n}); });");
    reject("await dbg.thread(1).withPauseThis(t => t.writeRegisters({fake:1n}));", "2345");
    reject("await dbg.thread(1).withPauseThis(t => t.writeRegisters({rax:'bad'}));", "2345");
    diagnostic("dbg.thread(1).registers", "2339", "readRegisters()");
    diagnostic("dbg.thread(1).fullRegisters", "2339", "readFullRegisters()");
    diagnostic("await dbg.thread(1).writeRegisters({rax:1n})", "2339", "withPauseThis");
    diagnostic("dbg.softwareWatchpoint('counter',null)", "2339", "hardwareWatchpoint");
    diagnostic("dbg.softwareWatchpointOnce('counter',null)", "2339", "hardwareWatchpointOnce");
}

#[test]
fn branch_scope_and_guards() {
    pass(
        "const s=await dbg.findSymbol('x'); if (!s) throw Error('missing'); const p:bigint=s.address; console.log(p)",
    );
    pass("const s=await dbg.findSymbol('x'); console.log(s?s.address:0n,s?.address)");
    reject(
        "const s=await dbg.findSymbol('x'); if(s) console.log(s.address); console.log(s.address)",
        "18047",
    );
    pass("dbg.stringify(1).slice(0,8)");
    reject("dbg.thread(1).pendingSignal().signalName", "18048");
    reject("const p=dbg.lineToAddr('a.c',42); dbg.softwareBreakpoint(p)", "2345");
}
#[test]
fn contextual_callbacks_and_result_inference() {
    pass("const b=dbg.softwareBreakpoint('f',async h=>{await h.thread.finish(); b.remove()}); b.remove()");
    reject("dbg.softwareBreakpoint('f',h=>{h.thread.notAMethod()})", "2339");
    pass("dbg.softwareBreakpointOnce('f', async hit=>{ await hit.thread.finish(); hit.breakpoint.remove() })");
    pass("const hit: boolean = await dbg.hardwareBreakpointOnce('f', hit => console.log(hit.thread.tid)).waitHit(1000)");
    pass("const p = dbg.pendingBreakpointOnce('f', () => {}); console.log(p.address, await p.waitHit(100))");
    reject("dbg.softwareBreakpointOnce('f')", "2554");
    reject("await dbg.softwareBreakpointOnce('f', () => {}).waitHit()", "2554");
    reject("await dbg.hardwareWatchpointOnce('x', () => {}, {length:4,access:'write'}).waitHit('100')", "2345");
    reject("await dbg.softwareBreakpoint('f').waitHit(1000)", "2339");
    reject("dbg.hardwareWatchpointOnce('x',hit=>hit.notAMethod(),{length:4,access:'write'})", "2339");
    reject("dbg.thread(1).finish()", "2339");
    pass("const xs=await dbg.withPauseAll(async ts=>ts.map(t=>t.tid)); const id:number=xs[0];console.log(id)");
    reject(
        "const xs=await dbg.withPauseAll(async ts=>ts.map(t=>t.tid)); const id:string=xs[0];console.log(id)",
        "2322",
    );
    reject("dbg.resources.fds().items.map(x=>x.flags)", "2339");
}
#[test]
fn options_and_scalars() {
    for code in ["dbg.traceHits('f')", "await dbg.thread(1).withPauseThis(t => t.recordBranch())", "dbg.memory.readAsType(0n, 1)", "fmt.log(1)"] {
        reject(code, "2339");
    }
    reject("await createCompletion().wait()", "2554");
    reject("const a=await fmt.address('main');if(a) console.log(a)", "1345");
    reject("console.log(1n+1)", "2365");
    reject("m.i32().at(8n).$write(1n)", "2345");
    pass(
        "const t=m.Record;const v=t.at(8n);const n:number=v.fd.$read();const p:bigint=v.next.$deref().$read();console.log(n,p)",
    );
}
#[test]
fn to_js_projects_the_layout_without_proxy_methods() {
    let header = "const H=m.Header;const h=H.at(8n);";
    pass(&format!("{header} const n:number=h.$toJS().type; const p:bigint|null=h.$toJS().data; console.log(n,p)"));
    pass(&format!("{header} const rows=m.array(H,2).at(0n).$toJS({{pointer:'string'}}); const p:string|null=rows[0].data; const {{length}}=rows[0]; console.log(length,p)"));
    pass("
        const v=m.Display.at(0n).$toJS();
        const name:string|null=v.name;
        const buf:bigint[]|null=v.buf;
        const tag:number=v.tag;
        const p:bigint|null=v.next;
        console.log(name,buf,tag,p);
    ");
    pass("
        const t=m.Nested;
        const v=t.at(0n).$toJS();
        const n:bigint=v.child.n;
        const s:string|null=v.s;
        const i:number=v.items[0];
        console.log(n,s,i);
    ");
    pass("const pp=m.pointer(m.pointer(m.void())).nullTerminate(4).at(0n); const data:string[]|null=pp.$toJS({pointer:'string'}); console.log(data)");
    pass("const custom={$toJS:()=>({tag:'abc'})}; const x:string=custom.$toJS().tag;console.log(x)");
    reject(&format!("{header} h.$toJS().typo"),"2339");
    reject(&format!("{header} h.$toJS().type.$read()"),"2339");
    reject(&format!("{header} const n:bigint=h.$toJS().length"),"2322");
    reject(&format!("{header} const p:string|null=h.$toJS().data"),"2322");
    reject(&format!("{header} const p:bigint|null=h.$toJS({{pointer:'string'}}).data"),"2322");
    reject(&format!("{header} h.$toJS({{pointer:'number'}})"),"2345");
    reject(&format!("{header} h.$toJS({{}},{{}})"),"2554");
    reject("m.u32().at(8n).$toJS().x","2339");
    reject("const p:bigint|null=m.pointer(m.u64(),2).at(0n).$toJS()","2322");
    reject("const p:bigint=m.pointer(m.u64()).at(0n).$toJS()","2322");
    reject("const n:bigint=m.array(m.i32(),2).at(0n).$toJS()[1]","2322");
}

#[test]
fn target_query_is_batched_and_local_names_are_respected() {
    let c = compiler();
    let src = "
        const a=m.fromDwarf('entry').at(0n);
        const b=m.fromDwarf('entry');
        const t=m.fromBtf('entry');
        const v:number=a.count.$read();
        const plain:number=a.$toJS().count;
        const next:bigint|null=a.$toJS().next;
        const raw:number=a.active.$read();
        const flag:boolean=a.$toJS().active;
        const text:string|null=a.$toJS().text;
        console.log(v,b,t,plain,next,raw,flag,text);
    ";
    let r=c.check(src,|q|{
        assert_eq!(q.len(),2);
        assert_eq!(q[0].0,TypeOrigin::Dwarf);
        assert_eq!(q[1].0,TypeOrigin::Btf);
        assert_ne!(q[0].2,q[1].2);
        Ok(q.iter().map(|(_,_,prefix)| Some(TypeTsDef{
            ty:format!("{prefix}_0"),
            definitions:format!("type {prefix}_0 = import(\"aidbg\").Type.Aggregate<{{count:import(\"aidbg\").Type.Scalar<number>, next:import(\"aidbg\").Type.Pointer<{prefix}_0>, active:Type.Scalar<number,boolean>, text:Type.Pointer<Type.Char>}}>;"),
        })).collect())
    }).unwrap();
    assert!(r.diagnostics.is_empty(), "{:?}", r.diagnostics);
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    let missing = c.check(src, |q| Ok(q.iter().map(|_| None).collect())).unwrap();
    assert!(missing.skipped.iter().any(|s| s.contains("unavailable")));
    reject("{const m={fromDwarf:(name:string)=>name}; console.log(m.fromDwarf('local'))}", "RESERVED_GLOBAL");
    assert!(c.check(src, |_| Ok(vec![])).is_err());
}
#[test]
fn known_layout_checks_the_chained_access() {
    let r = compiler()
        .check("m.fromDwarf('entry').at(8n).typo.$read()", |_| {
            Ok(vec![Some(TypeTsDef {
                ty: "Type.Aggregate<{count:Type.Scalar<number>}>".into(),
                definitions: String::new(),
            })])
        })
        .unwrap();
    assert!(
        r.diagnostics
            .iter()
            .any(|d| d.code == "2339" && d.message.contains("typo"))
    );
}
#[test]
fn erase_keeps_utf16_positions_and_does_not_execute() {
    let src = "type 标记={x:'🦀'};\r\nconst a:any=dbg as any;\nthrow new Error('must never run');";
    let js = pass(src);
    assert_eq!(js.encode_utf16().count(), src.encode_utf16().count());
    assert_eq!(js.lines().count(), src.lines().count());
    let r = check("console.log('🦀'); dbg.typo()");
    let pos = r.diagnostics[0].range.unwrap();
    assert_eq!(
        pos.column as usize,
        "console.log('🦀'); dbg.".encode_utf16().count() + 1
    );
    reject("const x = ;", "syntax");
    reject("enum Kind {A}; console.log(Kind.A)", "erase");
}
#[test]
fn promises_and_scopes() {
    reject("const x=dbg.findSymbol('f'); console.log(x)", "SCRIPT_UNAWAITED_PROMISE");
    pass("const x=dbg.findSymbol('f'); console.log(await x)");
    reject("export default function f(){console.log(1)}", "SCRIPT_NO_OP");
    reject("const a:any=dbg; a.typo(); dbg.typo()", "2339");
    pass("const x:unknown=1; if(typeof x==='number') console.log(x+2)");
    reject("const x:unknown=dbg; x.typo()", "18046");
}
#[test]
fn adapter_rejects_unavailable_runtime_modules() {
    let mut c = compiler();
    let (errors,module)=c.session_compile("console.log(await import('aidbg'))","",1,|_|unreachable!()).unwrap();
    assert!(module.is_none());
    assert!(errors.iter().any(|d|d.code=="2307"));
    let (diagnostics, module) = c
        .session_compile("const x:number=42;console.log(x)", "", 2, |_| unreachable!())
        .unwrap();
    assert!(diagnostics.is_empty());
    assert!(!module.unwrap().0.contains(":number"));
}

const DUPLICATE: &str = "SIGNAL_ALREADY_DECIDED";

#[test]
fn decision_is_optional_and_only_consumes_the_decision() {
    pass(r#"dbg.onSignal("SIGUSR1",async h=>{
        if(h.thread.tid===1) { h.discardSignal(); return; }
        await h.deliverSignalAndStep(); await h.thread.fmt.gdb("si");
    })"#);
    reject("dbg.onSignal(10, async h=>{h.discardSignal();await h.deliverSignalAndStep()})", DUPLICATE);
    reject("dbg.onSignal(10, async h=>{await h.deliverSignalAndStep();h.setDecisionForCallbackEnd('discardAndResume')})", DUPLICATE);
    reject("dbg.onSignal(10, h=>{h.setDecisionForCallbackEnd('deliverAndResume');h.discardSignal()})", DUPLICATE);
    pass(r#"dbg.onSignal("SIGUSR1", hit => { console.log(hit.signalName) })"#);
    pass(
        r#"dbg.onSignal("SIGUSR1", async hit => {
        hit.setDecisionForCallbackEnd("discardAndResume");
        await 0;
        console.log(hit.thread.tid,hit.signalNumber);
        hit.removeThisHandler();
    })"#,
    );
    reject(
        r#"dbg.onSignal("SIGUSR1", hit => {
        hit.setDecisionForCallbackEnd("deliverAndResume");
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
        DUPLICATE,
    );
    reject(
        r#"dbg.onSignal("SIGUSR1", async hit => {
        const alias=hit;
        alias.setDecisionForCallbackEnd("discardAndStayPaused");
        await 0;
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
        DUPLICATE,
    );
}

#[test]
fn decisions_on_exiting_paths_do_not_leak() {
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => {
        if(hit.thread.tid===1) {
            hit.setDecisionForCallbackEnd("discardAndResume");
            return;
        }
        if(hit.thread.tid===2) {
            hit.setDecisionForCallbackEnd("discardAndStayPaused");
            throw Error("stop");
        }
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
    );
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => {
        if (hit.thread.tid===1) { console.log(1) }
        else { hit.setDecisionForCallbackEnd("discardAndResume"); return; }
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
    );
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => {
        if(hit.thread.tid===1) hit.setDecisionForCallbackEnd("discardAndResume");
        else hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
    );
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => hit.thread.tid === 1
        ? hit.setDecisionForCallbackEnd("discardAndResume")
        : hit.setDecisionForCallbackEnd("deliverAndResume"))"#,
    );
}

#[test]
fn a_decision_on_any_fallthrough_path_is_enough() {
    for branch in [
        "if (hit.signalNumber === 1) decide;",
        "if (hit.thread.tid) { decide; } else { return; }",
        "if (hit.thread.tid) { if (hit.signalName) { decide; } }",
        "hit.signalName && decide;",
        "hit.signalNumber ? decide : console.log(1);",
    ] {
        let first = branch.replace("decide", r#"hit.setDecisionForCallbackEnd("discardAndResume")"#);
        let src = format!(
            "dbg.onSignal('SIGUSR1', hit => {{\n{first}\nhit.setDecisionForCallbackEnd('deliverAndResume');\n}})"
        );
        let result = check(&src);
        let errors = result
            .diagnostics
            .iter()
            .filter(|e| e.code == DUPLICATE)
            .collect::<Vec<_>>();
        assert_eq!(errors.len(), 1, "{src}\n{:?}", result.diagnostics);
        assert_eq!(errors[0].range.unwrap().line, 3);
    }
}

#[test]
fn pending_signal_actions_share_one_decision_but_thread_is_reusable() {
    let start = "const t=dbg.thread(1);const sig=t.pendingSignal();if (!sig) throw Error('missing');";
    for first in ["deliverAndResume", "discardAndResume", "discardAndStayPaused"] {
        for second in ["deliverAndResume", "discardAndResume", "discardAndStayPaused"] {
            reject(
                &format!("{start} const another=sig;sig.{first}();another.{second}()"),
                DUPLICATE,
            );
        }
    }
    pass(&format!(
        "{start} sig.discardAndResume(); console.log(sig.signalName,t.tid); const next=t.pendingSignal(); if(next) next.deliverAndResume();"
    ));
    pass(&format!(
        "{start} if(sig.signalNumber===1) sig.discardAndStayPaused(); else sig.deliverAndResume()"
    ));
    pass("const fake={deliverAndResume:()=>1}; fake.deliverAndResume();fake.deliverAndResume();");
}

#[test]
fn explicit_any_and_indirect_calls_can_fall_back_to_runtime() {
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => {
        const decide=hit.setDecisionForCallbackEnd;
        decide("discardAndResume");
        (hit as any).setDecisionForCallbackEnd("deliverAndResume");
    })"#,
    );
    pass(
        r#"dbg.onSignal("SIGUSR1", hit => {
        try { hit.setDecisionForCallbackEnd("discardAndResume"); }
        catch(e) { hit.setDecisionForCallbackEnd("deliverAndResume"); }
    })"#,
    );
}

#[test]
fn signal_callback_forms_and_return_expression() {
    pass(
        r#"dbg.onSignal("SIGUSR1", function(hit) {
        if (hit.thread.tid === 1) return hit.setDecisionForCallbackEnd("discardAndResume");
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
    );
    reject(
        r#"dbg.onSignal("SIGUSR1", function(hit) {
        hit.setDecisionForCallbackEnd("discardAndResume");
        hit.setDecisionForCallbackEnd("deliverAndResume");
    })"#,
        DUPLICATE,
    );
    reject(
        r#"const cb: SignalCallback = hit => {
        hit.setDecisionForCallbackEnd("discardAndResume");
        hit.setDecisionForCallbackEnd("deliverAndResume");
    }; dbg.onSignal("SIGUSR1", cb)"#,
        DUPLICATE,
    );
    pass(
        r#"const pending = dbg.thread(dbg.pid).pendingSignal();
        if (pending && pending.signalName === "SIGUSR1") pending.discardAndResume();"#,
    );
}

#[test]
fn session_exports_and_aliases() {
    let mut c = compiler();
    let globals="interface AidbgGlobals {}";
    let (d,m)=c.session_compile("export const triple=(n:number)=>n*3; export const gate={open:false};export const node=m.Node;console.log(1)",globals,2,layouts).unwrap();
    let (_,decl,map)=m.unwrap_or_else(||panic!("{d:?}"));
    assert!(map.contains("identity"));
    let globals=format!(r#"interface AidbgGlobals {{
        readonly "triple": (typeof import("aidbg-export-2"))["triple"];
        readonly "gate": (typeof import("aidbg-export-2"))["gate"];
        readonly "node": (typeof import("aidbg-export-2"))["node"];
    }}
    declare module "aidbg-export-2" {{ {decl} }}"#);
    let (d,m)=c.session_compile("$.gate.open=true; const n:number=$.node.at(0n).next.$deref().count.$read();console.log($.triple(n));",&globals,3,|_|unreachable!()).unwrap();
    assert!(m.is_some(),"{d:?}\n{globals}");
    let (d,m)=c.session_compile("$.triple('bad')",&globals,4,|_|unreachable!()).unwrap();
    assert!(m.is_none() && d.iter().any(|d|d.code=="2345"),"{d:?}");
    reject("$.triple(1)","2339");
}
#[test]
fn native_aggregate_and_write_semantics(){
    let s="const s=m.Node.at(0n);";
    pass(&format!("{s} s.n=3;s.array[0]=1n;s.next.$deref().n=s.n;"));
    for bad in ["s.n+=1","s.n++","s.array[0]--","s.n=3n","s.next=1","s.array[0]='x'","s['n']*=2"]{
        reject(&format!("{s}{bad}"),"VALUE_ASSIGNMENT");
    }
    reject("m.self()","CDEF");
    reject("m.struct({n:m.u8()})","CDEF");
    reject("if (true) m.cdef('struct X {int id;};');","CDEF");
    let js=pass("m.cdef('struct Node {int n;};'); const n:number=m.Node.at(8n).n.$read();");
    assert!(!js.contains("cdef"));
}
#[test]
fn discriminants_and_guards(){
    pass("const e=await dbg.waitExit(1); if(e.kind==='exit' && e.reason==='code') console.log(e.code);");
    reject("dbg.onSignal('SIGUSR1',h=>h.setDecisionForCallbackEnd('invalid'))","2345");
    reject("dbg.pid=1","2540");
    reject("const n=1;n++","2588");
    reject("// @ts-nocheck\nconsole.log(1)","CHECK_SUPPRESSION");
    pass("const fs=await import('node:fs'); console.log(...fs.readdirSync('.'));");
}

#[test]
fn scalar_proxy_conversion_explains_how_to_read() {
    for op in ["Number(field)", "BigInt(field)", "field.int32()", "field.toNumber()", "field.read()"] {
        let r=check(&format!("const field=m.i32().at(0n); {op}"));
        assert!(r.diagnostics.iter().any(|d|d.message.contains("field.$read()")), "{op}: {:?}", r.diagnostics);
    }
    pass("const field=m.i32().at(0n); console.log(Number(field.$read()));");
}

#[test]
fn inline_type_specifiers_and_unicode_locations() {
    let js=pass("import {type Stats, statSync} from 'node:fs'; const s=statSync('.'); export {s,type Stats};");
    assert!(!js.contains("Stats"));
    pass("import { type BreakpointHit } from 'aidbg'; console.log(1)");
    let r=check("const a='🌱';\r\nconst b=1;\u{2028}'🌱'; badName()");
    let pos=r.diagnostics[0].range.unwrap();
    assert_eq!((pos.line,pos.column),(3,7));
}

#[test]
fn scalar_assignments_keep_value_and_variable_semantics_separate() {
    let s="const v=m.Flags.at(0n);";
    pass(&format!("{s} v.tag='Ready'; v.tag=2; const n:number=(v.n=3); console.log(n);"));
    reject(&format!("{s} v.tag='Typo'"),"VALUE_ASSIGNMENT");
    reject(&format!("{s} let local=v.n; local=3;"),"2322");
    reject(&format!("{s} let local=v.n; local++;"),"VALUE_ASSIGNMENT");
    pass(&format!("{s} let local=v.n; local=m.u32().at(4n); local.$write(3)"));
}

fn diagnostic(src:&str, code:&str, expected:&str) {
    let result=check(src);
    assert!(result.diagnostics.iter().any(|d| d.code==code && d.message.contains(expected)),
        "{src}\nexpected {code} with {expected}\n{:?}",result.diagnostics);
}

#[test]
fn native_indexing_diagnostics_show_the_receiver() {
    for desc in ["m.pointer(m.u32())", "m.array(m.u32(), 4)"] {
        let setup = format!("const c={{connections:{desc}.at(0n)}}; const i=1;");
        pass(&format!("{setup} const n:number=c.connections[i].$read(); console.log(n)"));
        for key in ["$index", "index"] {
            diagnostic(&format!("{setup} c.connections.{key}(i)"),"2339","c.connections[i]");
        }
    }
}

#[test]
fn model_mistakes_lead_to_checked_read_only_examples() {
    for callee in ["m.global","m.sym","dbg.symbol"] {
        diagnostic(&format!(r#"const addr={callee}("settings");"#),"2339",r#"await dbg.requireSymbol("settings")"#);
    }
    pass(r#"const sym=await dbg.requireSymbol("settings"); console.log(sym.address);"#);
    diagnostic("const c=await dbg.findSymbol('conns');console.log(c.address)","18047","if (c == null)");
    pass("const c=await dbg.findSymbol('conns'); if (c == null) throw Error('missing c'); console.log(c.address)");
    diagnostic("console.log(new TextDecoder().decode(dbg.memory.read(0n,8)))","2304","fmt.hexdump(bytes)");
    pass("const bytes=dbg.memory.readBytes(0n,8);console.log(fmt.hexdump(bytes))");
    diagnostic("const ins=dbg.disassemble(0n,1)[0]; console.log(ins.sourceLine)","2339","await dbg.addrToLine(ins.address)");
    pass("const ins=dbg.disassemble(0n,1)[0];console.log(await dbg.addrToLine(ins.address));");
    diagnostic("console.log(dbg.threads().map(t=>t.name))","2339","info threads");
    pass(r#"await fmt.gdb("info threads")"#);
    pass(r#"const text: string = await fmt.gdb("p/x $rsi"); const address = BigInt(text.trim().split(/\s+/)[0]);"#);
    let start="const regs=await dbg.thread(dbg.pid).readRegisters();";
    diagnostic(&format!("{start}console.log(regs.rbp)"),"2339","(regs as X86Registers).rbp");
    pass(&format!(r#"import type {{ X86Registers }} from 'aidbg'; {start} if(dbg.arch==="x86_64") console.log((regs as X86Registers).rbp);"#));
}

#[test]
fn hints_follow_actual_receiver_and_do_not_repeat_side_effects() {
    let start = "const s=m.Settings.at(0n);";
    for expr in ["s.reqs_per_event.int32()", "s.reqs_per_event.toNumber()", "s.reqs_per_event.read()"] {
        diagnostic(&format!("{start} {expr}"),"2339","s.reqs_per_event.$read()");
    }
    diagnostic(&format!("{start} Number(s.reqs_per_event)"),"VALUE_READ_REQUIRED","s.reqs_per_event.$read()");
    diagnostic(&format!("{start} s.reqs_pre_event"),"2339","reqs_per_event");
    pass(&format!("{start} fmt.pType(s); console.log(s.reqs_per_event.$read())"));
    let r=check("const load=()=>m.u32().at(8n); load().int32()");
    assert!(r.diagnostics.iter().all(|d| !d.message.contains("load()")));
    let r=check("const user={wait:(n:number)=>n}; user.wait()");
    assert!(r.diagnostics.iter().all(|d| !d.message.contains("done.wait")));
    let r=check("const box={count:1};box.pause()");
    assert!(r.diagnostics.iter().all(|d| !d.message.contains("withPauseThis")));
}

#[test]
fn control_errors_explain_scope_and_callback_parameters() {
    diagnostic("dbg.interrupt()","2339","dbg.backtraceAll()");
    diagnostic("dbg.break('main')","2339","dbg.softwareBreakpoint");
    diagnostic("dbg.hbreak('main')","2339","dbg.hardwareBreakpointOnce");
    diagnostic("dbg.break('main')","2339","repeated hits use dbg.hardwareBreakpoint");
    diagnostic("for (const f of await dbg.thread(1).backtrace(2)) console.log(f.function)", "2339", "f.symbol");
    diagnostic("for (const f of await dbg.thread(1).backtrace(2)) console.log(f.address)", "2339", "f.pc");
    diagnostic("dbg.waitHits(1)","2339","createCompletion()");
    diagnostic("dbg.thread(1).finish()","2339","withPauseThis(t => t.finish())");
    pass("await dbg.thread(1).withPauseThis(async t=>{await t.next(); await t.step(2); await t.until(); await t.until(42); await t.until('a.c:42'); await t.runToAddress(42n)})");
    pass("dbg.softwareBreakpoint('a.c:42', hit=>console.log(hit.address,hit.breakpoint.listLocationsNow()))");
    reject("dbg.softwareBreakpoint({file:'a.c',line:42})","2345");
    reject("await dbg.thread(1).withPauseThis(t=>t.until({file:'a.c',line:42}))","2345");
    reject("await dbg.thread(1).withPauseThis(t=>t.until(42n))","2345");
    diagnostic("dbg.thread(1).next()","2339","withPauseThis(t => t.next())");
    diagnostic("dbg.softwareBreakpoint('main',ctx=>console.log(ctx.registers))","2339","ctx.thread.readRegisters()");
    diagnostic("await createCompletion().wait()","2554","done.wait(1000)");
    diagnostic("dbg.softwareBreakpoint('main',(tid:number)=>console.log(tid))","2345","one hit");
    diagnostic("dbg.onSignal('SIGUSR1',h=>h.setDecisionForCallbackEnd('pass'))","2345","Delivery may terminate");
    pass("console.log(await dbg.backtraceAll())");
    pass("const tid=dbg.pid; await dbg.thread(tid).withPauseThis(t=>t.finish());");
}

#[test]
fn unsupported_constructs_point_to_the_source_and_recovery() {
    let mut c=compiler();
    let (d,module)=c.session_compile("let n=0;\nconsole.log(n);\n({n}={n:1})","",1,|_|unreachable!()).unwrap();
    assert!(module.is_none());
    let err=d.iter().find(|d|d.code=="unsupported").unwrap();
    assert_eq!(err.range.unwrap().line,3);
    assert!(err.message.contains("existing locals"));
    let (d,module)=c.session_compile("const p=m.fromDwarf('Missing').at(0n);\nconsole.log(p.ptr.$deref())","",2,|_|Ok(vec![None])).unwrap();
    assert!(module.is_none());
    assert_eq!(d.len(),1,"{d:?}");
    assert_eq!(d[0].range.unwrap().line,2);
    assert!(d[0].message.contains("m.findTypes"));
    let (d,_)=c.session_compile("console.log(saved)","interface AidbgGlobals { readonly saved:number; }",3,|_|unreachable!()).unwrap();
    assert!(d.iter().any(|e|e.message.contains("$.saved")));
}

#[test]
fn quickjs_numeric_text_array_and_global_members() {
    pass(r#"
        const delta = (dbg.monotonicMs() - 0).toFixed(1);
        const size:number = globalThis.Math.trunc(Number.parseFloat(delta));
        const out:string = size.toExponential(2) + size.toPrecision(4);
        const ok:boolean = Number.isSafeInteger(size) && Number.isInteger(size);
        const line = String.fromCodePoint(65).padEnd(4).trimStart().replaceAll(" ", "_");
        const letter:string = line.charAt(0);
        const values = [1,2,3].slice().reverse();
        const sum:number = values.reduce((a,b) => a+b, 0);
        console.log(Math.log2(8), Math.PI, globalThis.Number.EPSILON, typeof globalThis,
                    values.splice(0,1), BigInt.asUintN(8, -1n));
    "#);
    reject("const n:number=(1).toFixed(3)","2322");
    reject("console.log((1).toFixed('1'))","2345");
    reject("console.log(globalThis.require('fs'))","2339");
    reject("const Number = {n:1}; Number.isFinite(1)","2339");
    reject("console.log(globalThis.dbg.nonexistent)","2339");
}

#[test]
fn similar_names_are_scoped_to_the_receiver() {
    diagnostic("dbg.getSymbol('x')","2339","dbg.requireSymbol('x')");
    diagnostic("dbg.getSymbol('x')","2339","dbg.findSymbol('x')");
    diagnostic("const addr=0n;dbg.lookupSymbol(addr)","2339","Similar members: symbolAt");
    diagnostic("m.findSymbol('settings')","2339","Similar members: dbg.findSymbol");
    diagnostic("dbg.eval('x')","2339","Similar members: dbg.thread(tid).eval");
    diagnostic("m.readBytes(0n,16)","2339","Similar members: dbg.memory.readBytes");
    diagnostic("dbg.memory.readTargetPointer(0n)","2339","Similar members: readPointer");
    diagnostic("dbg.memory.readU64(0n)","2339","readUint64");
    diagnostic("m.resolveSymbol('settings')","2339","dbg.requireSymbol('settings')");
    diagnostic("dbg.thread(1).getRegisters()","2339","readRegisters()");
    diagnostic("dbg.setBreakpoint('f')","2339","dbg.softwareBreakpoint");
    diagnostic("dbg.sleep(1)","2339","await sleep");
    let r=check("const obj={first: 0, second: 1}; obj.findSymbol('name')");
    assert!(r.diagnostics.iter().all(|d| !d.message.contains("requireSymbol") && !d.message.contains("Similar members")));
}

#[test]
fn method_hints_use_argument_types_and_keep_the_original_error() {
    diagnostic("const addr = dbg.memory.readPointer(0n); dbg.lookupSymbol(addr)", "2339", "Similar members: symbolAt");
    diagnostic("const sym='packet'; dbg.lookupSymbol(sym)", "2339", "Similar members: findSymbol");
    diagnostic("const o={fetchRecord:(n:number)=>n, queryRecord:(s:string)=>s};o.loadRecord('a')", "2339", "Similar members: queryRecord.");
    diagnostic("const o={getPacket:(addr:bigint,len:number)=>addr};o.loadPacket(0n,2)", "2339", "Similar members: getPacket.");
    diagnostic("const o={decodeELFHeader:(n:number)=>n};o.parseElfHeader(1)", "2339", "Similar members: decodeELFHeader.");
    for src in [
        "dbg.lookupSymbol(false)", "dbg.lookupSymbol(1n, 2, 3)",
        "const o={getPacket:(addr:bigint,len:number)=>addr};o.loadPacket(0n)",
        "const o={writeBytes:(addr:bigint)=>addr};o.readBytes(0n)",
        "const o={readUint32:(addr:bigint)=>addr};o.readU64(0n)",
        "const o={getSymbol:(s:string)=>s};o.getSymobl('x')",
    ] {
        let r=check(src);
        assert!(r.diagnostics.iter().any(|d| d.code=="2339"));
        assert!(r.diagnostics.iter().all(|d| !d.message.contains("Similar members")), "{src} {:?}",r.diagnostics);
    }
    let r=check("dbg.findSymbol(missingArg)");
    assert_eq!(r.diagnostics.iter().filter(|d|d.code=="2304").count(),1);
}

#[test]
fn debugger_expression_permissions_and_writeback() {
    for src in [
        r#"await dbg.thread(1).eval("f()");"#,
        r#"const expr="f()"; await dbg.thread(1).eval(expr);"#,
        r#"await fmt.gdb("set $pc=0");"#,
        r#"await dbg.thread(1).eval("flag ? f() : g()");"#,
        r#"await dbg.thread(1).evalAllowTargetCalls("f(i++)");"#,
        r#"await dbg.thread(1).evalAllowTargetCalls("f() + x");"#,
        r#"await fmt.gdb("set $x = 2; p f()");"#,
        r#"await fmt.gdb('printf "%n", &x');"#,
        r#"await fmt.gdb("x/4wx f()");"#,
    ] { reject(src,"EXPRESSION"); }
    pass(r#"
        const vars = {i:1};
        await fmt.gdb("set $p = conns[$i]; set $i = $p->next",vars);
        console.log(vars.p.$read(),vars.i.$read());
        const t=dbg.thread(1);
        await t.eval("0 && f()");
        await t.eval("sizeof(f())");
        await t.eval("flag && f()");
        await t.eval("conns[$i]",{locals:vars});
        await t.evalAllowTargetCalls("f(1)");
        await fmt.gdb("ptype f(); whatis f()");
    "#);
    reject(r#"const a={i:1};await dbg.thread(1).eval("$i",{locals:a});console.log(a.unknown);"#,"2339");
}

#[test]
fn recursive_formatters_check_their_own_signatures() {
    // Both forms were used to print a frame from inside a breakpoint callback.
    pass(r#"const safe = (v: unknown): string => {
        if (typeof v === "bigint") return "0x" + v.toString(16);
        if (v && typeof v === "object") {
            const o = v as Record<string, unknown>;
            const out: string[] = [];
            for (const k of Object.keys(o)) out.push(`${k}=${safe(o[k])}`);
            return out.join(", ");
        }
        return String(v);
    };
    console.log(safe({pc:42n}));"#);
    pass(r#"function safe(v:any):string {
        if (v && typeof v === "object") {
            const out: string[] = [];
            for (const k of Object.keys(v)) out.push(k + "=" + safe(v[k]));
            return out.join(", ");
        }
        return String(v);
    }
    console.log(safe({pc:42n}));"#);
    pass("const f: (n:number)=>number = n => n ? f(n-1) : 0; console.log(f(1))");
    pass("const f = function inner(n:number):number { return n ? inner(n-1) : 0 }; console.log(f(2))");
    reject("function f(n:number):number {return n?f('oops'):0} console.log(f(2))","2345");
    reject("const f=(n:number):number=>n?f():0; console.log(f(2))","2554");
    reject("const f=(n:number):number=>n?f(n-1):'x'; console.log(f(2))","2322");
    reject("const f=(n:number):number=>n?f(n-1).wrong:0; console.log(f(2))","2339");
}

#[test]
fn function_hoisting_preserves_scope_and_return_types() {
    pass("console.log(even(4)); function even(n:number):boolean{return !n||odd(n-1)} function odd(n:number):boolean{return !!n&&even(n-1)}");
    pass("const n:number = f(1); console.log(n); function f(n:number){return n}");
    pass("console.log(outer()); function outer(){return inner(1); function inner(n:number):number{return n}}");
    pass("console.log(await f()); export async function f(){return 3}");
    reject("console.log(f('x')); function f(n:number):number{return n}","2345");
    reject("console.log(f(1).oops); function f(n:number){return n}","2339");
    reject("function outer(){return inner(); function inner():number{return 'wrong'}} console.log(outer())","2322");
    reject("function f(n:number):number{return n} { console.log(f(1)); function f(n:string):string{return n} }","2345");
    reject("console.log(f()); { function f():number{return 1} }","2304");
    reject("f(); async function f(){return 1}","SCRIPT_UNAWAITED_PROMISE");
    for src in [
        "console.log(f(3)); const f=(n:number):number=>n",
        "const f = f(); console.log(f)",
        "const f = (()=>f())(); console.log(f)",
        "function f(n:number){return n ? f(n-1) : 1} console.log(f(2))",
    ] {
        let (errors, module) = compiler().session_compile(src,"",0,|_| unreachable!()).unwrap();
        assert!(module.is_none() && errors.iter().any(|e| e.code=="unsupported"), "{src}: {errors:?}");
    }
}

#[test]
fn catch_types_require_narrowing_unless_explicit_any() {
    pass("try {throw 1} catch(e:any) {console.log(e.message)}");
    pass("try {throw 1} catch(e:unknown) {console.log(e instanceof Error ? e.message : String(e))}");
    diagnostic("try {throw 1} catch(e) {console.log(e && e.message ? e.message : String(e))}", "18046", "e instanceof Error");
    reject("try {throw 1} catch(e:unknown) {console.log(e.message)}", "18046");
    reject("try {throw 1} catch(e:Error) {console.log(e.message)}", "1196");
}

#[test]
fn promise_operations_transfer_the_top_level_wait() {
    for method in ["all", "allSettled", "race", "any"] {
        let setup = "const a = sleep(1); const group = [a, sleep(2)]; const alias = group;";
        let call = format!("Promise.{method}([...alias, sleep(3)])");
        pass(&format!("{setup} const p = {call}; await (p!);"));
        pass(&format!("{setup} await Promise.{method}(alias);"));
        let report = check(&format!("{setup} {call};"));
        assert_eq!(report.diagnostics.len(), 1, "{:?}",report.diagnostics);
        assert_eq!(report.diagnostics[0].code, "SCRIPT_UNAWAITED_PROMISE");
    }
    pass("const p = (sleep(1) as Promise<void>); const q = p; await Promise.resolve(q);");
    pass("await Promise.all([Promise.race([sleep(1), sleep(2)]), Promise.all([sleep(3)])])");
    pass("const p = sleep(1); await p.catch(() => {}).finally(() => {});");
    pass("const p = sleep(1); p.then(() => {});");
    pass("const p = Promise.resolve(1).then(async n => n + 1); const n:number = await p; console.log(n);");
    pass("const a = [1,2].map(async n => n+1); const ns:number[] = await Promise.all(a); console.log(ns);");
    pass("const p = import('node:path'); await Promise.all([p]);");
    pass("const calls=[]; const t=dbg.thread(dbg.pid); for(let i=0;i<17;i++) calls.push(t.backtrace(1)); await Promise.all(calls)");
    pass("const calls=[]; const p=sleep(1); calls.push(p,...[sleep(2)]); await Promise.allSettled(calls)");
    pass("const a=[]; const b=a; b.push(sleep(1)); await Promise.all(a)");
    pass("const a=[sleep(1)]; const b=[...a]; a.length=0; await Promise.all(b)");
    reject("const a=[]; const b=[...a]; a.push(sleep(1)); await Promise.all(b)", "SCRIPT_UNAWAITED_PROMISE");
    reject("const a=[]; a.push(sleep(1)); const b=a; b.length=0; await Promise.all(a)", "SCRIPT_UNAWAITED_PROMISE");
    reject("const a=[sleep(1)]; a[0]=sleep(2); await Promise.all(a)", "SCRIPT_UNAWAITED_PROMISE");
    reject("const calls=[]; calls.push(sleep(1)); await calls", "SCRIPT_UNAWAITED_PROMISE");
    reject("const a=[]; const b=[]; a.push(sleep(1)); await Promise.all(b)", "SCRIPT_UNAWAITED_PROMISE");
    reject("const a=[]; await Promise.all(a); a.push(sleep(1))", "SCRIPT_UNAWAITED_PROMISE");
    reject("const a=[]; a.push(sleep(1)); a.pop(); await Promise.all(a)", "SCRIPT_UNAWAITED_PROMISE");
    for src in [
        "await [sleep(1)]",
        "await Promise.resolve([sleep(1)])",
        "await Promise.all([[sleep(1)]])",
        "await Promise.reject(sleep(1))",
        "await Promise.all([console.log(sleep(1))])",
        "const p=sleep(1); function neverCalled(){p.then(()=>{});} await sleep(2)",
        "const p=sleep(1); const other={all(xs:unknown){}}; await other.all([p]);",
        "const Promise = {race(xs:unknown){}}; await Promise.race([sleep(1)])",
        "const a=sleep(1); const b=sleep(2); await Promise.all([a]);",
        "sleep(1).finally(() => {})",
    ] { reject(src, "SCRIPT_UNAWAITED_PROMISE"); }
}

#[test]
fn promise_result_types_follow_each_input() {
    pass(r#"
        const [s, text] = await Promise.all([dbg.requireSymbol("main"), fmt.gdb("bt")]);
        const addr:bigint = s.address;
        const [sym, sample] = await Promise.all([dbg.requireSymbol("packet"), dbg.snapshot()] as const);
        console.log(sym.address, sample.threads.length);
        const peers = [["A", 1n], ["B", 2n]] as [string, bigint][];
        for (const pair of peers) console.log(pair[1] + 48n);
        const output:string = text;
        const n:number = await Promise.any([Promise.resolve(1), 2]);
        const x:number = await Promise.race([Promise.resolve(1), Promise.resolve(2)]);
        const rows = await Promise.allSettled([dbg.requireSymbol("main"), sleep(1)]);
        const first = rows[0];
        if (first.status === "fulfilled") console.log(first.value.address);
        else console.log(String(first.reason));
    "#);
    reject("const n:string = await Promise.race([Promise.resolve(1)]);", "2322");
    reject("const [a,b] = await Promise.all([sleep(1),fmt.gdb('bt')]); a.trim();", "2339");
    reject("const a = await Promise.allSettled([sleep(1)]); console.log(a[0].value);", "2339");
    reject("await Promise.any(123)", "2345");
    reject("await Promise.race()", "2554");
}

#[test]
fn callback_timers_fail_before_starting_a_step() {
    diagnostic(r#"const bp = dbg.hardwareBreakpointOnce("process_command_ascii", async ({thread}) => {
        await Promise.race([thread.finish(), sleep(3000).then(() => { throw Error("timeout"); })]);
    }); await bp.waitHit(10000);"#, "SCRIPT_WAIT_IN_CALLBACK", "await point.waitHit");
    reject("await dbg.withPauseAll(async () => { await createCompletion().wait(10); });","SCRIPT_WAIT_IN_CALLBACK");
    reject("await dbg.thread(1).withPauseThis(function () { setTimeout(() => {}, 10); });","SCRIPT_WAIT_IN_CALLBACK");
    reject("const bp=dbg.softwareBreakpointOnce('foo', async () => { await bp.waitHit(1); });", "SCRIPT_WAIT_IN_CALLBACK");
    pass("await dbg.withPauseSome([1], async ts => { await Promise.all(ts.map(t => t.nexti())); }); await sleep(1);");
    pass("const sleep = (n:number) => n; await dbg.withPauseAll(() => sleep(1));");
    pass("const later = await dbg.withPauseAll(() => () => sleep(1)); await later();");
}
