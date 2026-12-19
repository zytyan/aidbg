// Select examples by the receiver type and operation, never by matching error text.
use super::*;

pub(super) type MissingCall = std::cell::Cell<Option<(usize, Ty)>>;

// Only repeat short names and dotted paths. Replaying a call or an index expression
// in a suggested fix could perform an operation twice.
#[derive(Clone, Copy, Default)]
pub(super) struct Site<'a> {
    pub(super) path: Option<&'a str>,
    argument: Option<&'a str>,
    pub(super) missing_call: Option<&'a MissingCall>,
}

impl<'a> Site<'a> {
    pub(super) fn new(src: &'a str, expr: &Expression<'_>, argument: Option<&'a str>) -> Self {
        let path = expr.span().source_text(src);
        let simple = path.len() <= 80 && path.split('.').all(|part| {
            !part.is_empty() && !part.as_bytes()[0].is_ascii_digit()
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$'))
        });
        Self { path: simple.then_some(path), argument, missing_call: None }
    }

    pub(super) fn field(self) -> &'a str { self.path.unwrap_or("field") }

    pub(super) fn nullable(self, key:&str, kind:&str) -> String {
        if let Some(name) = self.path && !name.contains('.') {
            return format!("'{name}' may be {kind}. Before accessing '{key}' add if ({name} == null) throw Error('missing {name}');");
        }
        format!("The receiver of '{key}' may be {kind}. Save the result in a local variable and check if (value != null) before using it.")
    }

    pub(super) fn member(self, receiver:&str, key:&str) -> String {
        let hit = self.path.unwrap_or("hit");
        match (receiver,key) {
            ("Debugger","getSymbol"|"symbol"|"lookupSymbol"|"getSymbolAddress"|"resolveSymbol") |
            ("TypeSystem","sym"|"global"|"symbol"|"getSymbol"|"resolveSymbol")
                if self.argument.is_some() || self.missing_call.is_none() || key == "global" => {
                let name = self.argument.unwrap_or("name");
                return format!(" Use const sym = await dbg.requireSymbol({name}); For typed fields use m.fromDwarf(typeName).at(sym.address). For optional symbols use await dbg.findSymbol({name}) and check for null.");
            }
            ("StackFrame","function"|"address") => {
                let frame = self.path.unwrap_or("frame");
                return format!(" Use {frame}.symbol for the optional function name and {frame}.pc for the bigint address.");
            }
            ("Instruction","line"|"file"|"sourceLine"|"fileLine"|"source") => {
                let insn = self.path.unwrap_or("instruction");
                return format!(" Use console.log(await dbg.addrToLine({insn}.address)); Missing source information returns null.");
            }
            ("BreakpointHit"|"WatchpointHit"|"SignalHit","registers"|"regs") =>
                return format!(" Use await {hit}.thread.readRegisters() in an async callback."),
            ("BreakpointHit"|"WatchpointHit"|"SignalHit","frames"|"backtrace") =>
                return format!(" Call await {hit}.thread.backtrace() inside the callback."),
            ("BreakpointHit"|"WatchpointHit"|"SignalHit","inspect"|"locals") =>
                return format!(" Use console.log(await {hit}.thread.locals()) inside the callback."),
            ("BreakpointHit"|"WatchpointHit","disable"|"remove") =>
                return format!(" Use {hit}.breakpoint.{key}() inside the callback."),
            ("Thread"|"ControlledThread"|"PausedThread","name") =>
                " Use await fmt.gdb(\"info threads\") to print thread names. Thread exposes tid and status.",
            ("Debugger","gdb") => " Use const text = await fmt.gdb(\"info threads\") to print and return the output. For structured stacks use console.log(await dbg.backtraceAll()).",
            ("Debugger","frames"|"backtrace"|"bt"|"inspect") =>
                " Use console.log((await dbg.backtraceAll()).threads) for stacks. Temporary stops are released before symbol lookup.",
            ("Debugger","signal") => " To inspect a pending signal use console.log(dbg.thread(tid).pendingSignal()). To observe future deliveries use dbg.onSignal(name, callback) and choose at most one action per hit.",
            ("Debugger","globals") => " Use await dbg.requireSymbol(name) for a target symbol. Use $.name for an earlier script export.",
            ("Debugger"|"BreakpointHit"|"WatchpointHit"|"SignalHit","emit"|"print") |
            ("Console","error") => " Use console.log(value) for script output, including bigint. Use dbg.stringify(value) for JSON text.",
            ("Console"|"Debugger","hexdump") => " Use console.log(fmt.hexdump(bytes)) with a Uint8Array.",
            ("Thread"|"ControlledThread"|"PausedThread","registers"|"regs"|"getRegisters") =>
                return format!(" Use await {}.readRegisters() for a snapshot or await fmt.registers() for display.", self.path.unwrap_or("t")),
            ("Thread"|"ControlledThread"|"PausedThread","fullRegisters") =>
                return format!(" Use await {}.readFullRegisters() for a snapshot.", self.path.unwrap_or("t")),
            ("Thread","writeRegisters") =>
                " Use await t.withPauseThis(async paused => { await paused.writeRegisters(patch); }) to modify registers.",
            ("Debugger","softwareWatchpoint"|"softwareWatchpointOnce") =>
                " Only hardware watchpoints are supported. Use dbg.hardwareWatchpoint or dbg.hardwareWatchpointOnce.",
            ("Debugger","sleep") => " Outside pause and hit callbacks use await sleep(100). For a completion use await done.wait(1000).",
            ("TypeSystem"|"Debugger","readPointer"|"readPtr") | ("MemoryView","readPtr") =>
                " Use const addr = dbg.memory.readPointer(slot); if (addr !== 0n) console.log(addr);",
            ("MemoryView","readU64"|"readU32"|"readU16"|"readU8") =>
                return format!(" Use dbg.memory.readUint{}(address). For a pointer use dbg.memory.readPointer(address).",&key[5..]),
            ("Debugger","setBreakpoint"|"probe"|"bp"|"break"|"breakpoint"|"tbreak"|"hbreak") => {
                let method = if key == "hbreak" { "hardwareBreakpoint" } else { "softwareBreakpoint" };
                return format!(r#" For repeated hits use dbg.hardwareBreakpoint and complete after the desired hit. For one hit on a running target use const bp = dbg.{method}Once(name, hit => console.log(hit.thread.tid)); if (!await bp.waitHit(1000)) console.log("timeout");"#);
            }
            ("Debugger"|"Thread","interrupt"|"pause"|"withPause"|"pauseThread"|"pauseAll"|"resume"|"resumeAll"|"resumeThread"|"continue") =>
                " Attached services normally keep running. For stacks use console.log(await dbg.backtraceAll()). For a short stop use await dbg.thread(tid).withPauseThis(t => t.backtrace(8)). The callback releases its temporary stop. Only for a paused launch use await fmt.gdb(\"continue\") after setup.",
            ("Thread"|"ControlledThread"|"PausedThread","withPauseAll"|"withPauseSome") =>
                " Use await dbg.backtraceAll() for stacks. If a shared stop is essential use await dbg.withPauseSome(tids, ts => ts.map(t => t.tid)).",
            ("Debugger","withPauseThis") => " Use await dbg.thread(tid).withPauseThis(t => t.backtrace(8)). Return from the callback before asking for input.",
            ("SignalHit","passToTarget") =>
                " Inspect hit.signalName first. Choose at most one hit.setDecisionForCallbackEnd(action) per hit. Delivery can terminate the target. Omit the call to leave the signal pending.",
            ("Thread"|"ControlledThread"|"PausedThread","passToTarget") =>
                " Inspect t.pendingSignal() and await t.backtrace(8) first. Outside callbacks choose t.deliverSignalAndResume(), t.discardSignalAndStayPaused() or t.discardSignalAndResume(). Delivery can terminate the target.",
            ("Breakpoint"|"PendingBreakpoint"|"BreakpointOnce"|"PendingBreakpointOnce"|"Watchpoint","tid"|"threads") =>
                " Use bp.listMatchingThreadIdsNow() for the current scope, or hit.thread.tid for a hit.",
            ("Debugger","waitOutput") => " Use const out = await dbg.process.waitOutput({timeoutMs:1000}); if (!out.timedOut) console.log(out.stdout);",
            ("Debugger","prepare") => " Scratchpad is prepared by default. Use await dbg.preloadDwarf() for DWARF or await dbg.prepareScratchPad() for scratchpad.",
            ("Thread"|"ControlledThread"|"PausedThread"|"BreakpointHit"|"WatchpointHit","ask") =>
                " Return the data from the pause callback first. Then use await dbg.ask({data}, 10000) outside the callback so the target can run while you think.",
            ("Thread"|"ControlledThread"|"PausedThread","nextCall") => " Inside a control callback use await t.runToCall() to stop on the call or await t.runToAndEnterCall() to enter it.",
            ("Thread"|"ControlledThread"|"PausedThread","nextBranch") => " Inside a control callback use await t.runToBranch(). The current PC counts if it matches.",
            (_, "condition") if receiver.contains("BreakpointOptions") => " Filter inside the callback, e.g. hit => { if (hit.thread.tid !== dbg.pid) return; console.log(hit.thread.tid); }.",
            (_, "timeoutMs"|"limit") if receiver.contains("BreakpointOptions") => " Use const done = createCompletion(); let hits = 0; before setup. In the callback use if (++hits === 3) done.complete(); Outside it check await done.wait(1000) and remove the probe in finally.",
            ("BreakpointHit"|"WatchpointHit"|"object","hitCount") => " Declare let hits = 0 before installing the point and use ++hits after filtering in the callback.",
            ("Breakpoint"|"PendingBreakpoint","waitHit") => " Only Once probes have waitHit(timeoutMs). For repeated hits use createCompletion() and remove the point in finally.",
            ("BreakpointOnce"|"PendingBreakpointOnce","waitHits"|"wait") => " Use if (!await point.waitHit(1000)) console.log(\"timeout\");",
            ("Debugger"|"Breakpoint"|"PendingBreakpoint"|"Thread","waitHits"|"waitStops"|"waitThreadStop"|"continueForStop"|"nextHit"|"events") =>
                " Create const done = createCompletion() before setup, call done.complete() after collecting it, check await done.wait(1000) outside the callback and remove the probe in finally.",
            ("MemoryView","read") => " Use const bytes = dbg.memory.readBytes(address, length); console.log(fmt.hexdump(bytes)); For a C string use dbg.memory.readCString(address, maxLen).",
            ("MemoryMapping","base") => " Use mapping.start and mapping.end.",
            ("Thread"|"Debugger","step"|"stepi"|"next"|"nexti"|"runToCall"|"runToBranch"|"runToAndEnterCall"|"until"|"runToAddress"|"finish") => {
                let action = step(key);
                let thread = if receiver=="Thread" { self.path.unwrap_or("dbg.thread(tid)") } else { "dbg.thread(tid)" };
                return format!(" Use await {thread}.withPauseThis(t => t.{action}). Use stepi/nexti for machine instructions. Return from the callback before waiting for input.");
            }
            ("AidbgGlobals",_) => " Export the binding from a successful script in this session before reading it through $.",
            ("Promise",_) => " Await the result first, then check for a missing value before reading its fields.",
            _ => ""
        }.to_owned()
    }
}

fn step(key:&str) -> String {
    match key {
        "step" => "step()".into(),
        "next" => "next()".into(),
        "until" => "until(42)".into(),
        "runToAddress" => "runToAddress(address)".into(),
        _ => format!("{key}()")
    }
}

pub(super) fn unknown(name:&str, exported:bool)->String {
    if exported { return format!("'{name}' was exported earlier in this session. Use $.{name}."); }
    let hint=match name {
        "print" => " Use console.log(value) or fmt.print(value).",
        "Buffer"|"TextDecoder" => " Use console.log(fmt.hexdump(bytes)) for a Uint8Array. For a C string use dbg.memory.readCString(address, maxLen).",
        "require" => " Use the shell tool for source files and logs. For debugger file APIs see docs({section: \"all\"}).",
        "target"|"proc"|"sym" => " For a target symbol use const s = await dbg.requireSymbol(name); console.log(s.address);",
        "process" => " Use dbg.pid for the target PID and await dbg.waitExit(1000) to observe its exit.",
        "BreakpointHit" => " Use import type { BreakpointHit } from 'aidbg', or let the callback infer its parameter.",
        "gdb" => " Use const text = await fmt.gdb(\"info threads\") to print and return the output.",
        _ => " Declare it in this script. Earlier scripts expose only their exports through $."
    };
    format!("Cannot find name '{name}'.{hint}")
}

// Bound diagnostic output for recursive DWARF layouts, large records and unions.
pub(super) fn describe(t:&Ty) -> String {
    fn render(t:&Ty, depth:u8) -> String {
        if depth == 0 { return t.label() }
        let part = |t:&Ty| render(t,depth-1);
        match t {
            Ty::Fn(f) => format!("({}) => {}", f.args.iter().take(4).map(part).collect::<Vec<_>>().join(", "), part(&f.result)),
            Ty::Object(o) => format!("{{{}}}",o.iter().take(5).map(|(k,t)|format!("{k}: {}",part(t))).collect::<Vec<_>>().join(", ")),
            Ty::Named(n,args) if !args.is_empty() => format!("{n}<{}>",args.iter().take(3).map(part).collect::<Vec<_>>().join(", ")),
            Ty::Union(arms) => arms.iter().take(5).map(part).collect::<Vec<_>>().join(" | "),
            _ => t.label()
        }
    }
    let s=render(t,2);
    if s.len()>180 {format!("{}…",&s[..s.floor_char_boundary(180)])} else {s}
}

pub(super) fn call<'a>(c:&'a CallExpression<'_>) -> &'a str {
    match &c.callee {
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        Expression::Identifier(id) => id.name.as_str(),
        _ => "call"
    }
}

pub(super) fn usage(receiver:&str,method:&str) -> &'static str {
    match (receiver,method) {
        ("Debugger","softwareBreakpoint"|"hardwareBreakpoint"|"softwareBreakpointOnce"|"hardwareBreakpointOnce"|"pendingBreakpointOnce") => " The callback receives one hit. Use await hit.thread.readRegisters() or await hit.thread.backtrace() and return.",
        ("Debugger","onSignal") => " Use a callback with one hit parameter. Read hit.signalName and hit.thread. A signal left undecided stays pending.",
        ("SignalHit","setDecisionForCallbackEnd") => " Choose one of \"deliverAndResume\", \"discardAndStayPaused\" or \"discardAndResume\". Delivery may terminate the target.",
        ("Completion","wait") => " Supply a timeout in milliseconds. Outside the callback use if (await done.wait(1000)) { console.log(result) } else { console.log('timeout') }.",
        ("Debugger","findSymbol") => " Use const s = await dbg.findSymbol(name); if (s) console.log(s.address);",
        ("Debugger","requireSymbol") => " Use const s = await dbg.requireSymbol(name); console.log(s.address);",
        ("MemoryView","readBytes") => " Use dbg.memory.readBytes(address, length) with a bigint address and a number of bytes.",
        (n,"at") if n.starts_with("Type.") => " For a C descriptor use type.at(address) with a bigint address from a checked symbol or pointer.",
        ("TypeSystem","fromDwarf") => " Use m.fromDwarf(\"TypeName\").at(address). Check names with m.findTypes(\"TypeName\").",
        ("Thread"|"ControlledThread"|"PausedThread","backtrace") => " Pass a frame count, e.g. await hit.thread.backtrace(8). For all threads use await dbg.backtraceAll().",
        ("Thread"|"ControlledThread"|"PausedThread","withPauseThis") => " Use const frames = await dbg.thread(tid).withPauseThis(t => t.backtrace(8)); console.log(frames);",
        _ => ""
    }
}

pub(crate) fn unsupported(reason:&str) -> String {
    let hint = match reason {
        "target type unavailable" => "Use a literal name in m.fromDwarf(\"TypeName\") or m.fromBtf(\"TypeName\"). Load debug information in a separate script first. For DWARF names use console.log(m.findTypes(\"TypeName\"));",
        "destructuring assignment" => "Declare new bindings with const {length} = packet; console.log(length.$read()); For existing locals assign each one separately.",
        "untyped parameter" => "Add a parameter type, e.g. (address: bigint) => dbg.memory.readUint32(address), or inline the callback where the debugger API can infer it.",
        "recursive return type" => "Add an explicit return type, e.g. function walk(n: number): number { return n ? walk(n - 1) : 0; }",
        "unresolved local" => "Declare the local before using it. For earlier script exports use $.name.",
        "constructor" => "Use the supported QuickJS built-ins. For byte buffers use new Uint8Array(size).",
        "object spread"|"computed C field"|"unresolved C field spread"|"C field method" => "List fields explicitly. For a known C layout use m.fromDwarf(\"TypeName\").",
        "C argument spread"|"C signature spread" => "List the signature explicitly, e.g. m.function({args: [m.i32()], returns: m.i32()}).",
        "iteration" => "For a C array check its length and use a bounded numeric index. For a JS array use for (const item of items) { console.log(item) }.",
        _ => "Split this expression into typed local variables or use a simpler statement."
    };
    if reason=="target type unavailable" { return format!("Target layout unavailable during checking. {hint}"); }
    format!("Unsupported {reason}. {hint}")
}
