//! Expression binding and read-only evaluation. Only the outer entry point can
//! dispatch a call. Neither type resolution nor recursive evaluation can do so.
use super::api::{EvalArgs, Evaluation, Graph, Node, TypeOfVarArgs};
use super::*;
use std::sync::Arc;
use aidbg_expr::{bytecode::LoopBudget, Prepared, Access, DENIED, Expr, Kind, Syntax, needs_frame};
use aidbg_model::{VAddr, VarValue as V};
use symbols::inspect::expression::{Number as N, arithmetic, literal};
mod cache;
pub use cache::ReadCache;
mod capture;
mod value;
use value::*;
mod bindings;
mod evaluate;
mod vm;
mod scan;
mod lookup;
pub use bindings::{Bindings, register};

#[derive(serde::Serialize)]
pub struct Outcome {
    pub result: Option<Evaluation>,
    pub paused: bool,
    pub called: bool,
}
#[derive(Debug)]
pub struct PausedError(String);
impl std::fmt::Display for PausedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for PausedError {}
#[derive(Default)]
struct Types {
    globals_only: bool,
    named: BTreeMap<String, Graph>,
    images: Option<symbols::inspect::ExpressionImages>,
    prepared: bool,
    // Assignments to GDB convenience variables need a self-contained graph.
    export: bool,
}

impl Types {
    // Choose at execution, before acquiring any read stop. Register reads
    // in the same batch must never introduce a lexical scope. Frame expressions
    // and explicit target calls keep their own frame-aware entry points.
    fn gdb(target: &Target, tid:i32) -> Self {
        let globals_only = matches!(target, Target::Live(live) if !live.held(tid) || live.thread_running(tid));
        Self { globals_only, ..Self::default() }
    }

    fn needs_stop(&self, tree:&Syntax) -> bool {
        if self.globals_only { tree.root.plan.reads_register } else { tree.needs_frame }
    }

    // Collect image metadata while the thread is still running. Never bind
    // a lexical name before the selected PC is known (including shadowing).
    fn prepare(&mut self, target: &Target, tid: i32, expr: &Expr) {
        if self.globals_only || self.prepared || !expr.plan.type_frame { return; }
        if let Target::Live(live) = target && live.dwarf.is_empty() && live.thread_running(tid) {
            // Being unable to speculate must not break a short-circuited branch.
            self.prepared = self.images(live, Instant::now() + DEADLINE).is_ok();
        }
    }

    fn validate(&mut self, live:&Live) -> Result<()> {
        if std::mem::take(&mut self.prepared) && let Some(images) = &self.images
            && !images.still_mapped(&live.root)? {
            self.images = None;
            self.named.clear();
        }
        Ok(())
    }

    fn images(&mut self, live: &Live, deadline: Instant) -> Result<&symbols::inspect::ExpressionImages> {
        if self.images.is_none() {
            live.verify()?;
            self.images = Some(symbols::inspect::ExpressionImages::capture(&live.root, deadline)?);
        }
        Ok(self.images.as_ref().unwrap())
    }

    fn lookup(&mut self, t: &Target, s: &str, suggest: bool) -> Result<Graph> {
        let namespace = t.c_types();
        if let Some(graph) = namespace.get(s) { return Ok(graph); }
        // A core may include both BTF and DWARF. Use the same ambiguity
        // checks as the C frontend before accepting either source.
        if let Target::Core(core)=t && core.has_btf(){
            return t.type_source().lookup_type(s,suggest,true).map(|g|namespace.prefer(g))
        }
        use symbols::inspect::type_graph::TypeNameMatch;
        if !self.export && qualified_name(s).0.is_none() {
            let _phase = crate::snapshot_timing::phase("expression_type");
            let mut matches = match t {
                Target::Live(live) if live.dwarf.is_empty() => {
                    let deadline = Instant::now() + DEADLINE;
                    self.images(live, deadline)?.named(s, deadline)?
                }
                _ => t.type_source().type_graphs(s, TypeNameMatch::Expression, true, 0, 5, None)?,
            };
            if matches.len() == 1 {
                return Ok(namespace.prefer(matches.pop().unwrap().1));
            }
            if !suggest && crate::cpp_names::standard_type_alias(s).is_none() {
                return Err(error("no unique DWARF type"));
            }
        }
        t.type_source().lookup_dwarf_type(s, suggest).map(|g|namespace.prefer(g))
    }
}

struct Root {
    graph: Graph,
    binding: Option<symbols::inspect::VariableBinding>,
    // Stable location only. Bounded array snapshots have separate guards
    // and never apply to volatile pointer loads.
    address: Option<u64>,
}

struct Reader<'a> {
    target: &'a mut Target,
    tid: i32,
    frame: u32,
    vars: &'a Bindings,
    roots: cache::Roots,
    sites: Option<Box<cache::Sites>>,
    register_values: Option<BTreeMap<String, Val>>,
    inferred: BTreeMap<u8, Val>,
    types: Types,
    registers: Option<regs::Registers>,
    deadline: Instant,
    cpp: bool,
}
fn parse(target: &Target, s: &str, types: &mut Types) -> Result<Arc<Syntax>> {
    if s.len() > 16384 {
        return Err(error("expression exceeds 16 KiB"));
    }
    // Only the parser knows whether parentheses start an ambiguous cast.
    // Never scan strings or format literals looking for potential type names.
    // Keep successful disambiguations for the reader. A type graph carries
    // neither an address nor a permission to execute a target call.
    let resolved = std::cell::RefCell::new(types);
    let probes = std::cell::RefCell::new(BTreeSet::new());
    Ok(aidbg_expr::syntax_with_types(s, &|name| {
        if resolved.borrow().named.contains_key(name) {
            return true;
        }
        if name.len() > 256 || probes.borrow().len() >= 8 || !probes.borrow_mut().insert(name.to_owned()) {
            return false;
        }
        let Ok(g) = lookup_type(target, name, false, &mut resolved.borrow_mut()) else { return false };
        if matches!(node(&g), Node::Function { .. }) {
            return false;
        }
        resolved.borrow_mut().named.insert(name.to_owned(), g);
        true
    })?)
}
// Context-free syntax has already passed the read-only check. Ambiguous
// casts must still bind and pass that check in the selected target.
fn bind_read(t: &Target, expr: &Prepared<'_>, types: &mut Types) -> Result<Arc<Syntax>> {
    if let Some(tree) = expr.unambiguous() { return Ok(tree.clone()); }
    let tree = parse(t, expr.source(), types)?;
    tree.check(Access::Read)?;
    Ok(tree)
}

impl Target {
    pub fn eval_condition(&mut self, tid: i32, frame: u32, vars: &Bindings, expr: &Prepared<'_>, budget: LoopBudget) -> Result<bool> {
        let result = vm::operand(expr,vars,budget)?;
        if let Some(vm::Output::Scalar(n)) = result { return Ok(n.truth()); }
        let mut types = Types::gdb(self,tid);
        let tree = bind_read(self, expr, &mut types)?;
        types.prepare(self, tid, &tree.root);
        let need = types.needs_stop(&tree);
        self.read_scope(tid, frame, vars, types, need, |r| {
            let value = r.read_operand(&tree.root,result.as_ref())?;
            r.truth(&value)
        }).map(|(value, _)| value)
    }

    fn read_scope<R>(
        &mut self,
        tid: i32,
        frame: u32,
        vars: &Bindings,
        types: Types,
        need: bool,
        run: impl FnOnce(&mut Reader<'_>) -> Result<R>,
    ) -> Result<(R, bool)> {
        let mut pause = None;
        if need && let Target::Live(l) = self {
            l.acquire_batch_read(tid, Instant::now() + DEADLINE)?;
        }
        if need
            && let Target::Live(l) = self
            && l.thread_running(tid)
        {
            let _phase = crate::snapshot_timing::phase("expression_pause");
            pause = l.stop_for_read(tid, Instant::now() + DEADLINE)?
        }
        let timing = crate::snapshot_timing::phase("expression_body");
        let held = timing.as_ref().and_then(|_| match &*self {
            Target::Live(l) if !l.thread_running(tid) => Some(Instant::now()),
            _ => None,
        });
        let mut reader = Reader {
            target: self,
            tid,
            frame,
            vars,
            roots: Default::default(),
            sites: None,
            register_values: None,
            inferred: Default::default(),
            registers: None,
            types,
            deadline: Instant::now() + DEADLINE,
            cpp: false,
        };
        let result = reader.with_cache(need, run);
        if let Some(start) = held {
            let counter = if pause.is_some() { "expression_owned_ns" } else { "expression_already_stopped_ns" };
            crate::snapshot_timing::count_by(counter, start.elapsed().as_nanos() as usize);
        }
        drop(timing);
        let paused = pause.is_some();
        if let Some(scope) = pause {
            let _phase = crate::snapshot_timing::phase("expression_resume");
            reader.target.live()?.release_read(scope)?;
            return result
                .map(|v| (v, true))
                .map_err(|err| Box::new(PausedError(err.to_string())) as _);
        }
        Ok((result?, paused))
    }
    pub fn eval_bound(&mut self, a: &EvalArgs, vars: &Bindings, allow: bool) -> Result<Outcome> {
        let mut types = Types::default();
        let e = parse(self, &a.expr, &mut types)?;
        e.check(if allow {
            Access::AllowCalls
        } else {
            Access::Read
        })?;
        types.prepare(self, a.tid, &e.root);
        if allow && let Kind::Call(f, args) = &e.root.kind {
            if a.frame != 0 || matches!(self, Self::Core(_)) {
                return Err(error("target calls require a live thread at frame 0"));
            }
            let name = match &f.kind {
                Kind::Name(n) if !n.starts_with('$') => n,
                Kind::Cast(_, ty, x) if let Kind::Name(n) = &x.kind => {
                    let signature = self.c_types().resolve(Some(&self.type_source()), aidbg_model::TypeOrigin::Function, n)?;
                    let (params, ret, var) = signature.signature().ok_or("unsupported call ABI")?;
                    let spelled = ty.split_whitespace().collect::<String>();
                    let mut canonical = typename(&return_type(signature.clone())?);
                    canonical.push_str("(*)(");
                    if params.is_empty() {
                        canonical.push_str("void")
                    }
                    if let Node::Function { args, .. } = node(&signature) {
                        canonical.push_str(
                            &args
                                .iter()
                                .map(|i| typename(&at(signature.clone(), *i)))
                                .collect::<Vec<_>>()
                                .join(","),
                        );
                    }
                    canonical.push(')');
                    if var || ret.is_empty() || spelled != canonical.replace(' ', "") {
                        return Err(error(
                            "function pointer cast does not match declared signature",
                        ));
                    }
                    n
                }
                _ => {
                    return Err(error(
                        "unsupported target call: require a unique named C function with a verified ABI",
                    ));
                }
            };
            let (values, paused) =
                self.read_scope(a.tid, a.frame, vars, types, args.iter().any(needs_frame), |r| {
                    args.iter()
                        .map(|x| {
                            let v = r.read(x)?;
                            if v.aggregate() || v.text.is_some() {
                                return Err(error(
                                    "target calls require scalar or pointer arguments",
                                ));
                            }
                            v.finish(r.target)
                        })
                        .collect::<Result<Vec<_>>>()
                })?;
            self.start_expression_call(a.tid, name, &values)?;
            return Ok(Outcome {
                result:None,
                paused,
                called: true,
            });
        }
        let (capture, paused) = self.read_scope(a.tid, a.frame, vars, types, e.needs_frame, |r| {
            r.capture(&e.root,false)
        })?;
        let result = capture.render(self, false)?;
        Ok(Outcome {
            result:Some(result),
            paused,
            called: false,
        })
    }
    pub fn expression_type(&mut self, a: &EvalArgs, vars: &Bindings, full: bool) -> Result<String> {
        let s = a.expr.trim();
        let explicit = ["struct ", "class ", "union ", "enum "]
            .iter().any(|p| s.starts_with(p));
        let mut types = Types::gdb(self,a.tid);
        match lookup_type(self, s, explicit, &mut types) {
            // Keep abstract prototypes for ABI checks. A bare 'whatis'
            // also needs a concrete definition, or a variable in scope.
            Ok(g) if g.info.inline_origin_only && matches!(node(&g),Node::Function{..})
                && !s.contains("::") && self.symbols(s,SymbolMatch::Exact,1)?.is_empty()=>{}
            Ok(g) => return Ok(layout(&g, full)),
            Err(err) if explicit => return Err(err),
            Err(_) => {}
        }
        let e = parse(self, s, &mut types)?;
        types.prepare(self, a.tid, &e.root);
        let need = !types.globals_only && e.root.plan.type_frame;
        let (v, _) =
            self.read_scope(a.tid, a.frame, vars, types, need, |r| r.eval(&e.root, true))?;
        Ok(layout(&v.g, full))
    }
    pub fn eval_many(
        &mut self,
        tid: i32,
        frame: u32,
        vars: &Bindings,
        src: &[Prepared<'_>],
    ) -> Result<Vec<Evaluation>> {
        let mut types = Types::gdb(self,tid);
        let trees = src
            .iter()
            .map(|expr| bind_read(self, expr, &mut types))
            .collect::<Result<Vec<_>>>()?;
        for e in &trees { types.prepare(self, tid, &e.root); }
        let need = trees.iter().any(|e| types.needs_stop(e));
        let (samples, _) = self.read_scope(tid, frame, vars, types, need,
            |r| r.capture_list(&trees))?;
        samples.into_iter().map(|sample| sample.render(self,true)).collect()
    }
}
fn return_type(g: Graph) -> Result<Graph> {
    let Node::Function { returns, .. } = *node(&g) else {
        return Err(error("missing DWARF function signature"));
    };
    Ok(at(g, returns))
}
fn lookup_type(t: &Target, s: &str, suggest: bool, types: &mut Types) -> Result<Graph> {
    named_type(s, &mut |name| types.lookup(t, name, suggest))
}

/// Layout-only lookup from an immutable compilation snapshot. It never
/// falls back to evaluating an expression on an implicitly selected thread.
pub(super) fn prepared_type(source:&TypeSource, namespace:&cdef::Namespace, name:&str, full:bool)->Result<String> {
    use symbols::inspect::type_graph::TypeNameMatch;
    let ty=named_type(name,&mut |s|{
        if let Some(g)=namespace.get(s){return Ok(g)}
        if let TypeSource::Core(core)=source && core.has_btf(){
            return source.resolve_auto_type(s).map(|g|namespace.prefer(g))
        }
        let (module,pattern)=qualified_name(s);
        let mut rows=source.type_graphs(pattern,TypeNameMatch::Expression,true,0,5,module)?;
        if rows.len()==1 {return Ok(namespace.prefer(rows.pop().unwrap().1))}
        source.resolve_auto_type(s).map(|g|namespace.prefer(g))
    });
    let graph=match ty{
        Ok(g)=>g,
        Err(issue)=>{
            let Ok(expr)=aidbg_expr::parse(name) else{return Err(issue)};
            let global=|s:&str|->Result<Graph>{
                if let Some(g)=namespace.declared(aidbg_model::TypeOrigin::Global,s){return Ok(g)}
                Ok(namespace.prefer(source.resolve_global(s)?.graph))
            };
            if let Kind::Name(s)=&expr.kind{
                global(s).map_err(|_|issue)?
            }else{metadata_expression(&expr,&global,Instant::now()+DEADLINE)?}
        }
    };
    Ok(layout(&graph,full))
}

// Resolve only the type of a path from a global. Index values and pointer
// contents never require a target read, even for null or invalid pointers.
fn metadata_expression(e:&Expr,global:&dyn Fn(&str)->Result<Graph>,deadline:Instant)->Result<Graph>{
    let base=|x:&Expr|metadata_expression(x,global,deadline);
    match &e.kind{
        Kind::Name(name)=>global(name),
        Kind::Member(x,arrow,key)=>{
            let g=base(x)?;
            let g=if *arrow{element(g)?.expand(deadline)?}else{g};
            let (_,id,_)=lookup::field(&g,g.root,key,0)?.ok_or_else(||error(format!("{} has no member {key:?}",typename(&g))))?;
            Ok(at(g,id))
        }
        Kind::Index(x,i) if matches!(i.kind,Kind::Literal(_))=>element(base(x)?)?.expand(deadline),
        Kind::Unary(op,x) if op=="*"=>element(base(x)?)?.expand(deadline),
        Kind::Unary(op,x) if op=="&"=>Ok(ptr(base(x)?)),
        _=>Err(error("Use a type, function, global or field path such as ptype ports[0]. Use the gdb tool for other expressions.")),
    }
}

fn named_type(s:&str, lookup:&mut dyn FnMut(&str)->Result<Graph>)->Result<Graph>{
    if s.len() > 1024 || s.matches('*').count() > 32 {
        return Err(error("type name exceeds limit"));
    }
    let s = s
        .trim()
        .trim_start_matches("::")
        .trim_start_matches("const ")
        .trim_end_matches('&')
        .trim();
    if let Some(base) = s.strip_suffix('*') {
        return Ok(ptr(named_type(base,lookup)?));
    }
    let name = s.split_whitespace().collect::<Vec<_>>().join(" ");
    let k = match name.as_str() {
        "void" => return Ok(Graph::simple(Node::Void)),
        "bool" | "_Bool" => "bool",
        "char" | "signed char" => "i8",
        "unsigned char" => "u8",
        "short" | "short int" | "signed short" => "i16",
        "unsigned short" | "unsigned short int" => "u16",
        "int" | "signed" | "signed int" => "i32",
        "unsigned" | "unsigned int" => "u32",
        "long" | "long int" | "long long" | "long long int" | "signed long" => "i64",
        "unsigned long"
        | "unsigned long int"
        | "unsigned long long"
        | "unsigned long long int"
        | "size_t" => "u64",
        "float" => "f32",
        "double" => "f64",
        _ => {
            if s.contains(['(', ')', '$', '[', ']', '+', '.', '-']) {
                return Err(error("expected type name"));
            }
            let mut g = lookup(s)?;
            if matches!(node(&g), Node::Scalar { .. }) {
                let root = g.root;
                g.info_mut().aliases.insert(root, s.into());
            }
            return Ok(g);
        }
    };
    let mut g = scalar(k);
    g.info_mut().aliases.insert(0, name);
    Ok(g)
}
