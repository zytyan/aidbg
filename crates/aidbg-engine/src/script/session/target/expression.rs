//! Expression binding and read-only evaluation. Only the outer entry point can
//! dispatch a call. Neither type resolution nor recursive evaluation can do so.
use super::api::{EvalArgs, Evaluation, Graph, Node, TypeOfVarArgs};
use super::*;
use aidbg_expr::{Access, DENIED, Expr, Kind};
use aidbg_model::{VAddr, VarValue as V};
use symbols::inspect::expression::{Number as N, arithmetic, literal};
mod value;
use value::*;
mod bindings;
mod evaluate;
mod lookup;
pub use bindings::{Bindings, Export, Import, register};

#[derive(serde::Serialize)]
pub struct Outcome {
    pub result: Evaluation,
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
struct Reader<'a> {
    target: &'a mut Target,
    tid: i32,
    frame: u32,
    vars: &'a Bindings,
    roots: BTreeMap<String, Graph>,
    types: BTreeMap<String, Graph>,
    deadline: Instant,
    cpp: bool,
}
fn parse(target: &Target, s: &str) -> Result<Expr> {
    if s.len() > 16384 {
        return Err(error("expression exceeds 16 KiB"));
    }
    // Only the parser knows whether parentheses start an ambiguous cast.
    // Never scan strings or format literals looking for potential type names.
    let cache = std::cell::RefCell::new(BTreeMap::<String, bool>::new());
    let tree = aidbg_expr::parse_with_types(s, &|name| {
        if let Some(&resolved) = cache.borrow().get(name) {
            return resolved;
        }
        if name.len() > 256 || cache.borrow().len() >= 8 {
            return false;
        }
        let found = target
            .type_source()
            .resolve_dwarf_type(name)
            .is_ok_and(|g| !matches!(node(&g), Node::Function { .. }));
        cache.borrow_mut().insert(name.into(), found);
        found
    })?;
    Ok(tree)
}
fn needs_frame(e: &Expr) -> bool {
    match &e.kind {
        Kind::Name(n) => n.strip_prefix('$').is_none_or(register),
        Kind::SizeType(_) | Kind::Literal(_) => false,
        Kind::Call(f, args) => !matches!(f.kind, Kind::Name(_)) || args.iter().any(needs_frame),
        Kind::Binary(op, a, b) if op == "&&" || op == "||" => {
            needs_frame(a) || (a.truth() != Some(op == "||") && needs_frame(b))
        }
        Kind::Conditional(a, b, c) => {
            needs_frame(a)
                || match a.truth() {
                    Some(true) => needs_frame(b),
                    Some(false) => needs_frame(c),
                    None => needs_frame(b) || needs_frame(c),
                }
        }
        _ => e.children().into_iter().any(needs_frame),
    }
}
impl Target {
    fn read_scope<R>(
        &mut self,
        tid: i32,
        frame: u32,
        vars: &Bindings,
        need: bool,
        run: impl FnOnce(&mut Reader<'_>) -> Result<R>,
    ) -> Result<(R, bool)> {
        let mut pause = None;
        if need
            && let Target::Live(l) = self
            && l.thread_running(tid)
        {
            pause = Some(l.pause_scope(Some(vec![tid]), Instant::now() + DEADLINE)?)
        }
        let result = run(&mut Reader {
            target: self,
            tid,
            frame,
            vars,
            roots: Default::default(),
            types: Default::default(),
            deadline: Instant::now() + DEADLINE,
            cpp: false,
        });
        let paused = pause.is_some();
        if let Some(scope) = pause {
            self.live()?.release_scope(scope)?;
            return result
                .map(|v| (v, true))
                .map_err(|err| Box::new(PausedError(err.to_string())) as _);
        }
        Ok((result?, paused))
    }
    pub fn eval_bound(&mut self, a: &EvalArgs, vars: &Bindings, allow: bool) -> Result<Outcome> {
        let e = parse(self, &a.expr)?;
        e.check(if allow {
            Access::AllowCalls
        } else {
            Access::Read
        })?;
        if allow && let Kind::Call(f, args) = &e.kind {
            if a.frame != 0 || matches!(self, Self::Core(_)) {
                return Err(error("target calls require a live thread at frame 0"));
            }
            let name = match &f.kind {
                Kind::Name(n) if !n.starts_with('$') => n,
                Kind::Cast(_, ty, x) if let Kind::Name(n) = &x.kind => {
                    let signature = self.type_source().resolve_dwarf_type(n)?;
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
                            "function pointer cast does not match DWARF signature",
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
                self.read_scope(a.tid, a.frame, vars, args.iter().any(needs_frame), |r| {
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
            let result = self.evaluate_call(a.tid, name, &values)?;
            return Ok(Outcome {
                result,
                paused,
                called: true,
            });
        }
        let (result, paused) = self.read_scope(a.tid, a.frame, vars, needs_frame(&e), |r| {
            r.read(&e)?.finish(r.target)
        })?;
        Ok(Outcome {
            result,
            paused,
            called: false,
        })
    }
    pub fn expression_type(&mut self, a: &EvalArgs, vars: &Bindings, full: bool) -> Result<String> {
        let s = a.expr.trim();
        match resolve_type(self, s) {
            Ok(g) => return Ok(layout(&g, full)),
            Err(err)
                if ["struct ", "class ", "union ", "enum "]
                    .iter()
                    .any(|p| s.starts_with(p)) =>
            {
                return Err(err);
            }
            Err(_) => {}
        }
        let e = parse(self, s)?;
        let (v, _) =
            self.read_scope(a.tid, a.frame, vars, needs_frame(&e), |r| r.eval(&e, true))?;
        Ok(layout(&v.g, full))
    }
    pub fn eval_many(
        &mut self,
        tid: i32,
        frame: u32,
        vars: &Bindings,
        src: &[&str],
    ) -> Result<Vec<Evaluation>> {
        let trees = src
            .iter()
            .map(|s| {
                let e = parse(self, s)?;
                e.check(Access::Read)?;
                Ok(e)
            })
            .collect::<Result<Vec<_>>>()?;
        self.read_scope(tid, frame, vars, trees.iter().any(needs_frame), |r| {
            trees.iter().map(|e| r.read(e)?.display(r.target)).collect()
        })
        .map(|r| r.0)
    }
}
fn return_type(g: Graph) -> Result<Graph> {
    let Node::Function { returns, .. } = *node(&g) else {
        return Err(error("missing DWARF function signature"));
    };
    Ok(at(g, returns))
}
fn resolve_type(t: &Target, s: &str) -> Result<Graph> {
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
        return Ok(ptr(resolve_type(t, base)?));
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
            let mut g = t.type_source().resolve_dwarf_type(s)?;
            if matches!(node(&g), Node::Scalar { .. }) {
                g.info.aliases.insert(g.root, s.into());
            }
            return Ok(g);
        }
    };
    let mut g = scalar(k);
    g.info.aliases.insert(0, name);
    Ok(g)
}
