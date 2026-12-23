pub(crate) mod hints;
mod exports;
mod native;
mod promises;
mod shape;
mod suggest;
use crate::{compiler::Report, types::*};
use oxc_ast::ast::*;
use oxc_semantic::{AstNodes, Scoping, SymbolId};
use oxc_span::{GetSpan, Span};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Default)]
struct Env {
    types: HashMap<SymbolId, Ty>,
    // An entry means at least one path reaching here already made a decision.
    decided: HashSet<SymbolId>,
}

pub struct Checker<'s> {
    src: &'s str,
    api: &'s Contract,
    local: &'s mut Contract,
    scope: &'s Scoping,
    nodes: &'s AstNodes<'s>,
    // A forward reference without a return annotation needs the body once.
    // None marks an inference in progress, including mutual recursion.
    inferred_functions: HashMap<SymbolId, Option<Ty>>,
    out: &'s mut Report,
    pub script:u64,
    default_export:Option<Ty>,
    pub targets: HashMap<u32, Ty>,
    pub expressions: HashMap<Span,String>,
    env: Env,
    signal_owners: HashMap<SymbolId, SymbolId>,
    returns: Vec<Ty>,
    depth: usize,
    member_depth:usize,
    controlled_depth: Option<usize>,
    operation: bool,
    pending: HashSet<Span>,
    array_owners: HashMap<SymbolId, SymbolId>,
    array_promises: HashMap<SymbolId, HashSet<Span>>,
}

impl<'s> Checker<'s> {
    pub fn new(
        src: &'s str,
        api: &'s Contract,
        local: &'s mut Contract,
        scope: &'s Scoping,
        nodes: &'s AstNodes<'s>,
        out: &'s mut Report,
    ) -> Self {
        Self {
            src,
            api,
            local,
            scope,
            nodes,
            inferred_functions: HashMap::new(),
            out,
            default_export:None,script:0,
            targets: HashMap::new(),
            expressions: HashMap::new(),
            env: Env::default(),
            signal_owners: HashMap::new(),
            returns: vec![],
            depth: 0,member_depth:0,controlled_depth:None,
            operation: false,
            pending: HashSet::new(),
            array_owners: HashMap::new(),
            array_promises: HashMap::new(),
        }
    }
    fn err(&mut self, span: Span, code: &str, msg: impl Into<String>) -> Ty {
        self.out.error(self.src, span, code, msg);
        Ty::Error
    }
    fn skip(&mut self, span:Span, reason: &str) -> Ty {
        self.out.skip(span,reason);
        Ty::Gap
    }
    fn resolve(&self, t: &Ty) -> Ty {
        self.api.resolve(&self.local.resolve(t))
    }
    fn symbol(&self, id: &IdentifierReference<'_>) -> Option<SymbolId> {
        self.scope.get_reference(id.reference_id.get()?).symbol_id()
    }
    fn bind(&mut self, pat: &BindingPattern<'_>, ty: Ty) {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                if let Some(k) = id.symbol_id.get() {
                    if !self.scope.symbol_is_mutated(k)
                        && ty.items().iter().any(
                            |v| matches!(self.resolve(v), Ty::Named(n,_) if n=="SignalHit" || n=="PendingSignal"),
                        )
                    {
                        self.signal_owners.insert(k, k);
                    }
                    self.env.types.insert(k, ty);
                }
            }
            BindingPattern::ArrayPattern(p) => {
                for (i, el) in p.elements.iter().enumerate() {
                    let Some(v) = el.as_binding_pattern() else { continue };
                    let item = match &ty {
                        Ty::Named(n, items) if n == "Tuple" => items.get(i).cloned().unwrap_or(Ty::Undefined),
                        _ => self.element(&ty,v.span()),
                    };
                    self.bind(v, item)
                }
            }
            BindingPattern::ObjectPattern(p) => {
                for v in &p.properties {
                    if let Some(key) = v.key.static_name() {
                        let t = self.property(&ty, &key.display().to_string(), v.span, false);
                        self.bind(&v.value, t)
                    }
                }
            }
            _ => self.out.skip(pat.span(),"binding pattern"),
        }
    }
    fn element(&mut self, t: &Ty,span:Span) -> Ty {
        self.element_at(t,span,0)
    }
    fn element_at(&mut self,t:&Ty,span:Span,depth:usize)->Ty{
        if depth>=16 { return self.skip(span,"recursive iterable"); }
        match self.resolve(t) {
            Ty::Named(n, args) if matches!(n.as_str(), "Array" | "AsyncIterableIterator") => {
                args.first().cloned().unwrap_or(Ty::Unknown)
            }
            Ty::Union(items)=>Ty::union(items.iter().map(|v|self.element_at(v,span,depth+1))),
            Ty::Named(n, items) if n == "Tuple" => Ty::union(items),
            Ty::Named(n, _) if n == "Uint8Array" => Ty::Number,
            Ty::Named(n, _) if n == "Map" => Ty::of("Array", Ty::Any),
            Ty::Any => Ty::Any,
            Ty::Error => Ty::Error,
            _ => self.skip(span,"iteration"),
        }
    }
    fn accepts(&self, got: &Ty, want: &Ty, depth: usize) -> bool {
        use Ty::*;
        if depth > 16 {
            return false;
        }
        let fits = |a:&Ty, b:&Ty| self.accepts(a, b, depth + 1);
        if matches!(got, Any | Gap | Error) || matches!(want, Any | Gap | Unknown) || got == want {
            return true;
        }
        let (got, want) = (&self.resolve(got), &self.resolve(want));
        if got == want || matches!(want, Gap|Any|Unknown) || matches!(got,Gap|Any|Error) {
            return true;
        }
        match (got, want) {
            (Object(_),Named(n,_)) if n=="object"=>true,
            (Literal(_), b) if !matches!(b,Union(_)|Literal(_))=> fits(&got.wide(),b),
            (Object(_),Intersection(parts))=>{
                if let Some((i,arms))=parts.iter().enumerate().map(|(i,v)|(i,self.resolve(v))).find(|(_,v)|matches!(v,Union(_))) {
                    arms.items().iter().any(|v|{let mut all=parts.clone();all[i]=v.clone();self.accepts(got,&Intersection(all),depth+1)})
                }else{self.shape(want,0).is_some_and(|f|self.accepts(got,&Object(f),depth+1))}
            },
            (_,Named(n,_)) if n=="object" && !matches!(got,Union(_))=>matches!(got,Named(..)|Object(_)|Fn(_)|Intersection(_)),
            (_,Named(n,a)) if n=="Readonly"=>a.first().is_some_and(|x|fits(got,x)),
            (a, Intersection(parts))=>parts.iter().all(|p|fits(a,p)),
            (Intersection(parts),b)=>parts.iter().any(|p|fits(p,b)),
            (Union(a), b) => a.iter().all(|a| fits(a, b)),
            (a, Union(b)) => b.iter().any(|b| fits(a, b)),
            (_, Object(p)) if p.is_empty() => !matches!(got, Null | Undefined | Void | Unknown),
            (Named(..), Object(fields)) => fields.iter().all(|(k, v)| {
                self.api
                    .member(got, k, 0)
                    .is_some_and(|w| self.accepts(&w, v, depth + 1))
            }),
            (_, Named(n, _)) if matches!(n.as_str(), "T" | "U" | "F" | "V") => true,
            (Named(a, _), Named(b, _)) if b == "Type.Base" || b == "Value.Base" => {
                a.starts_with(b.split('.').next().unwrap())
            }
            (Named(a, _), Named(b, _)) if a == "Array" && b == "Tuple" => true,
            (Named(a, items), Named(b, arg)) if a == "Tuple" && b == "Array" =>
                arg.first().is_some_and(|t| items.iter().all(|item| fits(item, t))),
            (Named(a,_), Named(b,_)) if a=="Promise" && b=="PromiseLike"=>true,
            (Named(a, v), Named(b, w)) => a == b && v.iter().zip(w).all(|(a, b)| fits(a, b)),
            (Object(o), Object(p)) => {
                o.iter().all(|(k, v)| p.get(k).is_some_and(|w| fits(v, w)))
                    && p.iter()
                        .all(|(k, v)| o.contains_key(k) || v.items().contains(&Undefined))
            }
            (Object(o), Named(n, _)) if n=="Partial" => {
                self.shape(want,0).is_some_and(|shape| o.iter().all(|(key,v)| {
                    // A computed field is resolved by the host at runtime.
                    if key == "[]" { shape.values().any(|w|fits(v,w)) }
                    else { shape.get(key).is_some_and(|w|fits(v,w)) }
                }))
            }
            (Object(o), Named(n, args)) if n=="Record" => o.values().all(|v|args.get(1).is_none_or(|w|fits(v,w))),
            (Object(o), Named(n, _)) => {
                n == "object" || (self.api.interfaces.get(n).or_else(||self.local.interfaces.get(n)).is_some_and(|(fields,_)|
                    fields.iter().all(|(k,v)|o.contains_key(k)||v.items().contains(&Undefined)||matches!(v,Fn(_)|Overloads(_))))
                    && o.iter().all(|(k, v)| self.api.member(want,k,0).or_else(||self.local.member(want,k,0)).is_some_and(|w|fits(v,&w))))
            }
            (Fn(f), Fn(g)) => {
                f.required <= g.args.len()
                    && f.args.iter().zip(&g.args).all(|(a, b)| fits(b, a))
                    && (g.result == Void || fits(&f.result, &g.result))
            }
            _ => false,
        }
    }
    fn annotation(&mut self,ann:&TSType<'_>)->Ty{
        let t=read_type(self.src,ann);
        self.special_type(&t,ann.span(),0)
    }
    fn special_type(&mut self,ty:&Ty,span:Span,depth:u8)->Ty{
        let Ty::Named(n,a)=ty else{return ty.clone()};
        if depth>16 || a.is_empty(){return ty.clone()}
        match n.as_str(){
            "__typeof"=>{
                let path=a[0].label();
                let mut parts=path.split('.');
                let name=parts.next().unwrap();
                let mut t=self.env.types.iter().find(|(k,_)|self.scope.symbol_name(**k)==name).map(|(_,t)|t.clone())
                    .or_else(||self.api.globals.get(name).cloned()).unwrap_or(Ty::Unknown);
                for key in parts{t=self.property(&t,key,span,false)}
                t
            }
            "__index" if a.len()==2=>{
                let base=self.special_type(&a[0],span,depth+1);
                self.property(&base,a[1].label().trim_matches('"'),span,false)
            }
            "ReturnType"=>match self.special_type(&a[0],span,depth+1) {
                Ty::Fn(f)=>f.result,
                _=>Ty::Unknown
            }
            _=>ty.clone()
        }
    }
    fn property(&mut self, base:&Ty,key:&str,span:Span,optional:bool)->Ty {
        self.property_at(base,key,span,optional,hints::Site::default())
    }
    fn property_at(&mut self,base:&Ty,key:&str,span:Span,optional:bool,site:hints::Site<'_>)->Ty{
        if self.member_depth>=24 {return self.err(span,"2589","Type is too deeply nested or circular")}
        self.member_depth+=1;
        let result=self.property_inner(base,key,span,optional,site);
        self.member_depth-=1;
        result
    }
    fn property_inner(&mut self, base: &Ty, key: &str, span: Span, optional: bool, site:hints::Site<'_>) -> Ty {
        use Ty::*;
        let t = self.resolve(base);
        if let Literal(_)=&t { return self.property_at(&t.wide(),key,span,optional,site); }
        if let Intersection(parts)=&t && let Some(arms)=parts.iter().find_map(|p|if let Union(a)=p {Some(a)}else{None}) {
            let expanded=Ty::union(arms.iter().map(|a| Ty::Intersection(parts.iter().map(|p| if matches!(p,Union(_)){a.clone()}else{p.clone()}).collect())));
            return self.property_at(&expanded,key,span,optional,site);
        }
        if let Named(n,a)=&t && matches!(n.as_str(),"Pick"|"Readonly"|"Partial"|"Omit"|"Required") && let Some(base)=a.first() {
            return self.property_at(base,key,span,optional,site);
        }
        match &t {
            Union(ts) => {
                let mut result = vec![];
                for part in ts {
                    if part.nullable() {
                        if optional {
                            result.push(Undefined)
                        } else {
                            self.err(
                                span,
                                if *part == Null { "18047" } else { "18048" },
                                site.nullable(key,&part.label()),
                            );
                        }
                    } else {
                        let field = self.property_at(part,key,span,optional,site);
                        if field == Error {
                            return Error;
                        }
                        result.push(field)
                    }
                }
                return Ty::union(result);
            }
            Any | Error => return t,
            Gap => return self.skip(span,"unresolved member"),
            Unknown if key == "message" => {
                let name = site.path.unwrap_or("e");
                return self.err(span, "18046", format!("Use {name} instanceof Error ? {name}.message : String({name}) for an unknown error."));
            }
            Unknown => return self.err(span, "18046", "Narrow unknown before member access"),
            _ => {}
        }
        if matches!(&t,Named(n,_) if n=="GlobalThis") {
            // fmt and console are per-script lexical bindings in QuickJS.
            if key == "$" {return Ty::name("AidbgGlobals")}
            if !matches!(key,"fmt"|"console") && let Some(v) = self.api.globals.get(key) {
                return v.clone();
            }
        }
        if key == "toString" {
            return Fn(Box::new(Signature {
                args: vec![Number],
                required: 0,
                rest: None,
                result: String,
            }));
        }
        if let Named(n, args) = &t {
            if n == "Tuple" {
                if let Ok(index) = key.parse::<usize>() {
                    return args.get(index).cloned().unwrap_or(Undefined);
                }
                return self.property_at(&Ty::of("Array", Ty::union(args.clone())), key, span, optional, site);
            }
            if n == "Record" {
                return args.get(1).cloned().unwrap_or(Gap);
            }
            if n == "Map"
                && let Some(v) = self.api.member(&t, key, 0)
            {
                return v.substitute(&Fields::from([
                    ("K".into(), args.first().cloned().unwrap_or(Any)),
                    ("V".into(), args.get(1).cloned().unwrap_or(Any)),
                ]));
            }
        }
        if let Some(v) = self.local.member(&t, key, 0).or_else(|| self.api.member(&t, key, 0)) {
            return v;
        }
        let name = t.label();
        let arg = match &t {
            Named(_, a) => a.first().cloned().unwrap_or(Gap),
            _ => Gap,
        };
        if matches!(t, String | Number) {
            let prototype = Ty::name(if t == String {"Text"} else {"Numeric"});
            if let Some(v) = self.api.member(&prototype, key, 0) { return v; }
        }
        if name == "Array" || name == "Uint8Array" {
            let item = if name == "Uint8Array" { Number } else { arg };
            if key == "[]" || key.parse::<usize>().is_ok() {
                return item;
            }
            if let Some(v) = self.api.member(&Ty::name("List"), key, 0) {
                return v.substitute(&Fields::from([("T".into(), item)]));
            }
        }
        if let Some(ty)=self.native_property(&t,key,span,site){return ty}
        if let Intersection(parts)=&t {
            for part in parts { if let Some(ty)=self.native_property(part,key,span,site){return ty} }
        }
        let mut hint = site.member(&name,key);
        if hint.is_empty() && name.ends_with("Registers") {
            let full = if name.starts_with("Full") { "Full" } else { "" };
            for (arch, registers) in [("x86_64","X86Registers"),("aarch64","ARM64Registers")] {
                let target = format!("{full}{registers}");
                if self.api.member(&Ty::name(&target),key,0).is_some() {
                    let regs = site.path.unwrap_or("regs");
                    hint = format!(" Registers vary by architecture. Use await fmt.registers() for display. To read this field use import type {{ {target} }} from 'aidbg'; if (dbg.arch === {arch:?}) {{ console.log(({regs} as {target}).{key}); }}");
                    break;
                }
            }
        }
        if hint.is_empty() {
            if let Some(missing) = site.missing_call {
                // Wait for the normal argument walk. Evaluating twice would consume
                // affine values twice and duplicate diagnostics in nested calls.
                missing.set(Some((self.out.diagnostics.len(), t.clone())));
            } else if let Some(fields) = self.shape(&t,0) {
                hint = suggest::fields(&fields,key);
            }
        }
        self.err(
            span,
            if key == "[]" { "7053" } else { "2339" },
            format!("Property '{key}' does not exist on type '{name}'.{hint}"),
        )
    }
    // Track the decision, not the thread or the other members of the hit.
    // Reassignment, dynamic dispatch and separate lookups are checked by the runtime.
    fn signal_owner(&self, expr: &Expression<'_>) -> Option<SymbolId> {
        let mut value = expr.without_parentheses();
        while let Expression::TSNonNullExpression(assertion) = value {
            value = assertion.expression.without_parentheses();
        }
        let Expression::Identifier(id) = value else { return None };
        self.signal_owners.get(&self.symbol(id)?).copied()
    }

    fn check_decision(&mut self, call: &CallExpression<'_>) {
        let Some(member) = call.callee.without_parentheses().as_member_expression() else {
            return;
        };
        let Some(name) = member.static_property_name().and_then(|n| n.as_str()) else {
            return;
        };
        if !matches!(
            name,
            "setDecisionForCallbackEnd" | "discardSignal" | "deliverSignalAndStep" | "deliverAndResume" | "discardAndStayPaused" | "discardAndResume"
        ) {
            return;
        }
        if let Some(owner) = self.signal_owner(member.object())
            && !self.env.decided.insert(owner)
        {
            self.err(call.span,"SIGNAL_ALREADY_DECIDED",
                "This signal may already have a decision. Choose one action per signal. Return after deciding or use mutually exclusive branches.");
        }
    }

    fn call(&mut self, c: &CallExpression<'_>, binding: Option<SymbolId>) -> Ty {
        if self.depth == 0 {
            self.operation = true
        }
        let mut usage = "";
        let mut promise_method = None;
        let mut debugger_method = false;
        let mut use_target = true;
        let mut plain_descriptor = None;
        let mut pointer_format = Ty::BigInt;
        if self.controlled_depth == Some(self.depth)
            && let Expression::Identifier(id) = c.callee.get_inner_expression()
            && matches!(id.name.as_str(), "sleep" | "setTimeout") && self.symbol(id).is_none()
        {
            self.wait_in_callback(c.span);
        }
        let missing = std::cell::Cell::new(None);
        let callee=if let Expression::Identifier(id)=&c.callee && id.name=="Array" && self.symbol(id).is_none(){
            Ty::Fn(Box::new(Signature{args:vec![],required:0,rest:Some(Ty::Any),result:Ty::of("Array",Ty::Any)}))
        }else if let Expression::StaticMemberExpression(m)=&c.callee {
            let base=self.expr(&m.object);
            let key=m.property.name.as_str();
            if let Ty::Named(owner,_)=&base && let Some(arg)=c.arguments.first().and_then(|a|a.as_expression()) {
                let literal=self.expressions.get(&arg.span()).cloned();
                let text=literal.as_deref();
                if matches!(owner.as_str(),"Thread"|"ControlledThread") && matches!(key,"eval"|"evalAllowTargetCalls")
                    && let Some(text)=text {
                    let access=if key=="eval"{aidbg_expr::Access::Read}else{aidbg_expr::Access::AllowCalls};
                    let result=aidbg_expr::syntax(text).and_then(|e|{
                        // (T)(x) can be a cast, the session has the typedef table.
                        if e.root.any(&|n|matches!(&n.kind,aidbg_expr::Kind::Call(f,_) if text[f.span.clone()].starts_with('(') && matches!(f.kind,aidbg_expr::Kind::Name(_)))){return Ok(())}
                        e.check(access)
                    });
                    if let Err(msg)=result{
                        self.err(arg.span(),"EXPRESSION",format!("{msg}. Use whatis for a return type. Only an intentional target call uses await thread.evalAllowTargetCalls()."));
                    }
                }
                if owner=="Format" && key=="gdb"{
                    let mut keys=vec![];
                    if let Some(text)=text{
                        match aidbg_expr::batch(text) {
                            Ok(plan)=>keys=plan.writes,
                            Err(msg)=>{self.err(arg.span(),"EXPRESSION",msg);}
                        }
                    }
                    if let Some(Argument::Identifier(id))=c.arguments.get(1) && let Some(k)=self.symbol(id)
                        && let Some(ty)=self.env.types.get_mut(&k){
                        if text.is_none(){*ty=Ty::Any}
                        else if let Ty::Object(fields)=ty{for key in keys{fields.insert(key,Ty::Any);}}
                    }
                }
            }
            if let Ty::Named(owner, _) = &base {
                match (owner.as_str(), key) {
                    ("PromiseConstructor", _) | ("Promise", "then" | "catch" | "finally") => promise_method = Some(key),
                    ("Debugger" | "Thread" | "PausedThread" | "ControlledThread", _) => debugger_method = true,
                    ("Completion", "wait") | ("BreakpointOnce" | "PendingBreakpointOnce", "waitHit")
                        if self.controlled_depth == Some(self.depth) => self.wait_in_callback(c.span),
                    _ => {}
                }
            }
            if let Some(result)=self.native_call(&base,key,c,binding) {return result}
            if key == "function" {
                use_target = matches!(self.resolve(&base), Ty::Named(owner,_) if matches!(owner.as_str(),"Thread"|"ControlledThread"|"PausedThread"));
            }
            if key == "$toJS" { plain_descriptor = self.descriptor(&base); }
            if let Ty::Named(name,_) = &base {usage = hints::usage(name,key);}
            let argument = match c.arguments.first() {
                Some(Argument::StringLiteral(l)) if l.span.size() <= 96 => Some(l.span.source_text(self.src)),
                _ => None
            };
            let mut site = hints::Site::new(self.src, &m.object, argument);
            site.missing_call = Some(&missing);
            self.member_of(m,base,site)
        }else{ self.expr(&c.callee) };
        let callee=self.callable(&callee).unwrap_or(callee);
        let mut evaluated=HashMap::new();
        let callee = if let Ty::Overloads(options) = callee {
            for (i,arg) in c.arguments.iter().enumerate() {
                if let Some(e)=arg.as_expression() && !matches!(e,Expression::ArrowFunctionExpression(_)|Expression::FunctionExpression(_)) {
                    evaluated.insert(i,self.expr(e));
                }
            }
            options
                .into_iter()
                .find(|o| {
                    let Ty::Fn(f) = o else { return false };
                    c.arguments.len() >= f.required
                        && (f.rest.is_some() || c.arguments.len() <= f.args.len())
                        && c.arguments.iter().zip(&f.args).enumerate().all(|(i,(a, p))| match a {
                            _ if evaluated.contains_key(&i)=>self.fits_argument(&evaluated[&i],p,a.as_expression().unwrap()),
                            Argument::ArrowFunctionExpression(fun) if let Ty::Fn(hint)=p && hint.result.label()=="PromiseLike"=>fun.r#async,
                            Argument::NullLiteral(_) => self.accepts(&Ty::Null, p, 0),
                            Argument::StringLiteral(l) => self.accepts(&Ty::Literal(serde_json::to_string(l.value.as_str().unwrap_or_default()).unwrap()), p, 0),
                            _ => true,
                        })
                })
                .unwrap_or_else(||self.err(c.span,"2769",format!("No overload of {} accepts these arguments.{}",hints::call(c),usage)))
        } else {
            callee
        };
        let sig = callee.items().iter().find_map(|v| match self.resolve(v) {
            Ty::Fn(f) => Some(f.clone()),
            _ => None,
        });
        let Some(sig) = sig else {
            let unresolved = missing.take();
            let mut args = Vec::new();
            for (i,arg) in c.arguments.iter().enumerate() {
                if !evaluated.contains_key(&i) && let Some(e) = arg.as_expression() {
                    let ty = self.expr(e);
                    if unresolved.is_some() { args.push(ty); }
                }
            }
            if let Some((index, receiver)) = unresolved && args.len() == c.arguments.len() {
                let hint = self.suggest_method(&receiver, hints::call(c), &args);
                if let Some(d) = self.out.diagnostics.get_mut(index) { d.message.push_str(&hint); }
            }
            return match callee {
                Ty::Any | Ty::Gap | Ty::Error => callee,
                _ => self.err(c.span, "2349", format!("{} is not callable", callee.label())),
            };
        };
        if c.arguments.len() < sig.required || (sig.rest.is_none() && c.arguments.len() > sig.args.len()) {
            let count = if sig.rest.is_some() { format!("at least {}",sig.required) }
                else if sig.args.len()==sig.required {sig.required.to_string()}
                else {format!("{} to {}",sig.required,sig.args.len())};
            let method=hints::call(c);
            self.err(c.span, "2554", format!("{method} expects {count} argument(s), got {}.{}",c.arguments.len(),usage));
        }
        let mut vars = Fields::new();
        let mut positions = None;
        for (i, arg) in c.arguments.iter().enumerate() {
            let Some(e) = arg.as_expression() else {
                if let Argument::SpreadElement(a)=arg {
                    let spread=self.expr(&a.argument);
                    let item=self.element(&spread,a.span);
                    if let Some(rest)=&sig.rest && !self.accepts(&item,rest,0) {self.err(a.span,"2345","Incompatible spread element");}
                }
                continue;
            };
            let param=sig.args.get(i).or(sig.rest.as_ref()).unwrap_or(&Ty::Gap);
            let p=&param.substitute(&vars);
            let callback = p.items().iter().find_map(|t| match self.resolve(t) {
                Ty::Fn(f) => Some(f.clone()),
                _ => None,
            });
            // A nested closure may run later, outside its parent's pause.
            let outer = self.controlled_depth;
            if debugger_method && callback.as_deref().is_some_and(Self::controlled_callback)
                && matches!(e, Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_))
            {
                self.controlled_depth = Some(self.depth + 1);
            }
            let actual = if let Some(t) = evaluated.remove(&i) { t }
            else if i == 0 && matches!(promise_method, Some("all" | "allSettled"))
                && let Expression::ArrayExpression(array) = match e.without_parentheses() {
                    Expression::TSAsExpression(a) if a.type_annotation.span().source_text(self.src) == "const" =>
                        a.expression.without_parentheses(),
                    other => other,
                }
            {
                let (ty, items) = self.array_type(array, true);
                positions = items;
                ty
            } else if let Expression::ArrowFunctionExpression(f) = e {
                if let Some(symbol) = binding {
                    self.env.types.insert(symbol, sig.result.clone());
                }
                self.arrow(f, callback.as_deref())
            } else if let Expression::FunctionExpression(f) = e {
                self.regular_function(f, callback.as_deref())
            } else {
                self.expr(e)
            };
            self.controlled_depth = outer;
            if i == 0 && plain_descriptor.is_some() {
                pointer_format = Self::plain_pointer_format(&actual);
            }
            if i==0 && let Expression::Identifier(id)=&c.callee && self.symbol(id).is_none() && matches!(id.name.as_str(),"Number"|"BigInt")
                && let Some(desc)=self.descriptor(&actual) && let Some(scalar)=Self::scalar(&desc) {
                let field = hints::Site::new(self.src,e,None).field();
                self.err(e.span(),"VALUE_READ_REQUIRED",format!("Use {field}.$read() before conversion. This C field returns {}.",scalar.label()));
                continue;
            }
            if let Ty::Named(n,_)=param && n.starts_with("__Param"){
                self.check_descriptor(&actual,e.span());
                vars.insert(n.clone(),actual);
                continue;
            }
            if let Ty::Named(n,a)=param && n=="Type.Base" && let Some(Ty::Named(v,_))=a.first() && v=="V" {
                vars.insert(v.clone(),self.value_of(&actual));
            }else{Self::infer(param,&actual,&mut vars);}
            if let Ty::Named(n, _) = p
                && matches!(n.as_str(), "T" | "F" | "V")
            {
                vars.insert(n.clone(), actual.clone());
            }
            if let (Some(expected), Ty::Fn(got)) = (callback, &actual) {
                for variant in expected.result.items() {
                    if let Ty::Named(n, _) = variant
                        && matches!(n.as_str(), "T" | "U")
                    {
                        let t = if expected.result.items().len() > 1 {
                            got.result.clone().awaited()
                        } else {
                            got.result.clone()
                        };
                        vars.insert(n.clone(), t);
                    }
                }
            }
            if !(self.fits_argument(&actual, p, e) || i>=sig.required && i<sig.args.len() && actual.items().iter().all(|v|*v==Ty::Undefined||self.accepts(v,p,0))) {
                let method = hints::call(c);
                let detail = if let Ty::Object(fields)=&actual && let Some(key)=fields.keys().find(|key|p.items().iter().all(|t|self.api.member(t,key,0).is_none() && self.local.member(t,key,0).is_none())) {
                    let hint=hints::Site::default().member(&p.label(),key);
                    format!("Unknown option '{key}'.{}", if hint.is_empty(){usage}else{&hint})
                } else {
                    format!("Expected {}, got {}.{}",hints::describe(p),hints::describe(&actual),usage)
                };
                self.err(e.span(),"2345",format!("{method} argument {}. {detail}",i+1));
            }
        }
        self.track_array_promises(c);
        self.check_decision(c);
        if use_target && let Some(t) = self.targets.get(&c.span.end) {
            return t.clone();
        }
        if let Expression::StaticMemberExpression(m) = &c.callee
            && m.property.name == "from"
            && let Expression::Identifier(id) = &m.object
            && id.name == "Array"
            && self.symbol(id).is_none()
            && let Some(Argument::Identifier(x)) = c.arguments.first()
            && let Some(k) = self.symbol(x)
            && matches!(self.env.types.get(&k),Some(Ty::Named(n,_)) if n=="Uint8Array")
        {
            return Ty::of("Array", Ty::Number);
        }
        if let Some(method) = promise_method {
            self.promise_inputs(c, method, &mut vars);
        }
        // Keep normal arity, option and expression checking before specializing
        // the native conversion. A user-defined $toJS has its own signature.
        if let Some(desc) = plain_descriptor && sig.result == Ty::name("PlainValue") {
            return self.plain_value(&desc, &pointer_format, 0, &mut 4096);
        }
        let mut result = sig.result.substitute(&vars);
        if let Expression::StaticMemberExpression(m)=&c.callee && m.property.name=="flatMap" && let Some(Ty::Named(n,e))=vars.get("U") && n=="Array" {
            result=Ty::Named(n.clone(),e.clone());
        }
        if let Some(items) = positions {
            let values = items.into_iter().map(|t| {
                if promise_method == Some("allSettled") { Ty::of("PromiseSettledResult", t.awaited()) }
                else { t.awaited() }
            });
            result = Ty::of("Promise", Ty::Named("Tuple".into(), values.collect()));
        }
        if self.depth == 0 && promise_method != Some("then") && matches!(&result,Ty::Named(n,_) if n=="Promise") {
            self.pending.insert(c.span);
        }
        result
    }

    fn arrow(&mut self, f: &ArrowFunctionExpression<'_>, hint: Option<&Signature>) -> Ty {
        let old = self.env.clone();
        let outer = std::mem::take(&mut self.returns);
        let mut args = vec![];
        for (i, p) in f.params.items.iter().enumerate() {
            let ty = if let Some(a) = &p.type_annotation {
                self.annotation(&a.type_annotation)
            } else if let Some(t) = hint.and_then(|h| h.args.get(i)) {
                t.clone()
            } else {
                self.skip(p.span,"untyped parameter")
            };
            self.bind(&p.pattern, ty.clone());
            args.push(ty)
        }
        self.depth += 1;
        let mut result = if let ArrowFunctionBody::FunctionBody(b) = &f.body {
            if !self.block(&b.statements) {
                self.returns.push(Ty::Void)
            }
            Ty::union(std::mem::take(&mut self.returns))
        } else {
            self.expr(f.body.as_expression().unwrap())
        };
        if f.r#async {
            result = Ty::of("Promise", result.awaited())
        }
        if let Some(ret)=&f.return_type {
            let want=self.annotation(&ret.type_annotation);
            if !self.accepts(&result,&want,0){self.err(ret.span,"2322","Incorrect return type");}
            result=want
        }
        self.depth -= 1;
        self.env = old;
        self.returns = outer;
        Ty::function(args, result)
    }
    fn expr(&mut self, e: &Expression<'_>) -> Ty {
        use Expression::*;
        if matches!(e,StaticMemberExpression(_)|ComputedMemberExpression(_)) && let Some(t)=self.targets.get(&e.span().end){return t.clone()}
        if self.depth == 0
            && matches!(
                e,
                StaticMemberExpression(_)
                    | ComputedMemberExpression(_)
                    | NewExpression(_)
                    | AssignmentExpression(_)
                    | UpdateExpression(_)
                    | ChainExpression(_)
                    | ImportExpression(_)
            )
        {
            self.operation = true
        }
        match e {
            Identifier(id) => {
                if let Some(k) = self.symbol(id) {
                    if let Some(t) = self.env.types.get(&k) { return t.clone(); }
                    // Oxc already resolved block scope and shadowing. Only function
                    // declarations are callable before their statement executes.
                    if let oxc_ast::AstKind::Function(f) = self.nodes.kind(self.scope.symbol_declaration(k))
                        && f.r#type == FunctionType::FunctionDeclaration
                    {
                        if let Some(ret) = &f.return_type {
                            return signature(self.src, &f.params, Some(ret));
                        }
                        return self.infer_function(k, f, id.span);
                    }
                    return self.skip(id.span,"unresolved local");
                }
                match id.name.as_str() {
                    "undefined" => Ty::Undefined,
                    "$"=>Ty::name("AidbgGlobals"),
                    name => self
                        .api
                        .globals
                        .get(name)
                        .cloned()
                        .unwrap_or_else(|| self.err(id.span, "2304", hints::unknown(name,self.local.member(&Ty::name("AidbgGlobals"),name,0).is_some()))),
                }
            }
            StringLiteral(s) => Ty::Literal(serde_json::to_string(&s.value.as_str().unwrap_or_default()).unwrap()),
            NumericLiteral(_) => Ty::Number,
            BigIntLiteral(_) => Ty::BigInt,
            BooleanLiteral(s) => Ty::Literal(s.value.to_string()),
            NullLiteral(_) => Ty::Null,
            RegExpLiteral(_) => Ty::name("RegExp"),
            TemplateLiteral(t) => {
                for x in &t.expressions {
                    self.expr(x);
                }
                Ty::String
            }
            ParenthesizedExpression(p) => self.expr(&p.expression),
            TSAsExpression(a) => {
                let got=self.expr(&a.expression);
                if a.type_annotation.span().source_text(self.src)=="const" {return got}
                self.annotation(&a.type_annotation)
            }
            TSTypeAssertion(a) => {
                self.expr(&a.expression);
                self.annotation(&a.type_annotation)
            }
            TSNonNullExpression(a) => self.expr(&a.expression).present(),
            TSSatisfiesExpression(a) => {
                let t = self.expr(&a.expression);
                let want=self.annotation(&a.type_annotation); if !self.accepts(&t,&want,0){
                    self.err(a.span, "1360", "Unsatisfied type");
                }
                t
            }
            AwaitExpression(a) => {
                let t = self.expr(&a.argument).awaited();
                self.handle_promise(&a.argument, false);
                t
            }
            StaticMemberExpression(m) => self.static_field(m),
            ComputedMemberExpression(m) => self.computed(m),
            ChainExpression(c) => match &c.expression {
                ChainElement::StaticMemberExpression(m) => self.static_field(m),
                ChainElement::ComputedMemberExpression(m) => self.computed(m),
                ChainElement::CallExpression(c) => self.call(c, None),
                _ => self.skip(c.span,"chain"),
            },
            CallExpression(c) => self.call(c, None),
            ArrowFunctionExpression(f) => self.arrow(f, None),
            FunctionExpression(f) => self.regular_function(f, None),
            ObjectExpression(o) => {
                let mut fields = Fields::new();
                for p in &o.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = p
                        && let Some(k) = p.key.static_name()
                    {
                        fields.insert(k.display().to_string(), self.expr(&p.value));
                    } else if let ObjectPropertyKind::SpreadProperty(p)=p {
                        match self.expr(&p.argument) {
                            Ty::Object(props)=>fields.extend(props),
                            Ty::Any=>{},
                            v=>if let Some(props)=self.shape(&v,0){fields.extend(props)}else{self.out.skip(p.span,"object spread")}
                        }
                    } else if let ObjectPropertyKind::MethodProperty(p)=p {
                        let ty=self.regular_function(&p.value,None);
                        if let Some(k)=p.key.static_name(){fields.insert(k.display().to_string(),ty);}
                    } else {
                        if let ObjectPropertyKind::ObjectProperty(p)=p {
                            if let Some(key)=p.key.as_expression(){self.expr(key);}
                            fields.insert("[]".into(),self.expr(&p.value));
                        }
                    }
                }
                Ty::Object(fields)
            }
            ArrayExpression(a) => self.array_type(a, false).0,
            NewExpression(n) => {
                if n.callee.span().source_text(self.src)=="Promise" && let Some(Argument::ArrowFunctionExpression(f))=n.arguments.first() {
                    let t=n.type_arguments.as_ref().and_then(|a|a.params.first()).map_or(Ty::Unknown,|t|read_type(self.src,t));
                    let resolve=Ty::function(if t==Ty::Void{vec![]}else{vec![t.clone()]},Ty::Void);
                    let reject=Ty::function(vec![Ty::Unknown],Ty::Void);
                    self.arrow(f,Some(&Signature{args:vec![resolve,reject],required:2,rest:None,result:Ty::Void}));
                    return Ty::of("Promise",t)
                }
                let mut target = None;
                for (index, a) in n.arguments.iter().enumerate() {
                    if let Some(x) = a.as_expression() {
                        let ty = self.expr(x);
                        if index == 0 { target = Some(ty); }
                    }
                }
                match n.callee.span().source_text(self.src) {
                    "Proxy" if n.arguments.len() == 2 => target.unwrap_or(Ty::Unknown),
                    "Error" | "RangeError" | "TypeError" => Ty::name("Error"),
                    "Array"=>Ty::of("Array",n.type_arguments.as_ref().and_then(|a|a.params.first()).map_or(Ty::Any,|t|read_type(self.src,t))),
                    "Uint8Array"=>Ty::name("Uint8Array"),
                    "DataView" => Ty::name("DataView"),
                    "Map" => Ty::name("Map"),
                    "Set" => Ty::name("Set"),
                    "Promise" => Ty::of("Promise", Ty::Unknown),
                    "AbortController" => Ty::name("AbortController"),
                    name @ ("TextDecoder"|"Buffer") => self.err(n.callee.span(),"2304",hints::unknown(name,false)),
                    _ => self.skip(n.callee.span(),"constructor"),
                }
            }
            UnaryExpression(u) => {
                let t = self.expr(&u.argument);
                match u.operator.as_str() {
                    "typeof" => Ty::String,
                    "!" | "delete" => Ty::Bool,
                    "void" => Ty::Undefined,
                    _ => t,
                }
            }
            BinaryExpression(b) => {
                let a = self.expr(&b.left).wide();
                let t = self.expr(&b.right).wide();
                match b.operator.as_str() {
                    "==" | "!=" | "===" | "!==" | "<" | ">" | "<=" | ">=" | "in" | "instanceof" => Ty::Bool,
                    "+" if a == Ty::String || t == Ty::String => Ty::String,
                    _ if matches!(a, Ty::Any | Ty::Error | Ty::Gap) => a,
                    _ if matches!(t, Ty::Any | Ty::Error | Ty::Gap) => t,
                    _ if a == t && matches!(a, Ty::Number | Ty::BigInt) => t,
                    _ => self.err(
                        b.span,
                        "2365",
                        format!("Invalid {} {} {}", a.label(), b.operator.as_str(), t.label()),
                    ),
                }
            }
            LogicalExpression(l) => {
                let a = self.expr(&l.left);
                if a == Ty::Void {
                    self.err(l.left.span(), "1345", "Cannot test void for truthiness");
                }
                let saved = self.env.clone();
                self.narrow(&l.left, l.operator.as_str() == "&&");
                let b = self.expr(&l.right);
                self.env.types = saved.types;
                if l.operator.as_str()=="??" && b==Ty::of("Array",Ty::Any) && a.present().label()=="Array"{return a.present()}
                Ty::union([if l.operator.as_str() == "&&" { a } else { a.present() }, b])
            }
            ConditionalExpression(c) => {
                self.expr(&c.test);
                let saved = self.env.clone();
                self.narrow(&c.test, true);
                let a = self.expr(&c.consequent);
                let left = std::mem::replace(&mut self.env, saved.clone());
                self.narrow(&c.test, false);
                let b = self.expr(&c.alternate);
                self.env.types = saved.types;
                self.env.decided.extend(left.decided);
                Ty::union([a, b])
            }
            AssignmentExpression(a) => {
                let target=match &a.left {
                    AssignmentTarget::StaticMemberExpression(m)=>Some((self.expr(&m.object),m.property.name.to_string(),m.span)),
                    AssignmentTarget::ComputedMemberExpression(m)=>{
                        let base=self.expr(&m.object);
                        self.expr(&m.expression);
                        Some((base,m.static_property_name().and_then(|s|s.as_str()).unwrap_or("[]").to_string(),m.span))
                    }
                    _=>None,
                };
                if let Some((base,key,span))=target {
                    let want=self.property(&base,&key,span,false);
                    let hint=want.items().iter().find_map(|v|match self.resolve(v){Ty::Fn(f)=>Some(f),_=>None});
                    let got=match &a.right {
                        ArrowFunctionExpression(f)=>self.arrow(f,hint.as_deref()),
                        FunctionExpression(f)=>self.regular_function(f,hint.as_deref()),
                        e=>self.expr(e)
                    };
                    if let Some(member) = a.left.as_member_expression() {
                        self.invalidate_promise_array(member.object());
                    }
                    self.check_write(&base,&key,&want,&got,a.operator.as_str(),span);
                    return got
                }
                let got=self.expr(&a.right);
                if let AssignmentTarget::AssignmentTargetIdentifier(id)=&a.left {
                    if let Some(k)=self.symbol(id) {
                        if self.scope.symbol_flags(k).is_const_variable(){self.err(id.span,"2588","Cannot assign to a constant");}
                        else if let Some(t)=self.env.types.get(&k) {
                            if a.operator.as_str()!="=" && self.descriptor(t).is_some() {
                                self.err(a.span,"VALUE_ASSIGNMENT","A local variable holds a C value proxy. Use $read() and $write() explicitly.");
                            }
                            else if t.nullable(){self.env.types.insert(k,got.clone());}
                            else if !self.accepts(&got,t,0){self.err(a.span,"2322","Incompatible assignment");}
                        }
                    } else {self.err(id.span,"2304","Assignment to an undeclared or reserved global");}
                }else {self.out.skip(a.left.span(),"destructuring assignment");}
                got
            }
            UpdateExpression(u)=>{
                match &u.argument {
                    SimpleAssignmentTarget::AssignmentTargetIdentifier(id)=>{
                        if self.symbol(id).is_none_or(|k|self.scope.symbol_flags(k).is_const_variable()){self.err(id.span,"2588","Cannot update a constant or global");}
                        else if self.symbol(id).and_then(|k|self.env.types.get(&k)).and_then(|t|self.descriptor(t)).is_some(){
                            self.err(id.span,"VALUE_ASSIGNMENT","A local variable holds a C value proxy. Use $read() and $write() explicitly.");
                        }
                    }
                    SimpleAssignmentTarget::StaticMemberExpression(m)=>{
                        let base=self.expr(&m.object);
                        let key=m.property.name.as_str();
                        let ty=self.property(&base,key,m.span,false);
                        self.check_write(&base,key,&ty,&ty,u.operator.as_str(),m.span);
                    }
                    SimpleAssignmentTarget::ComputedMemberExpression(m)=>{
                        let base=self.expr(&m.object);
                        self.expr(&m.expression);
                        let key=m.static_property_name().and_then(|s|s.as_str()).unwrap_or("[]");
                        let ty=self.property(&base,key,m.span,false);
                        self.check_write(&base,key,&ty,&ty,u.operator.as_str(),m.span);
                    }
                    _=>self.out.skip(u.span,"update target")
                }
                Ty::Number
            }
            ImportExpression(i) => {
                let module = match &i.source {
                    StringLiteral(name) if name.value=="aidbg"=>self.err(i.span,"2307","aidbg is a type-only module. Use the globals dbg, m and fmt directly."),
                    StringLiteral(name)=>self.api.modules.get(name.value.as_str().unwrap_or_default()).cloned()
                        .unwrap_or_else(|| self.err(i.span,"2307","Unknown module")),
                    e=>{self.expr(e);Ty::Any}
                };
                if self.depth==0 {self.pending.insert(i.span);}
                Ty::of("Promise",module)
            }
            SequenceExpression(seq)=>seq.expressions.iter().map(|v|self.expr(v)).last().unwrap_or(Ty::Void),
            _ => self.skip(e.span(),"expression"),
        }
    }
    fn static_field(&mut self, m: &StaticMemberExpression<'_>) -> Ty {
        let base = self.expr(&m.object);
        self.member_of(m,base,hints::Site::new(self.src,&m.object,None))
    }
    fn member_of(&mut self,m:&StaticMemberExpression<'_>,base:Ty,site:hints::Site<'_>)->Ty{
        let global = match &m.object {
            Expression::Identifier(id) if self.symbol(id).is_none() => Some(id.name.as_str()),
            Expression::StaticMemberExpression(g) if matches!(&g.object, Expression::Identifier(id) if id.name=="globalThis" && self.symbol(id).is_none()) => Some(g.property.name.as_str()),
            _ => None,
        };
        if let Some(n @ ("Number"|"String"|"BigInt")) = global
            && let Some(v) = self.api.member(&Ty::name(&format!("{n}Statics")),m.property.name.as_str(),0) {
            return v;
        }
        let optional=m.optional || m.object.as_member_expression().is_some_and(|p|p.optional());
        self.property_at(&base,m.property.name.as_str(),m.property.span,optional,site)
    }
    fn computed(&mut self, m: &ComputedMemberExpression<'_>) -> Ty {
        let base = self.expr(&m.object);
        self.expr(&m.expression);
        let key = match &m.expression {
            Expression::StringLiteral(s) => s.value.as_str().unwrap_or("[]"),
            Expression::NumericLiteral(n) if matches!(&base, Ty::Named(name, _) if name == "Tuple") => n.span.source_text(self.src),
            _ => "[]",
        };
        self.property_at(&base,key,m.span,m.optional,hints::Site::new(self.src,&m.object,None))
    }
    fn variants(&self, t:&Ty)->Vec<Ty>{
        let mut out=vec![];
        for item in self.resolve(t).items() {
            match self.resolve(item) {
                Ty::Intersection(parts) if parts.iter().any(|p|matches!(p,Ty::Union(_)))=>{
                    let arms=parts.iter().find(|p|matches!(p,Ty::Union(_))).unwrap();
                    for arm in arms.items(){
                        out.push(Ty::Intersection(parts.iter().map(|p|if p==arms{arm.clone()}else{p.clone()}).collect()));
                    }
                },
                other=>out.push(other)
            }
        }
        out
    }
    fn narrow(&mut self, test: &Expression<'_>, yes: bool) {
        match test.without_parentheses() {
            Expression::UnaryExpression(u) if u.operator.as_str() == "!" => self.narrow(&u.argument, !yes),
            Expression::Identifier(id) if yes => {
                if let Some(t) = self.symbol(id).and_then(|k| self.env.types.get_mut(&k)) {
                    *t = t.present();
                }
            }
            Expression::StaticMemberExpression(m) if yes => self.refine_member(m,None),
            Expression::ChainExpression(c) if yes => {
                let mut node=match &c.expression {
                    ChainElement::StaticMemberExpression(m)=>{self.refine_member(m,None);Some(&m.object)},
                    ChainElement::CallExpression(c)=>Some(&c.callee),
                    _=>None
                };
                while let Some(Expression::StaticMemberExpression(m))=node {
                    self.refine_member(m,None);
                    node=Some(&m.object);
                }
            }
            Expression::BinaryExpression(b) if yes && b.operator.as_str()=="instanceof"=>{
                if let Expression::Identifier(id)=&b.left && let Some(k)=self.symbol(id) && let Expression::Identifier(kind)=&b.right{
                    self.env.types.insert(k,Ty::name(if kind.name.ends_with("Error"){"Error"}else{kind.name.as_str()}));
                }
            }
            Expression::BinaryExpression(b) if matches!(b.operator.as_str(), "!=" | "!==" | "==" | "===") => {
                let equal = yes == b.operator.as_str().starts_with('=');
                if let Expression::StaticMemberExpression(m)=&b.left && !equal {
                    match &b.right {
                        Expression::NullLiteral(_)=>self.refine_member(m,Some(Ty::Null)),
                        Expression::Identifier(id) if id.name=="undefined"=>self.refine_member(m,Some(Ty::Undefined)),
                        _=>{}
                    }
                }
                if let Expression::ChainExpression(c)=&b.left && let ChainElement::StaticMemberExpression(m)=&c.expression
                    && (equal != matches!(&b.right,Expression::Identifier(v) if v.name=="undefined") || !equal && matches!(&b.right,Expression::NullLiteral(_)) && b.operator.as_str().len()==2) {self.refine_member(m,None);}
                if let Expression::StaticMemberExpression(m)=&b.left && let Expression::Identifier(id)=&m.object
                    && let Some(k)=self.symbol(id) && let Some(base)=self.env.types.get(&k)
                    && let Expression::StringLiteral(lit)=&b.right {
                    let value=Ty::Literal(serde_json::to_string(&lit.value.as_str().unwrap_or_default()).unwrap());
                    let arms=self.variants(base);
                    let key=m.property.name.as_str();
                    let narrowed=arms.into_iter().filter(|arm| {
                        let member=self.api.member(arm,key,0).or_else(||self.local.member(arm,key,0));
                        member.is_none_or(|v| if equal {self.accepts(&value,&v,0)}else{v!=value})
                    }).collect::<Vec<_>>();
                    if !narrowed.is_empty() {self.env.types.insert(k,Ty::union(narrowed));}
                }
                if let Expression::Identifier(id) = &b.left
                    && let Some(k) = self.symbol(id)
                    && let Some(t) = self.env.types.get_mut(&k)
                {
                    if matches!(t, Ty::Any | Ty::Gap) {
                        return;
                    }
                    let nil = match &b.right {
                        Expression::NullLiteral(_) => Ty::Null,
                        Expression::Identifier(n) if n.name == "undefined" => Ty::Undefined,
                        _ => return,
                    };
                    let loose = b.operator.as_str().len() == 2;
                    *t = Ty::union(
                        t.items()
                            .iter()
                            .filter(|v| ((loose && v.nullable()) || **v == nil) == equal)
                            .cloned(),
                    );
                }
                if let Expression::UnaryExpression(u) = &b.left
                    && u.operator.as_str() == "typeof"
                    && let Expression::Identifier(id) = &u.argument
                    && let Expression::StringLiteral(s) = &b.right
                    && let Some(k) = self.symbol(id)
                    && let Some(t) = self.env.types.get_mut(&k)
                {
                    let kind = match s.value.as_str() {
                        Some("number") => Ty::Number,
                        Some("bigint") => Ty::BigInt,
                        Some("string") => Ty::String,
                        Some("boolean") => Ty::Bool,
                        _ => return,
                    };
                    *t = if equal {
                        kind
                    } else {
                        Ty::union(t.items().iter().filter(|v| **v != kind).cloned())
                    };
                }
            }
            Expression::LogicalExpression(l)
                if (l.operator.as_str() == "&&" && yes) || (l.operator.as_str() == "||" && !yes) =>
            {
                self.narrow(&l.left, yes);
                self.narrow(&l.right, yes);
            }
            _ => {}
        }
    }
    fn infer_function(&mut self, k: SymbolId, f: &Function<'_>, span: Span) -> Ty {
        if let Some(ty) = self.inferred_functions.get(&k) {
            return ty.clone().unwrap_or_else(|| self.skip(span, "recursive return type"));
        }
        // A long chain of forward calls can be much deeper than the AST.
        if self.depth >= 32 { return self.skip(span, "function inference depth"); }
        self.inferred_functions.insert(k, None);
        let ty = self.regular_function(f, None);
        self.inferred_functions.insert(k, Some(ty.clone()));
        ty
    }
    fn function(&mut self, f: &Function<'_>) -> Ty {
        let Some(k) = f.id.as_ref().and_then(|id| id.symbol_id.get()) else {
            return self.regular_function(f, None);
        };
        let ty = if f.return_type.is_none() {
            self.infer_function(k, f, f.span)
        } else {
            self.regular_function(f, None)
        };
        self.env.types.insert(k, ty.clone());
        ty
    }
    fn regular_function(&mut self, f: &Function<'_>, hint: Option<&Signature>) -> Ty {
        let Some(body) = &f.body else {
            return self.skip(f.span,"ambient function");
        };
        let saved = self.env.clone();
        let outer = std::mem::take(&mut self.returns);
        let mut args = vec![];
        self.depth += 1;
        for (i, p) in f.params.items.iter().enumerate() {
            let t = if let Some(t) = &p.type_annotation {
                self.annotation(&t.type_annotation)
            } else if let Some(t) = hint.and_then(|h| h.args.get(i)) {
                t.clone()
            } else if let Some(v) = &p.initializer {
                self.expr(v)
            } else {
                self.skip(p.span,"untyped parameter")
            };
            self.bind(&p.pattern, t.clone());
            args.push(t);
        }
        if f.r#type == FunctionType::FunctionExpression
            && let Some(k) = f.id.as_ref().and_then(|id| id.symbol_id.get())
            && let Some(ret) = &f.return_type
        {
            self.env.types.insert(k, signature(self.src, &f.params, Some(ret)));
        }
        if !self.block(&body.statements) {
            self.returns.push(Ty::Void)
        }
        let mut result = Ty::union(std::mem::replace(&mut self.returns, outer));
        self.depth -= 1;
        self.env = saved;
        if f.r#async {
            result = Ty::of("Promise", result.awaited())
        }
        if let Some(ret) = &f.return_type {
            let want = read_type(self.src, &ret.type_annotation);
            if !self.accepts(&result, &want, 0) {
                self.err(ret.span, "2322", "Incorrect return type");
            }
            result = want
        }
        let required = f
            .params
            .items
            .iter()
            .filter(|p| p.initializer.is_none() && !p.optional)
            .count();
        Ty::Fn(Box::new(Signature {
            args,
            required,
            rest: None,
            result,
        }))
    }
    fn variables(&mut self, d: &VariableDeclaration<'_>) {
        for v in &d.declarations {
            let symbol = v.id.get_binding_identifier().and_then(|id| id.symbol_id.get());
            let annotation = v
                .type_annotation
                .as_ref()
                .map(|a| self.annotation(&a.type_annotation));
            let hint = annotation.as_ref().and_then(|t| match self.resolve(t) {
                Ty::Fn(f) => Some(f.clone()),
                _ => None,
            });
            // Only a function literal defers its body until after initialization.
            // Never expose a const binding to an ordinary initializer or an IIFE.
            if let Some(k) = symbol && let Some(init) = &v.init {
                let literal = match init.without_parentheses() {
                    Expression::ArrowFunctionExpression(f) => Some((&f.params, &f.return_type)),
                    Expression::FunctionExpression(f) => Some((&f.params, &f.return_type)),
                    _ => None,
                };
                if let Some((params, ret)) = literal {
                    if let Some(hint) = &hint {
                        self.env.types.insert(k, Ty::Fn(hint.clone()));
                    } else if let Some(ret) = ret {
                        self.env.types.insert(k, signature(self.src, params, Some(ret)));
                    }
                }
            }
            let got = match &v.init {
                Some(Expression::CallExpression(c)) => self.call(c, symbol),
                Some(Expression::ArrowFunctionExpression(f)) => self.arrow(f, hint.as_deref()),
                Some(Expression::FunctionExpression(f)) => self.regular_function(f, hint.as_deref()),
                Some(e) => self.expr(e),
                None => Ty::Undefined,
            };
            let t = if let Some(want) = annotation {
                if v.init.is_some() && !self.accepts(&got, &want, 0) {
                    self.err(
                        v.span,
                        "2322",
                        format!("Expected {}, got {}", hints::describe(&want), hints::describe(&got)),
                    );
                }
                want
            } else {
                got
            };
            let t=if v.type_annotation.is_none() && let Some(Expression::ObjectExpression(o))=&v.init && let Ty::Object(mut fields)=t {
                for p in &o.properties {
                    if let ObjectPropertyKind::ObjectProperty(p)=p && !matches!(&p.value,Expression::TSAsExpression(_))
                        && let Some(k)=p.key.static_name() && let Some(v)=fields.get_mut(&k.display().to_string()) {*v=v.wide();}
                }
                Ty::Object(fields)
            }else{t};
            let t = if v.type_annotation.is_none() && d.kind != VariableDeclarationKind::Const {t.wide()} else {t};
            self.bind(&v.id, t);
            if let (Some(alias), Some(init)) = (symbol, &v.init)
                && !self.scope.symbol_is_mutated(alias)
            {
                if let Some(owner) = self.signal_owner(init) { self.signal_owners.insert(alias, owner); }
                self.bind_promise_array(alias, init);
            }
        }
    }
    pub fn program(&mut self, p: &Program<'_>) {
        self.block(&p.body);
        self.out.declarations=self.exports(p);
        if !p
            .directives
            .iter()
            .any(|d| d.expression.value == "I intentionally allow unawaited Promises")
        {
            for span in std::mem::take(&mut self.pending) {
                self.err(span, "SCRIPT_UNAWAITED_PROMISE", "Await this top-level Promise before the script ends. For a deferred wait, save the Promise and await it after setup in the same script.");
            }
        }
        if !self.operation && self.out.diagnostics.is_empty() && self.out.skipped.is_empty()
            && !p
                .directives
                .iter()
                .any(|d| d.expression.value == "I know this is a no-op script")
        {
            self.err(Span::default(), "SCRIPT_NO_OP", "This module defines code but never runs it. Call the function at the top level, e.g. await main() for an async main. For an export-only script start with the directive \"I know this is a no-op script\".");
        }
    }
    fn block(&mut self, body: &[Statement<'_>]) -> bool {
        let mut exited = false;
        for statement in body {
            // A call before return can enter a function declared after it.
            if !exited {
                exited = self.statement(statement);
            } else if let Statement::FunctionDeclaration(f) = statement {
                self.function(f);
            }
        }
        exited
    }
    fn statement(&mut self, s: &Statement<'_>) -> bool {
        use Statement::*;
        match s {
            VariableDeclaration(d) => self.variables(d),
            FunctionDeclaration(f) => { self.function(f); }
            ImportDeclaration(i) => {
                let type_only=|spec:&ImportDeclarationSpecifier<'_>|matches!(spec, ImportDeclarationSpecifier::ImportSpecifier(s) if s.import_kind==ImportOrExportKind::Type);
                if i.import_kind == ImportOrExportKind::Type || i.specifiers.as_ref().is_some_and(|list|!list.is_empty() && list.iter().all(type_only)) {
                    return false;
                }
                let name = i.source.value.as_str().unwrap_or("");
                let Some(module) = self.api.modules.get(name) else {
                    self.err(i.span, "2307", format!("Unknown module {name}"));
                    return false;
                };
                for spec in i.specifiers.iter().flatten().filter(|s|!type_only(s)) {
                    if let Some(k) = spec.local().symbol_id.get() {
                        let t = match spec {
                            ImportDeclarationSpecifier::ImportSpecifier(s) => {
                                self.property(module, s.imported.name().as_str(), s.span, false)
                            }
                            _ => module.clone(),
                        };
                        self.env.types.insert(k, t);
                    }
                }
            }
            ExportDeclaration(e) => match &e.declaration {
                Declaration::FunctionDeclaration(f) => { self.function(f); }
                Declaration::VariableDeclaration(d) => self.variables(d),
                Declaration::TSInterfaceDeclaration(_) | Declaration::TSTypeAliasDeclaration(_) => {}
                _ => self.out.skip(e.span,"export"),
            },
            ExportNamedDeclaration(_)=>{},
            ExportDefaultDeclaration(e) => {
                self.default_export=match &e.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(f)=>Some(self.function(f)),
                    expr=>expr.as_expression().map(|x|self.expr(x))
                };
                if self.default_export.is_none(){self.out.skip(e.span,"default export");}
            },
            ExpressionStatement(e) => {
                self.expr(&e.expression);
            }
            BlockStatement(b) => return self.block(&b.body),
            ReturnStatement(r) => {
                let t = r.argument.as_ref().map_or(Ty::Void, |a| self.expr(a));
                self.returns.push(t);
                return true;
            }
            ThrowStatement(t) => {
                if self.depth == 0 {
                    self.operation = true
                }
                self.expr(&t.argument);
                return true;
            }
            BreakStatement(_) | ContinueStatement(_) => return true,
            IfStatement(i) => {
                if self.expr(&i.test) == Ty::Void {
                    self.err(i.test.span(), "1345", "Cannot test void for truthiness");
                }
                let saved = self.env.clone();
                self.narrow(&i.test, true);
                let a = self.statement(&i.consequent);
                let left = std::mem::replace(&mut self.env, saved.clone());
                self.narrow(&i.test, false);
                let b = i.alternate.as_ref().is_some_and(|s| self.statement(s));
                if b {
                    self.env = left
                } else if !a {
                    // Only merge branches that fall through. A return/throw carries
                    // no consumed rights into the continuation.
                    self.env.types = saved.types;
                    self.env.decided.extend(left.decided);
                }
                return a && b;
            }
            ForOfStatement(f) => {
                let t = self.expr(&f.right);
                let item = self.element(&t,f.right.span());
                if let ForStatementLeft::VariableDeclaration(d) = &f.left
                    && let Some(v) = d.declarations.first()
                {
                    self.bind(&v.id, item)
                }
                let saved = self.env.clone();
                self.statement(&f.body);
                self.env = saved;
            }
            ForStatement(f) => {
                if let Some(init) = &f.init {
                    if let ForStatementInit::VariableDeclaration(d) = init {
                        self.variables(d)
                    } else if let Some(e) = init.as_expression() {
                        self.expr(e);
                    }
                }
                if let Some(t) = &f.test {
                    self.expr(t);
                }
                let saved = self.env.clone();
                if let Some(t) = &f.test {
                    self.narrow(t, true)
                }
                self.statement(&f.body);
                if let Some(t) = &f.update {
                    self.expr(t);
                }
                self.env = saved;
            }
            WhileStatement(w) => {
                self.expr(&w.test);
                let saved = self.env.clone();
                self.narrow(&w.test, true);
                self.statement(&w.body);
                self.env = saved;
            }
            TryStatement(t) => {
                // An exception may occur before a decision takes effect. Do not
                // assume a particular throw site or force a decision on exceptional paths.
                let before = self.env.decided.clone();
                let exited = self.block(&t.block.body);
                if let Some(c) = &t.handler {
                    self.env.decided.clone_from(&before);
                    if let Some(p) = &c.param {
                        let ty = if let Some(a) = &p.type_annotation {
                            let t = self.annotation(&a.type_annotation);
                            match self.resolve(&t) {
                                t @ (Ty::Any | Ty::Unknown) => t,
                                _ => self.err(a.span, "1196", "Catch variables must be any or unknown. Use catch (e) and narrow with e instanceof Error."),
                            }
                        } else { Ty::Unknown };
                        self.bind(&p.pattern, ty)
                    }
                    self.block(&c.body.body);
                }
                if t.handler.is_some() || exited {
                    self.env.decided = before;
                }
                if let Some(f) = &t.finalizer
                    && self.block(&f.body)
                {
                    return true;
                }
                if exited && t.handler.is_none() {
                    return true;
                }
            }
            TSInterfaceDeclaration(_) | TSTypeAliasDeclaration(_) | EmptyStatement(_) => {}
            _ => self.out.skip(s.span(),"statement"),
        }
        false
    }
}
