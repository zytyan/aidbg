use super::lookup::{field, integer};
use super::*;
fn offset(base: u64, n: i128, step: u64) -> Result<u64> {
    n.checked_mul(step as i128)
        .and_then(|v| v.checked_add(base as i128))
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| error("address overflow"))
}
fn base_delta(g: &Graph, root: usize, ty: &str, depth: u8) -> Result<Option<u64>> {
    if depth > 24 {
        return Err(error("inheritance depth limit"));
    }
    let Node::Aggregate { name, bases, .. } = &g.nodes[root] else {
        return Ok(None);
    };
    if name.as_deref() == Some(ty) {
        return Ok(Some(0));
    }
    let mut result = None;
    for &(delta, id) in bases {
        if let Some(b) = base_delta(g, id, ty, depth + 1)? {
            if result.is_some() {
                return Err(error("ambiguous base"));
            }
            result = Some(b.checked_add(delta).ok_or("base offset overflow")?)
        }
    }
    Ok(result)
}
impl Reader<'_> {
    fn type_named(&mut self, name: &str) -> Result<Graph> {
        if let Some(g) = self.types.named.get(name) {
            return Ok(g.clone());
        }
        let g = lookup_type(self.target, name, true, &mut self.types)?;
        self.types.named.insert(name.into(), g.clone());
        Ok(g)
    }
    // Resolve potential implicit calls against DWARF before any operand is read.
    // An operator on a class is never silently treated as integer arithmetic.
    pub(super) fn read(&mut self, e: &Expr) -> Result<Val> {
        self.checked(e, false)
    }
    pub(super) fn checked(&mut self, e: &Expr, capture_repeat: bool) -> Result<Val> {
        self.inferred.clear();
        let calls = e.bound_calls(&mut |x| self.eval(x, true).is_ok_and(|v| v.aggregate()));
        if calls == aidbg_expr::Reach::Always {
            return Err(error(format!("{DENIED}: C++ operator or conversion")));
        }
        if !capture_repeat { return self.eval(e, false); }
        if Instant::now() >= self.deadline { return Err(error("expression read budget exceeded")); }
        self.eval_inner(e, false, true)
    }
    pub(super) fn truth(&self, v: &Val) -> Result<bool> {
        if v.aggregate() {
            return Err(error(format!(
                "{DENIED}: C++ condition may require operator bool"
            )));
        }
        Ok(v.read(self.target)?.truth())
    }
    fn boolean(&self, b: bool) -> Val {
        Val::number(if self.cpp {
            N::Bool(b)
        } else {
            N::I32(i32::from(b))
        })
    }
    pub(super) fn deref(&mut self, id: u8, v: Val, i: i128, types: bool) -> Result<Val> {
        let base = if types { None } else { Some(integer(v.read(self.target)?)? as u64) };
        let (g, stride) = if let Some(sites) = &mut self.sites {
            use std::collections::btree_map::Entry;
            let entry = match sites.elements.entry(id) {
                Entry::Occupied(entry) if entry.get().owner.same_view(&v.g) => entry.into_mut(),
                entry => {
                    let ty = element(v.g.clone())?.expand(self.deadline)?;
                    entry.insert_entry(cache::Element { owner: v.g, ty, stride: None }).into_mut()
                }
            };
            if i != 0 && entry.stride.is_none() { entry.stride = Some(size(&entry.ty)?); }
            (entry.ty.clone(), entry.stride)
        } else {
            let ty = element(v.g)?.expand(self.deadline)?;
            let stride = if i == 0 { None } else { Some(size(&ty)?) };
            (ty, stride)
        };
        let Some(base) = base else { return Ok(Val::typed(g)); };
        let a = if i == 0 { base } else { offset(base, i, stride.unwrap())? };
        Ok(Val::address(g, a))
    }
    fn cast(&mut self, mode: &str, ty: &str, v: Val, types: bool) -> Result<Val> {
        let g = self.type_named(ty)?;
        if types {
            return Ok(Val::typed(g));
        }
        if mode == "memory" {
            return Ok(Val::address(g, integer(v.read(self.target)?)? as u64));
        }
        if matches!(mode, "static_cast" | "dynamic_cast")
            && (ty.ends_with('&') || ty.ends_with('*'))
        {
            let reference = ty.ends_with('&');
            let mut a = if reference {
                v.addr.ok_or("reference cast needs an lvalue")?
            } else {
                integer(v.read(self.target)?)? as u64
            };
            let source = if reference { v.g } else { element(v.g)? };
            let dest = if reference {
                g.clone()
            } else {
                element(g.clone())?
            };
            if a != 0 {
                if let Some(delta) = base_delta(&source, source.root, &typename(&dest), 0)? {
                    a = a.checked_add(delta).ok_or("base address overflow")?;
                } else if let Some(delta) = base_delta(&dest, dest.root, &typename(&source), 0)? {
                    a = a.checked_sub(delta).ok_or("derived address overflow")?;
                    if mode == "dynamic_cast" {
                        let vptr = u64::from_le_bytes(self.target.read(a, 8)?.try_into().unwrap());
                        let Some(api::AddressMatch::Symbol(symbol)) =
                            self.target.symbol_at(vptr)?
                        else {
                            return Err(error("cannot verify dynamic type"));
                        };
                        let label = symbol.demangled_name.as_deref().unwrap_or(&symbol.name);
                        if label.strip_prefix("vtable for ")
                            != Some(ty.trim_end_matches(['*', '&', ' ']))
                        {
                            return Err(error("dynamic type does not match requested cast"));
                        }
                    }
                } else {
                    return Err(error("unsupported C++ class conversion"));
                }
            }
            return Ok(if reference {
                Val::address(g, a)
            } else {
                Val::immediate(g, N::Pointer(a))
            });
        }
        if v.aggregate() {
            return Err(error(format!("{DENIED}: user-defined conversion")));
        }
        let n = convert(&g, v.read(self.target)?)?;
        Ok(Val::immediate(g, n))
    }
    pub(super) fn eval(&mut self, e: &Expr, types: bool) -> Result<Val> {
        use Kind::*;
        if Instant::now() >= self.deadline {
            return Err(error("expression read budget exceeded"));
        }
        // The immutable AST lives for the whole read. Nested effect checks
        // often ask for the same subtree. Never memoize value evaluation.
        if types && matches!(e.kind, Member(..) | Binary(..) | Unary(..) | Index(..) | Cast(..)) {
            let key = e.id;
            if let Some(value) = self.inferred.get(&key) {
                return Ok(value.clone());
            }
            let value = self.eval_inner(e, true, false)?;
            self.inferred.insert(key, value.clone());
            return Ok(value);
        }
        self.eval_inner(e, types, false)
    }
    fn eval_inner(&mut self, e: &Expr, types: bool, capture_repeat: bool) -> Result<Val> {
        use Kind::*;
        match &e.kind {
            Literal(s) => {
                if s.starts_with('\'') {
                    let text = aidbg_expr::unquote(s)?;
                    if text.len() != 1 {
                        return Err(error("expected a single-byte character"));
                    }
                    return Ok(Val::number(N::I32(text.as_bytes()[0] as i32)));
                }
                if s == "true" || s == "false" {
                    self.cpp = true
                }
                Ok(Val::number(literal(s).ok_or(
                    "unsupported literal or implicit target allocation",
                )?))
            }
            Name(s) => self.root(e.id, s, types),
            SizeType(t) => Ok(Val::number(N::U64(size(&self.type_named(t)?)?))),
            Size(x) => {
                let v = self.eval(x, true)?;
                if v.bit.is_some() {
                    return Err(error("sizeof bitfield is invalid"));
                }
                Ok(Val::number(N::U64(size(&v.g)?)))
            }
            Cast(mode, ty, x) => {
                let v = self.eval(x, types)?;
                self.cast(mode, ty, v, types)
            }
            Call(f, args) => {
                if !types {
                    return Err(error(DENIED));
                }
                match &f.kind {
                    Name(n) => {
                        let g = self.target.c_types().resolve(Some(&self.target.type_source()), aidbg_model::TypeOrigin::Function, n)?;
                        if let Node::Function {
                            args: params,
                            variadic,
                            ..
                        } = node(&g)
                            && (args.len() < params.len()
                                || !variadic && args.len() != params.len())
                        {
                            return Err(error("incorrect argument count"));
                        }
                        Ok(Val::typed(return_type(g)?))
                    }
                    Member(x, arrow, name) => {
                        let mut obj = self.eval(x, true)?;
                        if *arrow {
                            obj = self.deref(e.id, obj, 0, true)?
                        }
                        self.method(obj, name, args)
                    }
                    _ => Err(error("unsupported indirect call signature")),
                }
            }
            Member(x, arrow, key) => {
                let mut v = self.eval(x, types)?;
                if *arrow {
                    if v.aggregate() {
                        if !types {
                            return Err(error(format!("{DENIED}: overloaded operator->")));
                        }
                        v = self.method(v, "operator->", &[])?;
                    }
                    v = self.deref(e.id, v, 0, types)?;
                }
                self.member(e.id,v,key)
            }
            Index(x, i) => {
                let v = self.eval(x, types)?;
                if v.aggregate() {
                    if !types {
                        return Err(error(format!("{DENIED}: overloaded operator[]")));
                    }
                    return self.method(v, "operator[]", std::slice::from_ref(i));
                }
                let ix = if types {
                    0
                } else {
                    integer(self.eval(i, false)?.read(self.target)?)?
                };
                self.deref(e.id, v, ix, types)
            }
            Unary(op, x) => {
                let v = self.eval(x, types)?;
                match op.as_str() {
                    "*" => self.deref(e.id, v, 0, types),
                    "&" => {
                        if v.bit.is_some() {
                            return Err(error("cannot take address of a bitfield"));
                        }
                        if types {
                            return Ok(Val::typed(ptr(v.g)));
                        }
                        Ok(Val::immediate(
                            ptr(v.g),
                            N::Pointer(v.addr.ok_or("expected an addressable lvalue")?),
                        ))
                    }
                    _ if v.aggregate() => Err(error(format!("{DENIED}: overloaded operator{op}"))),
                    _ if types => Ok(v),
                    _ => {
                        let n = v.read(self.target)?;
                        Ok(match op.as_str() {
                            "!" => self.boolean(!n.truth()),
                            "+" => Val::number(n),
                            "-" => Val::number(arithmetic("-", N::I32(0), n)?),
                            "~" => Val::number(arithmetic("^", n, N::I32(-1))?),
                            _ => return Err(error("unsupported unary operator")),
                        })
                    }
                }
            }
            Conditional(c, a, b) => {
                if types {
                    return self.eval(a, true);
                }
                let v = self.eval(c, false)?;
                let yes = self.truth(&v)?;
                self.eval(if yes { a } else { b }, false)
            }
            Array(items) => {
                let mut vals = vec![];
                for x in items {
                    let v = self.eval(x, types)?;
                    if !types {
                        vals.push(v.finish(self.target)?.text)
                    }
                }
                Ok(Val {
                    text: Some(format!("{{{}}}", vals.join(", "))),
                    ..Val::typed(Graph::simple(Node::Void))
                })
            }
            Binary(op, a, b) => {
                let pair = if types || matches!(op.as_str(), "&&" | "||" | "@" | "->*" | ".*") {
                    None
                } else { self.load_pair(a,b)? };
                let (left, right) = match pair {
                    Some((x,y)) => (x,Some(y)),
                    None => (self.eval(a, types)?,None),
                };
                if matches!(op.as_str(), "->*" | ".*") {
                    let obj = if op == "->*" {
                        self.deref(e.id, left, 0, types)?
                    } else {
                        left
                    };
                    let member = self.eval(b, types)?;
                    let &(owner, id) = member
                        .g
                        .info
                        .members
                        .get(&member.g.root)
                        .ok_or("expected member pointer")?;
                    if typename(&at(member.g.clone(), owner)) != typename(&obj.g) {
                        return Err(error("member class mismatch"));
                    }
                    if types {
                        return Ok(Val::typed(at(member.g, id)));
                    }
                    let delta = integer(member.read(self.target)?)?;
                    if delta < 0 {
                        return Err(error("null member pointer"));
                    }
                    return Ok(Val::address(
                        at(member.g, id),
                        offset(obj.addr.ok_or("missing object address")?, delta, 1)?,
                    ));
                }
                if left.aggregate() {
                    if types {
                        return self.method(left, &format!("operator{op}"), std::slice::from_ref(b));
                    }
                    return Err(error(format!(
                        "{DENIED}: overloaded operator{op} or conversion"
                    )));
                }
                if op == "&&" || op == "||" {
                    if types {
                        return Ok(self.boolean(false));
                    }
                    let t = self.truth(&left)?;
                    if t == (op == "||") {
                        return Ok(self.boolean(t));
                    }
                    let rhs = self.eval(b, false)?;
                    return Ok(self.boolean(self.truth(&rhs)?));
                }
                let right = match right { Some(v) => v, None => self.eval(b, types)? };
                if right.aggregate() {
                    return Err(error(format!("{DENIED}: overloaded operator{op}")));
                }
                if types {
                    return Ok(
                        if matches!(op.as_str(), "==" | "!=" | "<" | ">" | "<=" | ">=") {
                            self.boolean(false)
                        } else if left.is_ptr() && right.is_ptr() && op == "-" {
                            Val::number(N::I64(0))
                        } else if left.is_ptr() || size(&left.g)? >= size(&right.g)? {
                            left
                        } else {
                            right
                        },
                    );
                }
                if op == "@" {
                    let count = usize::try_from(integer(right.read(self.target)?)?)?;
                    let base = left
                        .addr
                        .ok_or("left operand of @ must be in target memory")?;
                    let width = size(&left.g)?;
                    let bytes = width.checked_mul(count as u64).ok_or("@ length overflow")?;
                    if !(1..=1024).contains(&count)
                        || bytes > 65536
                        || base.checked_add(bytes).is_none()
                    {
                        return Err(error("@ exceeds 1024 elements, 64 KiB or address range"));
                    }
                    let mut g = left.g;
                    let id = g.nodes.len();
                    let element = g.root;
                    g.nodes_mut().push(Node::Array {
                        element,
                        dimensions: vec![count as u64],
                    });
                    let array = Val::address(at(g, id), base);
                    if capture_repeat { return Ok(array); }
                    let text = array.display(self.target)?.text;
                    return Ok(Val {
                        text: Some(text),
                        ..Val::typed(Graph::simple(Node::Void))
                    });
                }
                let x = left.read(self.target)?;
                let y = right.read(self.target)?;
                if matches!(op.as_str(), "+" | "-") && (left.is_ptr() || right.is_ptr()) {
                    if left.is_ptr() && right.is_ptr() {
                        let g = element(left.g)?;
                        if op != "-" || size(&g)? != size(&element(right.g)?)? {
                            return Err(error("incompatible pointer arithmetic"));
                        }
                        return Ok(Val::number(N::I64(i64::try_from(
                            (integer(x)? - integer(y)?) / size(&g)? as i128,
                        )?)));
                    }
                    let (ty, p, i) = if left.is_ptr() {
                        (left.g, x, y)
                    } else if op == "+" {
                        (right.g, y, x)
                    } else {
                        return Err(error("invalid pointer subtraction"));
                    };
                    let base = element(ty)?;
                    let address = offset(
                        integer(p)? as u64,
                        integer(i)? * if op == "+" { 1 } else { -1 },
                        size(&base)?,
                    )?;
                    return Ok(Val::immediate(ptr(base), N::Pointer(address)));
                }
                let n = arithmetic(op, x, y)?;
                Ok(if let N::Bool(v) = n {
                    self.boolean(v)
                } else {
                    Val::number(n)
                })
            }
        }
    }

    pub(super) fn member(&mut self, site:u8, v:Val, key:&String) -> Result<Val> {
        let (delta, id, bit) = if let Some(hit) = self.sites.as_ref().and_then(|s| s.fields.get(&site))
            && hit.key == *key && hit.owner.same_view(&v.g) {
            hit.location
        } else {
            let location = field(&v.g, v.g.root, key, 0)?
                .ok_or_else(|| error(format!("no member named {key} in {}", typename(&v.g))))?;
            if let Some(sites) = &mut self.sites {
                sites.fields.insert(site, cache::Field { owner:v.g.clone(), key:key.clone(), location });
            }
            location
        };
        let addr = v
            .addr
            .map(|a| a.checked_add(delta).ok_or("member address overflow"))
            .transpose()?;
        let alias = if v.g.info.fields.is_empty() { None } else {
            v.g.info.fields.get(&(v.g.root, key.clone())).cloned()
        };
        let mut g = at(v.g, id);
        g.display_alias = alias.map(|name| (id, name));
        Ok(Val {
            addr,
            bit,
            ..Val::typed(g)
        })
    }
}
