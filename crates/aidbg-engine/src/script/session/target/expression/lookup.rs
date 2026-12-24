use super::*;
impl Reader<'_> {
    fn bind(&mut self, name: &str) -> Result<Root> {
        if name.is_empty() || name.len() > 1024 { return Err(error("expected a variable name")) }
        let lazy = !self.types.export;
        let global = name.strip_prefix("::").unwrap_or(name);
        let namespace = self.target.c_types();
        let manual = namespace.contains(aidbg_model::TypeOrigin::Global, global);
        let resolve_global = |target: &Target| -> Result<Root> {
            let value = target.type_source().resolve_symbol(&namespace, global, aidbg_model::TypeOrigin::Global)?;
            Ok(Root { graph:value.graph, address:Some(value.address.0), binding:None })
        };
        if self.types.globals_only || (manual && (global != name || qualified_name(global).0.is_some())) {
            return resolve_global(self.target);
        }
        let binding = match &*self.target {
            Target::Core(core) if core.attached_dwarf.read().unwrap_or_else(|e| e.into_inner()).is_empty() =>
                core.expression_variable(self.tid, self.frame as usize, name, self.deadline, lazy)?,
            Target::Live(live) if live.dwarf.is_empty() => {
                self.types.validate(live)?;
                let registers = match self.registers {
                    Some(regs) => regs,
                    None => {
                        let regs = live.frame_registers(self.tid, self.frame as usize, self.deadline)?
                            .ok_or("frame unavailable")?;
                        self.registers = Some(regs);
                        regs
                    }
                };
                self.types.images(live, self.deadline)?.variable(name, registers.get(regs::PC)?, self.deadline, lazy)?
            }
            _ => {
                let row = self.target.inspect_type_of_var(TypeOfVarArgs {
                    name: name.into(), tid: Some(self.tid), frame: Some(self.frame), local_only: manual,
                })?;
                if let Some(msg) = row.diagnostic { return Err(error(msg)); }
                if manual && row.graph.is_none() { return resolve_global(self.target); }
                return Ok(Root {
                    graph: row.graph.ok_or_else(|| error(format!("variable {name:?} not found in this frame")))?,
                    binding: None, address: None,
                });
            }
        };
        if manual && !binding.as_ref().is_some_and(|b| b.local()) {
            return resolve_global(self.target);
        }
        let binding = binding.ok_or_else(|| error(format!("variable {name:?} not found in this frame")))?;
        Ok(Root { graph: namespace.prefer(binding.graph.clone()), binding: Some(binding), address: None })
    }

    fn leaf(&mut self, s: &str) -> Result<Evaluation> {
        match self.target {
            Target::Live(l) => l.evaluate(self.tid, s.to_owned(), self.frame as usize),
            Target::Core(c) => c.inspect(
                s,
                &format!("session-core:{}:{}", self.tid, self.frame),
                Instant::now() + DEADLINE,
                None,
            ),
        }
    }
    pub(super) fn root(&mut self, id: u8, s: &str, types: bool) -> Result<Val> {
        if let Some(key) = s.strip_prefix('$') {
            if register(key) {
                if types {
                    return Ok(Val::number(N::U64(0)));
                }
                if let Some(v) = self.register_values.as_ref().and_then(|values| values.get(key)) {
                    return Ok(v.clone());
                }
                if self.frame > 0 {
                    let row = self
                        .target
                        .backtrace(self.tid, self.frame as usize + 1)?
                        .into_iter()
                        .nth(self.frame as usize)
                        .ok_or("frame unavailable")?;
                    return Ok(Val::number(N::U64(match key {
                        "pc" | "rip" => row.pc.0,
                        "sp" | "rsp" => row.sp.ok_or("stack pointer unavailable")?.0,
                        _ => return Err(error("register unavailable in selected frame")),
                    })));
                }
                let map = self.target.inspect_registers(self.tid, false)?;
                let alias = match key {
                    "sp" if regs::ARCH == "x86_64" => "rsp",
                    "pc" if regs::ARCH == "x86_64" => "rip",
                    "fp" if regs::ARCH == "x86_64" => "rbp",
                    "fp" => "x29",
                    "lr" => "x30",
                    n => n,
                };
                let wide = if regs::ARCH == "x86_64" && key != "eflags" {
                    alias.strip_prefix('e').map(|n| format!("r{n}"))
                } else if regs::ARCH == "aarch64" {
                    alias.strip_prefix('w').map(|n| format!("x{n}"))
                } else {
                    None
                };
                let n = match map.get(wide.as_deref().unwrap_or(alias)) {
                    Some(api::Register::Word(w)) => w.0,
                    Some(api::Register::Number(n)) => *n as u64,
                    _ => return Err(error(format!("register {s} unavailable"))),
                };
                let value = Val::number(if wide.is_some() {
                    N::U32(n as u32)
                } else {
                    N::U64(n)
                });
                if let Some(values) = &mut self.register_values { values.insert(key.into(), value.clone()); }
                return Ok(value);
            }
            return self.vars.get(key, self.sites.as_deref_mut().map(|sites| (sites, id)));
        }
        self.cpp |= s.contains("::") || s == "this";
        let name = s.trim_start_matches("::");
        if let Some((ty, label)) = name.rsplit_once("::")
            && let Ok(g) = lookup_type(self.target, ty, false, &mut self.types)
            && let Node::Scalar { enumerators, .. } = node(&g)
            && let Some((_, v)) = enumerators.iter().find(|(k, _)| k == label)
        {
            let n = convert(&g, N::I64(v.parse()?))?;
            return Ok(Val::immediate(g, n));
        }
        let slot = if let Some(slot) = self.roots.slot(id, s) { slot } else {
            let mut root = self.bind(s)?;
            let g = &mut root.graph;
            let root_id = g.root;
            if let Some((namespace, _)) = name.rsplit_once("::")
                && let Node::Scalar { enumerators, .. } = node(g)
                && !enumerators.is_empty()
                && let Some(n) = g.info_mut().aliases.get_mut(&root_id)
            {
                *n = format!("{namespace}::{n}")
            }
            if g.info.refs.contains(&g.root) {
                root.graph = element(root.graph)?;
            }
            self.roots.bind(id, s, root)
        };
        let root = &mut self.roots.loads[slot].1;
        let g = root.graph.clone();
        if types { return Ok(Val::typed(g)); }
        if let Some(addr) = root.address { return Ok(Val::address(g, addr)); }
        if let Some(binding) = &root.binding {
            let place = match &*self.target {
                Target::Core(core) => core.expression_place(self.tid, self.frame as usize, binding)?,
                Target::Live(live) => self.types.images.as_ref().ok_or("missing expression images")?
                    .place(binding, &live.trace, self.registers.ok_or("missing frame registers")?)?,
            };
            return match place {
                symbols::inspect::Place::Address(addr) => {
                    // A dynamic location (including a reference) can depend on
                    // memory. Only direct locations survive an expression.
                    if self.sites.is_none() || binding.fixed_location() { root.address = Some(addr); }
                    Ok(Val::address(g, addr))
                }
                symbols::inspect::Place::Bytes(bytes) => Val::from_storage(g, &bytes),
            };
        }
        // Explicitly attached debug images can use nonuniform relocations.
        let addr = self
            .leaf(&format!("&{s}"))
            .ok()
            .and_then(|v| match v.value {
                V::Pointer(a) => Some(a.0),
                V::Unsigned(a) => Some(a),
                _ => None,
            });
        let addr = match &*self.target {
            Target::Live(live) if addr.is_none() && live.dwarf.iter().any(|d|d.statics.iter().any(|sym|sym.name==s))
                => Some(self.target.named_symbol(s)?.address.0),
            _ => addr,
        };
        let v = if let Some(a) = addr {
            Val::address(g, a)
        } else {
            let row = self.leaf(s)?;
            let n = match row.value {
                V::Pointer(a) => N::Pointer(a.0),
                V::Signed(i) => N::I64(i),
                V::Unsigned(i) => N::U64(i),
                V::Number(f) => N::F64(f),
                V::Bool(b) => N::Bool(b),
                _ => return Err(error("variable has no address or scalar value")),
            };
            let n = convert(&g, n)?;
            Val::immediate(g, n)
        };
        Ok(v)
    }
    pub(super) fn method(&mut self, obj: Val, name: &str, args: &[Expr]) -> Result<Val> {
        let g = obj.g;
        let rows = g.info.methods.get(&(g.root, name.into())).ok_or_else(|| {
            error(format!(
                "unsupported C++ member or operator {name}: missing signature"
            ))
        })?;
        let args = args
            .iter()
            .map(|e| self.eval(e, true).map(|v| typename(&v.g)))
            .collect::<Result<Vec<_>>>()?;
        let mut candidates: Vec<_> = rows
            .iter()
            .filter(|(params, _, _)| params.len() == args.len())
            .collect();
        if candidates.iter().any(|(_, _, is_const)| !*is_const) {
            candidates.retain(|(_, _, is_const)| !*is_const)
        }
        if candidates.len() > 1 {
            candidates.retain(|(params, _, _)| *params == args)
        }
        let [(_, id, _)] = candidates.as_slice() else {
            return Err(error("ambiguous or unavailable C++ overload"));
        };
        let mut ret = at(g.clone(), *id);
        if ret.info.refs.contains(id) {
            let alias = ret.info.aliases.get(id).cloned();
            ret = element(ret)?;
            if let Some(alias) = alias {
                let owner = typename(&g);
                let prefix = if owner.starts_with("vector<") {
                    "std::"
                } else {
                    ""
                };
                let root = ret.root;
                ret.info_mut().aliases.insert(root, format!("{prefix}{owner}::{alias}"));
            }
        }
        Ok(Val::typed(ret))
    }
}
// Byte displacement, type node and optional bit-field range.
pub(super) type FieldLocation = (u64, usize, Option<(u64, u64)>);

pub(super) fn field(
    g: &Graph,
    id: usize,
    key: &str,
    depth: usize,
) -> Result<Option<FieldLocation>> {
    if depth > 24 {
        return Err(error("inheritance nesting limit"));
    }
    let Node::Aggregate { fields, bases, .. } = &g.nodes[id] else {
        return Ok(None);
    };
    if let Some(f) = fields.iter().find(|f| f.name.as_deref() == Some(key)) {
        return Ok(Some((f.offset, f.ty, f.bit)));
    }
    let mut result = None;
    for &(offset, base) in bases.iter() {
        let sub = if let Some((owner, n)) = key.split_once("::") {
            if matches!(&g.nodes[base],Node::Aggregate{name:Some(s),..} if s==owner) {
                n
            } else {
                key
            }
        } else {
            key
        };
        if let Some((delta, i, bit)) = field(g, base, sub, depth + 1)? {
            if result.is_some() {
                return Err(error(format!("ambiguous member {key}")));
            }
            result = Some((
                offset.checked_add(delta).ok_or("field offset overflow")?,
                i,
                bit,
            ));
        }
    }
    for member in fields.iter().filter(|f| f.name.is_none()) {
        if let Some((delta, i, bit)) = field(g, member.ty, key, depth + 1)? {
            if result.is_some() {
                return Err(error(format!("ambiguous member {key}")));
            }
            result = Some((
                member.offset.checked_add(delta).ok_or("offset overflow")?,
                i,
                bit,
            ));
        }
    }
    Ok(result)
}
pub(super) fn integer(n: N) -> Result<i128> {
    n.integer().ok_or_else(|| error("expected integer"))
}
