use super::*;
pub use aidbg_expr::register;
#[derive(Default)]
pub struct Bindings {
    pub(super) cache: Option<ReadCache>,
    values: BTreeMap<Arc<str>, usize>,
    slots: Vec<Slot>,
    // Keep snapshots bounded and separate from user variables and JS writeback.
    history: std::collections::VecDeque<Val>,
    last: u64,
    automatic: BTreeMap<String, Val>,
}
struct Slot {
    name: Arc<str>,
    value: Val,
    changed: bool,
}

#[derive(serde::Deserialize)]
pub struct Import {
    pub name: String,
    pub kind: String,
    pub value: String,
    pub address: Option<VAddr>,
    shape: Option<Vec<Shape>>,
    bit: Option<(u64, u64)>,
}
#[derive(serde::Serialize)]
pub struct Export {
    pub name: String,
    pub value: V,
    pub graph: Option<Graph>,
}
impl Bindings {
    pub fn cache_expressions(&mut self, enabled: bool) {
        self.cache = enabled.then(ReadCache::default);
    }

    // A loop assignment only replaces the value. Keep the writeback flag
    // with the slot so it follows swap_remove when GDB updates $_ or $__.
    fn store(&mut self, key: &str, value: Val, changed: bool) {
        if let Some(&index) = self.values.get(key) {
            let slot = &mut self.slots[index];
            slot.value = value;
            slot.changed |= changed;
        } else {
            let name = Arc::<str>::from(key);
            self.values.insert(name.clone(), self.slots.len());
            self.slots.push(Slot { name, value, changed });
        }
    }

    pub(super) fn immediate(&self, operand: &aidbg_expr::bytecode::Slot) -> Option<N> {
        let name = &*operand.name;
        let slot = match self.slots.get(operand.hint()) {
            Some(slot) if &*slot.name == name => slot,
            _ => {
                let index = *self.values.get(name)?;
                operand.remember(u16::try_from(index).ok()?);
                &self.slots[index]
            }
        };
        // Recheck on every load, even when the name and slot still match.
        // Imports can be lvalues or aggregates and assignments can change type.
        match (node(&slot.value.g),slot.value.n) {
            (Node::Scalar { .. }, Some(n)) => Some(n),
            (Node::Pointer { .. }, Some(n @ N::Pointer(_))) => Some(n),
            _ => None,
        }
    }

    pub(super) fn get(&self, k: &str, site: Option<(&mut cache::Sites, u8)>) -> Result<Val> {
        let offset = match k {
            "" => Some(0),
            "$" => Some(1),
            _ if k.starts_with('$') => k[1..].parse::<u64>().ok(),
            _ if k.bytes().all(|b| b.is_ascii_digit()) => Some(self.last.checked_sub(k.parse()?).ok_or("no such history entry")?),
            _ => None,
        };
        if let Some(offset) = offset {
            return self.history.iter().rev().nth(usize::try_from(offset)?).cloned()
                .ok_or_else(|| error("no such value in the last 64 print results"));
        }
        if let Some((sites, id)) = site {
            if let Some(index) = sites.slots.get(&id)
                && let Some(slot) = self.slots.get(*index) && &*slot.name == k {
                return Ok(slot.value.clone());
            }
            if let Some(&slot) = self.values.get(k) {
                sites.slots.insert(id, slot);
                return Ok(self.slots[slot].value.clone());
            }
        }
        self.values.get(k).map(|&i| &self.slots[i].value).or_else(||self.automatic.get(k)).cloned().ok_or_else(||error(format!("unknown binding ${k}. Pass {{ {k}: 1 }} to fmt.gdb or use set ${k} = 1 before reading it")))
    }
    pub fn imports(target: &Target, rows: Vec<Import>) -> Result<Self> {
        let mut vars = Self::default();
        for row in rows {
            if register(&row.name) {
                return Err(error(format!("register ${} is read-only", row.name)));
            }
            let v = match row.kind.as_str() {
                "bool" => Val::number(N::Bool(row.value == "true")),
                "i32" => Val::number(N::I32(row.value.parse()?)),
                "i64" => Val::number(N::I64(row.value.parse()?)),
                "u64" => Val::number(N::U64(row.value.parse()?)),
                "f64" => Val::number(N::F64(row.value.parse()?)),
                ty => {
                    let g = if let Some(shape) = row.shape {
                        import_shape(shape)?
                    } else {
                        resolve_type(target, ty)?
                    };
                    if let Some(a) = row.address {
                        Val {
                            bit: row.bit,
                            ..Val::address(g, a.0)
                        }
                    } else {
                        let raw = row.value.parse::<u64>()?;
                        let n = match node(&g) {
                            Node::Scalar { scalar, .. } if scalar == "f32" => {
                                N::F32(f32::from_bits(raw as u32))
                            }
                            Node::Scalar { scalar, .. } if scalar == "f64" => {
                                N::F64(f64::from_bits(raw))
                            }
                            _ => convert(&g, N::U64(raw))?,
                        };
                        Val::immediate(g, n)
                    }
                }
            };
            vars.store(&row.name, v, false);
        }
        Ok(vars)
    }
    pub fn exports(&self) -> Vec<Export> {
        self.values.values()
            .map(|&index| &self.slots[index])
            .filter(|slot| slot.changed)
            .map(|slot| {
                let v = &slot.value;
                let value = match v.n.unwrap() {
                    N::I32(n) => V::Number(n.into()),
                    N::U32(n) => V::Number(n.into()),
                    N::I64(n) => V::Signed(n),
                    N::U64(n) => V::Unsigned(n),
                    N::Pointer(p) => V::Pointer(VAddr(p)),
                    N::Bool(b) => V::Bool(b),
                    N::F32(n) => V::Number(n.into()),
                    N::F64(n) => V::Number(n),
                };
                Export {
                    name: slot.name.to_string(),
                    value,
                    graph: v.is_ptr().then(|| v.g.clone()),
                }
            })
            .collect()
    }
    pub fn print_fields(&mut self, t:&mut Target, args:&EvalArgs, fields:&[&Prepared<'_>]) -> Result<Option<Vec<String>>> {
        let Some(trees) = fields.iter().map(|f| f.unambiguous().cloned()).collect::<Option<Vec<_>>>() else { return Ok(None) };
        let Some(first) = trees.first() else { return Ok(None) };
        let mut types = Types::gdb(t,args.tid);
        types.prepare(t,args.tid,&first.root);
        let need = trees.iter().any(|e| types.needs_stop(e));
        let (samples, _) = t.read_scope(args.tid,args.frame,self,types,need,|r| Ok(r.capture_fields(&trees)))?;
        let Some(samples) = samples else { return Ok(None) };
        // Only release a temporary command batch. A caller-owned stop stays held.
        if let Target::Live(live) = t { live.read_batch(None)?; }
        let mut rows = Vec::with_capacity(samples.len());
        for sample in samples { rows.push(self.remember(t,sample)?.text); }
        Ok(Some(rows))
    }

    pub fn print_value(&mut self, t: &mut Target, a: &EvalArgs, expr: &Prepared<'_>) -> Result<Evaluation> {
        let mut types = Types::gdb(t,a.tid);
        let tree = bind_read(t, expr, &mut types)?;
        types.prepare(t, a.tid, &tree.root);
        let need = types.needs_stop(&tree);
        let (sample, _) = t.read_scope(a.tid, a.frame, self, types, need, |r| {
            r.capture(&tree.root,true)
        })?;
        self.remember(t, sample)
    }

    fn remember(&mut self, target: &Target, sample: capture::Sample) -> Result<Evaluation> {
        let result = sample.render(target,true)?;
        let snapshot = sample.history(&result)?;
        if self.history.len() == 64 { self.history.pop_front(); }
        self.history.push_back(snapshot);
        self.last += 1;
        Ok(result)
    }
    pub fn history(&self, t: &Target, center: Option<usize>) -> Result<String> {
        let first = self.last + 1 - self.history.len() as u64;
        let start = center.map_or(self.last.saturating_sub(9), |n| (n as u64).saturating_sub(5)).max(first);
        let mut rows = vec![];
        for (n,v) in (first..).zip(&self.history).filter(|(n,_)| *n >= start).take(10) {
            rows.push(format!("${n} = {}",v.display(t)?.text));
        }
        Ok(rows.join("\n"))
    }
    pub fn automatic(&mut self, key: &str, value: u64, width: usize) {
        let ty = match width { 1 => "u8", 2 => "u16", 4 => "u32", _ => "u64" };
        let v = match key {
            "_" => Val::immediate(ptr(scalar(ty)), N::Pointer(value)),
            "__" => Val::immediate(scalar(ty), if width == 8 { N::U64(value) } else { N::U32(value as u32) }),
            _ => Val::number(N::U64(value)),
        };
        if let Some(i) = self.values.remove(key) {
            self.slots.swap_remove(i);
            if let Some(moved) = self.slots.get(i) {
                *self.values.get_mut(&moved.name).unwrap() = i;
            }
        }
        if let Some(slot) = self.automatic.get_mut(key) {
            *slot = v;
        } else {
            self.automatic.insert(key.into(), v);
        }
    }
    pub fn names(&self) -> impl Iterator<Item=&str> {
        self.values.keys().map(AsRef::as_ref).chain(self.automatic.keys().map(String::as_str))
    }
    pub fn assign(&mut self, t: &mut Target, a: &EvalArgs, key: &str, expr: &Prepared<'_>, budget: LoopBudget) -> Result<()> {
        if register(key) {
            return Err(error("registers are read-only"));
        }
        if self.values.len() >= 256 && !self.values.contains_key(key) {
            return Err(error("limit of 256 convenience variables reached"));
        }
        let scan = expr.program().and_then(|p| Some((p.location.as_ref()?.scan?, p.slots.first()?)));
        if let Some((plan,index)) = scan && let Some(cache) = &self.cache
            && let Some(snapshot) = &cache.scan && snapshot.plan == plan
            && let Some(N::I32(i)) = self.immediate(index) && i > plan.start
            && let Some(v) = snapshot.load(i, a, t)? {
            self.automatic.remove(key);
            self.store(key,v,true);
            return Ok(());
        }
        let result = vm::operand(expr,self,budget)?;
        if let Some(vm::Output::Scalar(n)) = result {
            self.automatic.remove(key);
            self.store(key, Val::number(n), true);
            return Ok(());
        }
        let mut types = Types { export: true, ..Types::gdb(t,a.tid) };
        let e = bind_read(t, expr, &mut types)?;
        types.prepare(t, a.tid, &e.root);
        let need = types.needs_stop(&e);
        let ((v, snapshot), _) = t.read_scope(a.tid, a.frame, self, types, need, |r| {
            let v = r.read_operand(&e.root,result.as_ref())?;
            if let Some((plan,_)) = scan && let Some(snapshot) = r.snapshot(plan,result.as_ref(),&v)
                && let Some(first) = snapshot.load(plan.start,a,r.target)? {
                return Ok((first, Some(snapshot)));
            }
            if v.aggregate() || v.text.is_some() {
                return Err(error(
                    "set requires a scalar or pointer; use set $p = &object",
                ));
            }
            let n = v.read(r.target)?;
            let g = if matches!(node(&v.g), Node::Array { .. }) {
                ptr(element(v.g)?)
            } else {
                v.g
            };
            Ok((Val::immediate(g, n),None))
        })?;
        if scan.is_some() && let Some(cache) = &mut self.cache { cache.scan = snapshot; }
        self.automatic.remove(key);
        self.store(key, v, true);
        Ok(())
    }
}

#[test]
fn only_final_writes_are_exported_even_after_slot_moves() {
    let mut vars = Bindings::default();
    vars.store("_", Val::number(N::I32(1)), true);
    vars.store("input", Val::number(N::I32(2)), false);
    vars.store("z", Val::number(N::I32(3)), true);
    vars.store("count", Val::number(N::I32(4)), false);
    let name = vars.slots[3].name.clone();
    for i in 0..100 {
        vars.store("count", Val::number(N::I32(i)), true);
    }
    vars.automatic("_", 1, 4);
    assert!(Arc::ptr_eq(&name, &vars.slots[0].name));
    let rows = vars.exports();
    assert_eq!(rows.iter().map(|row| row.name.as_str()).collect::<Vec<_>>(), ["count", "z"]);
    assert!(matches!(rows[0].value, V::Number(99.0)));
}

type WireField = (String, u64, usize, Option<(u64, u64)>);

// A private wire format for TypeSystem descriptors. Never run JavaScript
// formatters, dynamic length callbacks or lazy type constructors in the reader.
#[derive(serde::Deserialize)]
struct Shape {
    kind: String,
    name: Option<String>,
    size: Option<usize>,
    element: Option<usize>,
    count: Option<u64>,
    fields: Option<Vec<WireField>>,
}
fn import_shape(nodes: Vec<Shape>) -> Result<Graph> {
    use symbols::inspect::type_graph::Member;
    let mut graph = Graph::simple(Node::Void);
    let mut imported = Vec::with_capacity(nodes.len());
    let count = nodes.len();
    if !(1..=1024).contains(&count) {
        return Err(error("binding type graph exceeds limits"));
    }
    for n in nodes {
        let element = || {
            n.element
                .filter(|&i| i < count)
                .ok_or("invalid binding type reference")
        };
        let item = match n.kind.as_str() {
            "ptr" => Node::Pointer {
                element: element()?,
            },
            "array" => Node::Array {
                element: element()?,
                dimensions: vec![n.count.ok_or("expected fixed array length")?],
            },
            "struct" | "union" => {
                let size = n.size.ok_or("missing aggregate size")?;
                let mut fields = vec![];
                for (name, offset, ty, bit) in n.fields.unwrap_or_default() {
                    if ty >= count || offset > size as u64 || fields.len() >= 1024 {
                        return Err(error("invalid binding field"));
                    }
                    fields.push(Member {
                        name: Some(name),
                        offset,
                        ty,
                        bit,
                    });
                }
                Node::Aggregate {
                    name: n.name,
                    union: n.kind == "union",
                    size,
                    align: 1,
                    fields,
                    bases: vec![],
                    related: Default::default(),
                }
            }
            "void" => Node::Void,
            k @ ("i8" | "i16" | "i32" | "i64" | "u8" | "u16" | "u32" | "u64" | "f32" | "f64"
            | "bool") => scalar_node(k),
            _ => return Err(error("unsupported TypeSystem binding")),
        };
        imported.push(item)
    }
    *graph.nodes_mut() = imported.into();
    Ok(graph)
}

#[cfg(test)]
mod bytecode_tests {
    use super::*;

    fn compile(text:&str) -> Prepared<'_> {
        let mut expr=Prepared::read(text).unwrap();
        expr.compile();
        assert!(expr.program().is_some(),"{text}");
        expr
    }

    #[test]
    fn guard_slot_reuse_types_and_unavailable_operands() {
        let expr=compile("$i+1");
        let mut vars=Bindings::default();
        assert!(vm::run(&expr,&vars).is_none());
        vars.store("_",Val::number(N::I32(5)),false);
        vars.store("i",Val::number(N::I32(41)),false);
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::I32(42)))));
        vars.automatic("_",0,8); // swap_remove moves i
        vars.store("other",Val::number(N::I32(99)),false);
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::I32(42)))));
        vars.store("i",Val::number(N::I32(i32::MAX)),true);
        assert!(vm::run(&expr,&vars).is_none());
        vars.store("i",Val::number(N::U32(u32::MAX)),true);
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::U32(0)))));
        vars.store("i",Val::number(N::Pointer(4096)),true);
        assert!(vm::run(&expr,&vars).is_none(), "pointer arithmetic needs its element type");
        assert!(matches!(vm::run(&compile("$i != 0"),&vars),Some(vm::Output::Scalar(N::I32(1)))));
        vars.store("i",Val::address(scalar("i32"),1234),false);
        assert!(vm::run(&expr,&vars).is_none(), "target memory needs a read scope");
    }

    #[test]
    fn deadline_is_checked_when_a_scalar_guard_fails_or_a_load_is_required() {
        let expired = LoopBudget(Some(Instant::now()));
        let expr = compile("$i+1");
        let mut vars = Bindings::default();
        vars.store("i",Val::number(N::I32(2)),true);
        // Pure arithmetic is covered by the dispatcher's periodic check.
        assert!(matches!(vm::operand(&expr,&vars,expired),Ok(Some(vm::Output::Scalar(N::I32(3))))));
        assert!(vm::operand(&compile("conns[$i]"),&vars,expired).is_err());
        vars.store("i",Val::address(scalar("i32"),1234),true);
        assert!(vm::operand(&expr,&vars,expired).is_err());
        let fallback = Prepared::read("sizeof(int)").unwrap();
        assert!(vm::operand(&fallback,&vars,expired).is_err());
        assert!(vm::operand(&fallback,&vars,LoopBudget::default()).unwrap().is_none());
    }

    #[test]
    fn scalar_registers_and_typed_memory_instructions() {
        let mut vars=Bindings::default();
        vars.store("i",Val::number(N::I32(2)),true);
        for (s,expected) in [
            ("$i+1",3), ("($i*4-2)/2",3), ("!$i",0), ("~$i",-3),
            ("($i << 3) | 1",17), ("65536 + $i",65538),
            ("$i+($i+($i+($i+($i+$i))))",12), ("-$i < 0",1),
        ] {
            assert!(matches!(vm::run(&compile(s),&vars),Some(vm::Output::Scalar(N::I32(n))) if n==expected),"{s}");
        }
        for s in ["1/0","2147483647 + 1","$i << 40"] {
            assert!(vm::run(&compile(s),&vars).is_none(),"fallback for {s}");
        }
        assert!(matches!(vm::run(&compile("conns[$i]"),&vars),Some(vm::Output::Load {
            name:"conns", access:vm::AccessPath::Index(2), .. })));
        assert!(matches!(vm::run(&compile("$c->fd"),&vars),Some(vm::Output::Load {
            name:"$c", access:vm::AccessPath::Member{arrow:true,key},.. }) if key=="fd"));
    }
}
