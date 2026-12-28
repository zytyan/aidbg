use super::*;
pub use aidbg_expr::register;
#[derive(Default)]
pub struct Bindings {
    pub(super) cache: Option<ReadCache>,
    values: BTreeMap<Arc<str>, usize>,
    slots: Vec<Slot>,
    // Keep snapshots bounded and separate from user convenience variables.
    history: std::collections::VecDeque<Val>,
    last: u64,
    automatic: BTreeMap<String, Val>,
}
struct Slot {
    name: Arc<str>,
    value: Val,
}

impl Bindings {
    pub fn cache_expressions(&mut self, enabled: bool) {
        self.cache = enabled.then(ReadCache::default);
    }

    // Keep slot indices stable while GDB evaluates a loop.
    fn store(&mut self, key: &str, value: Val) {
        if let Some(&index) = self.values.get(key) {
            let slot = &mut self.slots[index];
            slot.value = value;
        } else {
            let name = Arc::<str>::from(key);
            self.values.insert(name.clone(), self.slots.len());
            self.slots.push(Slot { name, value });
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
        // Assignments can change the cached value or its type.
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
        self.values.get(k).map(|&i| &self.slots[i].value).or_else(||self.automatic.get(k)).cloned().ok_or_else(||error(format!("unknown binding ${k}. Use set ${k} = 1 before reading it")))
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
        match t.read_scope(a.tid, a.frame, self, types, need, |r| r.capture(&tree.root,true)) {
            Ok((sample, _)) => self.remember(t, sample),
            Err(e) if e.is::<variables::MissingVariable>() => {
                let name = match &tree.root.kind {
                    Kind::Unary(op,x) if op=="&" => &x.kind,
                    other => other,
                };
                let Kind::Name(name) = name else { return Err(e) };
                let name = name.strip_prefix("::").unwrap_or(name);
                let (address, ty, prefix) = match t.type_source().resolve_symbol(
                    &t.c_types(), name, aidbg_model::TypeOrigin::Function
                ) {
                    Ok(f) => {
                        let prefix = format!("{{{}}} ", layout(&f.graph,false));
                        (f.address, ptr(f.graph), prefix)
                    }
                    Err(_) => {
                        let Ok(sym) = t.named_symbol(name) else { return Err(e) };
                        if sym.kind.as_deref() != Some("text") { return Err(e) }
                        (sym.address, ptr(Graph::simple(Node::Void)), String::new())
                    }
                };
                // Keep a pointer in history. Neither print nor a later p/x $
                // should fetch bytes from the entry point or call the function.
                let value = Val::immediate(ty, N::Pointer(address.0));
                let mut result = value.finish(t)?;
                result.text = format!("{prefix}{address:#x} <{name}>");
                self.push_history(value);
                Ok(result)
            }
            Err(e) => Err(e),
        }
    }

    fn remember(&mut self, target: &Target, sample: capture::Sample) -> Result<Evaluation> {
        let result = sample.render(target,true)?;
        let snapshot = sample.history(&result)?;
        self.push_history(snapshot);
        Ok(result)
    }
    fn push_history(&mut self, snapshot: Val) {
        if self.history.len() == 64 { self.history.pop_front(); }
        self.history.push_back(snapshot);
        self.last += 1;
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
            self.store(key,v);
            return Ok(());
        }
        let result = vm::operand(expr,self,budget)?;
        if let Some(vm::Output::Scalar(n)) = result {
            self.automatic.remove(key);
            self.store(key, Val::number(n));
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
        self.store(key, v);
        Ok(())
    }
}

#[test]
fn updates_survive_automatic_slot_moves() {
    let mut vars = Bindings::default();
    vars.store("_", Val::number(N::I32(1)));
    vars.store("input", Val::number(N::I32(2)));
    vars.store("z", Val::number(N::I32(3)));
    vars.store("count", Val::number(N::I32(4)));
    let name = vars.slots[3].name.clone();
    for i in 0..100 {
        vars.store("count", Val::number(N::I32(i)));
    }
    vars.automatic("_", 1, 4);
    assert!(Arc::ptr_eq(&name, &vars.slots[0].name));
    assert!(matches!(vars.get("count",None).unwrap().n,Some(N::I32(99))));
    assert!(matches!(vars.get("input",None).unwrap().n,Some(N::I32(2))));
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
        vars.store("_",Val::number(N::I32(5)));
        vars.store("i",Val::number(N::I32(41)));
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::I32(42)))));
        vars.automatic("_",0,8); // swap_remove moves i
        vars.store("other",Val::number(N::I32(99)));
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::I32(42)))));
        vars.store("i",Val::number(N::I32(i32::MAX)));
        assert!(vm::run(&expr,&vars).is_none());
        vars.store("i",Val::number(N::U32(u32::MAX)));
        assert!(matches!(vm::run(&expr,&vars),Some(vm::Output::Scalar(N::U32(0)))));
        vars.store("i",Val::number(N::Pointer(4096)));
        assert!(vm::run(&expr,&vars).is_none(), "pointer arithmetic needs its element type");
        assert!(matches!(vm::run(&compile("$i != 0"),&vars),Some(vm::Output::Scalar(N::I32(1)))));
        vars.store("i",Val::address(scalar("i32"),1234));
        assert!(vm::run(&expr,&vars).is_none(), "target memory needs a read scope");
    }

    #[test]
    fn deadline_is_checked_when_a_scalar_guard_fails_or_a_load_is_required() {
        let expired = LoopBudget(Some(Instant::now()));
        let expr = compile("$i+1");
        let mut vars = Bindings::default();
        vars.store("i",Val::number(N::I32(2)));
        // Pure arithmetic is covered by the dispatcher's periodic check.
        assert!(matches!(vm::operand(&expr,&vars,expired),Ok(Some(vm::Output::Scalar(N::I32(3))))));
        assert!(vm::operand(&compile("conns[$i]"),&vars,expired).is_err());
        vars.store("i",Val::address(scalar("i32"),1234));
        assert!(vm::operand(&expr,&vars,expired).is_err());
        let fallback = Prepared::read("sizeof(int)").unwrap();
        assert!(vm::operand(&fallback,&vars,expired).is_err());
        assert!(vm::operand(&fallback,&vars,LoopBudget::default()).unwrap().is_none());
    }

    #[test]
    fn scalar_registers_and_typed_memory_instructions() {
        let mut vars=Bindings::default();
        vars.store("i",Val::number(N::I32(2)));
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
