//! Bind plain member paths once, gather one level of indirection at a time,
//! and carry only owned bytes and type information across the resume boundary.
use super::*;
use std::ops::Range;

pub(super) struct Sample {
    value: Val,
    bytes: Option<Vec<u8>>,
    repeat: bool,
}

impl Sample {
    fn scalar(&self) -> Result<Val> {
        let Some(raw) = &self.bytes else { return Ok(self.value.clone()); };
        let (shift,bits) = self.value.bit.unwrap_or((0,size(&self.value.g)?.saturating_mul(8)));
        Ok(Val::immediate(self.value.g.clone(), self.value.decode(raw,shift,bits)?))
    }

    pub(super) fn render(&self, t: &Target, display: bool) -> Result<Evaluation> {
        let Some(raw) = &self.bytes else { return self.value.finish(t); };
        if self.repeat {
            let text = self.value.render_storage(t, raw)?.text;
            return self.history_text(text).finish(t);
        }
        if self.value.aggregate() || matches!(node(&self.value.g), Node::Array { .. }) {
            if display { return self.value.render_storage(t, raw); }
            return Ok(Evaluation { r#type: Some(typename(&self.value.g)),
                value: V::Unavailable, text: crate::modules::id_hex(raw) });
        }
        self.scalar()?.finish(t)
    }

    fn history_text(&self, text:String) -> Val {
        let g = if self.repeat { Graph::simple(Node::Void) } else { self.value.g.clone() };
        Val { text: Some(text), ..Val::typed(g) }
    }

    pub(super) fn history(&self, result: &Evaluation) -> Result<Val> {
        if self.value.aggregate() || self.value.text.is_some() || matches!(node(&self.value.g), Node::Array { .. }) {
            Ok(self.history_text(result.text.clone()))
        } else { self.scalar() }
    }
}

fn storage(v: &Val, display: bool) -> Result<Option<(u64,usize)>> {
    if v.text.is_some() || v.n.is_some() { return Ok(None); }
    let array = matches!(node(&v.g), Node::Array { .. });
    if array && !display { return Ok(None); }
    let addr = v.addr.ok_or("value is unavailable")?;
    let len = size(&v.g)?;
    if v.aggregate() || array {
        if len > 65536 { return Err(error(if display { "value exceeds 64 KiB, select a field or use @N" }
            else { "aggregate exceeds 64 KiB, select a field" })); }
        return Ok(Some((addr,len as usize)));
    }
    let (shift,bits) = v.bit.unwrap_or((0,len.saturating_mul(8)));
    if !(1..=64).contains(&bits) || shift > 7 { return Err(error("unsupported scalar width")); }
    Ok(Some((addr,(shift+bits).div_ceil(8) as usize)))
}

struct Path {
    value: Val,
    // At each arrow, read a pointer at the current address and add the
    // displacement for all subsequent direct fields up to the next arrow.
    offsets: std::collections::VecDeque<u64>,
    slot: Range<usize>,
    bytes: Option<Vec<u8>>,
}

impl Path {
    fn bind(reader:&mut Reader<'_>, expr:&Expr) -> Result<Self> {
        match &expr.kind {
            Kind::Name(name) => {
                let value = reader.root(expr.id,name,false)?;
                if value.addr.is_none() { return Err(error("not an addressable field")); }
                Ok(Self { value, offsets: Default::default(), slot:0..0, bytes:None })
            }
            Kind::Member(obj, arrow, key) => {
                let mut path = Self::bind(reader,obj)?;
                if *arrow {
                    if !matches!(node(&path.value.g),Node::Pointer { .. }) || size(&path.value.g)? != 8 {
                        return Err(error("not a plain pointer"));
                    }
                    path.value.g = element(path.value.g)?.expand(reader.deadline)?;
                    path.offsets.push_back(0);
                }
                let base = path.value.addr;
                path.value.addr = Some(0);
                path.value = reader.member(expr.id,path.value,key)?;
                let delta = path.value.addr.unwrap();
                if let Some(off) = path.offsets.back_mut() {
                    *off = off.checked_add(delta).ok_or("member address overflow")?;
                    path.value.addr = base;
                } else {
                    path.value.addr = Some(base.unwrap().checked_add(delta).ok_or("member address overflow")?);
                }
                Ok(path)
            }
            _ => Err(error("not a plain member path")),
        }
    }
}

fn plain(e:&Expr) -> bool {
    match &e.kind {
        Kind::Member(x,..) => plain(x),
        Kind::Name(name) => !name.starts_with('$'),
        _ => false,
    }
}

fn gather_paths(target:&Target, mut paths:Vec<Path>) -> Result<Vec<Sample>> {
    loop {
        let mut plan = ReadPlan::default();
        for path in paths.iter_mut().filter(|p| p.bytes.is_none()) {
            let (addr,len) = if path.offsets.is_empty() {
                storage(&path.value,true)?.ok_or("missing storage")?
            } else { (path.value.addr.unwrap(),8) };
            path.slot = plan.push(addr,len)?;
        }
        let buf = plan.read(target)?;
        let mut more = false;
        for path in paths.iter_mut().filter(|p| p.bytes.is_none()) {
            let raw = &buf[path.slot.clone()];
            if let Some(off) = path.offsets.pop_front() {
                let ptr = u64::from_le_bytes(raw.try_into()?);
                path.value.addr = Some(ptr.checked_add(off).ok_or("member address overflow")?);
                more = true;
            } else { path.bytes = Some(raw.to_vec()); }
        }
        if !more { break; }
    }
    Ok(paths.into_iter().map(|p|Sample {value:p.value,bytes:p.bytes,repeat:false}).collect())
}

impl Reader<'_> {
    pub(super) fn capture(&mut self, e:&Expr, display:bool) -> Result<Sample> {
        let repeat = matches!(&e.kind,Kind::Binary(op,..) if op == "@");
        let value = self.checked(e,repeat)?;
        let bytes = if let Some((addr,len)) = storage(&value,display || repeat)? {
            Some(self.target.read(addr,len)?)
        } else { None };
        Ok(Sample { value, bytes, repeat })
    }

    // Restrict cross-command reads to scalar fields on one page. If the
    // page is inaccessible, let the ordinary commands report their errors
    // and commit successful history entries in order under the same pause.
    pub(super) fn capture_fields(&mut self, trees:&[Arc<Syntax>]) -> Option<Vec<Sample>> {
        if let Some(result) = self.field_batch(trees,true) { return result.ok(); }
        let mut paths = Vec::new();
        let mut page = None;
        for tree in trees {
            let Kind::Member(obj,false,_) = &tree.root.kind else { return None };
            if !matches!(obj.kind, Kind::Name(_)) { return None; }
            let path = Path::bind(self,&tree.root).ok()?;
            if !matches!(node(&path.value.g),Node::Scalar{..} | Node::Pointer{..}) { return None; }
            let (addr,len) = storage(&path.value,true).ok()??;
            let last = addr.checked_add(len as u64)?.checked_sub(1)?;
            if addr / 4096 != last / 4096 || page.is_some_and(|p| p != addr / 4096) { return None; }
            page = Some(addr / 4096);
            paths.push(path);
        }
        gather_paths(self.target,paths).ok()
    }

    // Calls, dynamic indices, short circuits and ambiguous C++ expressions
    // stay on the ordinary evaluator. Never replay after a failed gather.
    pub(super) fn capture_list(&mut self, trees:&[Arc<Syntax>]) -> Result<Vec<Sample>> {
        if let Some(result) = self.field_batch(trees,false) { return result; }
        if (2..=256).contains(&trees.len()) && trees.iter().all(|e| plain(&e.root)) {
            let paths = trees.iter().map(|e| Path::bind(self,&e.root)).collect::<Result<Vec<_>>>();
            if let Ok(paths) = paths { return gather_paths(self.target,paths); }
        }
        trees.iter().map(|e| self.capture(&e.root,true)).collect()
    }

    pub(super) fn load_pair(&mut self, a:&Expr, b:&Expr) -> Result<Option<(Val, Val)>> {
        if !plain(a) || !plain(b) { return Ok(None); }
        let Ok(left) = Path::bind(self,a) else { return Ok(None) };
        let Ok(right) = Path::bind(self,b) else { return Ok(None) };
        if [&left,&right].iter().any(|p| !matches!(node(&p.value.g),Node::Scalar{..} | Node::Pointer{..})) {
            return Ok(None);
        }
        let samples = gather_paths(self.target,vec![left,right])?;
        Ok(Some((samples[0].scalar()?, samples[1].scalar()?)))
    }
}

// One layout, bound lazily to the pointer's actual type. A loop may change
// both the pointer and its type. Retain offsets and scratch space only.
pub(super) struct FieldBatch {
    args: Vec<Arc<Syntax>>,
    owner: Graph,
    fields: Vec<Option<(Val,usize)>>,
    plan: ReadPlan,
    bytes: Vec<u8>,
}

fn slot(e:&Expr) -> Option<&str> {
    let Kind::Name(name) = &e.kind else {return None};
    let key = name.strip_prefix('$')?;
    if key.is_empty() || key.starts_with('$') || key.as_bytes()[0].is_ascii_digit()
        || aidbg_expr::register(key) {return None;}
    Some(key)
}

impl Reader<'_> {
    // Only immediate convenience variables may accompany a group of direct
    // fields. No speculative target read, pointer dereference or C++ operator
    // occurs while preparing a plan. Fallback before transfer is safe.
    fn field_batch(&mut self, trees:&[Arc<Syntax>], same_page:bool) -> Option<Result<Vec<Sample>>> {
        if !(2..=256).contains(&trees.len()) { return None; }
        let (name,arrow) = trees.iter().find_map(|t| match &t.root.kind {
            Kind::Member(obj,arrow,_) => Some((slot(obj)?, *arrow)),
            _ => None,
        })?;
        let base = self.vars.get(name,None).ok()?;
        let address = match (arrow,node(&base.g),base.n) {
            (true, Node::Pointer{..}, Some(N::Pointer(p))) => p,
            (false, Node::Aggregate{..}, None) => base.addr?,
            _ => return None,
        };
        let mut batch = match self.sites.as_mut().and_then(|s| s.batch.take()) {
            Some(batch) if batch.owner.same_view(&base.g) && batch.args.len()==trees.len()
                && batch.args.iter().zip(trees).all(|(a,b)|Arc::ptr_eq(a,b)) => batch,
            _ => {
                let ty = if arrow { element(base.g.clone()).ok()?.expand(self.deadline).ok()? }
                         else { base.g.clone() };
                let mut fields = Vec::with_capacity(trees.len());
                let mut count=0;
                for t in trees {
                    let expr=&t.root;
                    if slot(expr).is_some() { fields.push(None); continue; }
                    let Kind::Member(obj,indirect,key)=&expr.kind else {return None};
                    if *indirect!=arrow || slot(obj)?!=name {return None;}
                    let v=self.member(expr.id,Val::address(ty.clone(),0),key).ok()?;
                    if !matches!(node(&v.g),Node::Scalar{..}|Node::Pointer{..}) {return None;}
                    let (_,len)=storage(&v,true).ok()??;
                    fields.push(Some((v,len)));
                    count+=1;
                }
                if count<2 {return None;}
                Box::new(FieldBatch { args:trees.to_vec(), owner:base.g, fields,
                    plan:ReadPlan::default(), bytes:Vec::new() })
            }
        };
        let mut samples = Vec::with_capacity(trees.len());
        let mut page=None;
        batch.plan.clear();
        for (tree,field) in trees.iter().zip(&batch.fields) {
            let value=if let Some((field,len))=field {
                let addr=address.checked_add(field.addr?)?;
                if same_page {
                    let last=addr.checked_add(*len as u64 - 1)?;
                    if addr/4096!=last/4096 || page.is_some_and(|p| p!=addr/4096) { return None; }
                    page=Some(addr/4096);
                }
                batch.plan.push(addr,*len).ok()?;
                field.clone()
            } else {
                let v=self.vars.get(slot(&tree.root)?,None).ok()?;
                v.n?;
                v
            };
            samples.push(Sample {value,bytes:None,repeat:false});
        }
        let result = batch.plan.read_into(self.target,&mut batch.bytes).and_then(|()| {
            let mut raw=batch.bytes.as_slice();
            for (sample,field) in samples.iter_mut().zip(&batch.fields) {
                if let Some((_,len))=field {
                    let v=&mut sample.value;
                    let (shift,bits)=v.bit.unwrap_or((0,*len as u64*8));
                    v.n=Some(v.decode(&raw[..*len],shift,bits)?);
                    v.addr=None;
                    raw=&raw[*len..];
                }
            }
            Ok(samples)
        });
        if let Some(sites)=&mut self.sites { sites.batch=Some(batch); }
        Some(result)
    }
}
