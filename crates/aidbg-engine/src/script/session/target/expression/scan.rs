//! Bounded snapshots belong to one read-only command batch. The compiler
//! proves the subscript sequence. Runtime binding determines the byte range.
use super::*;
use aidbg_expr::bytecode::ArrayScan;
use vm::{AccessPath, Output};

pub(super) struct Snapshot {
    pub plan: ArrayScan,
    tid: i32,
    frame: u32,
    element: Graph,
    width: usize,
    bytes: Vec<u8>,
}

fn held(t:&Target) -> bool {
    match t {
        Target::Live(live) => !live.has_steps() && !live.calling()
            && live.trace.threads.values().all(|t| t.stop.is_some() && t.control.held()),
        Target::Core(_) => true,
    }
}

impl Snapshot {
    pub fn load(&self, index:i32, args:&EvalArgs, target:&Target) -> Result<Option<Val>> {
        if !(self.plan.start..self.plan.end).contains(&index) || self.tid != args.tid
            || self.frame != args.frame || !held(target) { return Ok(None); }
        let offset = (index-self.plan.start) as usize * self.width;
        Val::from_storage(self.element.clone(), &self.bytes[offset..offset+self.width]).map(Some)
    }
}

fn private(maps:&[(crate::modules::Backing,crate::modules::Mapping)], address:u64, size:usize) -> bool {
    let Some(end) = address.checked_add(size as u64) else { return false };
    maps.iter().any(|(file,map)| map.contains(address) && end<=map.end
        && matches!(map.perms.as_str(),"rw-p"|"r--p")
        && (file.path.is_empty() || matches!(file.path.as_slice(),b"[heap]"|b"[stack]")
            || file.path.starts_with(b"[anon:")
            || (file.path.starts_with(b"/") && !file.path.starts_with(b"/dev/")
                && !file.path.starts_with(b"/proc/") && !file.path.starts_with(b"/sys/"))))
}

impl Reader<'_> {
    // Called only after normal index evaluation has resolved the first
    // lvalue. A failed optimization leaves that lvalue intact for scalar
    // execution, including the original error at the first unreadable slot.
    pub(super) fn snapshot(&self, plan:ArrayScan, result:Option<&Output<'_>>, first:&Val)
        -> Option<Box<Snapshot>> {
        let Output::Load {name,access:AccessPath::Index(i),..} = result? else { return None };
        if plan.start < 0 || plan.end <= plan.start || *i != i128::from(plan.start) || self.vars.cache.is_none() || !held(self.target)
            || !matches!(node(&first.g),Node::Scalar{..}|Node::Pointer{..}) {return None;}
        let (graph,slot) = if let Some(key) = name.strip_prefix('$') {
            let v = self.vars.get(key,None).ok()?;
            if !matches!(v.n,Some(N::Pointer(_))) {return None;}
            (v.g,None)
        } else {
            let root = &self.roots.loads.iter().find(|(key,_)| key==name)?.1;
            if !root.binding.as_ref()?.fixed_location() {return None;}
            (root.graph.clone(),Some(root.address?))
        };
        if graph.info.snapshot_root != Some(graph.root) || graph.info.refs.contains(&graph.root) {return None;}
        let slot = match node(&graph) {
            Node::Array{dimensions,..} if dimensions.len()==1 && plan.end as u64<=dimensions[0] => None,
            Node::Pointer{..} => slot,
            _ => return None,
        };
        let address = first.addr?;
        let width = usize::try_from(size(&first.g).ok()?).ok()?;
        let len = width.checked_mul((plan.end-plan.start) as usize)?;
        if !(1..=8).contains(&width) || len>65536 || plan.end-plan.start<2 {return None;}
        if let Target::Live(live) = &*self.target {
            let maps = crate::modules::map_entries(&live.root).ok()?;
            if !private(&maps,address,len) || slot.is_some_and(|s| !private(&maps,s,8)) {return None;}
        }
        let mut read = ReadPlan::default();
        read.push(address,len).ok()?;
        let bytes = read.read(self.target).ok()?;
        Some(Box::new(Snapshot { plan, tid:self.tid, frame:self.frame,
            element:first.g.clone(), width, bytes }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_requires_one_private_readable_mapping() {
        let maps = crate::modules::parse_map_entries(b"1000-2000 rw-p 00000000 00:00 0 [heap]\n\
            2000-3000 r--p 00000000 00:00 0 /tmp/program\n\
            3000-4000 rw-s 00000000 00:00 0\n\
            4000-5000 rw-p 00000000 00:00 0 /dev/example\n\
            5000-6000 ---p 00000000 00:00 0\n").unwrap();
        assert!(private(&maps,0x1ff0,16));
        assert!(private(&maps,0x2000,4096));
        assert!(!private(&maps,0x1ff0,17));
        for addr in [0,0x3000,0x4000,0x5000,u64::MAX] {
            assert!(!private(&maps,addr,8));
        }
    }
}
