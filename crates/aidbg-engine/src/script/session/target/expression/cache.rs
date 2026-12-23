//! Specializations belong to a single read-only command or controlled pause.
//! Immutable syntax can be shared across sessions. Target bindings never are.
use super::*;
use std::cell::Cell;

#[derive(Default)]
pub struct ReadCache {
    pub(super) scan: Option<Box<scan::Snapshot>>,
    pause: Option<u64>,
    saved: Cell<Option<Box<Frame>>>,
    sites: Cell<Option<Box<Sites>>>,
}

struct Frame {
    tid: i32,
    identity: Option<u64>,
    frame: u32,
    namespace: Arc<cdef::Namespace>,
    // Lazy expression types and self-contained JS exports are different views.
    roots: [Roots; 2],
    images: Option<symbols::inspect::ExpressionImages>,
    registers: Option<regs::Registers>,
    values: BTreeMap<String, Val>,
}

impl ReadCache {
    pub fn clear(&mut self) { *self = Self::default(); }

    // The imports belong to this particular invocation, even when the plan
    // came from an earlier eval in the same pause.
    pub fn eval(&mut self, pause: u64, target: &mut Target, args: &EvalArgs, mut vars: Bindings) -> Result<Outcome> {
        if self.pause != Some(pause) {
            self.clear();
            self.pause = Some(pause);
        }
        vars.cache = Some(std::mem::take(self));
        let result = target.eval_bound(args, &vars, false);
        *self = vars.cache.unwrap();
        result
    }

    fn take(&self, target: &Target, tid: i32, frame: u32) -> Option<Box<Frame>> {
        let old = self.saved.take();
        let identity = if let Target::Live(live) = target {
            // A read batch may silently release a temporary stop after 5ms.
            // Never extend it or reuse bindings while a peer can change maps.
            if live.has_steps() || live.calling() || !live.trace.threads.values().all(|t| t.stop.is_some() && t.control.held()
                && self.pause.is_none_or(|id| t.control.scope == Some(id))) {
                return None;
            }
            Some(live.trace.threads.get(&tid)?.identity)
        } else { None };
        let namespace = target.c_types();
        if let Some(old) = old && old.tid == tid && old.identity == identity && old.frame == frame
            && Arc::ptr_eq(&namespace, &old.namespace) {
            return Some(old);
        }
        Some(Box::new(Frame {
            tid, identity, frame, namespace, roots: Default::default(),
            images: None, registers: None, values: Default::default(),
        }))
    }
}

// A resolved name is a load from a location slot. Keep the original
// binding in that slot for dynamic DWARF locations. Never save its bytes.
#[derive(Default)]
pub(super) struct Roots {
    pub loads: Vec<(String, Root)>,
    sites: BTreeMap<u8, usize>,
}

impl Roots {
    pub fn slot(&mut self, id: u8, name: &str) -> Option<usize> {
        if let Some(&index) = self.sites.get(&id) && self.loads[index].0 == name {
            crate::snapshot_timing::count("expression_load_hit");
            return Some(index);
        }
        let index = self.loads.iter().position(|(key, _)| key == name)?;
        self.sites.insert(id, index);
        Some(index)
    }

    pub fn bind(&mut self, id: u8, name: &str, root: Root) -> usize {
        crate::snapshot_timing::count("expression_bind");
        let index = self.loads.len();
        self.loads.push((name.into(),root));
        self.sites.insert(id,index);
        index
    }
}

// Expr.id is local to a parse. Each site also guards the actual operand:
// names for slots, graph identity and field spelling for layout operations.
#[derive(Default)]
pub(super) struct Sites {
    pub batch: Option<Box<capture::FieldBatch>>,
    pub slots: BTreeMap<u8, usize>,
    pub fields: BTreeMap<u8, Field>,
    pub elements: BTreeMap<u8, Element>,
}

pub(super) struct Field {
    pub owner: Graph,
    pub key: String,
    pub location: lookup::FieldLocation,
}

pub(super) struct Element {
    pub owner: Graph,
    pub ty: Graph,
    pub stride: Option<u64>,
}

impl Reader<'_> {
    pub(super) fn with_cache<R>(&mut self, need_frame: bool, run: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        let Some(cache) = &self.vars.cache else { return run(self) };
        // Pure calculations such as $i+1 only use guarded layout and slot
        // hints. They never need to walk the thread list or borrow a frame.
        self.sites = Some(cache.sites.take().unwrap_or_default());
        let mut frame = if need_frame { cache.take(self.target, self.tid, self.frame) } else { None };
        let view = usize::from(self.types.export);
        if let Some(f) = &mut frame {
            self.roots = std::mem::take(&mut f.roots[view]);
            self.registers = f.registers;
            self.register_values = Some(std::mem::take(&mut f.values));
            if self.types.images.is_none() { self.types.images = f.images.take(); }
        }
        let result = run(self);
        cache.sites.set(self.sites.take());
        if let Some(mut f) = frame && result.is_ok() && self.roots.loads.len() <= 128 {
            f.roots[view] = std::mem::take(&mut self.roots);
            f.registers = self.registers;
            f.values = self.register_values.take().unwrap();
            f.images = self.types.images.take();
            cache.saved.set(Some(f));
        }
        result
    }
}
