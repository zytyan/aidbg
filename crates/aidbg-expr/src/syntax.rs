//! Share immutable syntax between script checks, command preflight and evaluation.
//! Type names can change the parse of e.g. (T)*p. Recheck exactly the questions
//! the parser asked, in order, before using the tree in another context.
use super::*;
use std::{cell::RefCell, collections::VecDeque, sync::{Arc, Mutex}};

pub struct Syntax {
    pub root: Expr,
    pub needs_frame: bool,
    probes: Vec<(String, bool)>,
}

impl Syntax {
    pub fn check(&self, access: Access) -> Result<(), String> {
        self.root.check(access)
    }
}

// Each tree is bounded by the parser's source, depth, token and node limits.
// Discarding an entry has no effect on readers already using it.
static TREES: Mutex<VecDeque<(String, Arc<Syntax>)>> = Mutex::new(VecDeque::new());
const LIMIT: usize = 64;

pub fn syntax(text: &str) -> Result<Arc<Syntax>, String> {
    syntax_with_types(text, &|_| false)
}

pub fn syntax_with_types(text: &str, known: &dyn Fn(&str) -> bool) -> Result<Arc<Syntax>, String> {
    let cached = {
        let mut trees = TREES.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = trees.iter().position(|(s, _)| s == text) {
            if i != 0 {
                let entry = trees.remove(i).unwrap();
                trees.push_front(entry);
            }
            Some(Arc::clone(&trees[0].1))
        } else { None }
    };
    // Never hold the cache lock during a DWARF lookup. If disambiguation
    // changes, reparsing can still reuse the answers for the common prefix.
    let probes = RefCell::new(Vec::<(String, bool)>::new());
    let resolve = |name: &str| {
        if let Some((_, answer)) = probes.borrow().iter().find(|(n, _)| n == name) {
            return *answer;
        }
        let answer = known(name);
        probes.borrow_mut().push((name.into(), answer));
        answer
    };
    if let Some(tree) = cached && tree.probes.iter().all(|(n, old)| resolve(n) == *old) {
        return Ok(tree);
    }
    let root = parse_with_types(text, &resolve)?;
    let tree = Arc::new(Syntax {
        needs_frame: needs_frame(&root),
        root,
        probes: probes.into_inner(),
    });
    let mut trees = TREES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(i) = trees.iter().position(|(s, _)| s == text) {
        // A concurrent parse may have published the same tree while we were
        // resolving type names outside the lock. Different answers stay isolated.
        if trees[i].1.probes == tree.probes {
            return Ok(Arc::clone(&trees[i].1));
        }
        trees.remove(i);
    } else if trees.len() == LIMIT {
        trees.pop_back();
    }
    trees.push_front((text.into(), tree.clone()));
    Ok(tree)
}

pub fn needs_frame(e: &Expr) -> bool { e.plan.value_frame }

/// A read-only operand. Keep the source for expressions whose parse depends
/// on whether a name denotes a type in the current target.
pub struct Prepared<'a> {
    source: std::borrow::Cow<'a, str>,
    pub(super) tree: Arc<Syntax>,
    program: Option<Box<bytecode::Expression>>,
}

impl<'a> Prepared<'a> {
    pub fn read(source: impl Into<std::borrow::Cow<'a, str>>) -> Result<Self, String> {
        let source = source.into();
        let tree = syntax(&source)?;
        tree.check(Access::Read)?;
        Ok(Self { source, tree, program:None })
    }

    /// Reuse the argument parser's trees, including their execution plans.
    /// If it asked about a typedef, isolate that dependency per operand.
    pub fn arguments(source: &'a str) -> Result<Vec<Self>, String> {
        let ambiguous = std::cell::Cell::new(false);
        let nodes = parser::arguments_with_types(source, &|_| { ambiguous.set(true); false })?;
        nodes.into_iter().map(|root| {
            let text = &source[root.span.clone()];
            if ambiguous.get() { return Self::read(text); }
            root.check(Access::Read)?;
            let tree = Arc::new(Syntax { needs_frame: needs_frame(&root), root, probes: vec![] });
            Ok(Self { source: text.into(), tree, program:None })
        }).collect()
    }

    /// Compile once for a command that can be revisited on a back edge.
    /// A typedef-dependent parse must still bind in the selected frame.
    pub fn compile(&mut self) {
        self.program = self.unambiguous()
            .and_then(|tree| bytecode::Expression::compile(&tree.root))
            .map(Box::new);
    }

    pub fn plan_scan(&mut self, scan: bytecode::ArrayScan) {
        if let Some(location) = self.program.as_mut().and_then(|p| p.location.as_mut())
            && location.field.is_none() {
            location.scan = Some(scan);
        }
    }

    pub fn program(&self) -> Option<&bytecode::Expression> { self.program.as_deref() }

    pub fn source(&self) -> &str { &self.source }

    pub fn unambiguous(&self) -> Option<&Arc<Syntax>> {
        self.tree.probes.is_empty().then_some(&self.tree)
    }
}
