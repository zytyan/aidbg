use super::{Graph, Namespace, Node, Result, TypeSource, error};
use super::super::{SymbolLookup, SymbolMatch, Target, api, procfs, qualified_name};
use aidbg_model::TypeOrigin;
use std::sync::Arc;

impl Target {
    pub fn set_c_types(&mut self, types: Arc<Namespace>) {
        match self {
            Self::Live(live) => live.c_types = types,
            Self::Core(core) => *core.c_types.write().unwrap_or_else(|e| e.into_inner()) = types,
        }
    }

    pub(in crate::script::session::target) fn c_types(&self) -> Arc<Namespace> {
        match self {
            Self::Live(live) => live.c_types.clone(),
            Self::Core(core) => core.c_types.read().unwrap_or_else(|e| e.into_inner()).clone(),
        }
    }
}

impl Namespace {
    fn declaration(&self, origin: TypeOrigin, name: &str) -> Option<usize> {
        let name = qualified_name(name).1;
        match origin {
            TypeOrigin::Global => self.globals.get(name),
            TypeOrigin::Function if self.functions.contains(name) => self.names.get(name),
            TypeOrigin::Auto => self.names.get(name),
            _ => None,
        }.copied()
    }

    pub fn contains(&self, origin: TypeOrigin, name: &str) -> bool {
        self.declaration(origin, name).is_some()
    }

    pub fn declared(&self, origin: TypeOrigin, name: &str) -> Option<Graph> {
        self.declaration(origin, name).map(|id| self.graph(id))
    }

    // A DWARF variable may only supply the location and a reference to a tag
    // that was redefined in this session. Keep the target graph immutable.
    pub(in crate::script::session::target) fn prefer(&self, mut graph: Graph) -> Graph {
        if self.names.is_empty() { return graph; }
        let replacement = |index:usize| {
            let name = match &graph.nodes[index] {
                Node::Aggregate { name:Some(n),.. } | Node::Incomplete {name:Some(n),..} => n,
                _ => graph.info.aliases.get(&index)?,
            };
            let id = *self.names.get(name)?;
            if self.imported.contains(&id) || self.functions.contains(name)
                || matches!(self.nodes[id],Node::Incomplete { .. })
                || self.builtins.contains(name) { return None; }
            Some(id)
        };
        if let Some(id) = replacement(graph.root) {
            return self.graph(id);
        }
        let mut patches = vec![];
        for index in 0..graph.nodes.len() {
            if let Some(id) = replacement(index) { patches.push((index,id)); }
        }
        if patches.is_empty() { return graph; }
        self.install(&mut graph, patches);
        graph
    }

    // Both compile-time inference and dynamic lookup use this path. A declaration
    // provides a graph even when the corresponding image has not been loaded yet.
    pub fn resolve(&self, source: Option<&TypeSource>, origin: TypeOrigin, name: &str) -> Result<Graph> {
        if let Some(graph) = self.declared(origin, name) {
            return Ok(graph);
        }
        let source = source.ok_or("no target")?;
        match origin {
            TypeOrigin::Auto => source.resolve_auto_type(name).map(|g| self.prefer(g)),
            TypeOrigin::Global | TypeOrigin::Function =>
                source.resolve_symbol(self, name, origin).map(|v| v.graph),
            TypeOrigin::Btf => source.resolve_btf_type(name),
            TypeOrigin::Dwarf => source.resolve_dwarf_type(name),
            TypeOrigin::Cdef => Err(error("expected a type query")),
        }
    }

    // Run on the checker worker, once per committed batch. Missing or ambiguous
    // debug info cannot establish a conflict.
    pub fn warnings_since(&self, before: &Self, source: &TypeSource) -> Vec<String> {
        let mut warnings = Vec::new();
        let types = self.names.iter().filter(|(name, id)| {
            !name.contains(' ') && !self.imported.contains(*id)
                && !matches!(self.nodes[**id], Node::Incomplete { .. })
                && !self.builtins.contains(*name)
                && before.names.get(*name).is_none_or(|old|
                    before.imported.contains(old) || before.nodes[*old] != self.nodes[**id])
        }).map(|(name, id)| (name, *id, false));
        let globals = self.globals.iter().filter(|(name,_)| !before.globals.contains_key(*name))
            .map(|(name,id)| (name,*id,true));
        for (name, id, global) in types.chain(globals) {
            let debug = if global {
                source.resolve_global(name).map(|v| v.graph)
            } else {
                source.lookup_dwarf_type(name, false)
            };
            if let Ok(debug) = debug {
                let manual = self.graph(id);
                if !debug.same_layout(&manual) {
                    let detail = match (manual.size(), debug.size()) {
                        (Some(a), Some(b)) if a != b => format!(" (declared {a} bytes, DWARF {b})"),
                        _ => String::new(),
                    };
                    warnings.push(format!("Warning: explicit declaration of {name} differs from DWARF{detail}. Using the handwritten declaration."));
                }
            }
        }
        warnings
    }
}

impl TypeSource {
    pub fn resolve_symbol(&self, types: &Namespace, qualified: &str, origin: TypeOrigin) -> Result<api::GlobalVariable> {
        use super::super::symbols::inspect::type_graph::TypeNameMatch;
        let (filter, name) = qualified_name(qualified);
        if name.is_empty() || qualified.len() > 1024 || qualified.contains('\0') {
            return Err(error("expected a symbol name of 1 to 1024 bytes"));
        }
        let declared = types.declared(origin, name);
        let kind = match origin {
            TypeOrigin::Global if declared.is_none() => {
                let mut variable = self.resolve_global(qualified)?;
                variable.graph = types.prefer(variable.graph);
                return Ok(variable);
            }
            TypeOrigin::Global => "data",
            TypeOrigin::Function => "text",
            _ => return Err(error("expected global or function")),
        };
        let lookup = match self {
            Self::Live { pid, extra, root, start, .. } => {
                if procfs::start_ticks(root).ok() != Some(*start) {
                    return Err(error("debugger target changed"));
                }
                SymbolLookup::Live(*pid, extra)
            }
            Self::Core(core) => SymbolLookup::Core(core),
            Self::File(_) => return Err(error("symbol binding needs a process or core")),
        };
        let rows = if kind=="text" && filter.is_none() && let Self::Live{root,..}=self {
            lookup.extern_functions(root,name)?
        }else{lookup.rows(name, SymbolMatch::Exact, filter, 2)?};
        let [symbol] = rows.as_slice() else {
            return Err(error(format!("expected a unique {kind} symbol {qualified:?}; use module!name")));
        };
        if symbol.kind.as_deref() != Some(kind) {
            return Err(error(format!("{qualified:?} is not a {kind} symbol")));
        }
        let mut address=symbol.address;
        let implementation=if symbol.ifunc {
            let (entry,implementation)=self.function_entry(symbol,None)?;
            address.0=entry;
            implementation
        }else{Some(name.to_string())};
        let graph = if let Some(graph) = declared {
            graph
        } else {
            // Only the defining module can verify the ABI. Attached debug images
            // can have a different filename from the loaded object.
            let module = match self {
                Self::Live { dwarf, .. } if dwarf.is_empty() => symbol.module.as_deref(),
                _ => filter,
            };
            let Some(name)=implementation.as_deref() else {
                return Err(error(format!("no DWARF name for the IFUNC implementation of {qualified:?}. Use c_run with tid and a C prototype.")))
            };
            let mut matches = self.type_graphs(name, TypeNameMatch::Exact, true, 0, 2, module)?;
            if matches.len() != 1 || !matches!(matches[0].1.nodes[matches[0].1.root], Node::Function { .. }) {
                return Err(error(format!("no unique DWARF function declaration for {qualified:?}. Use c_run with tid and a C prototype.")));
            }
            types.prefer(matches.pop().unwrap().1)
        };
        Ok(api::GlobalVariable { graph, address })
    }
}
