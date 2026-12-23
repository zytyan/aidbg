pub(crate) mod btf;

use super::*;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

#[derive(Clone, Serialize)]
pub struct Graph {
    // Only expression graphs retain the source needed for later dereferences.
    // The cache on Data strips this reference to avoid a reference cycle.
    #[serde(skip)]
    source: Option<Arc<cache::Data>>,
    // A selected field can have its own typedef spelling. Keep that local
    // to the expression instead of cloning all shared DWARF metadata.
    #[serde(skip)]
    pub(crate) display_alias: Option<(usize, Arc<str>)>,
    #[serde(serialize_with = "layout_int::index")]
    pub root: usize,
    pub(crate) identity: Option<Arc<str>>,
    #[serde(flatten)]
    data: Arc<GraphData>,
}

// Selecting a field only changes the view above. Even module names and
// previously derived pointer/array nodes stay shared on the read path.
#[derive(Clone, Serialize)]
pub struct GraphData {
    #[serde(skip)]
    pub(crate) info: Arc<ExprInfo>,
    #[serde(rename = "buildId", skip_serializing_if = "Option::is_none")]
    build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "qualifiedName")]
    qualified_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "standardName")]
    standard_name: Option<String>,
    pub nodes: Nodes,
    pub(crate) module: std::path::PathBuf,
}

impl std::ops::Deref for Graph {
    type Target = GraphData;
    fn deref(&self) -> &GraphData { &self.data }
}

impl Graph {
    pub(crate) fn nodes_mut(&mut self) -> &mut Nodes {
        &mut Arc::make_mut(&mut self.data).nodes
    }

    pub(crate) fn info_mut(&mut self) -> &mut ExprInfo {
        Arc::make_mut(&mut Arc::make_mut(&mut self.data).info)
    }
}

// Structural equality still deduplicates equivalent definitions found by the
// name query. The identity is used only to intern the entity chosen by it.
impl PartialEq for Graph {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.nodes == other.nodes && self.module == other.module
    }
}

impl Eq for Graph {}

// A cast may add one or more pointer/array nodes. Keep these local to the
// expression instead of cloning all fields, strings and methods in the image.
#[derive(Clone)]
pub struct Nodes {
    base: Arc<Vec<Node>>,
    derived: Vec<Node>,
}
impl From<Vec<Node>> for Nodes {
    fn from(nodes: Vec<Node>) -> Self {
        Self { base: Arc::new(nodes), derived: Vec::new() }
    }
}
impl Nodes {
    pub fn len(&self) -> usize { self.base.len() + self.derived.len() }
    pub fn is_empty(&self) -> bool { self.base.is_empty() && self.derived.is_empty() }
    pub fn get(&self, index: usize) -> Option<&Node> {
        if index < self.base.len() { self.base.get(index) }
        else { self.derived.get(index - self.base.len()) }
    }
    pub fn iter(&self) -> impl Iterator<Item=&Node> {
        self.base.iter().chain(&self.derived)
    }
    pub(crate) fn push(&mut self, node: Node) {
        self.derived.push(node);
    }
}
impl std::ops::Index<usize> for Nodes {
    type Output = Node;
    fn index(&self, index: usize) -> &Node { self.get(index).expect("type graph index") }
}
impl PartialEq for Nodes {
    fn eq(&self, other: &Self) -> bool {
        if Arc::ptr_eq(&self.base, &other.base) {
            self.derived == other.derived
        } else {
            self.len() == other.len() && self.iter().eq(other.iter())
        }
    }
}
impl Serialize for Nodes {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Node {
    Void,
    Incomplete {
        name: Option<String>,
        #[serde(skip)]
        union: bool,
    },
    BtfReference {
        id: u32,
        source: String,
    },
    Scalar {
        scalar: String,
        boolean: bool,
        character: bool,
        wide_character: bool,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        enumerators: Vec<(String, String)>,
    },
    Pointer {
        #[serde(serialize_with = "layout_int::index")]
        element: usize,
    },
    Array {
        #[serde(serialize_with = "layout_int::index")]
        element: usize,
        #[serde(serialize_with = "layout_int::dimensions")]
        dimensions: Vec<u64>,
    },
    Aggregate {
        name: Option<String>,
        union: bool,
        #[serde(serialize_with = "layout_int::index")]
        size: usize,
        #[serde(serialize_with = "layout_int::index")]
        align: usize,
        fields: Vec<Member>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        #[serde(serialize_with = "layout_int::bases")]
        bases: Vec<(u64, usize)>,
        #[serde(skip_serializing_if = "BTreeMap::is_empty")]
        #[serde(serialize_with = "layout_int::related")]
        related: BTreeMap<String, usize>,
    },
    Function {
        #[serde(serialize_with = "layout_int::indices")]
        args: Vec<usize>,
        #[serde(serialize_with = "layout_int::index")]
        returns: usize,
        variadic: bool,
    },
    Opaque {
        name: Option<String>,
        #[serde(serialize_with = "layout_int::index")]
        size: usize,
        #[serde(serialize_with = "layout_int::index")]
        align: usize,
    },
}

#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Member {
    pub name: Option<String>,
    #[serde(serialize_with = "layout_int::word")]
    pub offset: u64,
    #[serde(serialize_with = "layout_int::index")]
    pub ty: usize,
    #[serde(serialize_with = "layout_int::bit")]
    pub bit: Option<(u64, u64)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TypeNameMatch {
    Expression,
    Exact,
    Glob,
    Regex,
    StandardLibrary,
}

impl TypeNameMatch {
    pub(crate) fn from_exact(exact: bool) -> Self {
        if exact { Self::Exact } else { Self::Glob }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep borrowed inspection inputs explicit"
)]
pub(crate) fn live_type_graphs(
    root: &Path,
    pattern: &str,
    name_match: TypeNameMatch,
    include_functions: bool,
    offset: usize,
    limit: usize,
    deadline: Instant,
    module_filter: Option<&str>,
) -> Result<Vec<(String, Graph)>> {
    let exe = fs::metadata(root.join("exe")).ok();
    let mut images = modules::read(root)?;
    if let Ok(main) = fs::read_link(root.join("exe")) {
        images.sort_by_key(|module| module.path() != main);
    }
    let mut result = Vec::new();
    let mut skip = offset;
    for module in images {
        if Instant::now() >= deadline {
            break;
        }
        if module_filter.is_some_and(|filter| !super::super::path_matches(&module, filter)) {
            continue;
        }
        let Ok(cached) = cache::live_image(root, &module, exe.as_ref()) else {
            continue;
        };
        let Some(data) = cached.separate.as_ref().or(cached.primary.as_ref()) else {
            continue;
        };
        let dwarf = offline::DwarfImage {
            data: data.clone(),
            bias: 0,
            path: module.path(),
        };
        let rows = dwarf.type_graphs(
            pattern,
            name_match,
            include_functions,
            skip,
            limit.saturating_sub(result.len()),
            deadline,
        )?;
        skip = skip.saturating_sub(rows.1);
        for row in rows.0 {
            if !result.contains(&row) {
                result.push(row);
            }
        }
        if result.len() >= limit {
            break;
        }
    }
    Ok(result)
}

// Each cache lives on one immutable set of DWARF sections. A variable lookup
// still resolves shadowing and location against the selected PC every time.
#[derive(PartialEq, Eq)]
enum GraphKey {
    Type(String, bool, bool),
    Variable(gimli::DebugInfoOffset, bool),
    Pointee(Vec<LocationId>),
}
struct CachedGraph {
    key: GraphKey,
    graph: Graph,
    matched: usize,
    bytes: usize,
}
#[derive(Default)]
pub(super) struct GraphCache {
    entries: VecDeque<CachedGraph>,
    pages: super::recent::Recent<(String, bool, usize), (gimli::DebugInfoOffset<usize>, Offset)>,
    bytes: usize,
}
impl GraphCache {
    fn get(&mut self, key: &GraphKey, image: &offline::DwarfImage) -> Option<(Graph, usize)> {
        let i = self.entries.iter().position(|e| &e.key == key)?;
        let entry = self.entries.remove(i)?;
        let mut graph = entry.graph.clone();
        if graph.module != image.path {
            Arc::make_mut(&mut graph.data).module = image.path.clone();
        }
        if !graph.info.deferred.is_empty() {
            graph.source = Some(image.data.clone());
        }
        let matched = entry.matched;
        self.entries.push_front(entry);
        Some((graph, matched))
    }

    fn put(&mut self, key: GraphKey, graph: &Graph, matched: usize) {
        // Charge owned strings and variable-length containers as well as nodes.
        let bytes = graph.cache_bytes() + match &key {
            GraphKey::Pointee(items) => items.capacity() * std::mem::size_of::<LocationId>(),
            GraphKey::Type(name, ..) => name.capacity(),
            _ => 0,
        };
        if bytes > cache::GRAPH_BYTES || self.entries.iter().any(|e| e.key == key) {
            return;
        }
        while self.entries.len() >= 128 || self.bytes + bytes > cache::GRAPH_BYTES {
            self.bytes -= self.entries.pop_back().unwrap().bytes;
        }
        self.bytes += bytes;
        let mut graph = graph.clone();
        graph.source = None;
        self.entries.push_front(CachedGraph { key, graph, matched, bytes });
    }
}
impl Graph {
    // Identical headers in different translation units do not establish
    // equality of the pointee. Carry all candidates to the next dereference.
    fn merge_equivalent(&mut self, other: &Graph) -> bool {
        if self != other || !self.info.deferred.keys().eq(other.info.deferred.keys()) {
            return false;
        }
        if self.info.snapshot_root != other.info.snapshot_root {
            self.info_mut().snapshot_root = None;
        }
        if !other.info.deferred.is_empty() {
            let info = self.info_mut();
            for (id, locations) in &other.info.deferred {
                info.deferred.get_mut(id).unwrap().extend_from_slice(locations);
            }
        }
        true
    }

    // A hot expression may receive a different type through a convenience
    // variable or conditional. Structural equality alone ignores DWARF metadata.
    pub(crate) fn same_view(&self, other: &Self) -> bool {
        self.root == other.root && self.display_alias == other.display_alias
            && (Arc::ptr_eq(&self.data, &other.data)
                || (Arc::ptr_eq(&self.info, &other.info)
                    && Arc::ptr_eq(&self.nodes.base, &other.nodes.base)
                    && self.nodes.derived == other.nodes.derived))
    }

    pub(crate) fn expand(self, deadline: Instant) -> Result<Self> {
        let Some(locations) = self.info.deferred.get(&self.root) else { return Ok(self) };
        let image = offline::DwarfImage {
            data: self.source.clone().ok_or("missing DWARF image for deferred type")?,
            path: self.module.clone(),
            bias: 0,
        };
        let key = GraphKey::Pointee(locations.clone());
        if let Some((graph, _)) = image.graphs().get(&key, &image) {
            return Ok(graph);
        }
        let dwarf = image.data.borrow();
        let mut result: Option<Self> = None;
        for &(id, offset) in locations {
            let unit = dwarf.unit(dwarf.unit_header(id)?)?;
            let graph = image.graph_at(&dwarf, &unit, offset, deadline, true)?;
            if let Some(old) = &mut result {
                if old.merge_equivalent(&graph) || old.completes(&graph) {
                    continue;
                }
                if !graph.completes(old) {
                    return Err(failure("ambiguous", "conflicting DWARF pointee definitions"));
                }
            }
            result = Some(graph);
        }
        let graph = result.ok_or("missing DWARF pointee definition")?;
        image.graphs().put(key, &graph, locations.len());
        Ok(graph)
    }

    fn cache_bytes(&self) -> usize {
        let text = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
        let mut bytes = 512 + self.module.as_os_str().len() + self.identity.as_deref().map_or(0, str::len)
            + text(&self.qualified_name) + text(&self.standard_name) + text(&self.build_id)
            + self.nodes.base.capacity() * std::mem::size_of::<Node>();
        for node in self.nodes.iter() {
            bytes += match node {
                Node::Aggregate { name, fields, bases, related, .. } =>
                    text(name) + fields.capacity() * std::mem::size_of::<Member>()
                    + fields.iter().map(|f| text(&f.name)).sum::<usize>()
                    + bases.capacity() * 16 + related.keys().map(|s| s.capacity() + 96).sum::<usize>(),
                Node::Array { dimensions, .. } => dimensions.capacity() * 8,
                Node::Scalar { scalar, enumerators, .. } => scalar.capacity() + enumerators.iter()
                    .map(|(k, v)| 48 + k.capacity() + v.capacity()).sum::<usize>(),
                Node::Opaque { name, .. } | Node::Incomplete { name, .. } => text(name),
                Node::Function { args, .. } => args.capacity() * 8,
                Node::BtfReference { source, .. } => source.capacity(),
                _ => 0,
            };
        }
        bytes += self.info.deferred.values()
            .map(|v| 96 + v.capacity() * std::mem::size_of::<LocationId>()).sum::<usize>();
        bytes += (self.info.refs.len() + self.info.members.len()) * 80;
        bytes += self.info.aliases.values().map(|s| 96 + s.capacity()).sum::<usize>();
        bytes += self.info.fields.iter().map(|((_, k), v)| 144 + k.capacity() + v.len()).sum::<usize>();
        for ((_, key), methods) in &self.info.methods {
            bytes += 128 + key.capacity() + methods.capacity() * 40;
            for (args, _, _) in methods {
                bytes += args.iter().map(|s| 24 + s.capacity()).sum::<usize>();
            }
        }
        bytes
    }
}

pub(super) fn definition_tag(tag: gimli::DwTag) -> bool {
    matches!(tag,
        gimli::DW_TAG_base_type | gimli::DW_TAG_typedef | gimli::DW_TAG_structure_type
        | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type | gimli::DW_TAG_enumeration_type
        | gimli::DW_TAG_subprogram)
}

pub(super) fn is_definition(entry: &Die<'_>) -> bool {
    definition_tag(entry.tag()) && !matches!(entry.attr_value(gimli::DW_AT_declaration), Some(AttributeValue::Flag(true)))
}

impl offline::DwarfImage {
    fn graph_at<'a>(&self, dwarf: &Dwarf<Reader<'a>>, unit: &Unit<Reader<'a>>,
                    offset: Offset, deadline: Instant, lazy: bool) -> Result<Graph> {
        // C++ requires the complete bases and method signatures for effect checks.
        let _phase = crate::snapshot_timing::phase("dwarf_graph");
        let defer = lazy && cache::c_unit(unit)?;
        let mut builder = Builder {
            snapshot: true,
            defer,
            pointees: BTreeMap::new(),
            info: ExprInfo::default(),
            dwarf,
            unit,
            nodes: vec![Node::Void],
            seen: BTreeMap::new(),
            resolved: BTreeMap::new(),
            deadline,
        };
        let root = builder.entry(offset, 0)?;
        if builder.snapshot { builder.info.snapshot_root = Some(root); }
        Ok(Graph {
            source: (!builder.info.deferred.is_empty()).then(|| self.data.clone()),
            root,
            // Expression graphs never leave this evaluation as TypeSystem
            // descriptors, so they don't require hashing all debug sections.
            identity: if lazy { None } else { graph_identity(self.data.id(), &builder, root).map(Into::into) },
            display_alias: None,
            data: Arc::new(GraphData {
                build_id: self.data.build_id.clone(),
                qualified_name: None,
                standard_name: None,
                info: Arc::new(builder.info),
                nodes: builder.nodes.into(),
                module: self.path.clone(),
            }),
        })
    }

    fn graphs(&self) -> std::sync::MutexGuard<'_, GraphCache> {
        self.data.graphs.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn variable_type_graph(
        &self,
        target: &str,
        link_pc: Option<u64>,
        deadline: Instant,
    ) -> Result<Option<Graph>> {
        self.scoped_variable_type_graph(target, link_pc, false, deadline, false)
    }

    pub(super) fn variable_graph_at<'a>(
        &self, dwarf: &Dwarf<Reader<'a>>, unit: &Unit<Reader<'a>>, offset: Offset,
        deadline: Instant, lazy: bool,
    ) -> Result<Graph> {
        let key = offset.to_debug_info_offset(&unit.header).map(|id| GraphKey::Variable(id, lazy));
        if let Some(key) = &key && let Some((graph, _)) = self.graphs().get(key, self) {
            return Ok(graph);
        }
        let graph = self.graph_at(dwarf, unit, offset, deadline, lazy)?;
        if let Some(key) = key {
            self.graphs().put(key, &graph, 1);
        }
        Ok(graph)
    }

    pub(super) fn cached_variable_graph(&self, id: gimli::DebugInfoOffset, lazy: bool) -> Option<Graph> {
        self.graphs().get(&GraphKey::Variable(id, lazy), self).map(|(graph, _)| graph)
    }

    pub(crate) fn scoped_variable_type_graph(
        &self,
        target: &str,
        link_pc: Option<u64>,
        local_only: bool,
        deadline: Instant,
        lazy: bool,
    ) -> Result<Option<Graph>> {
        if Instant::now() >= deadline {
            return Err(failure(
                "limit_reached",
                "DWARF variable lookup exceeded its capture budget",
            ));
        }
        self.data.schedule();
        let dwarf = self.data.borrow();
        self.data
            .lookup(
                &dwarf,
                target,
                link_pc,
                None,
                deadline,
                |dwarf, unit, candidate| {
                    let entry = unit.entry(candidate.offset)?;
                    let Ok(offset) = typedef_target(unit, &entry) else {
                        return Ok(None);
                    };
                    self.variable_graph_at(dwarf, unit, offset, deadline, lazy).map(Some)
                },
            )?
            .filter(|(priority, _)| !local_only || *priority > 0)
            .map_or(Ok(None), |(_, result)| result)
    }

    pub(crate) fn type_graphs(
        &self,
        pattern: &str,
        name_match: TypeNameMatch,
        include_functions: bool,
        offset: usize,
        limit: usize,
        deadline: Instant,
    ) -> Result<(Vec<(String, Graph)>, usize)> {
        self.data.schedule();
        let lazy = name_match == TypeNameMatch::Expression;
        let exact = lazy || name_match == TypeNameMatch::Exact;
        let key = (exact && offset == 0 && limit > 1)
            .then(|| GraphKey::Type(pattern.to_owned(), include_functions, lazy));
        let original = pattern;
        let (kind, pattern) = if exact {
            match pattern.split_once(' ') {
                Some(("struct", name)) => (Some(gimli::DW_TAG_structure_type), name),
                Some(("union", name)) => (Some(gimli::DW_TAG_union_type), name),
                Some(("class", name)) => (Some(gimli::DW_TAG_class_type), name),
                Some(("enum", name)) => (Some(gimli::DW_TAG_enumeration_type), name),
                _ => (None, pattern),
            }
        } else {
            (None, pattern)
        };
        if let Some(key) = &key
            && let Some((graph, matched)) = self.graphs().get(key, self)
        {
            return Ok((vec![(pattern.to_owned(), graph)], matched));
        }
        let matcher = (name_match == TypeNameMatch::Glob)
            .then(|| glob::Pattern::new(pattern))
            .transpose()?;
        let regex = (name_match == TypeNameMatch::Regex).then(|| regex::Regex::new(pattern)).transpose()?;
        let qualified = name_match == TypeNameMatch::Regex || pattern
            .split('<')
            .next()
            .is_some_and(|name| name.contains("::"));
        let dwarf = self.data.borrow();
        // A C++ scope lookup must not spend its DIE budget on unrelated
        // C or assembler units from separate debug files (notably libc).
        // Keep unknown languages, regex searches and unqualified names.
        let scoped = qualified && (exact || name_match == TypeNameMatch::StandardLibrary);
        if scoped && self.data.unscoped_only.get() == Some(&true) {
            return Ok((Vec::new(), 0));
        }
        let mut results: Vec<(String, Graph)> = Vec::new();
        // The extra row in an unqualified glob page is the first candidate
        // for the next page. Keep its raw DIE position, independent of graph
        // expansion and deduplication. Qualified names need the scope stack.
        let page = name_match == TypeNameMatch::Glob && !qualified && limit > 1;
        let resume = if page && offset > 0 {
            self.graphs().pages.get(&(pattern.to_owned(), include_functions, offset)).copied()
        } else { None };
        let mut matched = if resume.is_some() { offset } else { 0 };
        let mut position = matched;
        let mut complete = true;
        let matches_tag = |tag| (include_functions || tag != gimli::DW_TAG_subprogram)
            && kind.is_none_or(|expected| expected == tag);
        let mut visit = |unit: &Unit<_>, die, name: String| -> Result<bool> {
            matched += 1;
            if matched <= offset {
                return Ok(false);
            }
            let mut graph = match self.graph_at(&dwarf, unit, die, deadline, lazy) {
                Ok(graph) => graph,
                Err(e) if exact && variable_query_limited(e.as_ref()) => {
                    return Err(failure("limit_reached", format!("cannot expand {name}: {e}")));
                }
                Err(_) => {
                    complete = false;
                    return Ok(false);
                }
            };
            for (key, old) in &mut results {
                if *key == name && (old.merge_equivalent(&graph) || old.completes(&graph)) {
                    return Ok(false);
                }
            }
            results.retain(|(key, old)| *key != name || !graph.completes(old));
            let data = Arc::make_mut(&mut graph.data);
            data.qualified_name = qualified.then(|| name.clone());
            data.standard_name = crate::cpp_names::standard_type_alias(&name);
            results.push((name, graph));
            Ok(results.len() >= limit)
        };

        // Preserve DIE order and structural deduplication. A same-name
        // declaration in another CU can complete or conflict with the first.
        if !qualified && exact
            && let Some(locations) = self.data.type_locations(pattern)
        {
            for &(id, die, tag) in locations {
                if !matches_tag(tag) {
                    continue;
                }
                let unit = dwarf.unit(dwarf.unit_header(id)?)?;
                if visit(&unit, die, pattern.to_owned())? {
                    return Ok((results, matched));
                }
            }
        } else {
            if exact && !qualified && !cache::may_contain_name(&dwarf, pattern) {
                return Ok((Vec::new(), 0));
            }
            let _phase = crate::snapshot_timing::phase("dwarf_type_scan");
            let mut units = dwarf.units();
            let mut scanned = 0;
            let mut unscoped_only = true;
            while let Some(header) = units.next()? {
                let unit_id = header.debug_info_offset();
                if resume.is_some_and(|(id, _)| unit_id < Some(id)) { continue; }
                if exact && !qualified && self.data.type_locations(pattern).is_some() {
                    // A background index completed while we were scanning.
                    // Re-run using the original spelling and pagination.
                    crate::snapshot_timing::count("type_scan_to_index");
                    drop(_phase);
                    return self.type_graphs(original, name_match, include_functions, offset, limit, deadline);
                }
                let abbrevs = dwarf.abbreviations(&header)?;
                if scoped {
                    if Instant::now() >= deadline {
                        return Err(failure("limit_reached", "DWARF type search exceeded its capture budget"));
                    }
                    // Read just the root before decoding paths and line tables.
                    if cache::unscoped_unit(header.entries(&abbrevs).next_dfs()?) {
                        continue;
                    }
                    unscoped_only = false;
                }
                let unit = Unit::new_with_abbreviations(&dwarf, header, abbrevs)?;
                let mut entries = match resume {
                    Some((id, die)) if unit_id == Some(id) => unit.entries_at_offset(die)?,
                    _ => unit.entries(),
                };
                let mut scopes = Vec::new();
                while let Some(entry) = entries.next_dfs()? {
                    scanned += 1;
                    if scanned > MAX_DIES || (scanned % 128 == 0 && Instant::now() >= deadline) {
                        if exact {
                            return Err(failure("limit_reached", "DWARF type search exceeded its capture budget"));
                        }
                        return Ok((results, matched));
                    }
                    let depth = entry.depth();
                    while scopes
                        .last()
                        .is_some_and(|(scope_depth, _)| *scope_depth >= depth)
                    {
                        scopes.pop();
                    }
                    if qualified
                        && matches!(
                            entry.tag(),
                            gimli::DW_TAG_namespace
                                | gimli::DW_TAG_structure_type
                                | gimli::DW_TAG_class_type
                                | gimli::DW_TAG_union_type
                        )
                        && let Some(scope) = name(&dwarf, &unit, entry)?
                    {
                        let qualified = scopes
                            .last()
                            .map_or_else(|| scope.clone(), |(_, parent)| format!("{parent}::{scope}"));
                        scopes.push((depth, qualified));
                    }
                    if !matches_tag(entry.tag()) || !is_definition(entry) {
                        continue;
                    }
                    let Some(mut name) = name(&dwarf, &unit, entry)? else {
                        continue;
                    };
                    if qualified
                        && let Some((_, parent)) = scopes.iter().rev().find(|(scope, _)| *scope < depth)
                    {
                        name = format!("{parent}::{name}");
                    }
                    let matches = match name_match {
                        TypeNameMatch::Regex => regex.as_ref().is_some_and(|re| re.is_match(&name)),
                        TypeNameMatch::Exact | TypeNameMatch::Expression => name == pattern,
                        TypeNameMatch::Glob => matcher.as_ref().is_some_and(|glob| glob.matches(&name)),
                        TypeNameMatch::StandardLibrary => standard_alias(&dwarf, &unit, entry, &name)?
                            .is_some_and(|alias| alias == pattern),
                    };
                    if !matches {
                        continue;
                    }
                    if page && position == offset + limit - 1 && let Some(id) = unit_id {
                        self.graphs().pages.put((pattern.to_owned(), include_functions, position),
                            (id, entry.offset()), 16);
                    }
                    position += 1;
                    if visit(&unit, entry.offset(), name)? {
                        return Ok((results, matched));
                    }
                }
            }
            if scoped {
                let _ = self.data.unscoped_only.set(unscoped_only);
            }
        }
        // Never publish a truncated page, ambiguous type, or failed expansion.
        if complete && let Some(key) = key && let [(_, graph)] = results.as_slice() {
            self.graphs().put(key, graph, matched);
        }
        Ok((results, matched))
    }
}

fn standard_alias(
    dwarf: &Dwarf<Reader<'_>>,
    unit: &Unit<Reader<'_>>,
    entry: &Die<'_>,
    qualified_name: &str,
) -> Result<Option<String>> {
    let Some(alias) = crate::cpp_names::standard_type_alias(qualified_name) else {
        return Ok(None);
    };
    let is_array = alias.starts_with("std::array<");
    if !is_array && !crate::cpp_names::is_short_vector(&alias) {
        return Ok(Some(alias));
    }

    let Ok(definition) = underlying(unit, entry.offset()) else {
        return Ok(Some(alias));
    };
    let mut children = unit.entries_at_offset(definition.offset())?;
    let root_depth = children.next_dfs()?.map_or(0, |root| root.depth());
    let mut type_arguments = Vec::new();
    while let Some(child) = children.next_dfs()? {
        if child.depth() <= root_depth {
            break;
        }
        if child.depth() != root_depth + 1 {
            continue;
        }
        if is_array
            && child.tag() == gimli::DW_TAG_template_value_parameter
            && let Some(extent) = child
                .attr_value(gimli::DW_AT_const_value)
                .and_then(|value| value.udata_value())
            && let Some((prefix, _)) = alias.rsplit_once(", ")
        {
            return Ok(Some(format!("{prefix}, {extent}>")));
        }
        if child.tag() == gimli::DW_TAG_template_type_parameter {
            type_arguments.push(reference(unit, child.attr_value(gimli::DW_AT_type)));
            if type_arguments.len() == 2 {
                break;
            }
        }
    }
    if !is_array
        && let [Some(element), Some(allocator)] = type_arguments.as_slice()
        && let Ok(allocator) = underlying(unit, *allocator)
    {
        if let Some(allocator_name) = name(dwarf, unit, &allocator)?
            && ![
                "allocator<",
                "std::allocator<",
                "std::__1::allocator<",
                "std::__ndk1::allocator<",
            ]
            .iter()
            .any(|prefix| allocator_name.starts_with(prefix))
        {
            return Ok(None);
        }
        let mut children = unit.entries_at_offset(allocator.offset())?;
        let root_depth = children.next_dfs()?.map_or(0, |root| root.depth());
        while let Some(child) = children.next_dfs()? {
            if child.depth() <= root_depth {
                break;
            }
            if child.depth() == root_depth + 1
                && child.tag() == gimli::DW_TAG_template_type_parameter
            {
                if let Some(argument) = reference(unit, child.attr_value(gimli::DW_AT_type))
                    && let (Ok(actual), Ok(expected)) =
                        (underlying(unit, argument), underlying(unit, *element))
                    && actual.offset() != expected.offset()
                {
                    return Ok(None);
                }
                break;
            }
        }
    }
    Ok(Some(alias))
}

fn graph_identity(image: &str, builder: &Builder<'_, '_>, root: usize) -> Option<String> {
    let offset = builder
        .seen
        .iter()
        .find_map(|(offset, &node)| (node == root).then_some(offset))?;
    let offset = offset.to_debug_info_offset(&builder.unit.header)?;
    Some(format!("{image}:{:#x}", offset.0))
}

type LocationId = (gimli::DebugInfoOffset, Offset);

// Parameter spellings, result node and const qualification.
type MethodSignature = (Vec<String>, usize, bool);

#[derive(Clone, Default)]
pub(crate) struct ExprInfo {
    // Positive evidence for a DWARF array/pointer and its immediate element.
    // Untyped imports and declarations without qualifier metadata stay scalar.
    pub snapshot_root: Option<usize>,
    deferred: BTreeMap<usize, Vec<LocationId>>,
    pub aliases: BTreeMap<usize,String>,
    pub fields: BTreeMap<(usize,String),Arc<str>>,
    pub refs: BTreeSet<usize>,
    pub members: BTreeMap<usize,(usize,usize)>,
    pub methods: BTreeMap<(usize,String),Vec<MethodSignature>>,
}
impl ExprInfo {
    fn truncate(&mut self,n:usize){
        self.fields.retain(|(i,_),_|*i<n);
        self.aliases.retain(|&i,_|i<n);
        self.refs.retain(|&i|i<n);
        self.members.retain(|&i,_|i<n);
        self.methods.retain(|(i,_),_|*i<n);
    }
}
struct Builder<'a, 'b> {
    snapshot: bool,
    defer: bool,
    pointees: BTreeMap<Offset, usize>,
    info: ExprInfo,
    dwarf: &'b Dwarf<Reader<'a>>,
    unit: &'b Unit<Reader<'a>>,
    nodes: Vec<Node>,
    seen: BTreeMap<Offset, usize>,
    // Multiple fields often reference the same typedef. Preserve the incoming
    // spelling separately from the canonical node used by graph_identity.
    resolved: BTreeMap<Offset, (usize, Option<String>)>,
    deadline: Instant,
}

impl Builder<'_, '_> {
    // The pointer itself needs only a type header. Keep by-value fields inline
    // so aggregate display, anonymous fields and array layout remain complete.
    fn pointee(&mut self, offset: Offset, depth: usize) -> Result<usize> {
        if self.defer && let Ok(entry) = underlying(self.unit, offset)
            && matches!(entry.tag(), gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type)
            && let Some(unit) = gimli::UnitOffset(0).to_debug_info_offset(&self.unit.header)
            && let Some(size) = entry.attr_value(gimli::DW_AT_byte_size).and_then(|a| a.udata_value())
            && !matches!(entry.attr_value(gimli::DW_AT_declaration), Some(AttributeValue::Flag(true)))
        {
            let offset = entry.offset();
            // Back edges must reuse the original node, including its typedef
            // spelling. A newly deferred shell would lose that information.
            if let Some(&id) = self.seen.get(&offset).or_else(|| self.pointees.get(&offset)) {
                return Ok(id);
            }
            if self.nodes.len() >= 512 || Instant::now() >= self.deadline {
                return Err(failure("limit_reached", "DWARF type graph exceeded its capture budget"));
            }
            let id = self.nodes.len();
            self.nodes.push(Node::Aggregate {
                name: name(self.dwarf, self.unit, &entry)?,
                union: entry.tag() == gimli::DW_TAG_union_type,
                size: usize::try_from(size)?, align: 1,
                fields: Vec::new(), bases: Vec::new(), related: BTreeMap::new(),
            });
            self.pointees.insert(offset, id);
            self.info.deferred.insert(id, vec![(unit, offset)]);
            return Ok(id);
        }
        self.entry(offset, depth)
    }

    fn entry(&mut self, offset: Offset, depth: usize) -> Result<usize> {
        if depth > 32 || self.nodes.len() >= 512 || Instant::now() >= self.deadline {
            return Err(failure(
                "limit_reached",
                "DWARF type graph exceeded its capture budget",
            ));
        }
        if let Some((id, _)) = self.resolved.get(&offset) {
            return Ok(*id);
        }
        let original = offset;
        let mut entry = self.unit.entry(offset)?;
        let mut field_alias = None;
        let mut wide_alias = None;
        let mut alias=None;
        for hops in 0..16 {
            if depth <= 1 && matches!(entry.tag(), gimli::DW_TAG_volatile_type | gimli::DW_TAG_atomic_type) {
                self.snapshot = false;
            }
            if !matches!(
                entry.tag(),
                gimli::DW_TAG_const_type
                    | gimli::DW_TAG_volatile_type
                    | gimli::DW_TAG_atomic_type
                    | gimli::DW_TAG_restrict_type
                    | gimli::DW_TAG_typedef
            ) {
                break;
            }
            if hops == 15 {
                return Err(error("DWARF type alias chain too deep"));
            }
            if entry.tag() == gimli::DW_TAG_typedef {
                let spelling = name(self.dwarf, self.unit, &entry)?;
                if spelling.as_deref() == Some("wchar_t") {
                    wide_alias = Some(entry.offset());
                }
                if hops == 0 {
                    field_alias = spelling.clone();
                }
                if alias.is_none() {
                    alias = spelling;
                }
            }
            // GCC represents the pointee of const void * with a qualifier DIE
            // that omits DW_AT_type. Only an absent attribute denotes void,
            // never a reference that failed to resolve in this unit.
            let attr = resolved_attr(self.unit, &entry, gimli::DW_AT_type, 0)?;
            if attr.is_none() && matches!(entry.tag(),
                gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_typedef)
            {
                return Ok(0);
            }
            let next = reference(self.unit, attr).ok_or_else(|| failure(
                "unsupported", "type reference missing or outside compilation unit"))?;
            entry = self.unit.entry(next)?;
        }
        let offset = wide_alias.unwrap_or(entry.offset());
        if let Some(&known) = self.seen.get(&offset) {
            self.resolved.insert(original, (known, field_alias));
            return Ok(known);
        }
        let id = self.nodes.len();
        self.resolved.insert(original, (id, field_alias));
        self.nodes.push(Node::Void);
        self.seen.insert(offset, id);
        let offset = entry.offset();
        let tag = entry.tag();
        if let Some(alias)=alias.filter(|_|depth==0 || matches!(tag,gimli::DW_TAG_reference_type|gimli::DW_TAG_rvalue_reference_type)).or_else(||matches!(tag,gimli::DW_TAG_base_type|gimli::DW_TAG_enumeration_type).then(||name(self.dwarf,self.unit,&entry).ok().flatten()).flatten()){
            self.info.aliases.insert(id,alias);
        }
        if matches!(tag,gimli::DW_TAG_reference_type|gimli::DW_TAG_rvalue_reference_type){self.info.refs.insert(id);}
        let size = type_size(self.unit, &entry, 0).ok();
        let of = |entry: &Die<'_>| reference(self.unit, entry.attr_value(gimli::DW_AT_type));
        let mut node = match tag {
            gimli::DW_TAG_ptr_to_member_type => {
                let owner=reference(self.unit,entry.attr_value(gimli::DW_AT_containing_type)).ok_or_else(||error("missing member pointer class"))?;
                let owner=self.entry(owner,depth+1)?;
                let field=self.entry(typedef_target(self.unit,&entry)?,depth+1)?;
                self.info.members.insert(id,(owner,field));
                Node::Opaque{name:Some("member pointer".into()),size:if matches!(self.nodes[field],Node::Function{..}){16}else{8},align:8}
            }
            gimli::DW_TAG_pointer_type
            | gimli::DW_TAG_reference_type
            | gimli::DW_TAG_rvalue_reference_type => {
                let element = of(&entry)
                    .map(|offset| self.pointee(offset, depth + 1))
                    .transpose()?
                    .unwrap_or(0);
                Node::Pointer { element }
            }
            gimli::DW_TAG_array_type => {
                let element = self.entry(typedef_target(self.unit, &entry)?, depth + 1)?;
                let dimensions = array_dimensions(self.unit, &entry).unwrap_or_default();
                Node::Array {
                    element,
                    dimensions,
                }
            }
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type
                if size.is_none()
                    && entry.attr_value(gimli::DW_AT_declaration)
                        == Some(AttributeValue::Flag(true)) =>
            {
                Node::Incomplete {
                    name: name(self.dwarf, self.unit, &entry)?,
                    union: tag == gimli::DW_TAG_union_type,
                }
            }
            gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type | gimli::DW_TAG_union_type => {
                let union = tag == gimli::DW_TAG_union_type;
                let size = size.ok_or_else(|| error("incomplete DWARF aggregate"))?;
                let aggregate_name = name(self.dwarf, self.unit, &entry)?;
                let aggregate = aggregate_name.as_deref().unwrap_or_default();
                let node_container = [
                    "_Rb_tree<",
                    "_Hashtable<",
                    "__tree<",
                    "__hash_table<",
                    "map<",
                    "unordered_map<",
                    "set<",
                    "unordered_set<",
                    "list<",
                    "forward_list<",
                    "_List_base<",
                    "_Fwd_list_base<",
                    "__list_imp<",
                    "__forward_list_base<",
                ]
                .iter()
                .any(|p| aggregate.starts_with(p));
                let mut related = BTreeMap::new();
                let mut fields = Vec::new();
                let mut bases = Vec::new();
                let mut natural = 1;
                let mut offsets = size as u64;
                let mut cursor = self.unit.entries_at_offset(offset)?;
                let root_depth = cursor.next_dfs()?.map_or(0, |root| root.depth());
                while let Some(child) = cursor.next_dfs()? {
                    if child.depth() <= root_depth {
                        break;
                    }
                    // Retain the signatures needed for unevaluated member calls.
                    // No method bodies, vtable dispatch, or recursive class expansion.
                    if depth<=4 && child.depth()==root_depth+1 && child.tag()==gimli::DW_TAG_subprogram
                        && let Some(method)=name(self.dwarf,self.unit,child)?
                        && let Some(ret)=of(child)
                        && self.info.methods.len()<128
                    {
                        let mut args=vec![];
                        let mut is_const=false;
                        let mut params=self.unit.entries_at_offset(child.offset())?;
                        let level=params.next_dfs()?.unwrap().depth();
                        while let Some(param)=params.next_dfs()? {
                            if param.depth()<=level {break}
                            if param.depth()==level+1 && param.tag()==gimli::DW_TAG_formal_parameter && param.attr_value(gimli::DW_AT_artificial).is_some()
                                && let Some(pointer)=of(param) && let Some(pointee)=of(&self.unit.entry(pointer)?){
                                is_const=self.unit.entry(pointee)?.tag()==gimli::DW_TAG_const_type;
                            }
                            if param.depth()==level+1 && param.tag()==gimli::DW_TAG_formal_parameter && param.attr_value(gimli::DW_AT_artificial).is_none(){
                                args.push(of(param).and_then(|o|self.unit.entry(o).ok()).and_then(|t|name(self.dwarf,self.unit,&t).ok().flatten()).unwrap_or_default());
                            }
                        }
                        let kind=self.unit.entry(ret)?.tag();
                        if matches!(kind,gimli::DW_TAG_base_type|gimli::DW_TAG_reference_type|gimli::DW_TAG_typedef|gimli::DW_TAG_pointer_type)
                           && (method=="operator[]" || !aggregate.contains('<')) {
                            let old_len=self.nodes.len();
                            match self.entry(ret,depth+1) {
                                Ok(return_id)=>self.info.methods.entry((id,method)).or_default().push((args,return_id,is_const)),
                                Err(_)=>{self.nodes.truncate(old_len);self.seen.retain(|_,i|*i<old_len); self.resolved.retain(|_,(id,_)|*id<old_len); self.info.truncate(old_len);}
                            }
                        }
                    }
                    if (node_container || aggregate.starts_with("deque<"))
                        && child.depth() == root_depth + 1
                        && child.tag() == gimli::DW_TAG_typedef
                        && let Some(alias) = name(self.dwarf, self.unit, child)?
                        && ((aggregate.starts_with("deque<") && alias == "iterator")
                            || matches!(
                                alias.as_str(),
                                "_Node"
                                    | "_Link_type"
                                    | "__node_type"
                                    | "__node_ptr"
                                    | "__node_pointer"
                                    | "value_type"
                            ))
                        && let Some(target) = of(child)
                    {
                        related.insert(alias, self.entry(target, depth + 1)?);
                    }
                    if child.depth() == root_depth + 1
                        && child.tag() == gimli::DW_TAG_inheritance
                        && let Some(offset) = child
                            .attr_value(gimli::DW_AT_data_member_location)
                            .and_then(|value| value.udata_value())
                    {
                        let base = self.entry(typedef_target(self.unit, child)?, depth + 1)?;
                        bases.push((offset, base));
                    }
                    if child.depth() != root_depth + 1 || child.tag() != gimli::DW_TAG_member {
                        continue;
                    }
                    let target = typedef_target(self.unit, child)?;
                    let name = name(self.dwarf, self.unit, child)?;
                    let ty = self.entry(target, depth + 1)?;
                    if let Some(field) = &name
                        && let Some((_, Some(alias))) = self.resolved.get(&target)
                    {
                        self.info.fields.insert((id, field.clone()), Arc::from(alias.as_str()));
                    }
                    let bit_size = child
                        .attr_value(gimli::DW_AT_bit_size)
                        .and_then(|value| value.udata_value());
                    if name.is_none()
                        && bit_size.is_none()
                        && !matches!(self.nodes[ty], Node::Aggregate { .. })
                    {
                        continue;
                    }
                    let location = child
                        .attr_value(gimli::DW_AT_data_member_location)
                        .and_then(|value| value.udata_value());
                    let (offset, bit) = match bit_size {
                        Some(width) if (1..=64).contains(&width) => {
                            if let Some(bit) = child
                                .attr_value(gimli::DW_AT_data_bit_offset)
                                .and_then(|value| value.udata_value())
                            {
                                (bit / 8, Some((bit % 8, width)))
                            } else if let Some(bit) = child
                                .attr_value(gimli::DW_AT_bit_offset)
                                .and_then(|value| value.udata_value())
                            {
                                let storage = (self.size(ty).unwrap_or(0) as u64)
                                    .checked_mul(8)
                                    .ok_or_else(|| error("invalid bitfield"))?;
                                let shift = storage
                                    .checked_sub(bit.saturating_add(width))
                                    .ok_or_else(|| error("invalid bitfield"))?;
                                (
                                    location
                                        .unwrap_or(0)
                                        .checked_add(shift / 8)
                                        .ok_or_else(|| error("bitfield offset overflow"))?,
                                    Some((shift % 8, width)),
                                )
                            } else {
                                continue;
                            }
                        }
                        Some(_) => continue,
                        None => {
                            if let Some(offset) = location.or(union.then_some(0)) {
                                (offset, None)
                            } else {
                                continue;
                            }
                        }
                    };
                    if offset > size as u64 {
                        return Err(error("DWARF member lies outside its aggregate"));
                    }
                    if fields.len() >= 1024 {
                        return Err(error("DWARF aggregate has too many members"));
                    }
                    let field_align = self.align(ty);
                    natural = natural.max(field_align);
                    // Only misaligned members constrain packing. A byte array
                    // at offset 6 says nothing about a later pointer's alignment.
                    if bit.is_none() && !offset.is_multiple_of(field_align as u64) {
                        offsets |= offset;
                    }
                    fields.push(Member {
                        name,
                        offset,
                        ty,
                        bit,
                    });
                }
                let layout_align = if offsets == 0 {
                    natural
                } else {
                    natural.min(1usize << offsets.trailing_zeros().min(30))
                };
                let align = entry
                    .attr_value(gimli::DW_AT_alignment)
                    .and_then(|value| value.udata_value())
                    .and_then(|value| usize::try_from(value).ok())
                    .filter(|value| value.is_power_of_two())
                    .unwrap_or(layout_align);
                Node::Aggregate {
                    name: aggregate_name,
                    union,
                    size,
                    align,
                    fields,
                    bases,
                    related,
                }
            }
            gimli::DW_TAG_base_type | gimli::DW_TAG_enumeration_type => {
                if tag == gimli::DW_TAG_enumeration_type
                    && let Some(target) = of(&entry)
                {
                    let target = self.entry(target, depth + 1)?;
                    self.nodes[target].clone()
                } else {
                    let encoding = match entry.attr_value(gimli::DW_AT_encoding) {
                        Some(AttributeValue::Encoding(encoding)) => encoding,
                        _ => gimli::DW_ATE_unsigned,
                    };
                    let size = size.ok_or_else(|| error("unknown DWARF scalar size"))?;
                    let prefix = match encoding {
                        gimli::DW_ATE_signed | gimli::DW_ATE_signed_char => "i",
                        gimli::DW_ATE_float if matches!(size, 4 | 8) => "f",
                        gimli::DW_ATE_unsigned
                        | gimli::DW_ATE_unsigned_char
                        | gimli::DW_ATE_boolean
                        | gimli::DW_ATE_address
                        | gimli::DW_ATE_UTF
                        | gimli::DW_ATE_UCS
                        | gimli::DW_ATE_ASCII => "u",
                        _ => "",
                    };
                    if matches!(size, 1 | 2 | 4 | 8) && !prefix.is_empty() {
                        Node::Scalar {
                            scalar: format!("{prefix}{}", size * 8),
                            boolean: encoding == gimli::DW_ATE_boolean,
                            wide_character: wide_alias.is_some()
                                || name(self.dwarf, self.unit, &entry)?.as_deref()
                                    == Some("wchar_t"),
                            character: size == 1
                                && name(self.dwarf, self.unit, &entry)?.as_deref() == Some("char"),
                            enumerators: Vec::new(),
                        }
                    } else {
                        Node::Opaque {
                            name: name(self.dwarf, self.unit, &entry)?,
                            size,
                            align: size.min(16).next_power_of_two(),
                        }
                    }
                }
            }
            gimli::DW_TAG_subroutine_type | gimli::DW_TAG_subprogram => {
                let returns = of(&entry)
                    .map(|offset| self.entry(offset, depth + 1))
                    .transpose()?
                    .unwrap_or(0);
                let mut args = Vec::new();
                let mut variadic = false;
                let mut cursor = self.unit.entries_at_offset(offset)?;
                let root_depth = cursor.next_dfs()?.map_or(0, |root| root.depth());
                while let Some(child) = cursor.next_dfs()? {
                    if child.depth() <= root_depth {
                        break;
                    }
                    if child.depth() != root_depth + 1 {
                        continue;
                    }
                    if child.tag() == gimli::DW_TAG_formal_parameter {
                        args.push(self.entry(typedef_target(self.unit, child)?, depth + 1)?);
                    } else if child.tag() == gimli::DW_TAG_unspecified_parameters {
                        variadic = true;
                    }
                }
                Node::Function {
                    args,
                    returns,
                    variadic,
                }
            }
            _ => {
                let size = size.ok_or_else(|| error("unsupported DWARF storage type"))?;
                Node::Opaque {
                    name: name(self.dwarf, self.unit, &entry)?,
                    size,
                    align: size.min(16).next_power_of_two(),
                }
            }
        };
        if tag == gimli::DW_TAG_enumeration_type
            && let Node::Scalar { enumerators, .. } = &mut node
        {
            let mut cursor = self.unit.entries_at_offset(offset)?;
            let root_depth = cursor.next_dfs()?.map_or(0, |root| root.depth());
            while let Some(child) = cursor.next_dfs()? {
                if child.depth() <= root_depth {
                    break;
                }
                if Instant::now() >= self.deadline {
                    return Err(failure(
                        "limit_reached",
                        "DWARF enum exceeded its capture budget",
                    ));
                }
                if child.depth() != root_depth + 1 || child.tag() != gimli::DW_TAG_enumerator {
                    continue;
                }
                if let (Some(name), Some(value)) = (
                    name(self.dwarf, self.unit, child)?,
                    child.attr_value(gimli::DW_AT_const_value),
                ) {
                    let value = match value {
                        AttributeValue::Sdata(value) => value.to_string(),
                        value => match value.udata_value() {
                            Some(value) => value.to_string(),
                            None => continue,
                        },
                    };
                    enumerators.push((name, value));
                }
            }
        }
        self.nodes[id] = node;
        Ok(id)
    }

    fn size(&self, id: usize) -> Option<usize> {
        node_layout(&self.nodes, &[], id)?.0
    }
    fn align(&self, id: usize) -> usize {
        node_layout(&self.nodes, &[], id).map_or(1, |l| l.1)
    }
}
pub(crate) fn node_layout(nodes: &[Node], derived: &[Node], mut id: usize) -> Option<(Option<usize>, usize)> {
    let mut count = Some(1usize);
    for _ in 0..(nodes.len() + derived.len()).min(4096) {
        let node = if id < nodes.len() { &nodes[id] } else { derived.get(id - nodes.len())? };
        let (size, align) = match node {
            Node::Array {
                element,
                dimensions,
            } => {
                if dimensions.is_empty() {
                    count = None
                }
                for &n in dimensions {
                    count = count.and_then(|v| v.checked_mul(usize::try_from(n).ok()?));
                }
                id = *element;
                continue;
            }
            Node::Aggregate { size, align, .. } | Node::Opaque { size, align, .. } => {
                (*size, *align)
            }
            Node::Pointer { .. } => (8, 8),
            Node::Scalar { scalar, .. } => {
                let size = scalar.get(1..)?.parse::<usize>().ok()? / 8;
                (size, size)
            }
            _ => return None,
        };
        return Some((count.and_then(|n| n.checked_mul(size)), align));
    }
    None
}
impl Graph {
    pub(crate) fn simple(node:Node)->Self {
        Self {
            source: None, display_alias: None, root: 0, identity: None,
            data: Arc::new(GraphData {
                info: Default::default(), build_id: None, qualified_name: None,
                standard_name: None, nodes: vec![node].into(), module: Default::default(),
            }),
        }
    }

    // Different translation units may see a forward declaration or a full
    // definition behind the same pointer. Compare reachable nodes by their
    // edges, not by allocation order. This is directional: two conflicting
    // definitions must not become equal via a shared forward declaration.
    fn completes(&self, partial: &Self) -> bool {
        if self.module != partial.module
            || !partial.nodes.iter().any(|n| matches!(n, Node::Incomplete { name: Some(_), .. }))
        {
            return false;
        }
        self.compare_layout(partial, true)
    }

    pub(crate) fn same_layout(&self, other: &Self) -> bool {
        self.compare_layout(other, false)
    }

    fn compare_layout(&self, partial: &Self, completion: bool) -> bool {
        let mut mapped = vec![None; partial.nodes.len()];
        let mut visited = std::collections::BTreeSet::new();
        let mut work = vec![(self.root, partial.root)];
        let mut completed = false;
        while let Some((full, old)) = work.pop() {
            if !completion {
                // C interns repeated nodes. DWARF may encode a distinct DIE for each use.
                if !visited.insert((full, old)) { continue; }
            } else if let Some(previous) = mapped[old] {
                if previous != full { return false; }
                continue;
            }
            mapped[old] = Some(full);
            match (&self.nodes[full], &partial.nodes[old]) {
                (Node::Aggregate { name: Some(a), union, .. }, Node::Incomplete { name: Some(b), union: was_union })
                    if a == b && union == was_union => completed = true,
                (Node::Pointer { element: a }, Node::Pointer { element: b }) =>
                    work.push((*a, *b)),
                (Node::Array { element: a, dimensions: da }, Node::Array { element: b, dimensions: db }) => {
                    if da != db { return false; }
                    work.push((*a, *b));
                }
                (Node::Function { args: a, returns: ra, variadic: va },
                 Node::Function { args: b, returns: rb, variadic: vb }) => {
                    if va != vb || a.len() != b.len() { return false; }
                    work.push((*ra, *rb));
                    work.extend(a.iter().copied().zip(b.iter().copied()));
                }
                (Node::Aggregate { name, union, size, align, fields, bases, related },
                 Node::Aggregate { name: n, union: u, size: s, align: a, fields: f, bases: b, related: r }) => {
                    if (completion && name != n) || (union, size, align) != (u, s, a)
                        || fields.len() != f.len() || bases.len() != b.len() || related.len() != r.len()
                    {
                        return false;
                    }
                    for (x, y) in fields.iter().zip(f) {
                        if x.name != y.name || x.offset != y.offset || x.bit != y.bit { return false; }
                        work.push((x.ty, y.ty));
                    }
                    for ((x, i), (y, j)) in bases.iter().zip(b) {
                        if x != y { return false; }
                        work.push((*i, *j));
                    }
                    for ((x, i), (y, j)) in related.iter().zip(r) {
                        if x != y { return false; }
                        work.push((*i, *j));
                    }
                }
                (a, b) if a == b => {}
                _ => return false,
            }
        }
        !completion || completed
    }

    pub(crate) fn size(&self) -> Option<usize> {
        node_layout(&self.nodes.base, &self.nodes.derived, self.root)?.0
    }
    pub(crate) fn signature(&self) -> Option<(Vec<&str>, &str, bool)> {
        let Node::Function {
            args,
            returns,
            variadic,
        } = &self.nodes[self.root]
        else {
            return None;
        };
        let scalar = |id: usize| match &self.nodes[id] {
            Node::Void => Some("void"),
            Node::Scalar { scalar, .. } => Some(scalar.as_str()),
            Node::Pointer { .. } => Some("ptr"),
            _ => None,
        };
        Some((
            args.iter()
                .map(|&id| scalar(id))
                .collect::<Option<Vec<_>>>()?,
            scalar(*returns)?,
            *variadic,
        ))
    }

    pub fn typescript(&self, prefix: &str) -> (String, String) {
        use std::fmt::Write;
        let api = "import(\"aidbg\")";
        let key = |id| format!("{prefix}_{id}");
        let scalar = |kind: &str| {
            if kind.ends_with("64") && !kind.starts_with('f') {
                "bigint"
            } else {
                "number"
            }
        };
        let mut definitions = String::new();
        for (id, node) in self.nodes.iter().enumerate() {
            let ty = match node {
                Node::Void => format!("{api}.Type.Base<void>"),
                // The checker needs the JS conversion as well as the raw $read type.
                Node::Scalar { scalar: kind, enumerators, .. } if !enumerators.is_empty() => {
                    let keys=enumerators.iter().map(|(n,_)|serde_json::to_string(n).unwrap()).collect::<Vec<_>>().join("|");
                    format!("{api}.Type.Enum<{}, {keys}>",scalar(kind))
                }
                Node::Scalar { character: true, .. } => format!("{api}.Type.Char"),
                Node::Scalar { boolean: true, scalar: kind, .. } => format!("{api}.Type.Scalar<{}, boolean>", scalar(kind)),
                Node::Scalar { scalar: kind, .. } => format!("{api}.Type.Scalar<{}>", scalar(kind)),
                Node::Pointer { element } => format!("{api}.Type.Pointer<{}>", key(*element)),
                Node::Array {
                    element,
                    dimensions,
                } => {
                    let mut result = key(*element);
                    for _ in 0..dimensions.len().max(1) {
                        result = format!("{api}.Type.Array<{result}>");
                    }
                    result
                }
                Node::Aggregate { fields, .. } => {
                    let mut members = String::new();
                    let mut pending: Vec<_> = fields.iter().rev().collect();
                    let mut visited = std::collections::HashSet::from([id]);
                    while let Some(field) = pending.pop() {
                        let Some(name) = &field.name else {
                            if let Node::Aggregate { fields, .. } = &self.nodes[field.ty]
                                && visited.len() < 4096
                                && visited.insert(field.ty)
                            {
                                pending.extend(fields.iter().rev());
                            }
                            continue;
                        };
                        let field_name = serde_json::to_string(name).unwrap();
                        let ty = match (&field.bit, &self.nodes[field.ty]) {
                            (Some(_), Node::Scalar { scalar: kind, .. }) => {
                                format!("{api}.Type.Base<{api}.Value.Bitfield<{}>>", scalar(kind))
                            }
                            _ => key(field.ty),
                        };
                        let _ = write!(members, "{field_name}: {ty}; ");
                    }
                    format!("{api}.Type.Aggregate<{{{members}}}>")
                }
                Node::Function {
                    args,
                    returns,
                    variadic,
                } => format!(
                    "{api}.Type.Base<{api}.Value.Fn<[{}],{},{}>>",
                    args.iter().map(|&id| key(id)).collect::<Vec<_>>().join(","),
                    key(*returns),
                    variadic
                ),
                Node::Incomplete { .. } | Node::BtfReference { .. } => {
                    format!("{api}.Type.Base<{api}.Value.Base>")
                }
                Node::Opaque { .. } => {
                    format!("{api}.Type.Base<{api}.Value.Base & {api}.Address & {api}.Bytes>")
                }
            };
            let _ = writeln!(definitions, "type {} = {ty};", key(id));
        }
        (key(self.root), definitions)
    }
}

mod layout_int {
    use aidbg_model::JsInt;
    use serde::{Serialize, Serializer, ser::Error};
    fn safe<S: Serializer>(n: u64) -> Result<JsInt, S::Error> {
        i64::try_from(n)
            .ok()
            .and_then(|n| JsInt::try_from(n).ok())
            .ok_or_else(|| S::Error::custom("layout exceeds JS safe integer range"))
    }
    pub fn index<S: Serializer>(n: &usize, s: S) -> Result<S::Ok, S::Error> {
        word(&(*n as u64), s)
    }
    pub fn word<S: Serializer>(n: &u64, s: S) -> Result<S::Ok, S::Error> {
        safe::<S>(*n)?.serialize(s)
    }
    pub fn indices<S: Serializer>(v: &[usize], s: S) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|&n| safe::<S>(n as u64))
            .collect::<Result<Vec<_>, _>>()?
            .serialize(s)
    }
    pub fn dimensions<S: Serializer>(v: &[u64], s: S) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|&n| safe::<S>(n))
            .collect::<Result<Vec<_>, _>>()?
            .serialize(s)
    }
    pub fn related<S: Serializer>(
        v: &std::collections::BTreeMap<String, usize>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|(k, &n)| Ok((k, safe::<S>(n as u64)?)))
            .collect::<Result<std::collections::BTreeMap<_, _>, S::Error>>()?
            .serialize(s)
    }
    pub fn bit<S: Serializer>(n: &Option<(u64, u64)>, s: S) -> Result<S::Ok, S::Error> {
        match n {
            None => s.serialize_none(),
            Some((a, b)) => (safe::<S>(*a)?, safe::<S>(*b)?).serialize(s),
        }
    }
    pub fn bases<S: Serializer>(v: &[(u64, usize)], s: S) -> Result<S::Ok, S::Error> {
        v.iter()
            .map(|&(a, b)| Ok((safe::<S>(a)?, safe::<S>(b as u64)?)))
            .collect::<Result<Vec<_>, S::Error>>()?
            .serialize(s)
    }
}

pub fn type_layout(graph: &Graph, layout: bool) -> String {
    fn name(g: &Graph, id: usize, depth: usize) -> String {
        if depth >= 8 {
            return "…".into();
        }
        match g.nodes.get(id) {
            Some(Node::Scalar { scalar, .. }) => scalar.clone(),
            Some(
                Node::Aggregate { name, .. }
                | Node::Opaque { name, .. }
                | Node::Incomplete { name, .. },
            ) => name.clone().unwrap_or_else(|| "<anonymous>".into()),
            Some(Node::Pointer { element }) => format!("{} *", name(g, *element, depth + 1)),
            Some(Node::Array {
                element,
                dimensions,
            }) => format!("{}{:?}", name(g, *element, depth + 1), dimensions),
            Some(Node::Function { .. }) => "function".into(),
            Some(Node::BtfReference { id, .. }) => format!("BTF #{id}"),
            Some(Node::Void) => "void".into(),
            None => "<unknown>".into(),
        }
    }
    let mut out = name(graph, graph.root, 0);
    if layout && let Some(Node::Aggregate { fields, size, .. }) = graph.nodes.get(graph.root) {
        out.push_str(&format!(" ({size} bytes) {{"));
        for f in fields {
            out.push_str(&format!(
                "\n  +{}  {} {}",
                f.offset,
                name(graph, f.ty, 0),
                f.name.as_deref().unwrap_or("<anonymous>")
            ))
        }
        out.push_str("\n}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn graph_clones_share_derived_nodes_until_mutation() {
        let mut graph = Graph::simple(Node::Void);
        graph.identity = Some("fixture".into());
        graph.nodes_mut().push(Node::Pointer { element: 0 });
        graph.root = 1;
        let mut other = graph.clone();
        assert!(Arc::ptr_eq(&graph.data, &other.data));
        assert!(graph.same_view(&other));
        other.display_alias = Some((1, "handle".into()));
        assert!(!graph.same_view(&other));
        other.display_alias = None;
        other.root = 0;
        assert!(!graph.same_view(&other));
        assert!(Arc::ptr_eq(&graph.data, &other.data));

        other.root = 1;
        other.nodes_mut().push(Node::Pointer { element: 1 });
        assert!(!graph.same_view(&other));
        assert!(Arc::ptr_eq(&graph.nodes.base, &other.nodes.base));
        assert_eq!(graph.nodes.len(), 2);
        let mut renamed = graph.clone();
        renamed.info_mut().aliases.insert(1, "new_name".into());
        assert!(graph.info.aliases.is_empty());
        assert!(!graph.same_view(&renamed));
        assert_eq!(serde_json::to_value(&graph).unwrap(), serde_json::json!({
            "root": 1, "identity": "fixture", "module": "",
            "nodes": [{"kind":"void"}, {"kind":"pointer", "element":0}]
        }));
    }
}
