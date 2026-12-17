pub(crate) mod btf;

use super::*;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Clone, Serialize)]
pub struct Graph {
    #[serde(skip)]
    pub(crate) info: ExprInfo,
    #[serde(serialize_with = "layout_int::index")]
    pub root: usize,
    pub(crate) identity: Option<String>,
    #[serde(rename = "buildId", skip_serializing_if = "Option::is_none")]
    build_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "qualifiedName")]
    qualified_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "standardName")]
    standard_name: Option<String>,
    pub nodes: Vec<Node>,
    pub(crate) module: std::path::PathBuf,
}

// Structural equality still deduplicates equivalent definitions found by the
// name query. The identity is used only to intern the entity chosen by it.
impl PartialEq for Graph {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root && self.nodes == other.nodes && self.module == other.module
    }
}

impl Eq for Graph {}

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

impl offline::DwarfImage {
    pub(crate) fn variable_type_graph(
        &self,
        target: &str,
        link_pc: Option<u64>,
        deadline: Instant,
    ) -> Result<Option<Graph>> {
        self.scoped_variable_type_graph(target, link_pc, false, deadline)
    }

    pub(crate) fn scoped_variable_type_graph(
        &self,
        target: &str,
        link_pc: Option<u64>,
        local_only: bool,
        deadline: Instant,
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
                    let mut builder = Builder {
                    info: ExprInfo::default(),
                        dwarf,
                        unit,
                        nodes: vec![Node::Void],
                        seen: BTreeMap::new(),
                        deadline,
                    };
                    let root = builder.entry(offset, 0)?;
                    Ok(Some(Graph {
                        root,
                        identity: graph_identity(self.data.id(), &builder, root),
                        build_id: self.data.build_id.clone(),
                        qualified_name: None,
                        standard_name: None,
                        info: builder.info,
                        nodes: builder.nodes,
                        module: self.path.clone(),
                    }))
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
        let (kind, pattern) = if name_match == TypeNameMatch::Exact {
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
        let matcher = (name_match == TypeNameMatch::Glob)
            .then(|| glob::Pattern::new(pattern))
            .transpose()?;
        let regex = (name_match == TypeNameMatch::Regex).then(|| regex::Regex::new(pattern)).transpose()?;
        let qualified = name_match == TypeNameMatch::Regex || pattern
            .split('<')
            .next()
            .is_some_and(|name| name.contains("::"));
        let dwarf = self.data.borrow();
        let mut units = dwarf.units();
        let mut results: Vec<(String, Graph)> = Vec::new();
        let mut scanned = 0;
        let mut matched = 0;
        while let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            let mut entries = unit.entries();
            let mut scopes = Vec::new();
            while let Some(entry) = entries.next_dfs()? {
                scanned += 1;
                if scanned > MAX_DIES || (scanned % 128 == 0 && Instant::now() >= deadline) {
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
                if (!include_functions && entry.tag() == gimli::DW_TAG_subprogram)
                    || kind.is_some_and(|kind| kind != entry.tag())
                    || !matches!(
                        entry.tag(),
                        gimli::DW_TAG_base_type
                            | gimli::DW_TAG_typedef
                            | gimli::DW_TAG_structure_type
                            | gimli::DW_TAG_class_type
                            | gimli::DW_TAG_union_type
                            | gimli::DW_TAG_enumeration_type
                            | gimli::DW_TAG_subprogram
                    )
                    || entry
                        .attr_value(gimli::DW_AT_declaration)
                        .is_some_and(|attr| matches!(attr, AttributeValue::Flag(true)))
                {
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
                    TypeNameMatch::Exact => name == pattern,
                    TypeNameMatch::Glob => matcher.as_ref().is_some_and(|glob| glob.matches(&name)),
                    TypeNameMatch::StandardLibrary => standard_alias(&dwarf, &unit, entry, &name)?
                        .is_some_and(|alias| alias == pattern),
                };
                if !matches {
                    continue;
                }
                matched += 1;
                if matched <= offset {
                    continue;
                }
                let mut builder = Builder {
                    info: ExprInfo::default(),
                    dwarf: &dwarf,
                    unit: &unit,
                    nodes: vec![Node::Void],
                    seen: BTreeMap::new(),
                    deadline,
                };
                let graph = builder.entry(entry.offset(), 0).map(|root| Graph {
                    root,
                    identity: graph_identity(self.data.id(), &builder, root),
                    build_id: self.data.build_id.clone(),
                    qualified_name: qualified.then(|| name.clone()),
                    standard_name: crate::cpp_names::standard_type_alias(&name),
                    info: builder.info,
                        nodes: builder.nodes,
                    module: self.path.clone(),
                });
                if let Err(e)=&graph && name_match==TypeNameMatch::Exact && results.is_empty() && variable_query_limited(e.as_ref()) {
                    return Err(failure("limit_reached", format!("cannot expand {name}: {e}")));
                }
                if let Ok(graph) = graph {
                    if results.iter().any(|(key, old)| {
                        *key == name && (old == &graph || old.completes(&graph))
                    }) {
                        continue;
                    }
                    results.retain(|(key, old)| *key != name || !graph.completes(old));
                    results.push((name, graph));
                    if results.len() >= limit {
                        return Ok((results, matched));
                    }
                }
            }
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

#[derive(Clone, Default)]
pub(crate) struct ExprInfo {
    pub aliases: BTreeMap<usize,String>,
    pub fields: BTreeMap<(usize,String),String>,
    pub refs: BTreeSet<usize>,
    pub members: BTreeMap<usize,(usize,usize)>,
    pub methods: BTreeMap<(usize,String),Vec<(Vec<String>,usize,bool)>>,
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
    info: ExprInfo,
    dwarf: &'b Dwarf<Reader<'a>>,
    unit: &'b Unit<Reader<'a>>,
    nodes: Vec<Node>,
    seen: BTreeMap<Offset, usize>,
    deadline: Instant,
}

impl Builder<'_, '_> {
    fn entry(&mut self, offset: Offset, depth: usize) -> Result<usize> {
        if depth > 32 || self.nodes.len() >= 512 || Instant::now() >= self.deadline {
            return Err(failure(
                "limit_reached",
                "DWARF type graph exceeded its capture budget",
            ));
        }
        let mut entry = self.unit.entry(offset)?;
        let mut wide_alias = None;
        let mut alias=None;
        for hops in 0..16 {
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
            if entry.tag()==gimli::DW_TAG_typedef && alias.is_none() {
                alias=name(self.dwarf,self.unit,&entry)?;
            }
            if entry.tag() == gimli::DW_TAG_typedef
                && name(self.dwarf, self.unit, &entry)?.as_deref() == Some("wchar_t")
            {
                wide_alias = Some(entry.offset());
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
            return Ok(known);
        }
        let id = self.nodes.len();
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
                    .map(|offset| self.entry(offset, depth + 1))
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
                                Err(_)=>{self.nodes.truncate(old_len);self.seen.retain(|_,i|*i<old_len); self.info.truncate(old_len);}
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
                    let target=typedef_target(self.unit,child)?;
                    let ty_entry=self.unit.entry(target)?;
                    if ty_entry.tag()==gimli::DW_TAG_typedef
                        && let Some(field)=name(self.dwarf,self.unit,child)?
                        && let Some(alias)=name(self.dwarf,self.unit,&ty_entry)?{
                        self.info.fields.insert((id,field),alias);
                    }
                    let name = name(self.dwarf, self.unit, child)?;
                    let ty = self.entry(target,depth+1)?;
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
                    natural = natural.max(self.align(ty));
                    if bit.is_none() {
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
        node_layout(&self.nodes, id)?.0
    }
    fn align(&self, id: usize) -> usize {
        node_layout(&self.nodes, id).map_or(1, |l| l.1)
    }
}
fn node_layout(nodes: &[Node], mut id: usize) -> Option<(Option<usize>, usize)> {
    let mut count = Some(1usize);
    for _ in 0..nodes.len().min(4096) {
        let (size, align) = match nodes.get(id)? {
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
        Self{root:0,info:ExprInfo::default(),identity:None,build_id:None,qualified_name:None,standard_name:None,nodes:vec![node],module:Default::default()}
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
        let mut mapped = vec![None; partial.nodes.len()];
        let mut work = vec![(self.root, partial.root)];
        let mut completed = false;
        while let Some((full, old)) = work.pop() {
            if let Some(previous) = mapped[old] {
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
                    if (name, union, size, align) != (n, u, s, a)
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
        completed
    }

    pub(crate) fn size(&self) -> Option<usize> {
        node_layout(&self.nodes, self.root)?.0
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
