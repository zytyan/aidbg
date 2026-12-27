// Session C declarations. Parse only in memory, never run a preprocessor or
// trust a host compiler's headers. Both supported Linux targets are LP64.
use super::{Result, TypeSource, error};
use crate::symbols::inspect::type_graph::{Graph, Member, Node, node_layout};
use lang_c::{ast as c, driver, span::Node as Ast};
use std::collections::{BTreeMap, BTreeSet};

mod layout;
mod resolve;

const LIMIT: usize = 8192;
const PRELUDE: &str = "typedef signed char int8_t; typedef unsigned char uint8_t; typedef short int16_t; typedef unsigned short uint16_t; typedef int int32_t; typedef unsigned int uint32_t; typedef long int64_t, intptr_t, ssize_t, ptrdiff_t; typedef unsigned long uint64_t, uintptr_t, size_t; typedef _Bool bool;";

#[derive(Default, Clone)]
pub struct Namespace {
    names: BTreeMap<String, usize>,
    globals: BTreeMap<String, usize>,
    functions: BTreeSet<String>,
    builtins: BTreeSet<String>,
    imported: BTreeSet<usize>,
    nodes: Vec<Node>,
    seen: BTreeSet<String>,
    bytes: usize,
    imports_target: bool,
}

fn remap(mut node: Node, mut map: impl FnMut(usize) -> usize) -> Node {
    let mut edge = |id: &mut usize| *id = map(*id);
    match &mut node {
        Node::Pointer { element } | Node::Array { element, .. } => edge(element),
        Node::Aggregate {
            fields,
            bases,
            related,
            ..
        } => {
            for f in fields {
                edge(&mut f.ty)
            }
            for (_, id) in bases {
                edge(id)
            }
            for id in related.values_mut() {
                edge(id)
            }
        }
        Node::Function { args, returns, .. } => {
            edge(returns);
            for id in args {
                edge(id)
            }
        }
        _ => {}
    }
    node
}

impl Namespace {
    /// Declarations are append-only within one debug-info generation.
    /// Replaying an identical declaration does not invalidate a prepared site.
    pub fn revision(&self) -> usize { self.seen.len() }

    pub fn imports_target(&self) -> bool {
        self.imports_target
    }

    pub fn get(&self, name: &str) -> Option<Graph> {
        self.declared(aidbg_model::TypeOrigin::Auto, name)
    }

    fn graph(&self, root: usize) -> Graph {
        let mut graph = Graph::simple(Node::Void);
        self.install(&mut graph, vec![(0, root)]);
        graph
    }

    // Import each reachable C node once, even for recursive structures and
    // repeated occurrences of a declaration within a DWARF graph.
    fn install(&self, graph: &mut Graph, mut pending: Vec<(usize,usize)>) {
        let mut nodes = graph.nodes.iter().cloned().collect::<Vec<_>>();
        let mut ids = BTreeMap::new();
        for &(index,id) in &pending { ids.insert(id,index); }
        while let Some((index,id)) = pending.pop() {
            let node = remap(self.nodes[id].clone(), |child| {
                *ids.entry(child).or_insert_with(|| {
                    let next = nodes.len();
                    nodes.push(Node::Void);
                    pending.push((next,child));
                    next
                })
            });
            nodes[index] = node;
        }
        *graph.nodes_mut() = nodes.into();
        Self::identify(graph);
    }

    fn identify(graph: &mut Graph) {
        // Intern identical descriptors across submissions and aliases. Include
        // reachable definitions so completing a forward tag changes the key.
        use sha2::{Digest, Sha256};
        if let Ok(bytes) = serde_json::to_vec(&(graph.root, &graph.nodes)) {
            let key: String = Sha256::digest(bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            graph.identity = Some(format!("cdef:{key}").into());
        }
    }

    pub fn define(&mut self, text: &str, source: Option<&TypeSource>) -> Result<()> {
        if self.seen.contains(text) {
            return Ok(());
        }
        let mut next = self.clone();
        next.bytes += text.len();
        if next.bytes > 256 * 1024 || next.seen.len() >= 1024 {
            return Err(error("session C declaration limit exceeded"));
        }
        let clean = clean(text)?;
        let mut prelude = String::new();
        if next.nodes.is_empty() {
            prelude.push_str(PRELUDE)
        } else {
            for name in next.names.keys().filter(|s| !s.contains(' ') && !next.functions.contains(*s)) {
                prelude.push_str(&format!("typedef int {name};"));
            }
        }
        let skip = if next.nodes.is_empty() {
            0
        } else {
            prelude.len()
        };
        let user_start = prelude.len();
        let (input, packing) = layout::Packing::prepare(&clean, prelude)?;
        let program =
            driver::parse_preprocessed(&driver::Config::with_gcc(), input)
                .map_err(|e| {
                    error(format!(
                        "C syntax at {}:{} (use self-contained declarations with named types)",
                        e.line.saturating_sub(1),
                        e.column
                    ))
                })?;
        // A pointer can mention a tag before its definition. Account for
        // local tags before requesting any potentially expensive target types.
        let mut local_tags = BTreeSet::new();
        for item in &program.unit.0 {
            let c::ExternalDeclaration::Declaration(d) = &item.node else {
                continue;
            };
            for spec in &d.node.specifiers {
                if let c::DeclarationSpecifier::TypeSpecifier(ty) = &spec.node
                    && let c::TypeSpecifier::Struct(st) = &ty.node
                    && let Some(name) = &st.node.identifier
                    && (st.node.declarations.is_some() || d.node.declarators.is_empty())
                {
                    local_tags.insert(name.node.name.clone());
                }
            }
        }
        let mut parser = Builder {
            ns: &mut next,
            source,
            local_tags,
            packing,
        };
        for item in program.unit.0 {
            if item.span.start < skip {
                continue;
            }
            let c::ExternalDeclaration::Declaration(d) = item.node else {
                return Err(error("expected a C type or function prototype"));
            };
            let (base, alias) = parser.spec(&d.node.specifiers)?;
            let external = d.node.specifiers.iter().any(|s| matches!(&s.node,
                c::DeclarationSpecifier::StorageClass(k) if k.node == c::StorageClassSpecifier::Extern));
            for init in d.node.declarators {
                if init.node.initializer.is_some() {
                    return Err(error("C initializers are not supported"));
                }
                let (name, id) = parser.declarator(base, &init.node.declarator.node)?;
                let name = name.ok_or("missing C name")?;
                let function = !alias && matches!(parser.ns.nodes[id], Node::Function { .. });
                if !alias && !function {
                    if !external || matches!(parser.ns.nodes[id], Node::Void) {
                        return Err(error("use typedef for a named C type or extern for a target variable"));
                    }
                    if parser.ns.functions.contains(&name)
                        || parser.ns.globals.insert(name.clone(), id).is_some_and(|old| old != id)
                        || (parser.ns.names.contains_key(&name) && !["struct","union","enum"].iter()
                            .any(|tag|parser.ns.names.contains_key(&format!("{tag} {name}"))))
                    {
                        return Err(error(format!("conflicting C declaration for {name}")));
                    }
                    continue;
                }
                if parser.ns.globals.contains_key(&name)
                    || (parser.ns.names.contains_key(&name) && parser.ns.functions.contains(&name) != function) {
                    return Err(error(format!("conflicting C declaration for {name}")));
                }
                if item.span.start < user_start { parser.ns.builtins.insert(name.clone()); }
                if function { parser.ns.functions.insert(name.clone()); }
                parser.bind(name, id)?;
            }
        }
        next.seen.insert(text.into());
        *self = next;
        Ok(())
    }
}

fn clean(text: &str) -> Result<String> {
    // Bound nesting before entering the recursive C parser.
    let mut bytes = text.as_bytes().to_vec();
    let mut depth = 0i32;
    let mut i = 0;
    let mut run = 0;
    while i < bytes.len() {
        let tail = &bytes[i..];
        if tail.starts_with(b"//") || tail.starts_with(b"/*") {
            let n = if tail[1] == b'/' {
                tail.iter().position(|b| *b == b'\n').unwrap_or(tail.len())
            } else {
                tail[2..]
                    .windows(2)
                    .position(|s| s == b"*/")
                    .ok_or("unterminated comment")?
                    + 4
            };
            for b in &mut bytes[i..i + n] {
                if *b != b'\n' {
                    *b = b' '
                }
            }
            i += n;
            continue;
        }
        match bytes[i] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            b';' | b',' => run = 0,
            b'*' | b'+' | b'-' | b'~' | b'!' | b'&' | b'=' | b'/' | b'%' | b'^' | b'|' | b'?'
            | b'<' | b'>' => run += 1,
            _ => {}
        }
        if !(0..=24).contains(&depth) || run > 32 {
            return Err(error("invalid or excessively nested C declaration"));
        }
        i += 1;
    }
    Ok(String::from_utf8(bytes)?)
}

struct Builder<'a> {
    packing: layout::Packing,
    ns: &'a mut Namespace,
    local_tags: BTreeSet<String>,
    source: Option<&'a TypeSource>,
}
#[derive(Default)]
struct Attr {
    packed: bool,
    align: usize,
}
impl Attr {
    fn read(&mut self, ext: &[Ast<c::Extension>]) -> Result<()> {
        for e in ext {
            let c::Extension::Attribute(a) = &e.node else {
                return Err(error("unsupported C extension"));
            };
            match a.name.node.trim_matches('_') {
                "packed" if a.arguments.is_empty() => self.packed = true,
                "aligned" if a.arguments.len() == 1 => {
                    let align = integer(&a.arguments[0].node)?;
                    if !align.is_power_of_two() || align > 4096 {
                        return Err(error("invalid C alignment"));
                    }
                    self.align = self.align.max(align);
                }
                name => return Err(error(format!("unsupported attribute {name}"))),
            }
        }
        Ok(())
    }
}
fn integer(expr: &c::Expression) -> Result<usize> {
    if let c::Expression::Constant(l) = expr
        && let c::Constant::Integer(i) = &l.node
    {
        let base = match i.base {
            c::IntegerBase::Decimal => 10,
            c::IntegerBase::Octal => 8,
            c::IntegerBase::Binary => 2,
            c::IntegerBase::Hexadecimal => 16,
        };
        return Ok(usize::from_str_radix(&i.number, base)?);
    }
    Err(error("expected a non-negative C integer literal"))
}

impl Builder<'_> {
    fn push(&mut self, n: Node) -> Result<usize> {
        if let Some(i) = self.ns.nodes.iter().position(|x| x == &n) {
            return Ok(i);
        }
        let id = self.ns.nodes.len();
        if id >= LIMIT {
            return Err(error("C type graph limit exceeded"));
        }
        self.ns.nodes.push(n);
        Ok(id)
    }
    fn bind(&mut self, name: String, id: usize) -> Result<()> {
        if let Some(&old) = self.ns.names.get(&name)
            && old != id
        {
            return Err(error(format!("conflicting C declaration for {name}")));
        }
        self.ns.names.insert(name, id);
        Ok(())
    }
    fn spec(&mut self, items: &[Ast<c::DeclarationSpecifier>]) -> Result<(usize, bool)> {
        use c::DeclarationSpecifier::*;
        let mut alias = false;
        let mut spec = vec![];
        let mut attr = Attr::default();
        for item in items {
            match &item.node {
                StorageClass(s) if s.node == c::StorageClassSpecifier::Typedef => alias = true,
                StorageClass(s) if s.node == c::StorageClassSpecifier::Extern => (),
                TypeSpecifier(t) => spec.push(&t.node),
                TypeQualifier(_) => (),
                Extension(e) => attr.read(e)?,
                _ => return Err(error("unsupported C declaration specifier")),
            }
        }
        Ok((self.base(spec, attr)?, alias))
    }
    fn base(&mut self, s: Vec<&c::TypeSpecifier>, attr: Attr) -> Result<usize> {
        use c::TypeSpecifier::*;
        if let [Struct(st)] = s.as_slice() {
            return self.record(st, attr);
        }
        if attr.packed || attr.align != 0 {
            return Err(error("layout attributes require a record definition"));
        }
        match s.as_slice() {
            [TypedefName(n)] => {
                return self
                    .ns
                    .names
                    .get(&n.node.name)
                    .copied()
                    .ok_or_else(|| error("unknown C typedef"));
            }
            [Void] => return self.push(Node::Void),
            [Enum(e)] => {
                let name = e.node.identifier.as_ref().map(|n| n.node.name.clone());
                if e.node.enumerators.is_empty() {
                    return self
                        .ns
                        .names
                        .get(&format!("enum {}", name.unwrap_or_default()))
                        .copied()
                        .ok_or_else(|| error("unknown enum"));
                }
                let mut values = vec![];
                let mut value = 0i64;
                let mut negative = false;
                let mut high = false;
                for v in &e.node.enumerators {
                    if let Some(expr) = &v.node.expression {
                        value = match &expr.node {
                            c::Expression::UnaryOperator(u)
                                if u.node.operator.node == c::UnaryOperator::Minus =>
                            {
                                -i64::try_from(integer(&u.node.operand.node)?)?
                            }
                            other => i64::try_from(integer(other)?)?,
                        };
                    }
                    negative |= value < 0;
                    high |= value > i32::MAX as i64;
                    if value < i32::MIN as i64 || value > u32::MAX as i64 || (negative && high) {
                        return Err(error("enum exceeds 32 bits"));
                    }
                    values.push((v.node.identifier.node.name.clone(), value.to_string()));
                    value += 1;
                }
                let id = self.push(Node::Scalar {
                    scalar: if negative { "i32" } else { "u32" }.into(),
                    character: false,
                    boolean: false,
                    wide_character: false,
                    enumerators: values,
                })?;
                if let Some(n) = name {
                    self.bind(format!("enum {n}"), id)?;
                    self.bind(n, id)?
                }
                return Ok(id);
            }
            _ => {}
        }
        let count = |t: &c::TypeSpecifier| s.iter().filter(|v| **v == t).count();
        let signed = count(&Signed);
        let unsigned = count(&Unsigned);
        let long = count(&Long);
        let short = count(&Short);
        let int = count(&Int);
        let character = count(&Char);
        let boolean = s == [&Bool];
        let scalar = if boolean {
            "u8".into()
        } else if s == [&Float] {
            "f32".into()
        } else if s == [&Double] {
            "f64".into()
        } else {
            if s.is_empty()
                || signed + unsigned > 1
                || long > 2
                || short > 1
                || int > 1
                || character > 1
                || short * long + character * (short + long + int) != 0
                || signed + unsigned + long + short + int + character != s.len()
            {
                return Err(error("unsupported C type specifiers"));
            }
            let u = unsigned > 0 || (character > 0 && signed == 0 && cfg!(target_arch = "aarch64"));
            format!(
                "{}{}",
                if u { "u" } else { "i" },
                if character > 0 {
                    8
                } else if short > 0 {
                    16
                } else if long > 0 {
                    64
                } else {
                    32
                }
            )
        };
        self.push(Node::Scalar {
            scalar,
            character: s == [&Char],
            boolean,
            wide_character: false,
            enumerators: vec![],
        })
    }
    fn declarator(&mut self, mut id: usize, d: &c::Declarator) -> Result<(Option<String>, usize)> {
        if d.derived.len() > 32 {
            return Err(error("excessively nested C declarator"));
        }
        if !d.extensions.is_empty() {
            return Err(error(
                "place packed/aligned attributes on the record definition",
            ));
        }
        // Pointer prefixes bind before array/function suffixes. Suffixes
        // associate from right to left; parentheses start another declarator.
        let pointer =
            |x: &&Ast<c::DerivedDeclarator>| matches!(x.node, c::DerivedDeclarator::Pointer(_));
        for der in d
            .derived
            .iter()
            .filter(pointer)
            .chain(d.derived.iter().rev().filter(|v| !pointer(v)))
        {
            id = match &der.node {
                c::DerivedDeclarator::Pointer(q)
                    if !q
                        .iter()
                        .any(|v| matches!(v.node, c::PointerQualifier::Extension(_))) =>
                {
                    self.push(Node::Pointer { element: id })?
                }
                c::DerivedDeclarator::Array(a) => {
                    let dimensions = match &a.node.size {
                        c::ArraySize::Unknown => vec![],
                        c::ArraySize::VariableExpression(e) => vec![integer(&e.node)? as u64],
                        _ => return Err(error("use fixed integer array bounds")),
                    };
                    if !matches!(node_layout(&self.ns.nodes, &[], id), Some((Some(_), _))) {
                        return Err(error("invalid C array element"));
                    }
                    let array = self.push(Node::Array {
                        element: id,
                        dimensions,
                    })?;
                    if !matches!(a.node.size, c::ArraySize::Unknown)
                        && !matches!(
                            node_layout(&self.ns.nodes, &[], array),
                            Some((Some(0..=0xffff_ffff), _))
                        )
                    {
                        return Err(error("C array size overflow"));
                    }
                    array
                }
                c::DerivedDeclarator::Function(f) => {
                    let mut args = vec![];
                    for p in &f.node.parameters {
                        let (t, _) = self.spec(&p.node.specifiers)?;
                        let t = if let Some(d) = &p.node.declarator {
                            self.declarator(t, &d.node)?.1
                        } else {
                            t
                        };
                        match &self.ns.nodes[t] {
                            Node::Void if f.node.parameters.len() == 1 => (),
                            Node::Scalar { .. } | Node::Pointer { .. } => args.push(t),
                            _ => {
                                return Err(error(
                                    "use scalar or pointer parameters for a target call",
                                ));
                            }
                        }
                    }
                    if !matches!(
                        self.ns.nodes[id],
                        Node::Void | Node::Scalar { .. } | Node::Pointer { .. }
                    ) {
                        return Err(error("unsupported target return type"));
                    }
                    self.push(Node::Function {
                        args,
                        returns: id,
                        variadic: f.node.ellipsis == c::Ellipsis::Some,
                    })?
                }
                _ => {
                    return Err(error(
                        "unsupported C declarator; use (void) for a function with no parameters",
                    ));
                }
            }
        }
        Ok(match &d.kind.node {
            c::DeclaratorKind::Abstract => (None, id),
            c::DeclaratorKind::Identifier(n) => (Some(n.node.name.clone()), id),
            c::DeclaratorKind::Declarator(d) => return self.declarator(id, &d.node),
        })
    }

    fn record(&mut self, record: &Ast<c::StructType>, attr: Attr) -> Result<usize> {
        let st = &record.node;
        let pack = self.packing.at(record.span.end);
        let union = st.kind.node == c::StructKind::Union;
        let name = st.identifier.as_ref().map(|n| n.node.name.clone());
        let tag = if union { "union" } else { "struct" };
        let mut slot = None;
        if let Some(n) = &name {
            let key = format!("{tag} {n}");
            if let Some(&id) = self.ns.names.get(&key) {
                slot = Some(id)
            } else {
                // A referenced tag can come from target debug info. Keep
                // explicit declarations local and never guess an ABI.
                let id = if st.declarations.is_none()
                    && !self.local_tags.contains(n)
                    && let Some(src) = self.source
                {
                    let graph = src.resolve_auto_type(n)?;
                    self.ns.imports_target = true;
                    if !matches!(graph.nodes[graph.root],Node::Aggregate{union:u,..} if u==union) {
                        return Err(error(format!("expected {key}")));
                    }
                    let offset = self.ns.nodes.len();
                    if offset + graph.nodes.len() > LIMIT {
                        return Err(error("imported C type graph too large"));
                    }
                    self.ns.nodes.extend(
                        graph
                            .nodes
                            .iter()
                            .cloned()
                            .map(|node| remap(node, |v| v + offset)),
                    );
                    self.ns.imported.insert(offset + graph.root);
                    offset + graph.root
                } else {
                    self.push(Node::Incomplete {
                        name: name.clone(),
                        union,
                    })?
                };
                self.bind(key, id)?;
                self.bind(n.clone(), id)?;
                slot = Some(id)
            }
        }
        let Some(decls) = &st.declarations else {
            return slot.ok_or_else(|| error("missing tag"));
        };
        let mut fields = vec![];
        let mut bits = 0usize;
        let mut align = attr.align.max(1);
        let mut names = BTreeSet::new();
        let mut flexible = false;
        for decl in decls {
            let c::StructDeclaration::Field(f) = &decl.node else {
                return Err(error("unsupported static assertion"));
            };
            let mut specs = vec![];
            let mut a = Attr::default();
            let mut alignas = None;
            for s in &f.node.specifiers {
                match &s.node {
                    c::SpecifierQualifier::TypeSpecifier(t) => specs.push(&t.node),
                    c::SpecifierQualifier::TypeQualifier(_) => (),
                    c::SpecifierQualifier::Extension(ext) => {
                        for e in ext {
                            if let c::Extension::Attribute(attr) = &e.node
                                && attr.name.node == "_Alignas"
                            {
                                let [arg] = &attr.arguments[..] else {
                                    return Err(error("expected _Alignas(n) or _Alignas(type)"));
                                };
                                alignas = Some(alignas.unwrap_or(0).max(self.alignment(&arg.node)?));
                            } else {
                                a.read(std::slice::from_ref(e))?;
                            }
                        }
                    }
                }
            }
            let element = self.base(specs, a)?;
            for i in 0..f.node.declarators.len().max(1) {
                if flexible {
                    return Err(error("flexible array must be last"));
                }
                let d = f.node.declarators.get(i).map(|x| &x.node);
                let mut member_attr = Attr::default();
                let (field, ty) = if let Some(declarator) = d.and_then(|v| v.declarator.as_ref()) {
                    let mut inner = declarator.node.clone();
                    member_attr.read(&std::mem::take(&mut inner.extensions))?;
                    self.declarator(element, &inner)?
                } else {
                    (None, element)
                };
                if let Some(n) = &field
                    && !names.insert(n.clone())
                {
                    return Err(error(format!("duplicate field {n}")));
                }
                let (size, natural) =
                    node_layout(&self.ns.nodes, &[], ty).ok_or("incomplete C field")?;
                let packed = attr.packed || member_attr.packed;
                let requested = alignas.unwrap_or(0);
                if requested != 0 && requested < natural {
                    return Err(error("_Alignas cannot weaken natural alignment; use #pragma pack instead"));
                }
                // A pragma caps even explicit alignment. GCC packed alone only
                // lowers the default, so a member can still raise its alignment.
                let boundary = member_attr.align.max(requested).max(if packed { 1 } else { natural }).min(pack);
                let mut start = if union { 0 } else { bits };
                let mut bit = None;
                let end = if let Some(width) = d.and_then(|v| v.bit_width.as_ref()) {
                    if member_attr.align > 0 || alignas.is_some() {
                        return Err(error("unsupported bitfield alignment"));
                    }
                    let width = integer(&width.node)?;
                    let unit = natural * 8;
                    if !matches!(&self.ns.nodes[ty],Node::Scalar{scalar,..} if !scalar.starts_with('f'))
                        || width > unit
                        || (width == 0 && field.is_some())
                    {
                        return Err(error("invalid C bitfield"));
                    }
                    if width == 0 {
                        // AAPCS64 keeps the natural alignment of a zero-width
                        // bitfield even when its enclosing record is packed.
                        if cfg!(target_arch = "aarch64") {
                            align = align.max(natural);
                        }
                        bits = bits.max(start.next_multiple_of(unit));
                        continue;
                    }
                    let contributes = field.is_some() || cfg!(target_arch = "aarch64");
                    if contributes {
                        align = align.max(boundary)
                    }
                    // Any active pragma lets bitfields cross storage units,
                    // even if its cap is at least the natural alignment.
                    if !packed && pack == layout::DEFAULT && start % unit + width > unit {
                        start = start.next_multiple_of(unit)
                    }
                    bit = Some(((start % 8) as u64, width as u64));
                    if union && contributes {
                        width.max(boundary * 8)
                    } else {
                        start + width
                    }
                } else {
                    if field.is_none()
                        && !matches!(self.ns.nodes[ty], Node::Aggregate { name: None, .. })
                    {
                        return Err(error("unnamed field must be an anonymous struct or union"));
                    }
                    flexible = size.is_none();
                    if flexible && (union || fields.is_empty()) {
                        return Err(error("invalid flexible array"));
                    }
                    align = align.max(boundary);
                    start = start.next_multiple_of(boundary * 8);
                    start + size.unwrap_or_default() * 8
                };
                bits = bits.max(end);
                if bits > u32::MAX as usize * 8 {
                    return Err(error("C record too large"));
                }
                fields.push(Member {
                    name: field,
                    ty,
                    offset: (start / 8) as u64,
                    bit,
                })
            }
        }
        let size = bits.div_ceil(8).next_multiple_of(align);
        let node = Node::Aggregate {
            name: name.clone(),
            union,
            size,
            align,
            fields,
            bases: vec![],
            related: Default::default(),
        };
        if let Some(id) = slot {
            if !self.ns.imported.remove(&id) && !matches!(self.ns.nodes[id], Node::Incomplete { .. }) && self.ns.nodes[id] != node {
                return Err(error(format!(
                    "conflicting definition of {tag} {}",
                    name.unwrap()
                )));
            }
            self.ns.nodes[id] = node;
            Ok(id)
        } else {
            self.push(node)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn layout(ns: &Namespace, name: &str) -> (usize, usize, Vec<u64>) {
        let graph = ns.get(name).unwrap();
        let Node::Aggregate { size, align, fields, .. } = &graph.nodes[graph.root] else { panic!() };
        (*size, *align, fields.iter().map(|f| f.offset).collect())
    }

    #[test]
    fn symbol_declarations_share_recursive_layouts() -> Result<()> {
        use aidbg_model::TypeOrigin::{Auto, Function, Global};
        let mut ns = Namespace::default();
        ns.define("struct Link { int n; struct Link *next; }; extern struct Link head; typedef int F(int); int sum(int,int);", None)?;
        let link = ns.resolve(None, Auto, "Link")?;
        assert!(ns.resolve(None, Global, "lib.so!head")? == link);
        assert!(ns.resolve(None, Auto, "head").is_err());
        assert!(ns.resolve(None, Function, "F").is_err());
        assert_eq!(ns.resolve(None, Function, "sum")?.signature().unwrap().0, ["i32","i32"]);
        for invalid in ["extern int head;", "int head(void);", "extern int sum;", "extern int foo=1;", "int foo;"] {
            assert!(ns.define(invalid, None).is_err(), "{invalid}");
        }
        let mut other = Namespace::default();
        other.define("struct Link { long different; }; extern struct Link *first;", None)?;
        let old = other.resolve(None, Global, "first")?;
        let new = ns.prefer(old.clone());
        assert!(!old.same_layout(&new));
        let Node::Pointer { element } = new.nodes[new.root] else { panic!() };
        let mut item = new;
        item.root = element;
        assert!(link.same_layout(&item));
        Ok(())
    }

    #[test]
    fn pack_stack_and_scope() -> Result<()> {
        let mut ns = Namespace::default();
        ns.define(r#"
            #pragma pack(4)
            struct Four { char a; long x; };
            # pragma pack ( push, 2 ) // inner
            typedef struct { char a; long x; } Two;
            #pragma pack(push)
            #pragma pack(1)
            struct One { char a; struct Four x; };
            #pragma pack(pop)
            struct BackTwo { char a; long x; };
            #pragma pack(pop)
            struct BackFour { char a; long x; };
            #pragma pack()
            struct Natural { char a; long x; };
            #pragma pack(push, wire, 1)
            #pragma pack(push, 8)
            #pragma pack(pop, wire)
            struct BackNatural { char a; long x; };
            #pragma pack(1)
        "#, None)?;
        ns.define("struct Separate { char a; long x; };", None)?;
        for name in ["Four", "BackFour"] {
            assert_eq!(layout(&ns, name), (12, 4, vec![0, 4]));
        }
        for name in ["Two", "BackTwo"] {
            assert_eq!(layout(&ns, name), (10, 2, vec![0, 2]));
        }
        assert_eq!(layout(&ns, "One"), (13, 1, vec![0, 1]));
        for name in ["Natural", "BackNatural", "Separate"] {
            assert_eq!(layout(&ns, name), (16, 8, vec![0, 8]));
        }
        Ok(())
    }

    #[test]
    fn member_alignas_and_pack() -> Result<()> {
        let mut ns = Namespace::default();
        ns.define(r#"
            typedef long Word;
            struct A { char a; _Alignas(16) unsigned b; _Alignas(0) char c; };
            struct B { char a; _Alignas(Word) char x, y; };
            struct C { char a; _Alignas(const void *) int x; };
            union D { char a; _Alignas(32) char b; };
            struct E { char a; _Alignas(4) _Alignas(8) int x; } __attribute__((packed));
            #pragma pack(push, /* cap */ 2)
            struct F { char a; _Alignas(16) int b; long c __attribute__((aligned(8))); };
            struct G { char a; unsigned b:30; char c; };
            #pragma pack(8)
            struct WideCap { char a; unsigned b:30; char c; };
            #pragma pack(pop)
            struct H { char a; _Alignas(struct A) int b; };
        "#, None)?;
        assert_eq!(layout(&ns, "A"), (32, 16, vec![0, 16, 20]));
        assert_eq!(layout(&ns, "B"), (24, 8, vec![0, 8, 16]));
        assert_eq!(layout(&ns, "C"), (16, 8, vec![0, 8]));
        assert_eq!(layout(&ns, "D"), (32, 32, vec![0, 0]));
        assert_eq!(layout(&ns, "E"), (16, 8, vec![0, 8]));
        assert_eq!(layout(&ns, "F"), (14, 2, vec![0, 2, 6]));
        assert_eq!(layout(&ns, "G"), (6, 2, vec![0, 1, 5]));
        assert_eq!(layout(&ns, "WideCap"), (8, 4, vec![0, 1, 5]));
        assert_eq!(layout(&ns, "H"), (32, 16, vec![0, 16]));
        Ok(())
    }

    #[test]
    fn reject_invalid_layouts_atomically() {
        let mut ns = Namespace::default();
        for bad in [
            "#include <stdint.h>", "#pragma pack(3)", "#pragma pack(push, 32)",
            "#pragma pack(pop)", "#pragma pack(push, 1)\n#pragma pack(pop, missing)",
            "#pragma pack(1) struct B { char x; };", "struct B { _Alignas(3) char x; };",
            "struct B { _Alignas(2) int x; };", "struct B { _Alignas(8) unsigned x:2; };",
            "struct B { _Alignas(8192) char x; };", "struct B { _Alignas(void) char x; };",
        ] {
            let text = format!("struct Before {{ int x; }};\n{bad}");
            assert!(ns.define(&text, None).is_err(), "{bad}");
            assert!(ns.get("Before").is_none());
        }
    }

    #[test]
    fn packed_zero_width_bitfield() -> Result<()> {
        let mut ns = Namespace::default();
        ns.define("struct Z { char a; unsigned field:30, :0; char b; } __attribute__((packed));", None)?;
        let graph = ns.get("Z").unwrap();
        let Node::Aggregate { size, align, fields, .. } = &graph.nodes[graph.root] else { panic!() };
        assert_eq!(fields.last().unwrap().offset, 8);
        let expected = if cfg!(target_arch = "aarch64") { (12, 4) } else { (9, 1) };
        assert_eq!((*size, *align), expected);
        Ok(())
    }

    #[test]
    fn declarations_and_layouts() -> Result<()> {
        let mut ns = Namespace::default();
        ns.define(
            "typedef struct Node { int id; struct Node *next; } Node;",
            None,
        )?;
        ns.define(
            "struct List { uint32_t count; Node *head; }; int add(int, int);",
            None,
        )?;
        assert_eq!(ns.get("Node").unwrap().size(), Some(16));
        assert_eq!(ns.get("struct List").unwrap().size(), Some(16));
        assert_eq!(
            ns.get("add").unwrap().signature().unwrap().0,
            ["i32", "i32"]
        );
        ns.define("struct Node { int id; struct Node *next; };", None)?;
        assert!(
            ns.define("struct Bad {int x;}; struct Node { long id; };", None)
                .is_err()
        );
        assert!(ns.get("Bad").is_none());
        ns.define("struct Later; struct Early {struct Later *next;};", None)?;
        ns.define("struct Later {struct Early *prev;};", None)?;
        ns.define(
            "struct Packed { char x; int i; } __attribute__((packed));",
            None,
        )?;
        assert_eq!(ns.get("Packed").unwrap().size(), Some(5));
        ns.define("struct Packet { unsigned ack:1, req:4, :3; uint8_t pad[3]; union { uint32_t ip; uint8_t v6[16]; }; enum { OK=1, ERR=2 } status; void *ptr __attribute__((aligned(16))); };",None)?;
        assert_eq!(ns.get("Packet").unwrap().size(), Some(48));
        Ok(())
    }
}
