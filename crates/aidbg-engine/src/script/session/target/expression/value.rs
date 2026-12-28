use super::*;
use N::*;

pub(super) fn scalar(kind: &str) -> Graph {
    Graph::simple(scalar_node(kind))
}
pub(super) fn scalar_node(kind: &str) -> Node {
    Node::Scalar {
        scalar: if kind == "bool" { "u8" } else { kind }.into(),
        boolean: kind == "bool",
        character: false,
        wide_character: false,
        enumerators: vec![],
    }
}
pub(super) fn node(g: &Graph) -> &Node {
    &g.nodes[g.root]
}
pub(super) fn at(mut g: Graph, id: usize) -> Graph {
    if g.root != id {
        g.identity = None;
        g.root = id
    }
    g
}
pub(super) fn ptr(mut g: Graph) -> Graph {
    let element = g.root;
    g.nodes_mut().push(Node::Pointer { element });
    let id = g.nodes.len() - 1;
    at(g, id)
}
pub(super) fn element(mut g: Graph) -> Result<Graph> {
    let id = match node(&g) {
        Node::Pointer { element } => *element,
        Node::Array {
            element,
            dimensions,
        } if dimensions.len() > 1 => {
            let inner = Node::Array {
                element: *element,
                dimensions: dimensions[1..].to_vec(),
            };
            g.nodes_mut().push(inner);
            g.nodes.len() - 1
        }
        Node::Array { element, .. } => *element,
        _ => return Err(error("expected pointer or array")),
    };
    Ok(at(g, id))
}
pub(super) fn size(g: &Graph) -> Result<u64> {
    g.size()
        .filter(|n| *n != 0)
        .map(|n| n as u64)
        .ok_or_else(|| error("incomplete or dynamic type has no fixed size"))
}
pub(super) fn typename(g: &Graph) -> String {
    let mut text = String::new();
    append_name(&mut text, g, g.root, 0);
    text
}

// Render directly from the field's node.
fn append_name(out: &mut String, g: &Graph, i: usize, depth: usize) {
    use std::fmt::Write;
    if depth > 32 { return out.push('…'); }
    if let Some((id, alias)) = &g.display_alias && *id == i {
        return out.push_str(alias);
    }
    if let Some(alias) = g.info.aliases.get(&i) { return out.push_str(alias); }
    let name = match &g.nodes[i] {
        Node::Void => "void",
        Node::Scalar { boolean: true, .. } => "bool",
        Node::Scalar { character: true, .. } => "char",
        Node::Scalar { scalar, .. } => match scalar.as_str() {
            "i8" => "signed char",
            "u8" => "unsigned char",
            "i16" => "short",
            "u16" => "unsigned short",
            "i32" => "int",
            "u32" => "unsigned int",
            "i64" => "long",
            "u64" => "unsigned long",
            "f32" => "float",
            "f64" => "double",
            s => s,
        },
        Node::Pointer { element } => {
            append_name(out, g, *element, depth + 1);
            if !out.ends_with('*') { out.push(' '); }
            return out.push('*');
        }
        Node::Array { element, dimensions } => {
            append_name(out, g, *element, depth + 1);
            for n in dimensions { write!(out, "[{n}]").unwrap(); }
            return;
        }
        Node::Aggregate { name, .. }
        | Node::Incomplete { name, .. }
        | Node::Opaque { name, .. } => name.as_deref().unwrap_or("<anonymous>"),
        Node::Function { .. } => "function",
        Node::BtfReference { .. } => "BTF",
    };
    out.push_str(name);
}

// Only report whole unoccupied bytes in an ordered, complete record. The
// declared storage type of a bitfield can be much larger than its live bits.
fn layout_gaps(g: &Graph) -> Option<Vec<(usize,u64,u64)>> {
    let Node::Aggregate{union:false,fields,bases,size,..} = node(g) else { return None };
    if !bases.is_empty() || fields.first()?.offset != 0 { return None; }
    let mut gaps = vec![];
    let mut end = 0u64;
    for (index,field) in fields.iter().enumerate() {
        let (shift,width) = match field.bit {
            Some(bits) => bits,
            None => (0,(g.size_at(field.ty)? as u64).checked_mul(8)?),
        };
        let bit = field.offset.checked_mul(8)?.checked_add(shift)?;
        if bit < end || width == 0 { return None; }
        let next = end.div_ceil(8);
        if bit/8 > next { gaps.push((index,next,bit/8-next)); }
        end = bit.checked_add(width)?;
    }
    let next = end.div_ceil(8);
    let tail = (*size as u64).checked_sub(next)?;
    if tail > 0 { gaps.push((fields.len(),next,tail)); }
    Some(gaps)
}

pub(super) fn layout(g: &Graph, full: bool) -> String {
    use std::fmt::Write;
    if let Node::Function{args,returns,variadic}=node(g) {
        let mut s=String::new();
        append_name(&mut s,g,*returns,0);
        s.push_str(" (");
        for (i,&ty) in args.iter().enumerate(){
            if i>0{s.push_str(", ")}
            append_name(&mut s,g,ty,0);
            if let Some(name)=g.info.parameter_names.get(&(g.root,i)){
                if !s.ends_with('*'){s.push(' ')}
                s.push_str(name);
            }
        }
        if *variadic{
            if !args.is_empty(){s.push_str(", ")}
            s.push_str("...");
        }
        s.push(')');
        return s
    }
    if full && let Node::Scalar{enumerators,..}=node(g) && !enumerators.is_empty(){
        let items=enumerators.iter().map(|(name,value)|format!("{name} = {value}")).collect::<Vec<_>>();
        return format!("enum {} {{ {} }}",typename(g),items.join(", "))
    }
    let Node::Aggregate { fields, size, union, .. } = node(g) else { return typename(g) };
    if !full { return typename(g); }
    let mut s = String::with_capacity(64 + fields.len() * 40);
    s.push_str(if *union { "union " } else { "struct " });
    append_name(&mut s, g, g.root, 0);
    s.push_str(" {\n  /* offset[:bit] | size (bytes) */");
    let mut gaps = layout_gaps(g).unwrap_or_default().into_iter().peekable();
    for (index,f) in fields.iter().enumerate() {
        if let Some((_,offset,bytes)) = gaps.next_if(|gap| gap.0 == index) {
            write!(s,"\n  /* +{offset}  {bytes}-byte hole */").unwrap();
        }
        write!(s, "\n  /* +{}", f.offset).unwrap();
        if let Some((shift,_))=f.bit {write!(s,":{shift}").unwrap();}
        match g.size_at(f.ty){
            Some(n)=>write!(s," | {n} */ ").unwrap(),
            None=>s.push_str(" | ? */ "),
        }
        if !g.info.fields.is_empty()
            && let Some(alias) = g.info.fields.get(&(g.root, f.name.clone().unwrap_or_default())) {
            s.push_str(alias);
        } else {
            append_name(&mut s, g, f.ty, 0);
        }
        s.push(' ');
        s.push_str(f.name.as_deref().unwrap_or("<anonymous>"));
        if let Some((_, n)) = f.bit { write!(s, " : {n}").unwrap(); }
        s.push(';');
    }
    if let Some((_,offset,bytes)) = gaps.next() {
        write!(s,"\n  /* +{offset}  {bytes}-byte padding */").unwrap();
    }
    write!(s, "\n  /* total size: {size} bytes */\n}}").unwrap();
    s
}
#[derive(Clone)]
pub(super) struct Val {
    pub g: Graph,
    pub addr: Option<u64>,
    pub bit: Option<(u64, u64)>,
    pub n: Option<N>,
    pub text: Option<String>,
}
impl Val {
    pub fn typed(g: Graph) -> Self {
        Self {
            g,
            addr: None,
            bit: None,
            n: None,
            text: None,
        }
    }
    pub fn address(g: Graph, a: u64) -> Self {
        Self {
            addr: Some(a),
            ..Self::typed(g)
        }
    }
    pub fn immediate(g: Graph, n: N) -> Self {
        Self {
            n: Some(n),
            ..Self::typed(g)
        }
    }
    pub fn number(n: N) -> Self {
        // Loop counters and literals only need a fresh value, not a new type.
        use std::sync::LazyLock;
        static INT: LazyLock<Graph> = LazyLock::new(|| scalar("i32"));
        static UINT: LazyLock<Graph> = LazyLock::new(|| scalar("u32"));
        static LONG: LazyLock<Graph> = LazyLock::new(|| scalar("i64"));
        static ULONG: LazyLock<Graph> = LazyLock::new(|| scalar("u64"));
        static FLOAT: LazyLock<Graph> = LazyLock::new(|| scalar("f32"));
        static DOUBLE: LazyLock<Graph> = LazyLock::new(|| scalar("f64"));
        static BOOL: LazyLock<Graph> = LazyLock::new(|| scalar("bool"));
        static PTR: LazyLock<Graph> = LazyLock::new(|| ptr(Graph::simple(Node::Void)));
        let g: &Graph = match n {
            I32(_) => &INT,
            U32(_) => &UINT,
            I64(_) => &LONG,
            U64(_) => &ULONG,
            F32(_) => &FLOAT,
            F64(_) => &DOUBLE,
            Bool(_) => &BOOL,
            Pointer(_) => &PTR,
        };
        Self::immediate(g.clone(), n)
    }
    pub fn is_ptr(&self) -> bool {
        matches!(node(&self.g), Node::Pointer { .. } | Node::Array { .. })
    }
    pub fn aggregate(&self) -> bool {
        matches!(node(&self.g), Node::Aggregate { .. })
    }
    pub fn read(&self, target: &Target) -> Result<N> {
        if let Some(n) = self.n {
            return Ok(n);
        }
        let addr = self.addr.ok_or_else(|| error("value is unavailable"))?;
        if matches!(node(&self.g), Node::Array { .. }) {
            return Ok(Pointer(addr));
        }
        if self.aggregate() {
            return Err(error(
                "C++ conversion or overloaded operator requires a target call or is unsupported",
            ));
        }
        let (shift, bits) = self.bit.unwrap_or((0, size(&self.g)?.saturating_mul(8)));
        if !(1..=64).contains(&bits) || shift > 7 {
            return Err(error("unsupported scalar width"));
        }
        let mut storage = [0u8; 9]; // An unaligned 64-bit field can span nine bytes.
        let raw = &mut storage[..(shift + bits).div_ceil(8) as usize];
        target.read_into(addr, raw)?;
        self.decode(raw, shift, bits)
    }
    pub(super) fn from_storage(g: Graph, raw: &[u8]) -> Result<Self> {
        let mut value = Self::typed(g);
        if !matches!(node(&value.g), Node::Scalar { .. } | Node::Pointer { .. } | Node::Opaque { .. }) {
            return Err(error("variable has no address or scalar value"));
        }
        value.n = Some(value.decode(raw, 0, size(&value.g)?.saturating_mul(8))?);
        Ok(value)
    }
    pub(super) fn decode(&self, raw: &[u8], shift: u64, bits: u64) -> Result<N> {
        if !(1..=64).contains(&bits) || shift > 7 {
            return Err(error("invalid field width"));
        }
        let length = (shift + bits).div_ceil(8) as usize;
        let mut data = [0u8; 16];
        data[..length].copy_from_slice(raw.get(..length).ok_or("field outside aggregate")?);
        let x = (u128::from_le_bytes(data) >> shift) as u64;
        let x = x << (64 - bits) >> (64 - bits);
        let value = match node(&self.g) {
            Node::Scalar { scalar, .. } if scalar.starts_with('i') => {
                I64(((x << (64 - bits)) as i64) >> (64 - bits))
            }
            Node::Scalar { scalar, .. } if scalar == "f32" => F32(f32::from_bits(x as u32)),
            Node::Scalar { scalar, .. } if scalar == "f64" => F64(f64::from_bits(x)),
            Node::Opaque { .. } if self.g.info.members.contains_key(&self.g.root) => {
                return Ok(I64(x as i64));
            }
            _ => U64(x),
        };
        convert(&self.g, value)
    }
    // Render aggregates from one bounded snapshot. Do not follow pointers or
    // re-read an array once per element while the service is changing.
    pub fn display(&self, t: &Target) -> Result<Evaluation> {
        if self.text.is_some() || (!self.aggregate() && !matches!(node(&self.g), Node::Array { .. })) {
            return self.finish(t);
        }
        let base = self.addr.ok_or("expected target lvalue")?;
        let len = size(&self.g)?;
        if len > 65536 {
            return Err(error("value exceeds 64 KiB, select a field or use @N"));
        }
        let raw = t.read(base, len as usize)?;
        self.render_storage(t, &raw)
    }
    pub(super) fn render_storage(&self, t: &Target, raw: &[u8]) -> Result<Evaluation> {
        let base = self.addr.ok_or("expected target lvalue")?;
        let text = self.preview(t, raw, 0, &mut 1025)?;
        let value = if self.aggregate() {
            V::Unavailable
        } else {
            V::Pointer(VAddr(base))
        };
        Ok(Evaluation {
            r#type: Some(typename(&self.g)),
            value,
            text,
        })
    }
    fn preview(&self, t: &Target, raw: &[u8], depth: u8, budget: &mut usize) -> Result<String> {
        if depth > 12 || *budget == 0 {
            return Ok("…".into());
        }
        *budget -= 1;
        let mut parts = Vec::new();
        match node(&self.g) {
            Node::Aggregate { fields, .. } => {
                for f in fields {
                    if *budget == 0 {
                        parts.push("…".into());
                        break;
                    }
                    let v = Self {
                        bit: f.bit,
                        ..Self::typed(at(self.g.clone(), f.ty))
                    };
                    let field = raw
                        .get(f.offset as usize..)
                        .ok_or("invalid member offset")?;
                    let repr = v
                        .preview(t, field, depth + 1, budget)
                        .unwrap_or_else(|_| "<unavailable>".into());
                    parts.push(format!(
                        "{} = {repr}",
                        f.name.as_deref().unwrap_or("<anonymous>")
                    ));
                }
            }
            Node::Array { dimensions, .. } => {
                let n = *dimensions.first().ok_or("unknown array length")? as usize;
                let elem = Self::typed(element(self.g.clone())?);
                let len = size(&elem.g)? as usize;
                let bytes = raw
                    .get(..len.checked_mul(n).ok_or("invalid array length")?)
                    .ok_or("array outside aggregate")?;
                if len == 1
                    && matches!(
                        node(&elem.g),
                        Node::Scalar {
                            character: true,
                            ..
                        }
                    )
                {
                    return Ok(format!(
                        "{:?}",
                        String::from_utf8_lossy(bytes.strip_suffix(&[0]).unwrap_or(bytes))
                    ));
                }
                for item in bytes.chunks_exact(len) {
                    if *budget == 0 {
                        parts.push("…".into());
                        break;
                    }
                    parts.push(elem.preview(t, item, depth + 1, budget)?)
                }
            }
            _ => {
                let (shift, bits) = self.bit.unwrap_or((0, size(&self.g)?.saturating_mul(8)));
                let v = self.decode(raw, shift, bits)?;
                return Ok(Self::immediate(self.g.clone(), v).finish(t)?.text);
            }
        }
        Ok(format!("{{{}}}", parts.join(", ")))
    }
    pub fn finish(&self, t: &Target) -> Result<Evaluation> {
        let ty = Some(typename(&self.g));
        if let Some(text) = &self.text {
            return Ok(Evaluation {
                r#type: ty,
                text: text.clone(),
                value: V::Text(text.clone()),
            });
        }
        if self.aggregate() {
            let addr = self
                .addr
                .ok_or_else(|| error("missing aggregate address"))?;
            let n = size(&self.g)? as usize;
            if n > 65536 {
                return Err(error("aggregate exceeds 64 KiB, select a field"));
            }
            let text = crate::modules::id_hex(&t.read(addr, n)?);
            return Ok(Evaluation {
                r#type: ty,
                value: V::Unavailable,
                text,
            });
        }
        let v = self.read(t)?;
        let value = match v {
            I32(i) => V::Number(i.into()),
            U32(i) => V::Number(i.into()),
            I64(i) => V::Signed(i),
            U64(i) => V::Unsigned(i),
            F32(f) => V::Number(f.into()),
            F64(f) => V::Number(f),
            Bool(b) => V::Bool(b),
            Pointer(n) => V::Pointer(VAddr(n)),
        };
        let mut text = value.to_string();
        if let Node::Scalar {
            enumerators,
            character,
            ..
        } = node(&self.g)
        {
            if let Some((label, _)) = enumerators.iter().find(|(_, raw)| raw == &text) {
                text = format!("{}::{label}", typename(&self.g))
            } else if *character
                && let Some(i) = v.integer()
                && (32..=126).contains(&i)
            {
                text = format!("{text} '{}'", i as u8 as char)
            }
        }
        Ok(Evaluation {
            r#type: ty,
            value,
            text,
        })
    }
}
pub(super) fn convert(g: &Graph, v: N) -> Result<N> {
    let x = v.integer().unwrap_or_else(|| v.float() as i128);
    Ok(match node(g) {
        Node::Pointer { .. } => Pointer(x as u64),
        Node::Scalar { boolean: true, .. } => Bool(v.truth()),
        Node::Scalar { scalar, .. } => match scalar.as_str() {
            "i8" => I32(x as i8 as i32),
            "u8" => I32(x as u8 as i32),
            "i16" => I32(x as i16 as i32),
            "u16" => I32(x as u16 as i32),
            "i32" => I32(x as i32),
            "u32" => U32(x as u32),
            "i64" => I64(x as i64),
            "u64" => U64(x as u64),
            "f32" => F32(v.float() as f32),
            "f64" => F64(v.float()),
            _ => return Err(error("unsupported scalar type")),
        },
        _ => return Err(error("conversion requires a scalar or pointer type")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_counts_whole_gaps_but_does_not_infer_ambiguous_padding() {
        use crate::symbols::inspect::type_graph::Member;
        let record = |union, bases, offset, ty| {
            let mut g=Graph::simple(Node::Aggregate{
                name:Some("S".into()),union,size:8,align:4,bases,related:Default::default(),
                fields:vec![
                    Member{name:Some("a".into()),offset:0,ty:1,bit:Some((0,7))},
                    Member{name:Some("b".into()),offset:0,ty:1,bit:Some((7,3))},
                    Member{name:Some("c".into()),offset,ty:2,bit:None},
                ],
            });
            g.nodes_mut().push(scalar_node("u32"));
            g.nodes_mut().push(ty);
            g
        };
        let word = || scalar_node("u16");
        let g=record(false,vec![],4,word());
        assert_eq!(layout_gaps(&g),Some(vec![(2,2,2),(3,6,2)]));
        assert!(!layout(&g,false).contains("padding"));
        for g in [
            record(true,vec![],4,word()), record(false,vec![(0,1)],4,word()),
            record(false,vec![],1,word()), record(false,vec![],7,word()),
            record(false,vec![],4,Node::Void),
        ] {
            assert_eq!(layout_gaps(&g),None);
            let text=layout(&g,true);
            assert!(!text.contains("hole") && !text.contains("padding"),"{text}");
        }
    }

    #[test]
    fn numbers_share_types_but_keep_values_and_casts_local() {
        let mut a = Val::number(I32(3));
        let b = Val::number(I32(7));
        assert!(a.g.same_view(&b.g));
        assert!(!a.g.same_view(&Val::number(U32(3)).g));
        assert!(matches!(a.n, Some(I32(3))));
        assert!(matches!(b.n, Some(I32(7))));
        a.g.info_mut().aliases.insert(0, "custom_int".into());
        assert_eq!(typename(&a.g), "custom_int");
        assert_eq!(typename(&b.g), "int");
        assert_eq!(typename(&Val::number(I32(4)).g), "int");
    }
}
