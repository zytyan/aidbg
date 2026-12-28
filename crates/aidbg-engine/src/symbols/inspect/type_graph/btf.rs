use super::{Graph, Member, Node};
use crate::{
    Result,
    elf_file::{ElfBudget, ElfFile},
    error,
};
use object::{Object, ObjectSection};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Read,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_RECORDS: usize = 1_000_000;
const MAX_GRAPH_NODES: usize = 1024;
const MAX_GRAPH_ENTRIES: usize = 8192;
const MAX_DEPTH: usize = 64;

const INT: u8 = 1;
const PTR: u8 = 2;
const ARRAY: u8 = 3;
const STRUCT: u8 = 4;
const UNION: u8 = 5;
const ENUM: u8 = 6;
const FWD: u8 = 7;
const TYPEDEF: u8 = 8;
const VOLATILE: u8 = 9;
const CONST: u8 = 10;
const RESTRICT: u8 = 11;
const FUNC: u8 = 12;
const FUNC_PROTO: u8 = 13;
const VAR: u8 = 14;
const DATASEC: u8 = 15;
const FLOAT: u8 = 16;
const DECL_TAG: u8 = 17;
const TYPE_TAG: u8 = 18;
const ENUM64: u8 = 19;

#[derive(Clone, Copy)]
struct Record {
    name: u32,
    kind: u8,
    flag: bool,
    count: usize,
    size_or_type: u32,
    payload: usize,
}

pub(crate) struct Btf {
    path: PathBuf,
    bytes: Vec<u8>,
    strings: std::ops::Range<usize>,
    records: Vec<Record>,
    digest: String,
}

impl Btf {
    pub(crate) fn open(path: &Path, arch: &str, budget: Arc<ElfBudget>) -> Result<Self> {
        if !path.is_absolute() {
            return Err(error("BTF requires an absolute server path"));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(path)?;
        if !file.metadata()?.is_file() {
            return Err(error("expected a regular BTF file"));
        }
        let mut magic = [0; 4];
        file.read_exact(&mut magic)?;
        let bytes = if &magic == b"\x7fELF" {
            let file = ElfFile::open(path, budget)?;
            let elf = file.parse()?;
            let expected = match arch {
                "x86_64" => object::Architecture::X86_64,
                "aarch64" => object::Architecture::Aarch64,
                _ => return Err(error("unsupported architecture for BTF")),
            };
            if elf.architecture() != expected || !elf.is_little_endian() {
                return Err(error(
                    "BTF ELF architecture or byte order differs from the core",
                ));
            }
            let section = elf
                .section_by_name(".BTF")
                .ok_or_else(|| error("ELF has no .BTF section"))?;
            if section.size() > MAX_BYTES as u64 {
                return Err(error("BTF section exceeds 64 MiB"));
            }
            section.data()?.to_vec()
        } else {
            let mut bytes = magic.to_vec();
            file.take((MAX_BYTES + 1 - magic.len()) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_BYTES {
                return Err(error("BTF file exceeds 64 MiB"));
            }
            bytes
        };
        Self::parse(path, bytes)
    }

    fn parse(path: &Path, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() < 24 || bytes[..4] != [0x9f, 0xeb, 1, 0] {
            return Err(error("expected little-endian BTF v1"));
        }
        let header = word(&bytes, 4) as usize;
        let range = |offset, length| {
            let start = header.checked_add(word(&bytes, offset) as usize)?;
            let end = start.checked_add(word(&bytes, length) as usize)?;
            (end <= bytes.len()).then_some(start..end)
        };
        let types = range(8, 12).ok_or_else(|| error("invalid BTF type section"))?;
        let strings = range(16, 20).ok_or_else(|| error("invalid BTF string section"))?;
        if header < 24
            || types.end > strings.start
            || bytes[strings.clone()].first() != Some(&0)
            || bytes[strings.clone()].last() != Some(&0)
        {
            return Err(error("invalid BTF section layout"));
        }
        let mut records = Vec::new();
        let mut cursor = types.start;
        while cursor < types.end {
            if types.end - cursor < 12 || records.len() == MAX_RECORDS {
                return Err(error("truncated BTF type header or too many types"));
            }
            let info = word(&bytes, cursor + 4);
            let kind = ((info >> 24) & 31) as u8;
            let count = (info & 0xffff) as usize;
            let record = Record {
                name: word(&bytes, cursor),
                kind,
                flag: info >> 31 != 0,
                count,
                size_or_type: word(&bytes, cursor + 8),
                payload: cursor + 12,
            };
            let extra = match kind {
                INT | VAR | DECL_TAG => 4,
                ARRAY => 12,
                STRUCT | UNION | DATASEC | ENUM64 => count * 12,
                ENUM | FUNC_PROTO => count * 8,
                PTR | FWD | TYPEDEF | VOLATILE | CONST | RESTRICT | FUNC | FLOAT | TYPE_TAG => 0,
                _ => return Err(error(format!("unsupported BTF type kind {kind}"))),
            };
            cursor = record.payload + extra;
            if cursor > types.end || record.name as usize >= strings.len() {
                return Err(error("invalid BTF type record"));
            }
            records.push(record);
        }
        if records.is_empty() {
            return Err(error("BTF has no types"));
        }
        let digest = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self {
            path: path.into(),
            bytes,
            strings,
            records,
            digest,
        })
    }

    pub(crate) fn info(&self) -> crate::Result<crate::script::session::target::api::BtfInfo> {
        Ok(crate::script::session::target::api::BtfInfo {
            path: self.path.to_string_lossy().into_owned(),
            type_count: self.records.len().try_into()?,
            size_bytes: aidbg_model::JsInt::try_from(self.bytes.len() as i64)?,
        })
    }

    fn name(&self, offset: u32) -> Result<&str> {
        let offset = offset as usize;
        if offset >= self.strings.len() {
            return Err(error("BTF string offset outside string section"));
        }
        let start = self.strings.start + offset;
        let bytes = &self.bytes[start..self.strings.end.min(start + 4096)];
        let end = memchr::memchr(0, bytes).ok_or_else(|| error("BTF name exceeds 4095 bytes"))?;
        Ok(std::str::from_utf8(&bytes[..end])?)
    }

    fn record(&self, id: u32) -> Result<Record> {
        id.checked_sub(1)
            .and_then(|index| self.records.get(index as usize))
            .copied()
            .ok_or_else(|| error(format!("invalid BTF type ID {id}")))
    }

    fn underlying(&self, mut id: u32) -> Result<u32> {
        for _ in 0..MAX_DEPTH {
            if id == 0 {
                return Ok(id);
            }
            let record = self.record(id)?;
            if !matches!(
                record.kind,
                TYPEDEF | VOLATILE | CONST | RESTRICT | FUNC | TYPE_TAG | DECL_TAG
            ) {
                return Ok(id);
            }
            id = record.size_or_type;
        }
        Err(error("cyclic or too deeply nested BTF aliases"))
    }

    pub(crate) fn graph(&self, name: &str) -> Result<Graph> {
        self.lookup_graph(name)?.ok_or_else(|| error(format!("BTF type {name:?} was not found")))
    }

    // Names alone are enough for "info types". Avoid expanding every
    // matching graph in large kernel dumps.
    pub(crate) fn names(&self,pattern:&regex::Regex,limit:usize)->Result<Vec<String>>{
        let mut names=std::collections::BTreeSet::new();
        for record in &self.records{
            if names.len()==limit{break}
            if record.name==0 || !matches!(record.kind,INT|STRUCT|UNION|ENUM|TYPEDEF|FLOAT|ENUM64){continue}
            let name=self.name(record.name)?;
            if pattern.is_match(name){names.insert(name);}
        }
        Ok(names.into_iter().map(|name|format!("{name} (BTF, {})",self.path.display())).collect())
    }

    pub(crate) fn lookup_graph(&self, name: &str) -> Result<Option<Graph>> {
        let (kind, query) = match name.split_once(' ') {
            Some(("struct", name)) => (Some(STRUCT), name),
            Some(("union", name)) => (Some(UNION), name),
            Some(("enum", name)) => (Some(ENUM), name),
            _ => (None, name),
        };
        if query.is_empty() {
            return Err(error("BTF type name is empty"));
        }
        let mut root = None;
        for (index, record) in self.records.iter().enumerate() {
            let candidate = match (kind, record.kind) {
                (Some(ENUM), ENUM64) => true,
                (Some(kind), actual) => kind == actual,
                (None, INT | STRUCT | UNION | ENUM | TYPEDEF | FLOAT | ENUM64) => true,
                _ => false,
            };
            if !candidate || record.name == 0 || self.name(record.name).ok() != Some(query) {
                continue;
            }
            let id = self.underlying((index + 1) as u32)?;
            if root.is_some_and(|other| other != id) {
                return Err(error(format!(
                    "ambiguous BTF type {name:?}; use a struct, union or enum prefix"
                )));
            }
            root = Some(id);
        }
        root.map(|id| self.graph_for(id, Some(name))).transpose()
    }

    pub(crate) fn graph_by_id(&self, id: u32, source: &str) -> Result<Graph> {
        if self.digest != source {
            return Err(error("the core's BTF source has changed"));
        }
        self.graph_for(id, None)
    }

    fn graph_for(&self, id: u32, name: Option<&str>) -> Result<Graph> {
        let mut builder = Builder {
            btf: self,
            nodes: vec![Node::Void],
            seen: BTreeMap::new(),
            references: BTreeMap::new(),
            entries: 0,
        };
        let root = builder.entry(id, 0)?;
        builder.finish_layouts()?;
        Ok(Graph {
            source: None,
            display_alias: None,
            root,
            identity: Some(format!("btf:{}:{id}", self.digest).into()),
            data: Arc::new(super::GraphData {
                info: Default::default(),
                build_id: None,
                qualified_name: name.map(str::to_owned),
                standard_name: None,
                nodes: builder.nodes.into(),
                module: self.path.clone(),
            }),
        })
    }
}

struct Builder<'a> {
    btf: &'a Btf,
    seen: BTreeMap<u32, usize>,
    references: BTreeMap<u32, usize>,
    nodes: Vec<Node>,
    entries: usize,
}

impl Builder<'_> {
    fn entry(&mut self, id: u32, depth: usize) -> Result<usize> {
        let id = self.btf.underlying(id)?;
        if id == 0 {
            return Ok(0);
        }
        if let Some(&index) = self.seen.get(&id) {
            return Ok(index);
        }
        let record = self.btf.record(id)?;
        self.entries += record.count;
        if depth > MAX_DEPTH
            || self.nodes.len() >= MAX_GRAPH_NODES
            || self.entries > MAX_GRAPH_ENTRIES
        {
            return Err(error("BTF type graph exceeds its size budget"));
        }
        let index = self.nodes.len();
        self.seen.insert(id, index);
        self.nodes.push(Node::Void);
        let size = record.size_or_type as usize;
        let name = || {
            self.btf
                .name(record.name)
                .map(|name| (!name.is_empty()).then(|| name.to_owned()))
        };
        let payload = |offset| word(&self.btf.bytes, record.payload + offset);
        let node = match record.kind {
            INT => {
                let data = payload(0);
                let encoding = data >> 24;
                if matches!(size, 1 | 2 | 4 | 8) {
                    scalar(
                        size,
                        encoding & 1 != 0,
                        false,
                        encoding & 4 != 0,
                        encoding & 2 != 0,
                        Vec::new(),
                    )
                } else {
                    Node::Opaque {
                        name: name()?,
                        size,
                        align: natural(size),
                    }
                }
            }
            FLOAT if matches!(size, 4 | 8) => scalar(size, false, true, false, false, Vec::new()),
            FLOAT => Node::Opaque {
                name: name()?,
                size,
                align: natural(size),
            },
            PTR => Node::Pointer {
                element: self.reference(record.size_or_type)?,
            },
            ARRAY => Node::Array {
                element: self.entry(payload(0), depth + 1)?,
                dimensions: vec![u64::from(payload(8))],
            },
            STRUCT | UNION => {
                let mut fields = Vec::with_capacity(record.count);
                for offset in (0..record.count * 12).step_by(12) {
                    let name = self.btf.name(payload(offset))?;
                    let member = payload(offset + 4);
                    let bits = u64::from(payload(offset + 8));
                    let (at, width) = if record.flag {
                        (bits & 0x00ff_ffff, bits >> 24)
                    } else {
                        let (extra, width) = self.legacy_bit_layout(member)?;
                        (bits + extra, width)
                    };
                    if width > 64
                        || (width == 0 && at % 8 != 0)
                        || at.saturating_add(width) > size as u64 * 8
                    {
                        return Err(error(
                            "BTF member lies outside its aggregate or has an unsupported bit width",
                        ));
                    }
                    let ty = self.entry(member, depth + 1)?;
                    fields.push(Member {
                        name: (!name.is_empty()).then(|| name.to_owned()),
                        offset: at / 8,
                        ty,
                        bit: (width != 0).then_some((at % 8, width)),
                    });
                }
                Node::Aggregate {
                    name: name()?,
                    union: record.kind == UNION,
                    size,
                    align: 1,
                    fields,
                    bases: Vec::new(),
                    related: BTreeMap::new(),
                }
            }
            ENUM | ENUM64 if matches!(size, 1 | 2 | 4 | 8) => {
                let width = if record.kind == ENUM { 8 } else { 12 };
                let mut values = Vec::with_capacity(record.count);
                for offset in (0..record.count * width).step_by(width) {
                    let name = self.btf.name(payload(offset))?.to_owned();
                    let low = payload(offset + 4);
                    let value = match (record.kind, record.flag) {
                        (ENUM, false) => low.to_string(),
                        (ENUM, true) => (low as i32).to_string(),
                        (ENUM64, false) => {
                            (u64::from(low) | (u64::from(payload(offset + 8)) << 32)).to_string()
                        }
                        _ => ((u64::from(low) | (u64::from(payload(offset + 8)) << 32)) as i64)
                            .to_string(),
                    };
                    values.push((name, value));
                }
                scalar(size, record.flag, false, false, false, values)
            }
            FWD => Node::Incomplete { name: name()?, union: record.flag },
            FUNC_PROTO => {
                let mut args = Vec::new();
                let mut variadic = false;
                for offset in (0..record.count * 8).step_by(8) {
                    let ty = payload(offset + 4);
                    if ty == 0 && offset + 8 == record.count * 8 {
                        variadic = true;
                    } else {
                        args.push(self.entry(ty, depth + 1)?);
                    }
                }
                Node::Function {
                    args,
                    returns: self.entry(record.size_or_type, depth + 1)?,
                    variadic,
                }
            }
            _ => {
                return Err(error(format!(
                    "BTF type ID {id} has an unsupported storage type"
                )));
            }
        };
        self.nodes[index] = node;
        Ok(index)
    }

    fn reference(&mut self, id: u32) -> Result<usize> {
        let id = self.btf.underlying(id)?;
        if id == 0 {
            return Ok(0);
        }
        if let Some(&index) = self.seen.get(&id).or_else(|| self.references.get(&id)) {
            return Ok(index);
        }
        if self.nodes.len() >= MAX_GRAPH_NODES {
            return Err(error("BTF type graph exceeds its size budget"));
        }
        let index = self.nodes.len();
        self.nodes.push(Node::BtfReference {
            id,
            source: self.btf.digest.clone(),
        });
        self.references.insert(id, index);
        Ok(index)
    }

    fn legacy_bit_layout(&self, id: u32) -> Result<(u64, u64)> {
        let id = self.btf.underlying(id)?;
        if id == 0 {
            return Ok((0, 0));
        }
        let record = self.btf.record(id)?;
        if record.kind != INT {
            return Ok((0, 0));
        }
        let data = word(&self.btf.bytes, record.payload);
        let width = data & 0xff;
        let offset = (data >> 16) & 0xff;
        if width != 0 && (offset != 0 || width < record.size_or_type.saturating_mul(8)) {
            return Ok((u64::from(offset), u64::from(width)));
        }
        Ok((0, 0))
    }

    fn finish_layouts(&mut self) -> Result<()> {
        let mut layouts = vec![None; self.nodes.len()];
        for id in 0..self.nodes.len() {
            layout(id, &self.nodes, &mut layouts, 0)?;
        }
        let mut counts = vec![None; self.nodes.len()];
        for id in 0..self.nodes.len() {
            count_visible_members(id, &self.nodes, &mut counts)?;
        }
        for (node, layout) in self.nodes.iter_mut().zip(layouts) {
            if let Node::Aggregate { align, .. } = node {
                *align = layout.unwrap().1;
            }
        }
        Ok(())
    }
}

fn layout(
    id: usize,
    nodes: &[Node],
    cache: &mut [Option<(usize, usize)>],
    depth: usize,
) -> Result<(usize, usize)> {
    if depth > MAX_DEPTH || cache[id] == Some((0, 0)) {
        return Err(error("cyclic or too deeply nested BTF value layout"));
    }
    if let Some(layout) = cache[id] {
        return Ok(layout);
    }
    cache[id] = Some((0, 0));
    let result = match &nodes[id] {
        Node::Scalar { scalar, .. } => {
            let size = scalar[1..].parse::<usize>()? / 8;
            (size, size)
        }
        Node::Pointer { .. } => (8, 8),
        Node::Array {
            element,
            dimensions,
        } => {
            let (size, align) = layout(*element, nodes, cache, depth + 1)?;
            let count = usize::try_from(dimensions[0])?;
            (
                size.checked_mul(count)
                    .ok_or_else(|| error("BTF array size overflow"))?,
                align,
            )
        }
        Node::Aggregate {
            size: aggregate_size,
            union,
            fields,
            ..
        } => {
            let mut align = 1;
            let mut packed = usize::MAX;
            for field in fields {
                let (size, member_align) = layout(field.ty, nodes, cache, depth + 1)?;
                let offset = field.offset as usize;
                if field.bit.is_some() {
                    if !matches!(&nodes[field.ty], Node::Scalar { scalar, .. } if !scalar.starts_with('f'))
                    {
                        return Err(error("BTF bitfield requires integer storage"));
                    }
                } else {
                    if offset
                        .checked_add(size)
                        .is_none_or(|end| end > *aggregate_size)
                    {
                        return Err(error("BTF member storage exceeds its aggregate"));
                    }
                    if !*union && offset != 0 {
                        packed = packed.min(natural(offset));
                    }
                }
                align = align.max(member_align);
            }
            if *aggregate_size != 0 {
                packed = packed.min(natural(*aggregate_size));
            }
            (*aggregate_size, align.min(packed))
        }
        Node::Opaque { size, align, .. } => (*size, *align),
        Node::Function { args, returns, .. } => {
            for id in args.iter().chain(std::iter::once(returns)) {
                layout(*id, nodes, cache, depth + 1)?;
            }
            (0, 1)
        }
        Node::Void | Node::Incomplete { .. } | Node::BtfReference { .. } => (0, 1),
    };
    cache[id] = Some(result);
    Ok(result)
}

fn count_visible_members(id: usize, nodes: &[Node], cache: &mut [Option<usize>]) -> Result<usize> {
    if let Some(count) = cache[id] {
        return Ok(count);
    }
    let mut count = 0;
    if let Node::Aggregate { fields, .. } = &nodes[id] {
        for field in fields {
            count += 1;
            if field.name.is_none() {
                count += count_visible_members(field.ty, nodes, cache)?;
            }
            if count > MAX_GRAPH_ENTRIES {
                return Err(error("BTF type exposes too many anonymous members"));
            }
        }
    }
    cache[id] = Some(count);
    Ok(count)
}

fn natural(size: usize) -> usize {
    1 << size.trailing_zeros().min(4)
}

fn scalar(
    size: usize,
    signed: bool,
    float: bool,
    boolean: bool,
    character: bool,
    enumerators: Vec<(String, String)>,
) -> Node {
    let prefix = if float {
        "f"
    } else if signed {
        "i"
    } else {
        "u"
    };
    Node::Scalar {
        scalar: format!("{prefix}{}", size * 8),
        boolean,
        character,
        wide_character: false,
        enumerators,
    }
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}
