use super::*;
use crate::procfs::start_ticks;
use crate::regs::{self, PC, Registers};
use crate::trace::{Cleanup, Trace};
use gimli::{
    AttributeValue, DebuggingInformationEntry, Dwarf, EvaluationResult, Expression, Location, Unit,
    UnitOffset, Value,
};
use std::fmt;
use std::path::Path;
use std::time::{Duration, Instant};

mod cache;
mod binding;
pub(crate) use binding::VariableBinding;
pub use binding::{CEntryRegister,CFramePlan};
mod code_scope;
pub(crate) mod expression;
mod source_cache;
pub(crate) mod type_graph;
pub(crate) use cache::{warm as warm_dwarf, warm_core};
pub(crate) mod offline;
use expression::Number;

pub(crate) fn live_source_files(root: &Path, re: &regex::Regex, files: &mut BTreeSet<String>) -> Result<()> {
    let exe = fs::metadata(root.join("exe")).ok();
    for module in modules::read(root)? {
        if files.len() >= 513 { break; }
        let Ok(image) = cache::live_image(root, &module, exe.as_ref()) else { continue };
        if let Some(data) = image.separate.as_ref().or(image.primary.as_ref()) {
            offline::DwarfImage { data: data.clone(), bias: 0, path: module.path() }.source_files(re, files)?;
        }
    }
    Ok(())
}

type Reader<'a> = EndianSlice<'a, LittleEndian>;
type Die<'a> = DebuggingInformationEntry<Reader<'a>>;
type Offset = UnitOffset<usize>;
type Attr<'a> = AttributeValue<Reader<'a>>;

const MAX_VALUE: usize = 256;
const MAX_DIES: usize = 200_000;

#[derive(Debug)]
struct Failure(&'static str, String);

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.1)
    }
}

impl std::error::Error for Failure {}

fn failure(code: &'static str, message: impl ToString) -> Box<dyn std::error::Error + Send + Sync> {
    Box::new(Failure(code, message.to_string()))
}

fn memory_failure(
    err: Box<dyn std::error::Error + Send + Sync>,
) -> Box<dyn std::error::Error + Send + Sync> {
    if err.is::<crate::unwind::MissingMemory>() {
        failure("missing_page", err)
    } else {
        failure("read_failed", err)
    }
}

#[derive(Debug)]
enum Access {
    Address,
    Deref,
    Member(String),
    Index(u64),
}

pub(crate) use live::live_source_images;

pub(crate) use live::live_data_at;

pub(crate) use live::symbol_data_type;

pub(crate) use live::live_variable_image;

pub(crate) fn code_dwarf(root: &Path, pc: u64) -> Result<Option<(offline::DwarfImage, u64)>> {
    Ok(live::mapped_dwarf(root, pc)?.map(|mapped| (mapped.dwarf, mapped.link)))
}

struct MappedDwarf {
    dwarf: offline::DwarfImage,
    cached: std::sync::Arc<cache::LiveImage>,
    module: modules::Module,
    link: u64,
}

pub(crate) use live::{live_source_line, executable_lines};

pub(crate) struct SourceBatch<'a> {
    root: &'a Path,
    exe: Option<fs::Metadata>,
    modules: Vec<Module>,
    images: BTreeMap<usize, std::result::Result<(Arc<cache::LiveImage>, Layout), String>>,
}

impl<'a> SourceBatch<'a> {
    pub fn new(root: &'a Path) -> Result<Self> {
        Ok(Self {
            root,
            exe: fs::metadata(root.join("exe")).ok(),
            modules: modules::read(root)?,
            images: BTreeMap::new(),
        })
    }

    pub fn line(&mut self, pc: u64) -> Result<Option<super::Line>> {
        let Some((index, module, map)) =
            self.modules.iter().enumerate().find_map(|(index, module)| {
                module.executable_at(pc).map(|map| (index, module, map))
            })
        else {
            return Ok(None);
        };
        let image = self.images.entry(index).or_insert_with(|| {
            let load = || -> Result<_> {
                let cached = cache::load_live_image(self.root, module, self.exe.as_ref(), false)?;
                let image = object::File::parse(cached.bytes.as_slice())?;
                let layout = Layout::new(&image, module)?;
                Ok((cached, layout))
            };
            load().map_err(|err| err.to_string())
        });
        let (cached, layout) = image.as_ref().map_err(|err| error(err.clone()))?;
        let Some((_, link)) = layout.for_address(map, pc) else {
            return Ok(None);
        };
        for data in cached.separate.iter().chain(&cached.primary) {
            if let Some(line) = data.line(link)? {
                return Ok(Some(line));
            }
        }
        Ok(None)
    }
}

pub(crate) use live::variable_type_at_pc;


pub(crate) use live::collect_global_type;

pub(crate) use live::variable_query_limited;

pub(crate) use live::stopped_dwarf;

struct Parser<'a> {
    text: &'a str,
    rest: &'a str,
    operations: Vec<Access>,
    spans: Vec<std::ops::Range<usize>>,
    root_span: std::ops::Range<usize>,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            rest: text,
            operations: vec![],
            spans: vec![],
            root_span: 0..0,
        }
    }

    fn position(&self) -> usize {
        self.text.len() - self.rest.trim_start().len()
    }

    fn push(&mut self, op: Access, start: usize, end: usize) {
        self.operations.push(op);
        self.spans.push(start..end);
    }

    fn eat(&mut self, prefix: &str) -> bool {
        self.rest = self.rest.trim_start();
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            true
        } else {
            false
        }
    }

    fn identifier(&mut self) -> Result<String> {
        self.rest = self.rest.trim_start();
        let end = self
            .rest
            .bytes()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == b'_')
            .count();
        if end == 0 || self.rest.as_bytes()[0].is_ascii_digit() {
            return Err(error("expected C/C++ identifier"));
        }
        let (name, rest) = self.rest.split_at(end);
        self.rest = rest;
        Ok(name.to_owned())
    }

    fn expression(&mut self, depth: usize) -> Result<String> {
        if depth > 24 {
            return Err(error("expression nesting exceeds limit"));
        }
        let start = self.position();
        if self.eat("*") {
            let name = self.expression(depth + 1)?;
            self.push(Access::Deref, start, start + 1);
            return Ok(name);
        }
        let name = if self.eat("(") {
            let name = self.expression(depth + 1)?;
            if !self.eat(")") {
                return Err(error("missing closing parenthesis"));
            }
            name
        } else {
            let mut name = if self.eat("::") {
                "::".to_owned()
            } else {
                String::new()
            };
            name.push_str(&self.identifier()?);
            while self.eat("::") {
                name.push_str("::");
                name.push_str(&self.identifier()?);
            }
            self.root_span = start
                ..(start
                    + self.text[start..self.text.len() - self.rest.len()]
                        .trim_end()
                        .len());
            name
        };
        loop {
            let start = self.position();
            if self.eat("->") {
                self.push(Access::Deref, start, start + 2);
                let member_start = self.position();
                let member = self.identifier()?;
                let end = member_start + member.len();
                self.push(Access::Member(member), member_start, end);
            } else if self.eat(".") {
                let member_start = self.position();
                let member = self.identifier()?;
                let end = member_start + member.len();
                self.push(Access::Member(member), member_start, end);
            } else if self.eat("[") {
                self.rest = self.rest.trim_start();
                let end = self.rest.bytes().take_while(u8::is_ascii_digit).count();
                let index = self.rest[..end]
                    .parse::<u64>()
                    .map_err(|_| error("expected a nonnegative array index"))?;
                self.rest = &self.rest[end..];
                if !self.eat("]") {
                    return Err(error("missing closing array bracket"));
                }
                self.push(
                    Access::Index(index),
                    start,
                    self.text.len() - self.rest.len(),
                );
            } else {
                return Ok(name);
            }
            if self.operations.len() > 48 {
                return Err(error("too many expression operations"));
            }
        }
    }
}

#[derive(Serialize)]
struct Type {
    name: Option<String>,
    kind: &'static str,
    byte_size: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fields: Vec<Field>,
    #[serde(skip_serializing_if = "Option::is_none")]
    element_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<Vec<u64>>,
}

#[derive(Serialize)]
struct Field {
    name: Option<String>,
    type_name: Option<String>,
    offset: Option<u64>,
    byte_size: Option<usize>,
    base_class: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    element_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    element_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dimensions: Option<Vec<u64>>,
}

#[derive(Serialize)]
struct Datum {
    #[serde(rename = "type")]
    ty: Type,
    address: Option<String>,
    bytes: String,
    value: serde_json::Value,
    module: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preview: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    symbol: Option<serde_json::Value>,
    #[serde(skip)]
    number: Option<Number>,
}

#[derive(Serialize)]
pub struct Report {
    pid: i32,
    tid: i32,
    expression: String,
    #[serde(flatten)]
    outcome: Outcome,
    cleanup: Cleanup,
}

#[derive(Serialize)]
pub(crate) struct Outcome {
    status: &'static str,
    result: Option<Datum>,
    issue: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    hint: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    children: Option<serde_json::Value>,
}

impl Outcome {
    fn from_result(result: Result<Datum>) -> Self {
        match result {
            Ok(mut value) => {
                if value.ty.byte_size == 8 && (value.value.is_i64() || value.value.is_u64()) {
                    value.value = serde_json::Value::String(value.value.to_string());
                }
                Self {
                    status: "complete",
                    result: Some(value),
                    issue: None,
                    code: None,
                    message: None,
                    hint: None,
                    children: None,
                }
            }
            Err(e) => {
                let status = e.downcast_ref::<Failure>().map_or("unsupported", |f| f.0);
                Self::failed(status, status.to_ascii_uppercase(), e.to_string())
            }
        }
    }

    fn symbolize_pointer(&mut self, pid: i32, deadline: Instant) {
        if Instant::now() >= deadline {
            return;
        }
        let Some(value) = self
            .result
            .as_mut()
            .filter(|value| value.ty.kind == "pointer")
        else {
            return;
        };
        if let Some(address) = value
            .value
            .as_str()
            .and_then(|text| u64::from_str_radix(text.trim_start_matches("0x"), 16).ok())
            .filter(|address| *address != 0)
        {
            value.symbol = super::resolve(pid, address, &[])
                .ok()
                .and_then(|resolved| resolved.symbol_location());
        }
    }

    fn failed(status: &'static str, code: String, message: String) -> Self {
        Self {
            status,
            result: None,
            issue: Some(message.clone()),
            code: Some(code),
            children: None,
            message: Some(message),
            hint: match status {
                "null_pointer" => Some("Inspect the pointer before dereferencing it."),
                "out_of_bounds" => Some("Use an index within the array's DWARF bounds."),
                _ => None,
            },
        }
    }
}

struct Eval<'a, 'read> {
    dwarf: &'read Dwarf<Reader<'a>>,
    unit: &'read Unit<Reader<'a>>,
    memory: &'read dyn crate::unwind::UnwindMemory,
    regs: Registers,
    link_pc: Option<u64>,
    cfa: Option<u64>,
    bias: i128,
    preview_deadline: Option<Instant>,
}

impl<'a> Eval<'a, '_> {
    fn location(&self, attr: Attr<'a>) -> Result<Expression<Reader<'a>>> {
        if let AttributeValue::Exprloc(expr) = attr {
            return Ok(expr);
        }
        if let Some(mut list) = self.dwarf.attr_locations(self.unit, attr)? {
            while let Some(entry) = list.next()? {
                if self
                    .link_pc
                    .is_some_and(|pc| (entry.range.begin..entry.range.end).contains(&pc))
                {
                    return Ok(entry.data);
                }
            }
            return Err(failure(
                "unavailable_at_pc",
                "no location entry covers the current PC",
            ));
        }
        Err(failure(
            "unsupported",
            "unsupported DWARF location attribute",
        ))
    }

    fn evaluate_pieces(
        &self,
        expr: Expression<Reader<'a>>,
        frame_base: Option<u64>,
    ) -> Result<Vec<gimli::Piece<Reader<'a>>>> {
        let mut evaluation = expr.evaluation(self.unit.encoding());
        evaluation.set_max_iterations(256);
        let mut state = evaluation.evaluate()?;
        loop {
            state = match state {
                EvaluationResult::Complete => break,
                EvaluationResult::RequiresMemory {
                    address,
                    size,
                    space: None,
                    base_type,
                } if base_type.0 == 0 => {
                    let word = self
                        .memory
                        .read_word(address, size.into())
                        .map_err(memory_failure)?;
                    evaluation.resume_with_memory(Value::Generic(word))?
                }
                EvaluationResult::RequiresRegister {
                    register,
                    base_type,
                } if base_type.0 == 0 => {
                    let word = self
                        .regs
                        .get(register)
                        .map_err(|e| failure("unavailable_at_pc", e))?;
                    evaluation.resume_with_register(Value::Generic(word))?
                }
                EvaluationResult::RequiresFrameBase => {
                    evaluation.resume_with_frame_base(frame_base.ok_or_else(|| {
                        failure("unavailable_at_pc", "DWARF frame base unavailable")
                    })?)?
                }
                EvaluationResult::RequiresCallFrameCfa => {
                    evaluation.resume_with_call_frame_cfa(self.cfa.ok_or_else(|| {
                        failure("unavailable_at_pc", "canonical frame address unavailable")
                    })?)?
                }
                EvaluationResult::RequiresRelocatedAddress(address) => evaluation
                    .resume_with_relocated_address(u64::try_from(
                        i128::from(address) + self.bias,
                    )?)?,
                EvaluationResult::RequiresIndexedAddress { index, relocate } => {
                    let address = self.dwarf.address(self.unit, index)?;
                    let address = if relocate {
                        u64::try_from(i128::from(address) + self.bias)?
                    } else {
                        address
                    };
                    evaluation.resume_with_indexed_address(address)?
                }
                EvaluationResult::RequiresEntryValue(_) => {
                    return Err(failure(
                        "unavailable_at_pc",
                        "DWARF location requires registers from function entry",
                    ));
                }
                other => {
                    return Err(failure(
                        "unsupported",
                        format!("unsupported DWARF expression: {other:?}"),
                    ));
                }
            };
        }
        Ok(evaluation.result())
    }

    fn locate(&self, expr: Expression<Reader<'a>>, frame_base: Option<u64>) -> Result<Place> {
        let pieces = self.evaluate_pieces(expr, frame_base)?;
        if let [piece] = pieces.as_slice()
            && piece.size_in_bits.is_none()
            && piece.bit_offset.is_none()
        {
            return self.place(piece.location);
        }
        let mut bytes = Vec::new();
        for piece in pieces {
            let size = piece
                .size_in_bits
                .filter(|size| size.is_multiple_of(8))
                .and_then(|size| usize::try_from(size / 8).ok())
                .filter(|size| *size <= MAX_VALUE - bytes.len())
                .ok_or_else(|| {
                    failure(
                        "unsupported",
                        "DWARF piece is not byte-aligned or exceeds the value budget",
                    )
                })?;
            let offset = piece.bit_offset.unwrap_or_default();
            if !offset.is_multiple_of(8) {
                return Err(failure(
                    "unsupported",
                    "DWARF piece offset is not byte-aligned",
                ));
            }
            if size != 0 {
                let place = self.place(piece.location)?.advance(offset / 8)?;
                bytes.extend_from_slice(&self.bytes(&place, size)?);
            }
        }
        Ok(Place::Bytes(bytes))
    }

    fn place(&self, location: Location<Reader<'a>>) -> Result<Place> {
        match location {
            Location::Address { address } => Ok(Place::Address(address)),
            Location::Register { register } => Ok(Place::Bytes(
                self.regs
                    .get(register)
                    .map_err(|e| failure("unavailable_at_pc", e))?
                    .to_le_bytes()
                    .to_vec(),
            )),
            Location::Value { value } => {
                Ok(Place::Bytes(value.to_u64(u64::MAX)?.to_le_bytes().to_vec()))
            }
            Location::Bytes { value } => Ok(Place::Bytes(value.to_vec())),
            Location::Empty => Err(failure("optimized_out", "empty DWARF location")),
            _ => Err(failure(
                "unsupported",
                "unsupported DWARF variable location",
            )),
        }
    }

    fn bytes(&self, location: &Place, len: usize) -> Result<Vec<u8>> {
        if len > MAX_VALUE {
            return Err(failure(
                "unsupported",
                format!("value exceeds {MAX_VALUE} byte limit"),
            ));
        }
        match location {
            Place::Bytes(bytes) => bytes.get(..len).map(<[u8]>::to_vec).ok_or_else(|| {
                failure(
                    "unsupported",
                    "DWARF value is shorter than its declared type",
                )
            }),
            Place::Address(address) => {
                let mut bytes = Vec::with_capacity(len);
                while bytes.len() < len {
                    let size = (len - bytes.len()).min(8);
                    let address = address
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| error("value range overflows"))?;
                    let word = self
                        .memory
                        .read_word(address, size)
                        .map_err(memory_failure)?;
                    bytes.extend_from_slice(&word.to_le_bytes()[..size]);
                }
                Ok(bytes)
            }
        }
    }
}

#[derive(Clone)]
pub(crate) enum Place {
    Address(u64),
    Bytes(Vec<u8>),
}

impl Place {
    fn advance(mut self, bytes: u64) -> Result<Self> {
        match &mut self {
            Self::Address(address) => {
                *address = address
                    .checked_add(bytes)
                    .ok_or_else(|| error("address overflow"))?
            }
            Self::Bytes(value) => {
                let offset = usize::try_from(bytes)?;
                if offset > value.len() {
                    return Err(error("member offset outside value"));
                }
                value.drain(..offset);
            }
        }
        Ok(self)
    }
}

use scope::reference;

use scope::resolved_attr;

use scope::name;

#[derive(Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct InlineFrame {
    pub(crate) symbol: String,
    pub(crate) call_file: Option<PathBuf>,
    pub(crate) call_line: Option<u64>,
}

use scope::inline_frame;

pub(crate) use scope::inline_frames;

use scope::typedef_target;

use scope::underlying;

use scope::array_dimensions;

use scope::array_length;

use scope::type_size;

use value::fields;

use value::word;

use value::pointer;

enum ArrayStorage<'a> {
    Elements(Die<'a>, u64),
    Empty,
}

use value::array_storage;

use value::access;

use value::string_preview;

use value::evaluate_candidate;

use eval::evaluate_variable;

#[derive(Clone, Default)]
struct Scope<'a> {
    local: bool,
    active: bool,
    namespace: String,
    frame_base: Option<Attr<'a>>,
    frame_base_owner: Option<Offset>,
    frame_contains_pc: bool,
    prologue: bool,
}

#[derive(Clone)]
struct Candidate<'a> {
    offset: Offset,
    priority: usize,
    concrete: bool,
    active: bool,
    prologue: bool,
    frame_base: Option<Attr<'a>>,
    frame_base_owner: Option<Offset>,
}

type VariableVisitor<'a, 'v> = dyn FnMut(&str, bool, gimli::DwTag, &Candidate<'a>) -> bool + 'v;

struct ScanBudget {
    scanned: usize,
    limit: usize,
    deadline: Option<Instant>,
}

impl ScanBudget {
    fn foreground(deadline: Instant) -> Self {
        Self {
            scanned: 0,
            limit: MAX_DIES,
            deadline: Some(deadline),
        }
    }

    fn entry(&mut self) -> Result<()> {
        self.scanned += 1;
        if self.scanned > self.limit
            || (self.scanned.is_multiple_of(128)
                && self
                    .deadline
                    .is_some_and(|deadline| Instant::now() >= deadline))
        {
            return Err(failure(
                "limit_reached",
                "DWARF variable lookup exceeded its capture budget",
            ));
        }
        Ok(())
    }
}

use eval::find_variable;

#[derive(Clone, Copy)]
enum LiveModules<'a> {
    Filter {
        module: Option<&'a str>,
        instance: Option<u64>,
    },
    FrameFirst,
}

struct Query<'a> {
    target: &'a str,
    operations: &'a [Access],
    memory: &'a dyn crate::unwind::UnwindMemory,
    registers: Registers,
    deadline: Instant,
}

struct MatchValue {
    priority: usize,
    value: Result<Datum>,
}

use eval::load_sections;

impl Query<'_> {
    fn read_image(
        &mut self,
        data: &cache::Data,
        module: &Module,
        instance: modules::Instance,
        link_pc: Option<u64>,
        cfa: Option<u64>,
    ) -> Result<Option<MatchValue>> {
        let dwarf = data.borrow();
        Ok(data
            .lookup(
                &dwarf,
                self.target,
                link_pc,
                None,
                self.deadline,
                |dwarf, unit, candidate| {
                    let eval = Eval {
                        dwarf,
                        unit,
                        memory: self.memory,
                        regs: self.registers,
                        link_pc,
                        cfa,
                        bias: instance.bias,
                        preview_deadline: Some(self.deadline),
                    };
                    evaluate_candidate(&eval, &candidate, self.operations, module.path())
                },
            )?
            .map(|(priority, value)| MatchValue { priority, value }))
    }

    fn read_process(&mut self, root: &Path, selection: LiveModules<'_>) -> Result<Datum> {
        let filter = match selection {
            LiveModules::Filter { module, .. } => module,
            LiveModules::FrameFirst => None,
        };
        let pc = self.registers.get(PC)?;
        let exe = fs::metadata(root.join("exe")).ok();
        let mut modules = modules::read(root)?;
        modules.sort_by_key(|module| module.executable_at(pc).is_none());
        let mut global = None;
        let mut eligible_debug = false;
        for module in modules {
            if Instant::now() >= self.deadline {
                return Err(failure(
                    "limit_reached",
                    "DWARF module search exceeded its capture budget",
                ));
            }
            if filter.is_some_and(|f| !path_matches(&module, f) && !may_be_build_id(f)) {
                continue;
            }
            let Ok(cached) = cache::live_image(root, &module, exe.as_ref()) else {
                continue;
            };
            let Ok(image) = object::File::parse(cached.bytes.as_slice()) else {
                continue;
            };
            if !modules::is_executable_module(&image)
                || filter
                    .is_some_and(|f| !module_matches(&module, f, image.build_id().ok().flatten()))
            {
                continue;
            }
            let layout = Layout::new(&image, &module)?;
            if let Some(local) = self.read_mapped(&module, &cached, &layout, selection,
                &mut eligible_debug, &mut global)? {
                return Ok(local);
            }
        }
        Self::global_result(global, eligible_debug)
    }

    fn read_mapped(&mut self, module: &Module, cached: &cache::LiveImage, layout: &Layout,
                   selection: LiveModules<'_>, eligible_debug: &mut bool,
                   global: &mut Option<Result<Datum>>) -> Result<Option<Datum>> {
        let pc = self.registers.get(PC)?;
        let selected_instance = match selection {
            LiveModules::Filter { instance, .. } => instance,
            LiveModules::FrameFirst => None,
        };
        let current = module
            .executable_at(pc)
            .and_then(|map| layout.for_address(map, pc));
        if cached.primary.is_none() && cached.separate.is_none() {
            return Ok(None);
        }
        *eligible_debug = true;
        if current.is_none()
            && matches!(selection, LiveModules::FrameFirst)
            && !cached
                .separate
                .iter()
                .chain(&cached.primary)
                .any(|data| data.may_define_global(self.target))
        {
            return Ok(None);
        }
        for &instance in &layout.instances {
            if selected_instance.is_some_and(|base| base != instance.base) {
                continue;
            }
            let link_pc = current
                .and_then(|(active, link)| (active.base == instance.base).then_some(link));
            let cfa = link_pc.and_then(|link| {
                crate::unwind::canonical_frame_address(
                    cached.bytes.clone(),
                    module,
                    link,
                    pc.wrapping_sub(link),
                    self.memory,
                    self.registers,
                )
                .ok()
            });
            let mut found = None;
            for data in cached.separate.iter().chain(&cached.primary) {
                found = self.read_image(data, module, instance, link_pc, cfa)?;
                if found.is_some() {
                    break;
                }
            }
            if let Some(found) = found {
                if found.priority > 0 {
                    return found.value.map(Some);
                }
                if global.is_some() {
                    return Err(failure(
                        "ambiguous",
                        "multiple globals match; specify the module or load instance",
                    ));
                }
                *global = Some(found.value);
            }
        }
        Ok(None)
    }

    fn global_result(global: Option<Result<Datum>>, eligible_debug: bool) -> Result<Datum> {
        global.unwrap_or_else(|| {
            if eligible_debug {
                Err(failure(
                    "not_found",
                    "variable not found in the selected scope",
                ))
            } else {
                Err(failure(
                    "unsupported",
                    "usable DWARF variable information was not found",
                ))
            }
        })
    }
}

pub use live::inspect;

pub(crate) use live::{inspect_stopped, ExpressionImages};

use live::inspect_projection;

mod recent;

mod live;

mod scope;

mod value;

mod eval;

impl Datum {
    fn scalar(&self) -> aidbg_model::VarValue {
        use aidbg_model::VarValue as V;
        match self.number {
            Some(Number::Pointer(n)) => V::Pointer(aidbg_model::VAddr(n)),
            Some(Number::I64(n)) if self.ty.byte_size == 8 => V::Signed(n),
            Some(Number::U64(n)) if self.ty.byte_size == 8 => V::Unsigned(n),
            _ => match &self.value {
                serde_json::Value::String(s) => V::Text(s.clone()),
                serde_json::Value::Number(n) => n.as_f64().map_or(V::Unavailable, V::Number),
                serde_json::Value::Bool(b) => V::Bool(*b),
                _ => V::Unavailable,
            },
        }
    }
}
impl Report {
    pub(crate) fn evaluation(
        self,
    ) -> crate::Result<crate::script::session::target::api::Evaluation> {
        self.outcome.evaluation()
    }
}
impl Outcome {
    pub(crate) fn evaluation(
        self,
    ) -> crate::Result<crate::script::session::target::api::Evaluation> {
        use crate::script::session::target::api::Evaluation;
        let datum = self.result.ok_or_else(|| {
            crate::error(
                self.message
                    .or(self.issue)
                    .unwrap_or_else(|| "expression could not be evaluated".into()),
            )
        })?;
        let value = datum.scalar();
        let text = if datum.value.is_null() {
            datum.bytes
        } else {
            value.to_string()
        };
        Ok(Evaluation {
            r#type: datum.ty.name,
            value,
            text,
        })
    }
}
