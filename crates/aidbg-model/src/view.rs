use crate::{JsInt, Result, VAddr};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TargetKind {
    Live,
    Core,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Arch {
    X86_64,
    Aarch64,
}
impl Arch {
    pub fn gdb_name(self) -> &'static str {
        match self {
            Self::X86_64 => "i386:x86-64",
            Self::Aarch64 => "aarch64",
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub kind: TargetKind,
    pub pid: i32,
    pub arch: Arch,
    pub executable: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Module {
    pub name: String,
    pub path: String,
    pub base: VAddr,
    pub size: JsInt,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModulePath {
    pub path: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolMatch {
    pub name: String,
    pub address: VAddr,
    pub offset: Option<VAddr>,
    pub demangled_name: Option<String>,
    pub module: Option<ModulePath>,
    pub kind: Option<String>,
    pub size: Option<JsInt>,
    pub section: Option<String>,
    pub r#match: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum VarValue {
    Text(String),
    Bool(bool),
    Number(f64),
    Signed(i64),
    Unsigned(u64),
    Pointer(VAddr),
    Unavailable,
}
impl std::fmt::Display for VarValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Text(t) => f.write_str(t),
            Self::Bool(b) => b.fmt(f),
            Self::Number(n) => n.fmt(f),
            Self::Signed(n) => n.fmt(f),
            Self::Unsigned(n) => n.fmt(f),
            Self::Pointer(n) => write!(f, "0x{:x}", n.0),
            Self::Unavailable => f.write_str("null"),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Variable {
    pub name: String,
    pub r#type: Option<String>,
    pub address: Option<VAddr>,
    pub value: VarValue,
    pub availability: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InlineFrame {
    pub symbol: String,
    #[serde(serialize_with = "nullable")]
    pub call_file: Option<String>,
    #[serde(serialize_with = "nullable")]
    pub call_line: Option<JsInt>,
}
pub type Variables = BTreeMap<String, Variable>;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[derive(Default)]
pub struct Frame {
    pub pc: VAddr,
    pub lookup_pc: VAddr,
    pub sp: Option<VAddr>,
    pub fp: Option<VAddr>,
    pub symbol: Option<String>,
    pub symbol_match: Option<SymbolMatch>,
    pub module: Option<Module>,
    pub demangled_name: Option<String>,
    pub file: Option<String>,
    pub line: Option<JsInt>,
    pub offset: Option<JsInt>,
    pub missing_debug_sections: Option<Vec<String>>,
    pub unwind_method: Option<String>,
    #[serde(default)]
    pub inline_frames: Vec<InlineFrame>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locals: Option<Variables>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parameters: Option<Variables>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_locals: Option<Variables>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_parameters: Option<Variables>,
}
pub trait Addressable {
    fn vaddr(&self) -> VAddr;
}
impl Addressable for VAddr {
    fn vaddr(&self) -> VAddr {
        *self
    }
}
impl Addressable for Frame {
    fn vaddr(&self) -> VAddr {
        self.pc
    }
}
impl Addressable for SymbolMatch {
    fn vaddr(&self) -> VAddr {
        self.address
    }
}
pub trait MemoryView {
    fn mappings(&mut self) -> Result<Vec<Mapping>>;
    fn read_into(&mut self, addr: VAddr, dst: &mut [u8]) -> Result<()>;
    fn read_prefix(&mut self, addr: VAddr, max: usize) -> Result<Vec<u8>>;
}
/// Apply the first matching source-directory rule, comparing whole path components.
pub fn substitute_source_path<'a>(
    path: &std::path::Path,
    rules: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<std::path::PathBuf> {
    for (from, to) in rules {
        if from.is_empty() || to.is_empty() {
            return Err(crate::ModelError::new(crate::ErrorKind::InvalidInput, "expected nonempty source path prefixes"));
        }
        if let Ok(suffix) = path.strip_prefix(from) {
            return Ok(std::path::Path::new(to).join(suffix));
        }
    }
    Ok(path.to_owned())
}

pub struct CompilationUnit {
    pub name: Option<String>,
    pub directory: Option<String>,
    pub language: Option<String>,
    pub producer: Option<String>,
    pub version: u16,
}

pub trait ModuleView {
    fn compilation_unit(&mut self, at: VAddr) -> Result<Option<CompilationUnit>>;
    fn lexical_scope(&mut self, at: VAddr) -> Result<Option<Vec<String>>>;
    fn debug_names(&mut self, sources: bool, pattern: &str) -> Result<Vec<String>>;
    fn line_to_addr(&mut self, file: &str, line: u64) -> Result<Option<VAddr>>;
    fn line_locations(&mut self, file:&str, line:u64) -> Result<Vec<VAddr>> {
        Ok(self.line_to_addr(file,line)?.into_iter().collect())
    }
    fn source_range(&mut self, _at: VAddr) -> Result<Option<SourceRange>> { Ok(None) }
    fn data_type(&mut self, at: VAddr) -> Result<Option<String>>;
    fn label(&self, at: VAddr) -> Result<Option<crate::disassembly::Label>>;
    fn source_lines(&mut self, addresses: &[VAddr]) -> Result<Vec<Option<SourceLine>>>;
    fn list_source(
        &mut self,
        location: SourceLine,
        before: u64,
        after: u64,
        paths: &[(String, String)],
    ) -> Result<Option<SourceListing>>;
    fn source_at(&mut self, at: VAddr) -> Result<Option<SourceLine>>;
    fn lookup_symbol(&mut self, at: VAddr) -> Result<Option<SymbolRow>>;
    fn search_symbols(&mut self, pattern: &str, data: bool, limit: usize)
    -> Result<Vec<SymbolRow>>;
    fn resolve_symbol(&mut self, name: &str) -> Result<VAddr>;
}
pub trait ThreadView {
    fn thread_name(&self, tid: i32) -> Option<String>;
    fn registers(&mut self, tid: i32) -> Result<std::collections::BTreeMap<String, String>>;
    fn eval(&mut self, tid: i32, frame: u32, expr: &str) -> Result<EvalValue>;
    fn step_pc(&mut self, tid: i32) -> Result<VAddr>;
    fn disassemble(
        &mut self,
        r: crate::disassembly::DisasRequest,
    ) -> Result<crate::disassembly::DisasWindow>;
    fn target_info(&self) -> TargetInfo;
    fn threads(&mut self) -> Result<Vec<i32>>;
    fn frames(&mut self, tid: i32, limit: usize) -> Result<Vec<Frame>>;
}
pub trait InspectView: MemoryView + ModuleView + ThreadView {}
pub trait ExecControl {
    fn breakpoint_sites(&mut self) -> Result<Vec<(u32, VAddr)>>;
    fn continue_threads(&mut self) -> Result<()>;
    fn detach(&mut self) -> Result<i32>;
    fn breakpoint_status(&mut self) -> Result<String>;
    fn add_breakpoint(&mut self, r: BreakpointAdd) -> Result<u32>;
    fn manage_breakpoints(&mut self, ids: &[u32], action: PointAction) -> Result<()>;
    fn step(&mut self, r: &StepRequest) -> Result<StepOutcome>;
    fn pause_all(&mut self) -> Result<()>;
    fn write_memory(&mut self, addr: VAddr, bytes: &[u8]) -> Result<()>;
}
pub trait DebugTarget: InspectView {
    fn control(&mut self) -> Option<&mut dyn ExecControl>;
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SourceLine {
    pub file: String,
    #[serde(serialize_with = "safe_line")]
    pub line: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceText {
    pub line: u64,
    pub text: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceListing {
    pub file: String,
    pub lines: Vec<SourceText>,
}
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Mapping {
    pub start: VAddr,
    pub end: VAddr,
    pub offset: VAddr,
    pub prot: String,
    pub name: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SymbolRow {
    pub address: VAddr,
    pub name: String,
    pub demangled_name: Option<String>,
    pub kind: Option<String>,
}
pub struct EvalValue {
    pub text: String,
    pub int_value: Option<u64>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StepKind {
    Step,
    Next,
    Until,
    Finish,
}
#[derive(Clone, Debug)]
pub struct SourceRange {
    pub location: SourceLine,
    pub start: u64,
    pub end: u64,
    pub statement: bool,
    pub function: Option<u64>,
    pub body: Option<u64>,
    // Outer to inner, with the call site in the enclosing source.
    pub inlines: Vec<(u64, SourceLine)>,
}
pub struct StepRequest {
    pub locations: Vec<VAddr>,
    pub tid: i32,
    pub kind: StepKind,
    pub count: usize,
    pub source: bool,
    pub scratchpad: bool,
    pub at: Option<VAddr>,
    pub sp: Option<VAddr>,
}
pub enum StepOutcome {
    Complete,
    Advanced(VAddr),
    Interrupted(i32, StopReason),
}

pub fn nullable<S: serde::Serializer, T: Serialize>(
    value: &Option<T>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match value {
        Some(v) => v.serialize(serializer),
        None => serializer.serialize_unit(),
    }
}

fn safe_line<S: serde::Serializer>(n: &u64, s: S) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::Error;
    JsInt::try_from(i64::try_from(*n).map_err(S::Error::custom)?)
        .map_err(S::Error::custom)?
        .serialize(s)
}

pub enum StopReason {
    Breakpoint,
    Syscall,
    Signal,
}
impl std::fmt::Display for StopReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Breakpoint => "breakpoint",
            Self::Syscall => "syscall",
            Self::Signal => "signal",
        })
    }
}
pub struct BreakpointAdd {
    pub extra: Vec<VAddr>,
    pub id: u32,
    pub at: VAddr,
    pub tid: Option<i32>,
    pub kind: PointKind,
}
pub enum PointKind {
    Software,
    Hardware,
    Temporary,
}
pub enum PointAction {
    Enable,
    Disable,
    Delete,
}
