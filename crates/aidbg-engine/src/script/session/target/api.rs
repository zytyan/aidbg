pub use crate::symbols::inspect::type_graph::{Graph, Node};
use aidbg_model::{Bytes, JsInt, VAddr};
#[derive(serde::Deserialize)]
pub struct PidArgs {}
#[derive(serde::Deserialize)]
pub struct IdentityArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub struct StorageLocationArgs {
    pub address: VAddr,
}
#[derive(serde::Deserialize)]
pub struct ResolveStorageArgs {
    #[serde(rename = "buildId")]
    pub build_id: String,
    pub symbol: Option<String>,
    pub offset: VAddr,
    pub instance: Option<VAddr>,
}
#[derive(serde::Deserialize)]
pub struct ResourcePressureArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub struct RttiTypeNameArgs {
    pub encoded: String,
}
#[derive(serde::Deserialize)]
pub struct ResourceIpcArgs {}
#[derive(serde::Deserialize)]
pub struct ResourceLocksArgs {
    pub fd: u32,
}
#[derive(serde::Deserialize)]
pub struct ResourceContextArgs {}
#[derive(serde::Deserialize)]
pub struct ResourceThreadArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub struct ResourceMappingArgs {
    pub address: VAddr,
    #[serde(default)]
    pub pages: bool,
}
#[derive(serde::Deserialize)]
pub struct ResourceFdsArgs {
    pub fd: Option<u32>,
}
#[derive(serde::Deserialize)]
pub struct MappingsArgs {}
#[derive(serde::Deserialize)]
pub struct DataAtArgs {
    pub address: VAddr,
}
#[derive(serde::Deserialize)]
pub struct SnapshotSymbolsArgs {
    #[serde(rename = "snapshotId")]
    pub snapshot_id: String,
}
#[derive(serde::Deserialize)]
pub struct ReadArgs {
    pub address: VAddr,
    pub length: u32,
    #[serde(default)]
    pub format: bool,
}
#[derive(serde::Deserialize)]
pub struct XrefArgs {
    pub address: VAddr,
    pub start: Option<VAddr>,
    pub end: Option<VAddr>,
    #[serde(rename = "resumeFrom")]
    pub resume_from: Option<VAddr>,
    #[serde(default)]
    #[serde(rename = "instructionReferences")]
    pub instruction_references: bool,
    pub alignment: Option<u32>,
    pub limit: Option<u32>,
    #[serde(rename = "maxScanBytes")]
    pub max_scan_bytes: Option<u32>,
}
#[derive(serde::Deserialize)]
pub struct WriteArgs {
    pub address: VAddr,
    pub bytes: Bytes,
}
#[derive(serde::Deserialize)]
pub struct RegistersArgs {
    pub tid: i32,
    #[serde(default)]
    pub full: bool,
}
#[derive(serde::Deserialize)]
pub struct WriteRegistersArgs {
    pub tid: i32,
    pub values: Registers,
}
#[derive(serde::Deserialize)]
pub struct LocalsArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub struct EvalArgs {
    pub tid: i32,
    pub expr: String,
    #[serde(default)]
    pub frame: u32,
}
#[derive(serde::Deserialize)]
pub struct TypeOfVarArgs {
    pub name: String,
    pub tid: Option<i32>,
    pub frame: Option<u32>,
    #[serde(default)]
    #[serde(rename = "localOnly")]
    pub local_only: bool,
}
#[derive(serde::Deserialize)]
pub struct PauseArgs {
    pub tid: Selector,
}
#[derive(serde::Deserialize)]
pub struct ContinueArgs {
    pub tid: Selector,
}
#[derive(serde::Deserialize)]
pub struct CatchSyscallArgs {
    pub tid: Selector,
    pub phase: Option<String>,
    #[serde(rename = "catchId")]
    pub catch_id: Option<u64>,
}
#[derive(serde::Deserialize)]
pub struct SyscallArgs {
    pub tid: i32,
    pub number: VAddr,
    pub args: Vec<VAddr>,
}
#[derive(serde::Deserialize)]
pub struct StdioArgs {
    pub operation: String,
    pub data: Option<String>,
}
#[derive(serde::Deserialize)]
pub struct PrepareScratchPadArgs {}
#[derive(serde::Deserialize)]
pub struct AllocateArgs {
    pub tid: i32,
    pub size: u64,
    pub prot: Option<String>,
}
#[derive(serde::Deserialize)]
pub struct FreeArgs {
    pub tid: i32,
    pub address: VAddr,
    pub size: u64,
}
#[derive(serde::Deserialize)]
pub struct ProtectArgs {
    pub tid: i32,
    pub address: VAddr,
    pub size: u64,
    pub prot: String,
}
#[derive(serde::Deserialize)]
pub struct CallArgs {
    pub tid: i32,
    pub address: VAddr,
    pub args: Vec<Argument>,
    pub returns: String,
    pub fixed: Option<u32>,
    #[serde(default)]
    pub variadic: bool,
}
#[derive(serde::Deserialize)]
pub struct PrepareArgs {}
#[derive(serde::Deserialize)]
pub struct LineToAddrArgs {
    pub file: String,
    pub line: u64,
}
#[derive(serde::Deserialize)]
pub struct ListSourceArgs {
    pub address: VAddr,
    pub radius: Option<u32>,
    #[serde(default)]
    #[serde(rename = "sourcePaths")]
    pub source_paths: Vec<SourcePath>,
}
#[derive(serde::Deserialize)]
pub struct AddressArgs {
    pub at: At,
}
#[derive(serde::Deserialize)]
pub struct SymbolPageArgs {
    pub cursor: Option<Cursor>,
}
#[derive(serde::Deserialize)]
pub struct LinkedSymbolsArgs {}
#[derive(serde::Deserialize)]
pub struct ExactSymbolsArgs {
    pub name: String,
}
#[derive(serde::Deserialize)]
pub struct SameNameSymbolsArgs {
    pub name: String,
    pub limit: u32,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct AddPointArgs {
    pub id: u32,
    pub at: At,
    pub kind: String,
    pub tid: Option<i32>,
    pub access: Option<String>,
    pub length: Option<u32>,
    #[serde(default)]
    pub temporary: bool,
}
#[derive(serde::Deserialize)]
pub struct PointArgs {
    pub id: u32,
    #[serde(default)]
    pub remove: bool,
    #[serde(default)]
    pub enable: bool,
}
#[derive(serde::Deserialize)]
pub struct AddPendingPointArgs {
    pub id: u32,
    pub name: String,
    pub module: Option<String>,
}
#[derive(serde::Deserialize)]
pub struct PendingPointAddressArgs {
    pub id: u32,
}
#[derive(serde::Deserialize)]
pub struct StepPcArgs {
    pub tid: i32,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct StepArgs {
    pub tid: i32,
    pub mode: String,
    pub count: Option<u64>,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    #[serde(rename = "allStop")]
    pub all_stop: bool,
    pub at: Option<VAddr>,
    pub sp: Option<VAddr>,
    pub follow: Option<bool>,
    #[serde(default)]
    pub scratchpad: bool,
    #[serde(default)]
    #[serde(rename = "returnPc")]
    pub return_pc: bool,
}
#[derive(serde::Deserialize)]
pub struct RecordBranchArgs {
    pub tid: i32,
    #[serde(default)]
    #[serde(rename = "allReg")]
    pub all_reg: bool,
}
#[derive(serde::Deserialize)]
pub struct PreventOtherStopsArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub struct LinkObjAtArgs {
    pub path: String,
    pub address: VAddr,
}
#[derive(serde::Deserialize)]
pub struct CoredumpArgs {
    pub path: String,
    pub kind: String,
}
#[derive(serde::Deserialize)]
pub struct AttachBtfArgs {
    pub file: String,
}
#[derive(serde::Deserialize)]
pub struct BtfTypeByIdArgs {
    pub id: u32,
    pub source: String,
}
#[derive(serde::Deserialize)]
pub struct FromBtfArgs {
    pub name: String,
}
#[derive(serde::Deserialize)]
pub struct AttachDwarfArgs {
    pub file: String,
    pub position: Option<Position>,
}
#[derive(serde::Deserialize)]
pub struct FromDwarfArgs {
    pub name: String,
}
#[derive(serde::Deserialize)]
pub struct TypesArgs {
    pub offset: Option<u32>,
    pub pattern: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    #[serde(rename = "typesOnly")]
    pub types_only: bool,
    pub module: Option<String>,
}

pub use crate::symbols::script_page::Cursor;
pub use aidbg_model::Mapping;
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Selector {
    Thread(i32),
    All(All),
}
#[derive(serde::Serialize, serde::Deserialize)]
pub enum All {
    #[serde(rename = "all")]
    All,
}
impl Selector {
    pub fn id(&self) -> Option<i32> {
        match self {
            Self::Thread(id) => Some(*id),
            Self::All(_) => None,
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum At {
    Address(VAddr),
    Name(String),
}
impl Default for At {
    fn default() -> Self {
        Self::Address(VAddr(0))
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Position {
    Bias(VAddr),
    Sections(std::collections::BTreeMap<String, VAddr>),
}
pub enum MemoryAction {
    Allocate(AllocateArgs),
    Free(FreeArgs),
    Protect(ProtectArgs),
}
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum StepResult {
    Complete,
    Advanced(VAddr),
    Interrupted { interrupted: i32 },
}
#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum Read {
    Bytes(Bytes),
    Unreadable { unreadable: String },
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Stdio {
    Read {
        text: String,
        eof: bool,
        truncated: bool,
    },
    Written(u32),
    Closed,
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
#[derive(Clone)]
pub enum Register {
    Word(VAddr),
    Number(u32),
    Vector(Bytes),
}
pub type Registers = std::collections::BTreeMap<String, Register>;
impl std::fmt::Display for Register {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Word(w) => write!(f, "{w}"),
            Self::Vector(b) => write!(f, "{:?}", b.0),
        }
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum Reference {
    Pointer(VAddr),
    Code {
        instruction: VAddr,
        kind: String,
        #[serde(serialize_with = "aidbg_model::nullable")]
        mnemonic: Option<String>,
        function: Option<String>,
        source_line: Option<XrefLine>,
    },
}
pub struct VariableType {
    pub graph: Option<Graph>,
    pub diagnostic: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Location {
    #[serde(rename = "buildId")]
    pub build_id: String,
    pub symbol: Option<String>,
    pub offset: Option<VAddr>,
    pub instance: Option<VAddr>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct SymbolInfo {
    pub address: VAddr,
    pub name: String,
    pub size: Option<JsInt>,
    pub module: Option<String>,
    pub kind: Option<String>,
    #[serde(rename = "demangledName")]
    pub demangled_name: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SymbolPage {
    pub items: Vec<SymbolInfo>,
    pub next: Option<Cursor>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct SourcePath {
    pub from: String,
    pub to: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Listing {
    pub file: String,
    #[serde(rename = "originalFile")]
    pub original_file: Option<String>,
    pub line: JsInt,
    pub lines: Vec<Line>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Line {
    pub line: JsInt,
    pub text: String,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Argument {
    pub kind: String,
    pub bytes: Bytes,
}
#[derive(serde::Serialize)]
pub struct Evaluation {
    pub r#type: Option<String>,
    pub value: aidbg_model::VarValue,
    pub text: String,
}
#[derive(serde::Serialize)]
pub struct BtfInfo {
    pub path: String,
    pub type_count: u32,
    pub size_bytes: JsInt,
}
#[derive(serde::Serialize)]
pub struct Types {
    pub items: Vec<TypeItem>,
    pub next_offset: Option<u32>,
}
#[derive(serde::Serialize)]
pub struct TypeItem {
    pub name: String,
    pub module: std::path::PathBuf,
    pub size: Option<JsInt>,
    pub graph: Graph,
}
#[derive(serde::Serialize)]
pub struct Data {
    pub r#type: Option<String>,
    pub graph: Graph,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Xref {
    pub pid: Option<i32>,
    pub kind: String,
    pub matches: Vec<Reference>,
    pub scanned_bytes: JsInt,
    pub uncaptured_bytes: Option<JsInt>,
    pub next_address: Option<VAddr>,
    pub warnings: Vec<aidbg_model::session::DiagnosticInfo>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Snapshot {
    pub timestamp: JsInt,
    pub threads: Vec<ThreadSnapshot>,
    #[serde(rename = "threadCount")]
    pub thread_count: u32,
    pub consistency: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mappings: Option<Vec<Mapping>>,
    #[serde(rename = "snapshotId")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(rename = "symbolStatus")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol_status: Option<String>,
    #[serde(rename = "symbolsTimestamp")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols_timestamp: Option<JsInt>,
    #[serde(rename = "frameLimit")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame_limit: Option<u32>,
    #[serde(rename = "threadsOmitted")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads_omitted: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<ProcessContext>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub incomplete: Option<Vec<Issue>>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
pub struct ProcessContext {
    #[serde(rename = "State")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub _state: Option<String>,
    #[serde(rename = "Threads")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub _threads: Option<u32>,
    #[serde(rename = "TracerPid")]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub _tracer_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub syscall: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wchan: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fd: Option<std::collections::BTreeMap<String, String>>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct ThreadSnapshot {
    pub tid: i32,
    pub registers: Registers,
    pub frames: Vec<aidbg_model::Frame>,
    pub locals: Vec<aidbg_model::Variable>,
}
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct Issue {
    pub stage: String,
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Pressure {
    pub tid: i32,
    #[serde(rename = "cpuRunNs")]
    pub cpu_run_ns: Option<String>,
    #[serde(rename = "cpuWaitNs")]
    pub cpu_wait_ns: Option<String>,
    #[serde(rename = "cpuTimeslices")]
    pub cpu_timeslices: Option<String>,
    #[serde(rename = "startTicks")]
    pub start_ticks: Option<String>,
    #[serde(rename = "blockIoDelayTicks")]
    pub block_io_delay_ticks: Option<String>,
    #[serde(rename = "ticksPerSecond")]
    pub ticks_per_second: Option<JsInt>,
    #[serde(rename = "cpuDelayNs")]
    pub cpu_delay_ns: Option<String>,
    #[serde(rename = "blockIoDelayNs")]
    pub block_io_delay_ns: Option<String>,
    #[serde(rename = "swapInDelayNs")]
    pub swap_in_delay_ns: Option<String>,
    #[serde(rename = "reclaimDelayNs")]
    pub reclaim_delay_ns: Option<String>,
    pub cgroup: Option<String>,
    #[serde(rename = "groupCounters")]
    pub group_counters: Option<std::collections::BTreeMap<String, String>>,
    pub issues: Vec<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct ResourceMap {
    pub start: String,
    pub end: String,
    pub offset: String,
    #[serde(rename = "addressOffset")]
    pub address_offset: Option<String>,
    pub permissions: String,
    pub inode: String,
    pub device: String,
    pub path: String,
    pub pages: Option<std::collections::BTreeMap<String, String>>,
    pub issues: Option<Vec<String>>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Ipc {
    pub scope: String,
    pub namespace: Option<String>,
    pub issues: Vec<String>,
    #[serde(rename = "sharedMemory")]
    pub shared_memory: Option<Vec<std::collections::BTreeMap<String, String>>>,
    #[serde(rename = "messageQueues")]
    pub message_queues: Option<Vec<std::collections::BTreeMap<String, String>>>,
    pub semaphores: Option<Vec<std::collections::BTreeMap<String, String>>>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Locks {
    pub fd: u32,
    pub inode: Option<String>,
    pub device: Option<String>,
    pub items: Vec<Lock>,
    pub issues: Vec<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Lock {
    pub id: String,
    pub waiting: bool,
    pub kind: String,
    pub policy: String,
    pub access: String,
    pub pid: Option<i32>,
    pub start: String,
    pub end: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Descriptors {
    pub items: Vec<Descriptor>,
    pub issues: Vec<String>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct Descriptor {
    pub fd: u32,
    pub target: Option<String>,
    pub deleted: Option<bool>,
    pub inode: Option<String>,
    pub kind: Option<String>,
    pub access: Option<String>,
    pub watches: Option<Vec<Watch>>,
    pub marks: Option<Vec<String>>,
    #[serde(rename = "eventCount")]
    pub event_count: Option<String>,
    #[serde(rename = "signalMask")]
    pub signal_mask: Option<String>,
    pub timer: Option<Timer>,
    pub info: Option<std::collections::BTreeMap<String, String>>,
    pub issues: Option<Vec<String>>,
    pub socket: Option<Socket>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Watch {
    pub fd: Option<u32>,
    #[serde(rename = "eventNames")]
    pub event_names: Vec<String>,
    pub events: Option<String>,
    pub inode: Option<String>,
    pub device: Option<String>,
    pub data: Option<String>,
    pub association: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Timer {
    pub clock: Option<String>,
    pub remaining: Option<String>,
    pub interval: Option<String>,
}
#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
pub struct Socket {
    pub protocol: String,
    pub state: String,
    pub path: Option<String>,
    pub local: Option<String>,
    pub peer: Option<String>,
    #[serde(rename = "txQueue")]
    pub tx_queue: Option<JsInt>,
    #[serde(rename = "rxQueue")]
    pub rx_queue: Option<JsInt>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct ThreadReport {
    pub tid: i32,
    pub state: Option<String>,
    pub signals: Option<crate::procfs::Signals>,
    pub wchan: Option<String>,
    pub syscall: Option<SyscallReport>,
    pub issues: Vec<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct SyscallReport {
    pub raw: String,
    pub number: Option<i32>,
    pub name: Option<String>,
    pub args: Option<Vec<SysArg>>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct SysArg {
    pub name: String,
    pub raw: String,
    pub resource: Option<Descriptor>,
    pub issues: Option<Vec<String>>,
    pub mapping: Option<ResourceMap>,
}
#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct ContextReport {
    pub signals: Option<crate::procfs::Signals>,
    pub credentials: Option<std::collections::BTreeMap<String, String>>,
    pub namespaces: Option<std::collections::BTreeMap<String, String>>,
    pub limits: Option<std::collections::BTreeMap<String, Limit>>,
    pub mounts: Option<Vec<Mount>>,
    pub cgroups: Option<Vec<Cgroup>>,
    #[serde(rename = "fdCount")]
    pub fd_count: Option<u32>,
    pub issues: Vec<String>,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Limit {
    pub soft: String,
    pub hard: String,
    pub units: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Mount {
    pub id: String,
    pub parent: String,
    pub device: String,
    pub root: String,
    #[serde(rename = "mountPoint")]
    pub mount_point: String,
    pub options: String,
    pub filesystem: String,
    pub source: String,
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Cgroup {
    pub hierarchy: String,
    pub controllers: String,
    pub path: String,
}

pub(crate) fn raw_frame(pc: u64, sp: u64, fp: Option<u64>, index: usize) -> aidbg_model::Frame {
    aidbg_model::Frame {
        pc: VAddr(pc),
        lookup_pc: VAddr(pc.saturating_sub(u64::from(index > 0))),
        sp: Some(VAddr(sp)),
        fp: fp.map(VAddr),
        unwind_method: Some(
            if index == 0 {
                "registers"
            } else {
                "frame_pointer"
            }
            .into(),
        ),
        ..Default::default()
    }
}
pub(crate) fn locals(frames: &[aidbg_model::Frame]) -> Vec<aidbg_model::Variable> {
    frames
        .first()
        .into_iter()
        .flat_map(|f| f.locals.iter().chain(f.parameters.iter()))
        .flat_map(|m| m.values().cloned())
        .collect()
}
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum AddressMatch {
    Symbol(aidbg_model::SymbolMatch),
    Module {
        address: VAddr,
        module: aidbg_model::ModulePath,
        offset: Option<VAddr>,
        r#match: ModuleOnly,
    },
}
#[derive(serde::Serialize, serde::Deserialize)]
pub enum ModuleOnly {
    #[serde(rename = "module")]
    Module,
}

#[derive(serde::Serialize)]
#[serde(untagged)]
pub enum LookupReply {
    Source(Option<aidbg_model::SourceLine>),
    Sources(Vec<Option<aidbg_model::SourceLine>>),
    Symbol(Option<SymbolInfo>),
}

impl SymbolInfo {
    pub(crate) fn new(
        name: String,
        address: VAddr,
        size: u64,
        module: String,
        kind: Option<String>,
        demangled_name: Option<String>,
    ) -> crate::Result<Self> {
        Ok(Self {
            name,
            address,
            size: Some(JsInt::try_from(i64::try_from(size)?)?),
            module: Some(module),
            kind,
            demangled_name,
        })
    }
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct XrefLine {
    pub file: String,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub line: Option<JsInt>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub column: Option<JsInt>,
    #[serde(serialize_with = "aidbg_model::nullable")]
    pub source: Option<String>,
}
