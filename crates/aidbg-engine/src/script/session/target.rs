pub mod cdef;
mod c_bind;
mod c_control;
pub use c_control::{CProbe,CSignal,CStop,SyscallCounts,ReturnCounts};
pub use c_bind::{CAddress,CDependencies,CResolver};
pub use crate::symbols::inspect::type_graph::c::CTypes;
pub use crate::symbols::inspect::{CEntryRegister,CFramePlan};
pub use variables::{CFrame,CStackFrame};
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Default)]
pub enum StackDetail { #[default] Registers, Names, Lines, Full }
mod memory_plan;
pub use memory_plan::{ReadPlan,CReader};
mod scratch_return;
mod script_step;
mod source;
mod signal_policy;
pub use signal_policy::parse_signal;
use signal_policy::{Delivery, delivery_number};

use super::super::{
    CoreSymbols,
    core::{self, Target as Core},
    frame::FrameSymbols,
};
pub type Query<T> = Box<dyn FnOnce() -> Result<T> + Send>;
type CapturedStack = (Vec<(aidbg_model::Frame, VariableFrame)>, Option<String>);

use super::symbol_lookup::{LinkedSymbols, SymbolLookup, qualified_name};
use crate::{
    Result,
    breakpoint::{self, Kind, WatchAccess},
    coredump, disassembly,
    elf_file::ElfFile,
    elf_inspect::{self, Inspection},
    error, hex, modules, procfs, regs,
    rpc::{
        CoreMode, ElfInfoRequest, OpenCoreRequest, RunProcessRequest, SearchMemoryRequest,
        SymbolMatch,
    },
    symbols,
    trace::{Stop, Trace, read_process_prefix},
    unwind::Images,
};
use nix::{
    errno::Errno,
    libc,
    sys::{
        ptrace,
        signal::{Signal, kill},
    },
    unistd::Pid,
};
use serde_json::Value;
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd},
        unix::ffi::OsStrExt,
        unix::fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Copy, serde::Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum SignalDecision {
    DeliverAndResume,
    DiscardAndStayPaused,
    DiscardAndResume,
}

pub const DEADLINE: Duration = Duration::from_millis(750);
const MAX_MEMORY: usize = 16 * 1024 * 1024;

#[expect(clippy::large_enum_variant, reason = "keep per-target state inline")]
pub enum Target {
    Live(Live),
    Core(Arc<Core>),
}

#[derive(serde::Deserialize)]
#[serde(tag = "method", content = "input", rename_all = "camelCase")]
pub enum Lookup {
    #[serde(rename = "source")]
    SourceLine(u64),
    SourceLines(Vec<u64>),
    Symbol(String),
}

#[derive(Clone, Copy)]
struct Point {
    owner: u32,
    native_gdb: bool,
    temporary: bool,
    kind: Kind,
    address: u64,
    thread: Option<(i32, u64)>,
    active: bool,
    hits: u64,
}

struct PendingPoint {
    temporary: bool,
    hits: u64,
    name: String,
    module: Option<String>,
    site: Option<symbols::BreakpointSite>,
    enabled: bool,
}

struct FrameImages {
    images: Images,
    modules: Vec<modules::Module>,
    executable: Option<fs::Metadata>,
    variables: BTreeMap<usize, Option<symbols::inspect::offline::DwarfImage>>,
    reuse_variable_context: bool,
}

struct VariableFrame {
    registers: regs::Registers,
    module: Option<usize>,
    link: Option<u64>,
    cfa: Option<u64>,
}

// Saved bytes are private to the latest successful capture. Delayed CFI must
// never substitute the target's newer stack after it resumes.
struct CapturedThread {
    return_sites: crate::trace::ReturnSites,
    regs: regs::Registers,
    stack_start: u64,
    stack: Vec<u8>,
    code_start: u64,
    code: Vec<u8>,
}

impl crate::unwind::UnwindMemory for CapturedThread {
    fn return_pc(&self, pc: u64) -> u64 {
        self.return_sites.resolve(pc)
    }

    fn read_word(&self, address: u64, size: usize) -> Result<u64> {
        if !(1..=8).contains(&size) {
            return Err(error("invalid unwind read width"));
        }
        for (start, bytes) in [
            (self.stack_start, &self.stack),
            (self.code_start, &self.code),
        ] {
            if let Some(slice) = address
                .checked_sub(start)
                .and_then(|n| usize::try_from(n).ok())
                .and_then(|n| bytes.get(n..)?.get(..size))
            {
                let mut word = [0; 8];
                word[..size].copy_from_slice(slice);
                return Ok(u64::from_le_bytes(word));
            }
        }
        Err(error(
            "address outside captured stack and instruction bytes",
        ))
    }
}

impl CapturedThread {
    fn capture(live: &Live, registers: regs::Registers, budget: usize, deadline: Instant) -> Self {
        Self::capture_stack(live, registers, budget, deadline, 0)
    }

    fn capture_stack(live: &Live, registers: regs::Registers, budget: usize, deadline: Instant, below_sp: u64) -> Self {
        let pid = live.pid;
        let stack_start = registers.get(regs::SP).unwrap_or(0).saturating_sub(below_sp);
        let mut stack = vec![0; budget];
        let count = if budget == 0 || Instant::now() >= deadline {
            0
        } else {
            crate::trace::read_process_memory(pid, stack_start, &mut stack)
                .or_else(|_| {
                    read_process_prefix(pid, stack_start, &mut stack, || Instant::now() < deadline)
                })
                .unwrap_or(0)
        };
        stack.truncate(count);
        // The x86 syscall-return unwinder checks the two-byte opcode before PC
        // and a potential RET at PC. Keep these bytes from the same stop.
        let code_start = registers
            .get(regs::PC)
            .ok()
            .and_then(|pc| pc.checked_sub(2))
            .unwrap_or(0);
        let mut code = Vec::new();
        if cfg!(target_arch = "x86_64") && code_start != 0 && Instant::now() < deadline {
            let mut bytes = [0; 3];
            if let Ok(count) = crate::trace::read_process_memory(pid, code_start, &mut bytes) {
                code.extend_from_slice(&bytes[..count]);
            }
        }
        Self {
            return_sites: live.trace.return_sites.clone(),
            regs: registers,
            stack_start,
            stack,
            code_start,
            code,
        }
    }

    fn raw_frames(&self, limit: usize) -> Vec<aidbg_model::Frame> {
        use crate::unwind::UnwindMemory;
        let Ok(mut pc) = self.regs.get(regs::PC) else {
            return Vec::new();
        };
        let mut sp = self.stack_start;
        let mut fp = self.regs.get(regs::FP).ok();
        let mut frames = Vec::new();
        for index in 0..limit {
            if pc == 0 {
                break;
            }
            frames.push(crate::script::session::target::api::raw_frame(
                pc, sp, fp, index,
            ));
            let Some(record) = fp.filter(|at| *at >= sp && *at % 8 == 0) else {
                break;
            };
            let Some(after) = record.checked_add(16) else {
                break;
            };
            let (Ok(previous), Ok(ret)) = (self.read_word(record, 8), self.read_word(after - 8, 8))
            else {
                break;
            };
            if previous != 0 && previous < after {
                break;
            }
            pc = self.return_pc(ret & !self.regs.instruction_pac_mask());
            sp = after;
            fp = Some(previous);
        }
        frames
    }
}

struct RawSnapshot {
    id: String,
    report: api::Snapshot,
    threads: Vec<CapturedThread>,
    limit: usize,
}

pub struct Live {
    pub pid: i32,
    start: u64,
    raw_snapshot: Option<Arc<RawSnapshot>>,
    batch_tid: Option<i32>,
    batch_pause: Option<(ReadStop, Instant)>,
    pub root: PathBuf,
    pub trace: Trace,
    launched: bool,
    exit_reported: bool,

    fatal_stops: BTreeMap<i32, u64>,
    freeze_error: Option<String>,

    points: BTreeMap<u32, Point>,
    c_group:Option<c_control::Group>,
    pending_points: BTreeMap<u32, PendingPoint>,
    loader_hook: Option<u64>,

    syscall_catches: BTreeMap<Option<i32>, super::syscalls::Catch>,
    syscall_entries: BTreeMap<i32, super::syscalls::Entry>,
    programmed: BTreeMap<i32, u64>,
    // All execution frontends share one operation per thread. Failed
    // teardown retains ownership until the original resources are released.
    cleanup: control::ControlCleanup,
    steps: BTreeMap<i32, script_step::StepTask>,
    inline_stops: BTreeMap<i32,(u64,u64,usize,aidbg_model::SourceLine)>,
    step_sites: BTreeMap<u64, usize>,
    runtime_probes: script_step::RuntimeProbes,
    stack_images: std::cell::RefCell<Option<FrameImages>>,
    watch_values: BTreeMap<u32, u64>,

    linked: Vec<LinkedSymbols>,
    c_types: Arc<cdef::Namespace>,
    dwarf: Vec<super::dwarf::AttachedDwarf>,
    pub auto_scratch: bool,
    pub scratch: Option<super::inferior::Scratch>,
    pub(super) c_mapping: Option<super::inferior::shared::Mapping>,
    pub(super) injection: Option<super::inferior::Injection>,
    pub call_result: Option<Result<super::inferior::CallValue>>,
}

#[derive(Clone, Copy)]
enum ReturnTrap {
    Scratch,
    Hardware(usize),
    Software,
}

pub struct StepCompletion {
    pub id: u64,
    pub error: Option<String>,
}

pub enum Event {
    CReturn {tid:i32,owner:u32,entry:u64,address:u64},
    Fork {
        parent: i32,
        old_threads: Vec<i32>,
        tid: i32,
    },
    Exec {
        tid: i32,
        executable: Option<PathBuf>,
    },
    Breakpoint {
        tid: i32,
        id: u32,
        address: u64,
        watch: Option<WatchHit>,
    },
    Syscall {
        tid: i32,
        row: Box<aidbg_model::session::StopEvent>,
    },
    Signal {
        tid: i32,
        number: i32,
        fault: Option<u64>,
    },
    Exit {
        tid: i32,
        process: bool,
        result: Option<crate::trace::LaunchExit>,
    },
}

pub struct WatchHit {
    pub pc:Option<u64>,
    pub length: usize,
    pub before: Option<u64>,
    pub after: Option<u64>,
    pub access: Option<&'static str>,
}

impl WatchHit {
    fn new(
        length: usize,
        configured: WatchAccess,
        before: Option<u64>,
        after: Option<u64>,
    ) -> Self {
        let access = match configured {
            WatchAccess::Read => Some("read"),
            WatchAccess::Write => Some("write"),
            WatchAccess::ReadWrite if before.zip(after).is_some_and(|(a, b)| a != b) => {
                Some("write")
            }
            WatchAccess::ReadWrite => None,
        };
        Self {
            pc:None,
            length,
            before,
            after,
            access,
        }
    }
}

struct LiveSymbols<'a> {
    root: &'a Path,
    dwarf: &'a [super::dwarf::AttachedDwarf],
    start: u64,
}

impl LiveSymbols<'_> {
    fn resolve(&self, raw: &RawSnapshot) -> Result<api::Snapshot> {
        let mut result = raw.report.clone();
        result.symbol_status = Some("resolved".into());
        result.symbols_timestamp = Some(aidbg_model::JsInt::try_from(i64::try_from(
            procfs::epoch_ms(),
        )?)?);
        let mut issues = result.incomplete.take().unwrap_or_default();
        // Losing the process or its images does not invalidate the original bytes.
        let images = (|| {
            if procfs::start_ticks(self.root).ok() != Some(self.start) {
                return Err(error(
                    "target process no longer exists. Check status for the last exit, then run or attach to inspect a live target.",
                ));
            }
            result.mappings = Some(self.mappings()?);
            self.frame_images()
        })();
        match images {
            Err(e) => issues.push(api::Issue {
                tid: None,
                stage: "mappings".into(),
                error: e.to_string(),
            }),
            Ok(mut images) => {
                let deadline = Instant::now() + Duration::from_millis(1800);
                let count = raw.threads.len();
                for (index, thread) in raw.threads.iter().enumerate() {
                    let row = &mut result.threads[index];
                    let now = Instant::now();
                    let share = deadline.saturating_duration_since(now) / (count - index) as u32;
                    if share.is_zero() {
                        issues.push(api::Issue {
                            tid: Some(row.tid),
                            stage: "frames".into(),
                            error: "resolution deadline reached".into(),
                        });
                        continue;
                    }
                    let until = now + share;
                    let (resolved, issue) = match self.unwind_frames(
                        thread,
                        thread.regs,
                        raw.limit,
                        until,
                        &mut images,
                    ) {
                        Ok(result) => result,
                        Err(e) => {
                            issues.push(api::Issue {
                                tid: Some(row.tid),
                                stage: "frames".into(),
                                error: e.to_string(),
                            });
                            continue;
                        }
                    };
                    if let Some(reason) = issue {
                        issues.push(api::Issue {
                            tid: Some(row.tid),
                            stage: "frames".into(),
                            error: reason,
                        });
                    }
                    if resolved.is_empty() {
                        continue;
                    }
                    let frames = self.captured_frames(thread, resolved, &mut images, until);
                    if frames.iter().any(|frame| frame.symbol.is_none()) {
                        issues.push(api::Issue {
                            tid: Some(row.tid),
                            stage: "symbols".into(),
                            error: "some captured frames could not be named".into(),
                        });
                    }
                    row.locals = api::locals(&frames);
                    row.frames = frames;
                }
            }
        }
        if !issues.is_empty() {
            result.incomplete = Some(issues);
        }
        Ok(result)
    }

    fn mappings(&self) -> Result<Vec<aidbg_model::Mapping>> {
        use aidbg_model::{Mapping, VAddr};
        Ok(modules::map_entries(self.root)?
            .into_iter()
            .map(|(backing, m)| Mapping {
                start: VAddr(m.start),
                end: VAddr(m.end),
                offset: VAddr(m.offset),
                prot: m.perms.to_string(),
                name: Some(String::from_utf8_lossy(&backing.path).into_owned()),
            })
            .collect())
    }
    fn captured_frames(
        &self, thread: &CapturedThread, resolved: Vec<(aidbg_model::Frame, VariableFrame)>,
        images: &mut FrameImages, until: Instant,
    ) -> Vec<aidbg_model::Frame> {
        let mut frames = Vec::with_capacity(resolved.len());
        for (mut frame, context) in resolved {
            if Instant::now() < until
                && let (Some(module), Some(link), Some(cfa)) =
                    (context.module, context.link, context.cfa)
                && let Ok(pc) = context.registers.get(regs::PC)
                && let Some(bias) = pc.checked_sub(link)
                && let Ok(fields) = self.unwound_frame_values(
                    thread,
                    context.registers,
                    images,
                    module,
                    link,
                    bias,
                    cfa,
                    until,
                )
            {
                fields.apply(&mut frame);
            }
            frames.push(frame);
        }
        frames
    }

    fn frame_images(&self) -> Result<FrameImages> {
        Ok(FrameImages {
            images: Images::new(),
            modules: modules::read(self.root)?,
            executable: fs::metadata(self.root.join("exe")).ok(),
            variables: BTreeMap::new(),
            reuse_variable_context: false,
        })
    }

    fn unwind_frames(
        &self,
        memory: &dyn crate::unwind::UnwindMemory,
        regs: regs::Registers,
        limit: usize,
        deadline: Instant,
        loaded: &mut FrameImages,
    ) -> Result<CapturedStack> {
        self.unwind_rows(memory,regs,limit,deadline,loaded,StackDetail::Full)
    }

    fn unwind_rows(&self,memory:&dyn crate::unwind::UnwindMemory,regs:regs::Registers,
        limit:usize,deadline:Instant,loaded:&mut FrameImages,detail:StackDetail)->Result<CapturedStack> {
        let mut frame_registers = Vec::new();
        let unwind = crate::snapshot_timing::phase("unwind");
        if limit==0 {return Ok((vec![],None))}
        let mut stack = loaded.images.walk_prefix(
            memory,
            regs,
            &loaded.modules,
            self.root,
            loaded.executable.as_ref(),
            deadline,
            if detail==StackDetail::Registers{crate::unwind::WalkLimit::Registers(limit)}
            else{crate::unwind::WalkLimit::Frames(limit)},
            |_, registers| frame_registers.push(registers),
        );
        drop(unwind);
        let issue =
            (!stack.complete && stack.frames.len() < limit).then(|| stack.stop_reason.clone());
        debug_assert!(stack.frames.len()<=limit);
        match detail{
            StackDetail::Registers=>(),
            StackDetail::Names=>loaded.images.symbolize_names(&mut stack,Some(deadline)),
            StackDetail::Lines=>{
                loaded.images.symbolize_names(&mut stack,Some(deadline));
                loaded.images.symbolize_lines(&mut stack,deadline,self.root,&loaded.modules,loaded.executable.as_ref());
            }
            StackDetail::Full=>loaded.images.symbolize_until(&mut stack,deadline,self.root,&loaded.modules,loaded.executable.as_ref()),
        }
        let rows = stack
            .frames
            .into_iter()
            .zip(frame_registers)
            .map(|(frame, registers)| {
                let inline_frames = if detail==StackDetail::Full && Instant::now() < deadline {
                    self.dwarf
                        .iter()
                        .rev()
                        .find_map(|attached| {
                            let link = attached.link_address(frame.lookup_address)?;
                            let frames = attached.image.inline_frames(link, deadline).ok()?;
                            (!frames.is_empty()).then_some(frames)
                        })
                        .unwrap_or(frame.inline_frames.clone())
                } else {
                    frame.inline_frames.clone()
                };
                let variable_frame = VariableFrame {
                    registers,
                    module: frame.module_id,
                    link: frame.link_pc,
                    cfa: frame.cfa,
                };
                let lookup_address = frame.lookup_address;
                let method = frame.method;
                let pc = frame.pc.clone();

                let source = (detail>=StackDetail::Lines && Instant::now() < deadline)
                    .then(|| self.attached_source(lookup_address).ok().flatten())
                    .flatten();
                let mut row = crate::script::frame::from_site(
                    aidbg_model::VAddr::parse_hex_or_dec(&pc)?,
                    FrameSymbols {
                        symbol_match: frame.symbol_match.clone(),
                        function: frame.function.clone(),
                        file: frame
                            .file
                            .as_ref()
                            .map(|p| p.to_string_lossy().into_owned()),
                        line: frame.line,
                        demangled_name: frame.names.as_ref().and_then(|n| n.demangled_name.clone()),
                        missing_debug_sections: Some(frame.missing_debug_sections.clone()),
                    },
                    registers,
                    lookup_address,
                    method,
                    source,
                    inline_frames,
                )?;
                if let Some(id) = variable_frame.module
                    && let Some(module) =
                        loaded
                            .images
                            .frame_module(id, &loaded.modules[id], lookup_address)
                {
                    if let Some(sym) = &mut row.symbol_match {
                        sym.module = Some(aidbg_model::ModulePath {
                            path: module.path.clone(),
                        });
                    }
                    row.module = Some(module);
                }
                Ok((row, variable_frame))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((rows, issue))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "keep borrowed inspection inputs explicit"
    )]
    fn unwound_frame_values(
        &self,
        memory: &dyn crate::unwind::UnwindMemory,
        registers: regs::Registers,
        images: &mut FrameImages,
        module: usize,
        link: u64,
        bias: u64,
        cfa: u64,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        use std::collections::btree_map::Entry;
        let context = crate::snapshot_timing::phase("variable_context");
        let image = match images.variables.entry(module) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(symbols::inspect::live_variable_image(
                self.root,
                &images.modules[module],
                images.executable.as_ref(),
            )?),
        };
        let Some(mut image) = image.clone() else {
            return Err(error("no frame context"));
        };
        image.bias = bias;
        let pc = registers.get(regs::PC)?;
        let frame = crate::unwind::OfflineFrame {
            method: "registers",
            regs: registers,
            pc,
            link: Some(link),
            lookup_pc: pc,
            cfa: Some(cfa),
        };
        crate::snapshot_timing::count("variable_context_reused");
        drop(context);
        image.frame_values(memory, &frame, 64, deadline)
    }

    fn attached_source(&self, address: u64) -> Result<Option<symbols::Line>> {
        for attached in self.dwarf.iter().rev() {
            if let Some(link) = attached.link_address(address)
                && let Some(source) = attached.image.line(link)?
            {
                return Ok(Some(source));
            }
        }
        Ok(None)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// File-backed lookups only. The ptrace owner stays on the session thread.
pub enum TypeSource {
    File(super::dwarf::AttachedDwarf),
    Core(Arc<Core>),
    Live {
        pid: i32,
        extra: Vec<Arc<[api::SymbolInfo]>>,
        root: PathBuf,
        start: u64,
        dwarf: Vec<super::dwarf::AttachedDwarf>,
    },
}

impl TypeSource {
    pub fn file_path(&self) -> Option<&std::path::Path> {
        if let Self::File(file) = self { Some(&file.image.path) } else { None }
    }

    pub fn load_file(file: &str) -> Result<Self> {
        let dwarf = super::dwarf::AttachedDwarf::load(
            fs::canonicalize(file)?, None, |_,_| Ok(0),
        )?;
        Ok(Self::File(dwarf))
    }

    fn matching_type_names(&self,pattern:&regex::Regex,limit:usize)->Result<Vec<String>>{
        use symbols::inspect::type_graph::TypeNameMatch;
        let mut rows:Vec<_>=self.type_graphs(pattern.as_str(),TypeNameMatch::Regex,false,0,limit,None)?
            .into_iter().map(|(name,g)|format!("{name} ({})",g.module.display())).collect();
        if rows.len()<limit && let Self::Core(core)=self {
            rows.extend(core.btf_names(pattern,limit-rows.len())?);
        }
        Ok(rows)
    }

    fn type_graphs(
        &self,
        pattern: &str,
        name_match: symbols::inspect::type_graph::TypeNameMatch,
        include_functions: bool,
        offset: usize,
        limit: usize,
        module: Option<&str>,
    ) -> Result<Vec<(String, symbols::inspect::type_graph::Graph)>> {
        if limit == 0 || offset > 200_000 || pattern.len() > 1024 {
            return Err(error("invalid DWARF query bounds"));
        }
        let deadline = Instant::now() + DEADLINE;
        match self {
            Self::File(file) => {
                if module.is_some_and(|m| !symbols::matches_module_path(&file.image.path, m)) {
                    return Ok(Vec::new());
                }
                file.image.type_graphs(pattern, name_match, include_functions, offset, limit, deadline)
                    .map(|(items,_)|items)
            }
            Self::Core(core) => core.session_types(
                pattern,
                name_match,
                include_functions,
                offset,
                limit,
                deadline,
                module,
            ),
            Self::Live { root, start, dwarf, .. } => {
                if procfs::start_ticks(root).ok() != Some(*start) {
                    return Err(error("target process no longer exists"));
                }
                let mut rows = Vec::new();
                let mut skip = offset;
                for attached in dwarf.iter().rev() {
                    if module.is_some_and(|filter| {
                        !symbols::matches_module_path(&attached.image.path, filter)
                    }) {
                        continue;
                    }
                    let (items, scanned) = attached.image.type_graphs(
                        pattern,
                        name_match,
                        include_functions,
                        skip,
                        limit - rows.len(),
                        deadline,
                    )?;
                    rows.extend(items);
                    if rows.len() >= limit {
                        return Ok(rows);
                    }
                    skip = skip.saturating_sub(scanned);
                }
                rows.extend(symbols::inspect::type_graph::live_type_graphs(
                    root,
                    pattern,
                    name_match,
                    include_functions,
                    skip,
                    limit - rows.len(),
                    deadline,
                    module,
                )?);
                Ok(rows)
            }
        }
    }

    pub fn resolve_btf_type(&self, name: &str) -> Result<symbols::inspect::type_graph::Graph> {
        match self {
            Self::Core(core) => core.btf_type(name),
            Self::Live { .. } | Self::File(_) => Err(crate::unsupported("BTF requires a core target")),
        }
    }

    pub fn resolve_auto_type(&self, name:&str)->Result<api::Graph> {
        self.lookup_type(name, true, true)
    }

    pub fn resolve_dwarf_type(
        &self,
        qualified: &str,
    ) -> Result<symbols::inspect::type_graph::Graph> {
        self.lookup_dwarf_type(qualified, true)
    }

    fn lookup_dwarf_type(
        &self,
        qualified: &str,
        suggest: bool,
    ) -> Result<symbols::inspect::type_graph::Graph> {
        self.lookup_type(qualified, suggest, false)
    }

    fn lookup_type(&self, qualified: &str, suggest: bool, include_btf: bool) -> Result<api::Graph> {
        use symbols::inspect::type_graph::TypeNameMatch;
        let (module, name) = qualified_name(qualified);
        let mut matches = self.type_graphs(name, TypeNameMatch::Exact, true, 0, 5, module)?;
        if matches.is_empty()
            && let Some(alias) = crate::cpp_names::standard_type_alias(name)
        {
            matches =
                self.type_graphs(&alias, TypeNameMatch::StandardLibrary, false, 0, 5, module)?;
            let mut seen = std::collections::BTreeSet::new();
            matches.retain(|(_, graph)| {
                graph
                    .identity
                    .as_ref()
                    .is_none_or(|identity| seen.insert(identity.clone()))
            });
        }
        if include_btf && module.is_none() && let Self::Core(core) = self
            && let Some(btf) = core.lookup_btf(name)? {
            if matches.is_empty() {
                return Ok(btf);
            }
            return Err(error(format!("ambiguous type {name:?}. Qualify the DWARF type as module!name.")));
        }
        if matches.len() == 1 {
            return Ok(matches.pop().unwrap().1);
        }
        // Speculative expression lookups discard the diagnostic. Building
        // suggestions would walk every CU and expand unrelated type graphs.
        if !suggest {
            return Err(error("no unique DWARF type"));
        }
        let missing = matches.is_empty();
        if missing {
            let stem: String = name
                .split_whitespace()
                .last()
                .unwrap_or_default()
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                .take(12)
                .collect();
            if !stem.is_empty() {
                matches = self.type_graphs(
                    &format!("*{stem}*"),
                    TypeNameMatch::Glob,
                    false,
                    0,
                    5,
                    module,
                )?;
            }
        }
        if matches!(self,Self::File(_)) {
            let reason = if missing { "missing" } else { "ambiguous" };
            return Err(error(format!("{reason} DWARF type {qualified:?} in this file")));
        }
        let candidates = matches
            .iter()
            .map(|(name, graph)| {
                format!(
                    "{name} ({}, size {:?})",
                    graph.module.display(),
                    graph.size()
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let reason = if missing {
            "DWARF type not found"
        } else {
            "ambiguous DWARF type"
        };
        Err(error(format!(
            "{reason}: {qualified:?}. Candidates: [{candidates}]. Use info types to list candidate names and modules. Qualify a DWARF type as module!Namespace::Type."
        )))
    }
}

fn live_source_location(
    pid: i32,
    root: &Path,
    dwarf: &[super::dwarf::AttachedDwarf],
    start: u64,
    address: u64,
) -> Result<Option<aidbg_model::SourceLine>> {
    let images = LiveSymbols { root, dwarf, start };
    // Explicitly attached images keep precedence and their existing diagnostics.
    if let Some(line) = images.attached_source(address)? {
        return Ok(source_row(Some(line)));
    }
    live_source_row(
        pid,
        address,
        symbols::inspect::live_source_line(root, address),
    )
}

fn source_row(line: Option<symbols::Line>) -> Option<aidbg_model::SourceLine> {
    let l = line?;
    Some(aidbg_model::SourceLine {
        file: l.file.to_string_lossy().into_owned(),
        line: l.line?,
    })
}
fn live_source_row(
    pid: i32,
    address: u64,
    line: Result<Option<symbols::Line>>,
) -> Result<Option<aidbg_model::SourceLine>> {
    Ok(source_row(match line {
        Ok(l) => l,
        Err(_) => symbols::resolve(pid, address, &[])?.source_line,
    }))
}
fn list_source(
    location: Option<aidbg_model::SourceLine>,
    before: u64,
    after: u64,
    source_paths: &[api::SourcePath],
) -> Result<Option<api::Listing>> {
    let Some((path, line)) = location.as_ref().map(|l| (l.file.as_str(), l.line)) else {
        return Ok(None);
    };
    let resolved = aidbg_model::substitute_source_path(
        Path::new(path),
        source_paths.iter().map(|rule| (rule.from.as_str(), rule.to.as_str())),
    )?;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&resolved)
    {
        Ok(file) => file,
        Err(err) if !source_paths.is_empty() => {
            return Err(error(format!(
                "cannot read source {path} at {}: {err}",
                resolved.display()
            )));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(None);
    }
    const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(error("source file exceeds 4 MiB"));
    }
    let lower = line.saturating_sub(before).max(1);
    let upper = line.saturating_add(after);
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<_> = text
        .lines()
        .enumerate()
        .map(|(index, text)| (index as u64 + 1, text))
        .skip_while(|(number, _)| *number < lower)
        .take_while(|(number, _)| *number <= upper)
        .map(|(number, text)| {
            Ok(api::Line {
                line: aidbg_model::JsInt::try_from(number as i64)?,
                text: text.into(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(Some(api::Listing {
        file: resolved.to_string_lossy().into_owned(),
        original_file: Some(path.into()),
        line: aidbg_model::JsInt::try_from(i64::try_from(line)?)?,
        lines,
    }))
}

pub fn parse_address_text(text: &str) -> Result<u64> {
    Ok(u64::from_str_radix(
        text.strip_prefix("0x")
            .ok_or_else(|| error("expected an unsigned address"))?,
        16,
    )?)
}

fn parse_c_integer(text: &str) -> Result<i128> {
    let (negative, number) = text
        .strip_prefix('-')
        .map_or((false, text), |number| (true, number));
    let number = number.trim_end_matches(['u', 'U', 'l', 'L']);
    let (radix, text) = number
        .strip_prefix("0x")
        .or_else(|| number.strip_prefix("0X"))
        .map_or((10, number), |hex| (16, hex));
    let value = i128::from_str_radix(text, radix)?;
    Ok(if negative { -value } else { value })
}

fn encode_scalar(kind: &str, text: &str) -> Result<Vec<u8>> {
    let width = super::inferior::scalar_width(kind)?;
    let bits = match kind {
        "f32" => u64::from(text.parse::<f32>()?.to_bits()),
        "f64" => text.parse::<f64>()?.to_bits(),
        _ => {
            let n = parse_c_integer(text)?;
            let signed = kind.starts_with('i');
            let limit = 1i128 << (8 * width - usize::from(signed));
            if n >= limit || n < if signed { -limit } else { 0 } {
                return Err(error("C argument is out of range"));
            }
            n as u64
        }
    };
    Ok(bits.to_le_bytes()[..width].to_vec())
}

pub(super) fn decode_scalar(kind: &str, bytes: [u8; 8]) -> aidbg_model::VarValue {
    use aidbg_model::VarValue as V;
    let n = u64::from_le_bytes(bytes);
    match kind {
        "f32" => V::Number(f32::from_bits(n as u32).into()),
        "f64" => V::Number(f64::from_bits(n)),
        "ptr" => V::Pointer(aidbg_model::VAddr(n)),
        "i64" => V::Signed(n as i64),
        "u64" => V::Unsigned(n),
        "i32" => V::Number((n as i32).into()),
        "i16" => V::Number((n as i16).into()),
        "i8" => V::Number((n as i8).into()),
        "void" => V::Unavailable,
        _ => V::Number(n as f64),
    }
}
mod view;

mod lifecycle;

mod snapshot;
mod variables;

mod breakpoints;
mod control;
pub use control::ScopedPause;
use control::ReadStop;
use crate::trace::control::Hold;

mod events;

mod inspect;

pub mod api;
mod host;

pub mod elf_report;
mod stepping;

pub mod window;

pub mod expression;

// Fault-injection tests require a stable post-exec stop. The recovery code
// intentionally discards state from an old image when it observes exec.
#[cfg(test)]
fn ready_child() -> std::process::Child {
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};
    let mut child = Command::new("/bin/cat")
        .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.as_mut().unwrap().write_all(b"R").unwrap();
    let mut byte = [0];
    child.stdout.as_mut().unwrap().read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"R");
    child
}
