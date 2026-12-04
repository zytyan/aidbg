mod scratch_return;

use super::super::{
    CoreSymbols,
    frame::{FrameSymbols, SessionFrame},
    core::{self, Target as Core},
};
use super::symbol_lookup::{LinkedSymbols, SymbolLookup, qualified_name};
use crate::{
    Result,
    breakpoint::{self, Kind, WatchAccess},
    code, coredump, disassembly,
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
use serde_json::{Value, json};
use std::sync::Arc;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
        unix::fs::OpenOptionsExt,
    },
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

pub(super) const DEADLINE: Duration = Duration::from_millis(750);
const MAX_MEMORY: usize = 16 * 1024 * 1024;

pub(super) enum Target {
    Live(Live),
    Core(Arc<Core>),
}

pub(super) enum Lookup {
    SourceLine(u64),
    SourceLines(Vec<u64>),
    Symbol(String),
}

#[derive(Clone, Copy)]
struct Point {
    kind: Kind,
    address: u64,
    thread: Option<(i32, u64)>,
    active: bool,
    software_watch: bool,
    hits: u64,
}

struct PendingPoint {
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
        let pid = live.pid;
        let stack_start = registers.get(regs::SP).unwrap_or(0);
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

    fn raw_frames(&self, limit: usize) -> Vec<Value> {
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
            frames.push(json!({"pc":hex(pc),"lookupPc":hex(pc-u64::from(index>0)),
                "sp":hex(sp),"fp":fp.map(hex),"unwindMethod":if index==0 {"registers"} else {"frame_pointer"}}));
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
    report: Value,
    threads: Vec<CapturedThread>,
    limit: usize,
}

pub(super) struct Live {
    pub pid: i32,
    start: u64,
    raw_snapshot: Option<Arc<RawSnapshot>>,
    pub root: PathBuf,
    pub(super) trace: Trace,
    launched: bool,
    exit_reported: bool,
    pub paused: BTreeSet<i32>,
    initial_attach: BTreeSet<i32>,
    pub callbacks: BTreeSet<i32>,
    stop_sequences: BTreeMap<i32, BTreeSet<u64>>,
    points: BTreeMap<u32, Point>,
    pending_points: BTreeMap<u32, PendingPoint>,
    loader_hook: Option<u64>,
    handled_stops: BTreeSet<i32>,
    syscall_catches: BTreeMap<Option<i32>, super::syscalls::Catch>,
    syscall_entries: BTreeMap<i32, super::syscalls::Entry>,
    programmed: BTreeMap<i32, u64>,
    temporary: Option<ReturnPoint>,
    watch_values: BTreeMap<u32, u64>,
    branch_record: BTreeMap<i32, (u64, bool)>,
    branches: Vec<Value>,
    suppress: BTreeSet<i32>,
    last_software_tid: i32,
    linked: Vec<LinkedSymbols>,
    dwarf: Vec<super::dwarf::AttachedDwarf>,
    pub(super) scratch: Option<super::inferior::Scratch>,
}

#[derive(Clone, Copy)]
struct ReturnPoint {
    tid: i32,
    identity: u64,
    target: u64,
    trap: ReturnTrap,
}

#[derive(Clone, Copy)]
enum ReturnTrap {
    Scratch,
    Hardware(usize),
    Software,
}

pub(super) enum Event {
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
        row: Value,
    },
    Signal {
        tid: i32,
        number: i32,
        fault: Option<u64>,
        callback: bool,
    },
    Exit {
        tid: i32,
        process: bool,
        result: Option<crate::trace::LaunchExit>,
    },
}

pub(super) struct WatchHit {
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
    fn resolve(&self, raw: &RawSnapshot) -> Result<Value> {
        let mut result = raw.report.clone();
        result["symbolStatus"] = json!("resolved");
        result["symbolsTimestamp"] = json!(procfs::epoch_ms());
        let mut issues = result
            .get_mut("incomplete")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        // Losing the process or its images does not invalidate the original bytes.
        let images = (|| {
            if procfs::start_ticks(self.root).ok() != Some(self.start) {
                return Err(error(
                    "target process no longer exists. Check status for the last exit, then run or attach to inspect a live target.",
                ));
            }
            result["mappings"] = self.mappings()?;
            self.frame_images()
        })();
        match images {
            Err(e) => issues.push(json!({"stage":"mappings","error":e.to_string()})),
            Ok(mut images) => {
                let deadline = Instant::now() + Duration::from_millis(1800);
                let count = raw.threads.len();
                for (index, thread) in raw.threads.iter().enumerate() {
                    let row = &mut result["threads"][index];
                    let now = Instant::now();
                    let share = deadline.saturating_duration_since(now) / (count - index) as u32;
                    if share.is_zero() {
                        issues.push(json!({"tid":row["tid"],"stage":"frames","error":"resolution deadline reached"}));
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
                            issues.push(
                                json!({"tid":row["tid"],"stage":"frames","error":e.to_string()}),
                            );
                            continue;
                        }
                    };
                    if let Some(reason) = issue {
                        issues.push(json!({"tid":row["tid"],"stage":"frames","error":reason}));
                    }
                    if resolved.is_empty() {
                        continue;
                    }
                    let mut frames = Vec::with_capacity(resolved.len());
                    for (mut frame, context) in resolved {
                        if Instant::now() < until
                            && let (Some(module), Some(link), Some(cfa)) =
                                (context.module, context.link, context.cfa)
                            && let Ok(pc) = context.registers.get(regs::PC)
                            && let Some(bias) = pc.checked_sub(link)
                            && let Ok(Value::Object(fields)) = self.unwound_frame_values(
                                thread,
                                context.registers,
                                &mut images,
                                module,
                                link,
                                bias,
                                cfa,
                                until,
                            )
                        {
                            for (key, value) in fields {
                                if !value.is_null() {
                                    frame.variables.insert(key, value);
                                }
                            }
                        }
                        frames.push(serde_json::to_value(frame)?);
                    }
                    if frames.iter().any(|frame| frame["symbol"].is_null()) {
                        issues.push(json!({"tid":row["tid"],"stage":"symbols","error":"some captured frames could not be named"}));
                    }
                    row["locals"] = json!(flatten_frame_values(&frames[0]));
                    row["frames"] = Value::Array(frames);
                }
            }
        }
        if !issues.is_empty() {
            result["incomplete"] = Value::Array(issues);
        }
        Ok(result)
    }

    fn mappings(&self) -> Result<Value> {
        Ok(json!(modules::map_entries(self.root)?.into_iter().map(|(backing, map)|
            json!({"start":hex(map.start), "end":hex(map.end), "offset":hex(map.offset),
                "prot":map.perms, "name":String::from_utf8_lossy(&backing.path)})).collect::<Vec<_>>()))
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
    ) -> Result<(Vec<(SessionFrame, VariableFrame)>, Option<String>)> {
        let mut frame_registers = Vec::new();
        let unwind = crate::snapshot_timing::phase("unwind");
        let mut stack = loaded.images.walk_registers(
            memory,
            regs,
            &loaded.modules,
            self.root,
            loaded.executable.as_ref(),
            deadline,
            |_, registers| frame_registers.push(registers),
        );
        drop(unwind);
        let issue =
            (!stack.complete && stack.frames.len() < limit).then(|| stack.stop_reason.clone());
        stack.frames.truncate(limit);
        loaded.images.symbolize_until(
            &mut stack,
            deadline,
            self.root,
            &loaded.modules,
            loaded.executable.as_ref(),
        );
        let rows = stack
            .frames
            .into_iter()
            .zip(frame_registers)
            .map(|(frame, registers)| {
                let inline_frames = if Instant::now() < deadline {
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
                let frame = serde_json::to_value(frame)?;
                let source = (Instant::now() < deadline)
                    .then(|| self.attached_source(lookup_address).ok().flatten())
                    .flatten();
                let mut row = SessionFrame::from_site(
                    pc,
                    &frame,
                    FrameSymbols {
                        symbol_match: &frame["symbol_match"],
                        demangled_name: &frame["demangled_name"],
                        missing_debug_sections: &frame["missing_debug_sections"],
                    },
                    registers,
                    lookup_address,
                    method,
                    source,
                    inline_frames,
                );
                if let Some(id) = variable_frame.module
                    && let Some(module) =
                        loaded
                            .images
                            .frame_module(id, &loaded.modules[id], lookup_address)
                {
                    if row.symbol_match.is_object() {
                        row.symbol_match["module"] = json!({"path":module["path"]});
                    }
                    row.module = Some(module);
                }
                Ok((row, variable_frame))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((rows, issue))
    }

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
    ) -> Result<Value> {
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
            return Ok(Value::Null);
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

impl Live {
    fn new(pid: i32, root: PathBuf, start: u64, mut trace: Trace, launched: bool) -> Self {
        trace.retired = Some(Vec::new());
        Self {
            pid,
            start,
            root,
            trace,
            launched,
            raw_snapshot: None,
            exit_reported: false,
            paused: BTreeSet::new(),
            initial_attach: BTreeSet::new(),
            callbacks: BTreeSet::new(),
            stop_sequences: BTreeMap::new(),
            points: BTreeMap::new(),
            pending_points: BTreeMap::new(),
            loader_hook: None,
            handled_stops: BTreeSet::new(),
            syscall_catches: BTreeMap::new(),
            syscall_entries: BTreeMap::new(),
            programmed: BTreeMap::new(),
            temporary: None,
            watch_values: BTreeMap::new(),
            branch_record: BTreeMap::new(),
            branches: Vec::new(),
            suppress: BTreeSet::new(),
            last_software_tid: 0,
            linked: Vec::new(),
            dwarf: Vec::new(),
            scratch: None,
        }
    }

    pub fn attach(pid: i32) -> Result<Self> {
        if pid <= 0 || pid == std::process::id() as i32 {
            return Err(error(
                "attach requires a positive target PID other than the debugger",
            ));
        }
        let root = PathBuf::from(format!("/proc/{pid}"));
        let proc_error = |file: &str, issue| {
            error(format!(
                "attach: pid {pid}: cannot read {} ({issue})",
                root.join(file).display()
            ))
        };
        let status = procfs::Status::read(&root).map_err(|issue| proc_error("status", issue))?;
        if status.field("Tgid") != Some(&pid.to_string()) {
            return Err(error("attach requires a process ID"));
        }
        let start = procfs::start_ticks(&root).map_err(|issue| proc_error("stat", issue))?;
        if crate::machine(&root).map_err(|issue| proc_error("exe", issue))? != regs::ARCH {
            return Err(error("target ABI does not match the debugger"));
        }
        let tracing_error = |issue| error(format!("attach: pid {pid}: cannot attach ({issue})"));
        let mut trace = Trace::new(pid, &root, start).map_err(tracing_error)?;
        trace.monitor();
        trace
            .freeze(Instant::now() + DEADLINE)
            .map_err(tracing_error)?;
        let mut live = Self::new(pid, root, start, trace, false);
        live.paused.extend(live.trace.threads.keys().copied());
        live.initial_attach.clone_from(&live.paused);
        Ok(live)
    }

    pub fn launch(args: RunProcessRequest) -> Result<Self> {
        let path = Path::new(&args.path);
        if !path.is_absolute() {
            return Err(error("run requires an absolute server path"));
        }
        let path = CString::new(path.as_os_str().as_bytes())?;
        let arguments: Vec<_> = args
            .arg
            .into_iter()
            .map(CString::new)
            .collect::<std::result::Result<_, _>>()?;
        let (stdio, child_io) = super::process_io::ProcessIo::new()?;
        let (pid, mut release, mut report) = crate::launch::fork_for_exec(
            &path,
            &arguments,
            None,
            None,
            [
                child_io.stdin.as_fd(),
                child_io.stdout.as_fd(),
                child_io.stderr.as_fd(),
            ],
        )?;
        drop(child_io);
        let root = PathBuf::from(format!("/proc/{pid}"));
        let launched = (|| {
            let start = procfs::start_ticks(&root)?;
            let mut trace = Trace::new(pid, &root, start)?;
            trace.seize_launched(false)?;
            release.write_all(&[1])?;
            drop(release);
            let deadline = Instant::now() + DEADLINE;
            loop {
                trace.poll()?;
                if trace.exec_observed() {
                    if crate::machine(&root)? != regs::ARCH {
                        return Err(error("target ABI does not match the debugger"));
                    }
                    crate::snapshot_timing::measure("exec_exit", || trace.finish_launch(deadline))?;
                    let mut live = Self::new(pid, root, start, trace, true);
                    live.trace.watch_output(stdio)?;
                    live.paused.insert(pid);
                    return Ok(live);
                }
                if trace.threads.is_empty() {
                    use std::io::Read;
                    let mut errno = [0; 4];
                    report.read_exact(&mut errno)?;
                    return Err(io::Error::from_raw_os_error(i32::from_ne_bytes(errno)).into());
                }
                if let Some(thread) = trace.threads.get(&pid)
                    && thread.stop.is_some()
                {
                    trace.resume(pid)?;
                }
                if Instant::now() >= deadline {
                    return Err(error("timed out waiting for exec"));
                }
                trace.wait_for_change(deadline)?;
            }
        })();
        if launched.is_err() {
            let _ = kill(Pid::from_raw(pid), Signal::SIGKILL);
            let _ = nix::sys::wait::waitpid(Pid::from_raw(pid), None);
        }
        launched
    }

    fn annotate_imports(
        &self,
        instructions: &mut [disassembly::SessionInstruction],
        imports: &symbols::RuntimeImports,
    ) {
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut resolved = BTreeMap::new();
        let mut stubs = BTreeMap::new();
        let mut requested_slots = BTreeMap::new();
        let references = instructions.iter_mut().flat_map(|row| {
            let pc = row.address;
            row.references
                .iter_mut()
                .map(move |reference| (pc, reference))
        });
        for (pc, reference) in references {
            if Instant::now() >= deadline {
                break;
            }
            let target = reference.address;
            let (slot, plt) = match reference.kind {
                "indirect_slot" => (target, imports.is_plt(pc)),
                "pc_relative" | "read" => (target, false),
                "branch_target" if imports.is_plt(target) => {
                    let Some(slot) = *stubs.entry(target).or_insert_with(|| {
                        let mut code = [0; 24];
                        let size = self.trace.read_code_prefix(target, &mut code).ok()?;
                        let stub =
                            disassembly::instruction_targets(regs::ARCH, target, &code[..size])
                                .ok()?;
                        stub.values()
                            .flatten()
                            .take(4)
                            .find_map(|&(address, kind)| {
                                (kind == "indirect_slot").then_some(address)
                            })
                    }) else {
                        continue;
                    };
                    (slot, true)
                }
                _ => continue,
            };
            let Some(requested) = *requested_slots
                .entry(slot)
                .or_insert_with(|| imports.requested(slot))
            else {
                continue;
            };
            let binding = if matches!(reference.kind, "indirect_slot" | "branch_target") {
                resolved
                    .entry(slot)
                    .or_insert_with(|| {
                        let mut bytes = [0; 8];
                        self.trace.read_memory(slot, &mut bytes).ok()?;
                        let address = u64::from_le_bytes(bytes);
                        if address == 0 || imports.is_plt(address) {
                            return None;
                        }
                        let symbol = imports.bound_symbol(address).ok()??;
                        Some(Arc::new(disassembly::ImportBinding {
                            address,
                            name: symbol.name,
                            module: symbol.module,
                            offset: parse_address_text(&symbol.module_offset).ok()?,
                        }))
                    })
                    .clone()
            } else {
                None
            };
            reference.import = Some(disassembly::ImportReference {
                slot,
                requested: requested.to_owned(),
                plt,
                binding,
            });
        }
    }

    pub(super) fn resume_initial(&mut self) -> Result<()> {
        for tid in self.tids() {
            if matches!(
                self.trace.threads[&tid].stop,
                Some(Stop::Interrupt | Stop::ExecBoundary)
            ) {
                self.resume(tid)?;
                self.paused.remove(&tid);
            } else {
                // Let the normal event loop apply the policy for real stops.
                self.paused.remove(&tid);
            }
        }
        self.trace.poll()?;
        Ok(())
    }

    pub(super) fn resume_attach_stops(&mut self) -> Result<()> {
        for tid in self.tids() {
            if self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
                && !self.stop_sequences.contains_key(&tid)
                && matches!(
                    self.trace.threads[&tid].stop,
                    Some(Stop::Interrupt | Stop::ExecBoundary)
                )
            {
                self.resume(tid)?;
                self.paused.remove(&tid);
            }
        }
        self.trace.poll()?;
        Ok(())
    }

    pub(super) fn execution_state(&self) -> &'static str {
        if self.trace.threads.is_empty() {
            "exited"
        } else if self
            .trace
            .threads
            .values()
            .all(|thread| thread.stop.is_some())
        {
            "paused"
        } else if self
            .trace
            .threads
            .values()
            .any(|thread| thread.stop.is_some())
        {
            "mixed"
        } else {
            "running"
        }
    }

    fn elf_info(&self, name: &str, args: &ElfInfoRequest) -> Result<Value> {
        self.verify()?;
        let executable = fs::metadata(self.root.join("exe")).ok();
        let is_main =
            |module: &modules::Module| executable.as_ref().is_some_and(|meta| module.matches(meta));
        let loaded = modules::read(&self.root)?;
        let mut matches = loaded.iter().filter(|module| {
            if name == "main" {
                is_main(module)
            } else {
                let path = module.path();
                path == Path::new(name)
                    || (!name.contains('/') && path.file_name().is_some_and(|base| base == name))
            }
        });
        let module = matches
            .next()
            .ok_or_else(|| error(format!("no loaded ELF module matches {name:?}")))?;
        if matches.next().is_some() {
            return Err(error(format!(
                "module {name:?} is ambiguous; specify its absolute path"
            )));
        }
        let path = module.path();
        let file = module
            .open(&self.root, is_main(module))
            .map_err(|issue| error(format!("elf_info: {}: {issue}", path.display())))?;
        let elf = Target::inspect_elf_file(&file)?;
        let segments = elf
            .programs
            .iter()
            .filter(|p| p.kind == object::elf::PT_LOAD)
            .map(|p| p.load_segment())
            .collect();
        let layout = modules::Layout::from_module_segments(segments, module)?;
        let requested = args
            .instance
            .as_deref()
            .map(elf_inspect::address)
            .transpose()?;
        let instance = match (requested, layout.instances.as_slice()) {
            (None, [instance]) => *instance,
            (Some(base), instances) => *instances
                .iter()
                .find(|instance| instance.base == base)
                .ok_or_else(|| error(format!("module has no instance at {}", hex(base))))?,
            (None, []) => return Err(error("no verified load instance for this module")),
            (None, instances) => {
                let bases = instances
                    .iter()
                    .take(16)
                    .map(|instance| hex(instance.base))
                    .collect::<Vec<_>>();
                return Err(error(format!(
                    "module has {} load instances; specify an instance base ({}{})",
                    instances.len(),
                    bases.join(", "),
                    if instances.len() > bases.len() {
                        ", …"
                    } else {
                        ""
                    }
                )));
            }
        };
        let mut result = elf.query(args, Some(instance))?;
        result["path"] = json!(path);
        Ok(result)
    }

    pub(super) fn describe_status(&self) -> String {
        use std::fmt::Write;
        let mut text = String::new();
        let executable = fs::read_link(self.root.join("exe")).ok();
        match executable {
            Some(path) => writeln!(text, "Target: {} (PID {})", path.display(), self.pid),
            None => writeln!(text, "Target: PID {}", self.pid),
        }
        .unwrap();
        let stopped = self
            .trace
            .threads
            .values()
            .filter(|thread| thread.stop.is_some())
            .count();
        writeln!(
            text,
            "State: {}\nAttached: {}",
            self.execution_state(),
            !self.trace.threads.is_empty()
        )
        .unwrap();
        if !self.trace.threads.is_empty() {
            writeln!(
                text,
                "Threads: {} ({stopped} stopped)",
                self.trace.threads.len()
            )
            .unwrap();
        }
        if !self.trace.threads.is_empty() {
            let tids = self
                .trace
                .threads
                .keys()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            writeln!(text, "Thread IDs: {}", tids.join(", ")).unwrap();
        }
        for row in self.paused_stops() {
            if self
                .trace
                .threads
                .contains_key(&(row["tid"].as_i64().unwrap() as i32))
            {
                let reason = row["signalName"]
                    .as_str()
                    .or_else(|| row["reason"].as_str())
                    .unwrap();
                writeln!(text, "  Thread {}: {reason}", row["tid"]).unwrap();
            }
        }
        for (label, watches) in [("Breakpoints", false), ("Watchpoints", true)] {
            let mut heading = false;
            for (&id, point) in &self.points {
                if matches!(point.kind, Kind::Watch { .. }) != watches {
                    continue;
                }
                if !heading {
                    writeln!(text, "{label}:").unwrap();
                    heading = true;
                }
                let state = if point.active { "enabled" } else { "disabled" };
                let name = self
                    .pending_points
                    .get(&id)
                    .map(|pending| pending.name.as_str());
                writeln!(
                    text,
                    "  #{id} {state} {}{:#x} hits={} ({})",
                    name.map(|name| format!("{name} at ")).unwrap_or_default(),
                    point.address,
                    point.hits,
                    point.kind.name()
                )
                .unwrap();
            }
        }
        for (&id, point) in &self.pending_points {
            if !self.points.contains_key(&id) {
                let state = if point.enabled { "pending" } else { "disabled" };
                writeln!(text, "Breakpoint #{id}: {state} {}", point.name).unwrap();
            }
        }
        text
    }

    pub fn verify(&self) -> Result<()> {
        if self.trace.threads.is_empty() || procfs::start_ticks(&self.root).ok() != Some(self.start)
        {
            return Err(error(
                "target process no longer exists. Check status for the last exit, then run or attach to inspect a live target.",
            ));
        }
        Ok(())
    }

    pub(super) fn record_point_hits(&mut self, id: u32, hits: u64) {
        if let Some(point) = self.points.get_mut(&id) {
            point.hits = hits;
        }
    }

    pub(super) fn paused_stops(&self) -> Vec<Value> {
        self.paused
            .union(&self.callbacks)
            .map(|tid| {
                let mut signal_name = None;
                let reason = match self.trace.threads.get(tid).and_then(|thread| thread.stop) {
                    Some(Stop::ExecBoundary) => "exec",
                    Some(Stop::Syscall) => "syscall",
                    Some(Stop::Breakpoint { .. } | Stop::Software { .. }) => "breakpoint",
                    Some(Stop::Step) => "step",
                    Some(Stop::Delivery(signal) | Stop::Group(signal)) => {
                        signal_name = Some(signal.to_string());
                        "signal"
                    }
                    Some(Stop::UnnamedDelivery(number)) => {
                        signal_name = Some(format!("SIG{number}"));
                        "signal"
                    }
                    _ if self.initial_attach.contains(tid) => "attach",
                    _ => "pause",
                };
                let mut row = json!({"tid":tid,"reason":reason});
                if let Some(name) = signal_name {
                    row["signalName"] = json!(name);
                }
                row
            })
            .collect()
    }

    pub(super) fn with_stopped<T>(
        &mut self,
        tid: i32,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.with_stopped_until(tid, Instant::now() + DEADLINE, action)
    }

    fn with_stopped_until<T>(
        &mut self,
        tid: i32,
        deadline: Instant,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.verify()?;
        let was_running = self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|thread| thread.stop.is_none());
        self.trace.stop_thread(tid, deadline)?;
        let result = action(self);
        if was_running
            && matches!(
                self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                Some(Stop::Interrupt)
            )
        {
            self.resume(tid)?;
        }
        result
    }

    pub(super) fn with_frozen<T>(
        &mut self,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.with_frozen_until(Instant::now() + DEADLINE, action)
    }

    fn with_frozen_until<T>(
        &mut self,
        deadline: Instant,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.verify()?;
        let previous: BTreeSet<_> = self
            .trace
            .threads
            .iter()
            .filter_map(|(&tid, thread)| thread.stop.map(|_| tid))
            .collect();
        let result = self.trace.freeze(deadline).and_then(|()| action(self));
        let cleanup = self.restore_temporary_stops(&previous);
        result.and_then(|value| cleanup.map(|()| value))
    }

    fn restore_temporary_stops(&mut self, previous: &BTreeSet<i32>) -> Result<()> {
        let mut cleanup = Ok(());
        for tid in self.tids() {
            if !previous.contains(&tid)
                && !self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
                && !self.traced(tid)
                && matches!(self.trace.threads[&tid].stop, Some(Stop::Interrupt))
                && let Err(err) = self.resume(tid)
            {
                cleanup = Err(err);
            }
        }
        cleanup
    }

    pub(super) fn tids(&self) -> Vec<i32> {
        self.trace.threads.keys().copied().collect()
    }

    fn identity(&self, tid: i32) -> Result<u64> {
        self.trace
            .threads
            .get(&tid)
            .map(|thread| thread.identity)
            .ok_or_else(|| error("thread no longer exists"))
    }

    fn original_tids(&self, tid: Option<i32>) -> Vec<i32> {
        tid.map_or_else(|| self.tids(), |tid| vec![tid])
    }

    fn snapshot(
        &mut self,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<Value> {
        self.capture_snapshot(None, tid, context, stop_timeout_ms, limit, thread_limit)
    }

    pub(super) fn snapshot_raw(
        &mut self,
        id: &str,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<Value> {
        self.capture_snapshot(Some(id), tid, context, stop_timeout_ms, limit, thread_limit)
    }

    fn capture_snapshot(
        &mut self,
        raw_id: Option<&str>,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<Value> {
        self.verify()?;
        if let Some(tid) = tid {
            self.identity(tid)?;
        }
        let previous: BTreeSet<_> = self
            .trace
            .threads
            .iter()
            .filter_map(|(&tid, thread)| thread.stop.map(|_| tid))
            .collect();
        let mut threads_requested: BTreeSet<_> = match tid {
            Some(tid) => BTreeSet::from([tid]),
            None => procfs::task_ids(&self.root)
                .unwrap_or_else(|_| self.tids())
                .into_iter()
                .collect(),
        };
        let started = Instant::now();
        let stop_deadline = started + Duration::from_millis(stop_timeout_ms.into());
        let stopping = crate::snapshot_timing::phase("pause");
        let stop = if stop_timeout_ms == 0 {
            if threads_requested.is_subset(&previous) {
                Ok(())
            } else {
                Err(error("snapshot stop budget is zero"))
            }
        } else {
            match tid {
                Some(tid) => self.trace.stop_thread(tid, stop_deadline),
                None => self.trace.freeze(stop_deadline),
            }
        };
        drop(stopping);
        if tid.is_none() {
            threads_requested.extend(self.tids());
        }
        // Keep the complete operation inside the script slice while allowing
        // more time for collection when stopping the target was fast.
        let deadline = started + Duration::from_millis(1800);
        let mut captured_raw = None;
        let mut collect = |live: &mut Self| -> Result<_> {
            live.trace.rewind_software_stops()?;
            let mut incomplete = Vec::new();
            if let Err(err) = &stop {
                incomplete.push(json!({"stage":"stop","error":err.to_string()}));
            }
            let registers_phase = crate::snapshot_timing::phase("registers");
            let mut captured = Vec::new();
            for &tid in threads_requested
                .iter()
                .take(thread_limit.unwrap_or(usize::MAX))
            {
                if live
                    .trace
                    .threads
                    .get(&tid)
                    .is_none_or(|thread| thread.stop.is_none())
                {
                    incomplete
                        .push(json!({"tid":tid,"stage":"stop","error":"thread did not stop"}));
                } else if Instant::now() >= deadline {
                    incomplete.push(
                        json!({"tid":tid,"stage":"registers","error":"snapshot deadline reached"}),
                    );
                } else {
                    match regs::read(tid) {
                        Ok(registers) => captured.push((tid, registers, Vec::new())),
                        Err(err) => incomplete
                            .push(json!({"tid":tid,"stage":"registers","error":err.to_string()})),
                    }
                }
            }
            drop(registers_phase);
            let timestamp = procfs::epoch_ms();
            let mut threads = Vec::with_capacity(captured.len());
            let mappings = if raw_id.is_some() {
                const MAX_STACK_PER_THREAD: usize = 64 * 1024;
                const MAX_STACK_TOTAL: usize = 8 * 1024 * 1024;
                let budget = (MAX_STACK_TOTAL / captured.len().max(1)).min(MAX_STACK_PER_THREAD);
                let mut saved = Vec::with_capacity(captured.len());
                let _phase = crate::snapshot_timing::phase("raw_stack");
                for (tid, registers, _) in captured {
                    let stack =
                        CapturedThread::capture(live, registers.stack, budget, deadline);
                    if stack.stack.is_empty() {
                        incomplete.push(json!({"tid":tid,"stage":"stack","error":"stack bytes unavailable at capture"}));
                    }
                    threads.push(
                        json!({"tid":tid,"registers":regs::api_general(registers.general)?,
                        "frames":stack.raw_frames(limit),"locals":[]}),
                    );
                    saved.push(stack);
                }
                captured_raw = Some(saved);
                None
            } else {
                let mappings = match crate::snapshot_timing::measure("mappings", || live.mappings())
                {
                    Ok(mappings) => mappings,
                    Err(err) => {
                        incomplete.push(json!({"stage":"mappings","error":err.to_string()}));
                        json!([])
                    }
                };
                let mut variable_images = None;
                if !captured.is_empty() {
                    match crate::snapshot_timing::measure("mappings", || {
                        live.symbol_source().frame_images()
                    }) {
                        Ok(mut images) => {
                            images.reuse_variable_context = stop.is_ok() && tid.is_none();
                            let count = captured.len();
                            for (index, (tid, registers, frames)) in captured.iter_mut().enumerate()
                            {
                                let now = Instant::now();
                                let share = deadline.saturating_duration_since(now)
                                    / (count - index) as u32;
                                if share.is_zero() {
                                    incomplete.push(json!({"tid":tid,"stage":"frames","error":"snapshot deadline reached"}));
                                    continue;
                                }
                                let frame_deadline = now + share;
                                match live.symbol_source().unwind_frames(
                                    &live.trace,
                                    registers.stack,
                                    limit,
                                    frame_deadline,
                                    &mut images,
                                ) {
                                    Ok((rows, _)) => {
                                        *frames = rows;
                                        if Instant::now() >= frame_deadline {
                                            incomplete.push(json!({"tid":tid,"stage":"frames","error":"snapshot unwind budget exhausted"}));
                                        }
                                    }
                                    Err(err) => incomplete.push(
                                        json!({"tid":tid,"stage":"frames","error":err.to_string()}),
                                    ),
                                }
                            }
                            variable_images = Some(images);
                        }
                        Err(err) => {
                            incomplete.push(json!({"stage":"frames","error":err.to_string()}))
                        }
                    }
                }
                for (tid, registers, frames) in captured {
                    let mut rows = Vec::with_capacity(frames.len());
                    let mut skipped = false;
                    for (mut row, stack) in frames {
                        if Instant::now() < deadline {
                            crate::snapshot_timing::measure("variables", || {
                                if let Some(images) = variable_images.as_mut() {
                                    live.add_frame_values(&mut row, stack, images, deadline);
                                }
                            });
                        } else {
                            skipped = true;
                        }
                        rows.push(serde_json::to_value(row)?);
                    }
                    if skipped {
                        incomplete.push(
                        json!({"tid":tid,"stage":"variables","error":"snapshot deadline reached"}),
                    );
                    }
                    let locals = rows.first().map(flatten_frame_values).unwrap_or_default();
                    threads.push(json!({"tid":tid,"registers":regs::api_general(registers.general)?,"frames":rows,"locals":locals}));
                }
                Some(mappings)
            };
            let mut snapshot = json!({"timestamp":timestamp,"threads":threads,"threadCount":threads_requested.len(),
                "consistency":if stop.is_err() { "partial" } else if tid.is_some() { "thread" } else { "all-stopped" }});
            if let Some(mappings) = mappings {
                snapshot["mappings"] = mappings;
            }
            if let Some(id) = raw_id {
                snapshot["snapshotId"] = json!(id);
                snapshot["symbolStatus"] = json!("deferred");
            }
            snapshot["frameLimit"] = json!(limit);
            if let Some(limit) = thread_limit
                && threads_requested.len() > limit
            {
                snapshot["threadsOmitted"] = json!(threads_requested.len() - limit);
            }
            if context {
                if Instant::now() < deadline {
                    snapshot["context"] = live.process_context();
                } else {
                    incomplete.push(json!({"stage":"context","error":"snapshot deadline reached"}));
                }
            }
            if !incomplete.is_empty() {
                snapshot["incomplete"] = json!(incomplete);
            }
            Ok(snapshot)
        };
        let result = collect(self);
        let cleanup =
            crate::snapshot_timing::measure("restore", || self.restore_temporary_stops(&previous));
        crate::snapshot_timing::details(|| {
            let mut detail = json!({"pid":self.pid, "requested":threads_requested.len(),
                "restore_ok":cleanup.is_ok(), "state":self.execution_state(),
                "stopped_before":previous, "stopped_after":self.trace.threads.iter()
                    .filter_map(|(&tid,thread)| thread.stop.map(|_| tid)).collect::<Vec<_>>()});
            if let Ok(snapshot) = &result {
                let threads = snapshot["threads"].as_array().into_iter().flatten();
                let frames = threads
                    .clone()
                    .flat_map(|thread| thread["frames"].as_array().into_iter().flatten());
                detail["captured_threads"] = json!(threads.count());
                detail["frames"] = json!(frames.clone().count());
                detail["named_frames"] = json!(
                    frames
                        .clone()
                        .filter(|frame| frame["symbol"].is_string())
                        .count()
                );
                detail["source_frames"] = json!(
                    frames
                        .filter(|frame| frame["file"].is_string() && frame["line"].is_number())
                        .count()
                );
                detail["incomplete"] = snapshot["incomplete"].clone();
            }
            detail
        });
        let snapshot = result.and_then(|snapshot| cleanup.map(|()| snapshot))?;
        if let (Some(id), Some(threads)) = (raw_id, captured_raw) {
            self.raw_snapshot = Some(Arc::new(RawSnapshot {
                id: id.to_owned(),
                report: snapshot.clone(),
                threads,
                limit,
            }));
        }
        Ok(snapshot)
    }

    fn symbol_source(&self) -> LiveSymbols<'_> {
        LiveSymbols {
            root: &self.root,
            dwarf: &self.dwarf,
            start: self.start,
        }
    }

    fn raw_capture(&self, id: &str) -> Result<Arc<RawSnapshot>> {
        self.raw_snapshot
            .as_ref()
            .filter(|raw| raw.id == id)
            .cloned()
            .ok_or_else(|| error("snapshot ID is unavailable or superseded"))
    }
    pub(super) fn resolve_snapshot(&self, id: &str) -> Result<Value> {
        self.symbol_source().resolve(self.raw_capture(id)?.as_ref())
    }
    fn process_context(&self) -> Value {
        let mut context = serde_json::Map::new();
        if let Ok(status) = fs::read_to_string(self.root.join("status")) {
            for (key, value) in status.lines().filter_map(|line| line.split_once(':')) {
                match key {
                    "State" => {
                        context.insert(key.into(), json!(value.trim()));
                    }
                    "TracerPid" | "Threads" => {
                        if let Ok(number) = value.trim().parse::<u32>() {
                            context.insert(key.into(), json!(number));
                        }
                    }
                    _ => {}
                }
            }
        }
        for key in ["syscall", "wchan"] {
            if let Ok(value) = fs::read_to_string(self.root.join(key)) {
                context.insert(key.into(), json!(value.trim()));
            }
        }
        if let Ok(entries) = fs::read_dir(self.root.join("fd")) {
            let fd: BTreeMap<_, _> = entries
                .filter_map(|entry| {
                    let entry = entry.ok()?;
                    let number = entry.file_name().to_str()?.parse::<u32>().ok()?;
                    let target = fs::read_link(entry.path()).ok()?;
                    Some((number, target.to_string_lossy().into_owned()))
                })
                .collect();
            context.insert("fd".into(), json!(fd));
        }
        Value::Object(context)
    }

    fn mappings(&self) -> Result<Value> {
        self.verify()?;
        self.symbol_source().mappings()
    }

    pub(super) fn stop_summary(&self, tid: i32, event: &Value) -> Option<String> {
        use std::fmt::Write;
        let kind = event["kind"].as_str()?;
        if !matches!(kind, "breakpoint" | "watchpoint" | "signal") {
            return None;
        }
        let mut text = format!("Stopped: {}", event["signalName"].as_str().unwrap_or(kind));
        if event["signalName"] == "SIGSEGV"
            && let Ok(info) = ptrace::getsiginfo(Pid::from_raw(tid))
            && let Some(code) = match info.si_code {
                1 => Some("SEGV_MAPERR"),
                2 => Some("SEGV_ACCERR"),
                _ => None,
            }
        {
            write!(text, " ({code})").unwrap();
        }
        if let Some(id) = event["breakpointId"].as_u64() {
            write!(text, " #{id}").unwrap();
        }
        if let Some(count) = event["hitCount"].as_u64() {
            write!(text, " (hit {count})").unwrap();
        }
        let name = fs::read_to_string(procfs::task_path(&self.root, tid).join("comm")).ok();
        write!(text, "\nThread: {tid}").unwrap();
        if let Some(name) = name {
            write!(text, " {:?}", name.trim_end()).unwrap();
        }
        for (label, field) in [
            ("Fault address", "faultAddress"),
            ("Address", "address"),
            ("Old value", "before"),
            ("New value", "after"),
        ] {
            if let Some(value) = event[field].as_str() {
                write!(text, "\n{label}: {value}").unwrap();
            }
        }
        let deadline = Instant::now() + Duration::from_millis(40);
        let limit = if kind == "signal" { 3 } else { 1 };
        if let Ok(rows) = self.frames_until(tid, limit, deadline) {
            for (index, row) in rows.iter().enumerate() {
                let pc = &row.pc;
                write!(text, "\n#{index} {pc}").unwrap();
                if let Some(name) = &row.symbol {
                    write!(text, " <{name}>").unwrap();
                }
                if let Some((file, line)) = row.file.as_ref().zip(row.line) {
                    write!(text, " {file}:{line}").unwrap();
                }
                if index == 0
                    && kind == "breakpoint"
                    && let Some(values) = row.variables.get("parameters").and_then(Value::as_object)
                {
                    for (name, value) in values.iter().take(8) {
                        if !value["value"].is_null() {
                            let value = value["value"]
                                .as_str()
                                .map(str::to_owned)
                                .unwrap_or_else(|| value["value"].to_string());
                            write!(
                                text,
                                "\n  {name}: {}",
                                value.chars().take(128).collect::<String>()
                            )
                            .unwrap();
                        }
                    }
                }
            }
        }
        if kind == "signal"
            && Instant::now() < deadline
            && let Ok(regs) = regs::read(tid)
            && let Ok(pc) = regs.stack.get(regs::PC)
            && let Ok(insn) = super::instruction::decode(&self.trace, pc, &regs)
        {
            write!(text, "\n=> {} {}", insn.mnemonic, insn.operands).unwrap();
            let registers = insn.registers.into_iter().collect::<BTreeSet<_>>();
            for (name, value) in registers
                .iter()
                .filter_map(|name| Some((name, regs.general.get(name)?)))
                .take(6)
            {
                write!(text, "\n   {name} = {value}").unwrap();
            }
        }
        Some(text)
    }

    fn frames(&self, tid: i32, limit: usize) -> Result<Vec<SessionFrame>> {
        self.frames_until(tid, limit, Instant::now() + DEADLINE)
    }

    fn frames_until(&self, tid: i32, limit: usize, deadline: Instant) -> Result<Vec<SessionFrame>> {
        let regs = regs::read(tid)?.stack;
        let mut images = self.symbol_source().frame_images()?;
        Ok(self
            .symbol_source()
            .unwind_frames(&self.trace, regs, limit, deadline, &mut images)?
            .0
            .into_iter()
            .map(|(mut row, registers)| {
                self.add_frame_values(&mut row, registers, &mut images, deadline);
                row
            })
            .collect())
    }

    fn add_frame_values(
        &self,
        row: &mut SessionFrame,
        frame: VariableFrame,
        images: &mut FrameImages,
        deadline: Instant,
    ) {
        let values = if images.reuse_variable_context
            && Instant::now() < deadline
            && self.dwarf.is_empty()
            && !crate::snapshot_timing::baseline()
            && let (Some(module), Some(link), Some(cfa)) = (frame.module, frame.link, frame.cfa)
            && let Ok(pc) = frame.registers.get(regs::PC)
            && let Some(bias) = pc.checked_sub(link)
        {
            self.symbol_source().unwound_frame_values(
                &self.trace,
                frame.registers,
                images,
                module,
                link,
                bias,
                cfa,
                deadline,
            )
        } else {
            crate::snapshot_timing::count("variable_context_fallback");
            self.frame_values(frame.registers, deadline)
        };
        if let Ok(Value::Object(fields)) = values {
            for (key, value) in fields {
                if !value.is_null() {
                    row.variables.insert(key, value);
                }
            }
        }
    }

    fn frame_values(&self, registers: regs::Registers, deadline: Instant) -> Result<Value> {
        if Instant::now() >= deadline {
            return Err(error("frame inspection deadline"));
        }
        let original = symbols::inspect::stopped_dwarf(&self.root, &self.trace, registers);
        let pc = registers.get(regs::PC)?;
        for attached in self.dwarf.iter().rev() {
            if let Some(link) = attached.link_address(pc)
                && attached.uniform_bias().is_some()
            {
                let frame = crate::unwind::OfflineFrame {
                    method: "registers",
                    regs: registers,
                    pc,
                    link: Some(link),
                    lookup_pc: pc,
                    cfa: original.as_ref().ok().and_then(|(_, frame)| frame.cfa),
                };
                let values = attached
                    .image
                    .frame_values(&self.trace, &frame, 64, deadline);
                if values.is_ok() {
                    return values;
                }
            }
        }
        let (dwarf, frame) = original?;
        dwarf.frame_values(&self.trace, &frame, 64, deadline)
    }

    fn frame_registers(
        &self,
        tid: i32,
        index: usize,
        deadline: Instant,
    ) -> Result<Option<regs::Registers>> {
        let mut registers = regs::read(tid)?.stack;
        if let Some(Stop::Software { address, .. }) =
            self.trace.threads.get(&tid).and_then(|thread| thread.stop)
        {
            registers.set(regs::PC, Some(address));
        }
        if index == 0 {
            return Ok(Some(registers));
        }
        let mut images = self.symbol_source().frame_images()?;
        let mut selected = None;
        images.images.walk_registers(
            &self.trace,
            registers,
            &images.modules,
            &self.root,
            images.executable.as_ref(),
            deadline,
            |frame, registers| {
                if frame == index {
                    selected = Some(registers);
                }
            },
        );
        Ok(selected)
    }

    fn evaluate(&self, tid: i32, expression: String, frame: usize) -> Result<Value> {
        let deadline = Instant::now() + DEADLINE;
        let registers = self
            .frame_registers(tid, frame, deadline)?
            .ok_or_else(|| error(format!("frame {frame} is unavailable for thread {tid}")))?;
        let report = symbols::inspect::inspect_stopped(
            self.pid,
            tid,
            expression,
            &self.root,
            &self.trace,
            registers,
            deadline,
            None,
        );
        Ok(serde_json::to_value(report)?)
    }

    pub(super) fn pause(&mut self, tid: Option<i32>) -> Result<Vec<i32>> {
        self.verify()?;
        match tid {
            Some(tid) => self.trace.stop_thread(tid, Instant::now() + DEADLINE)?,
            None => self.trace.freeze(Instant::now() + DEADLINE)?,
        }
        let tids = self.original_tids(tid);
        self.paused.extend(tids.iter().copied());
        Ok(tids)
    }

    fn slots(&self, tid: i32) -> Vec<(u32, Point)> {
        let identity = self.trace.threads[&tid].identity;
        self.points
            .iter()
            .filter(|(_, point)| {
                point.active
                    && !point.software_watch
                    && point.kind != Kind::Software
                    && point.thread.is_none_or(|thread| thread == (tid, identity))
            })
            .map(|(&id, &point)| (id, point))
            .collect()
    }

    pub(super) fn program(&mut self, tid: i32) -> Result<()> {
        let slots: Vec<_> = self
            .slots(tid)
            .into_iter()
            .map(|(_, point)| Some((point.address, point.kind)))
            .collect();
        breakpoint::session_program(tid, &slots)?;
        self.programmed.insert(tid, self.identity(tid)?);
        Ok(())
    }

    pub fn track_stop(&mut self, tid: i32, sequence: u64) {
        if self.paused.contains(&tid) {
            self.stop_sequences.entry(tid).or_default().insert(sequence);
        }
    }

    pub fn holds_stop(&self, tid: i32, sequence: u64) -> bool {
        self.paused.contains(&tid)
            && self
                .stop_sequences
                .get(&tid)
                .is_some_and(|stops| stops.contains(&sequence))
    }

    fn pending_signal(&self, tid: i32) -> bool {
        matches!(
            self.trace.threads.get(&tid).and_then(|thread| thread.stop),
            Some(Stop::Delivery(_) | Stop::UnnamedDelivery(_))
        )
    }

    pub(super) fn pass_signal(
        &mut self,
        tid: i32,
        sequence: Option<u64>,
        pass: bool,
    ) -> Result<()> {
        if !self.paused.contains(&tid)
            || self.callbacks.contains(&tid)
            || !self.pending_signal(tid)
            || sequence.is_some_and(|sequence| !self.holds_stop(tid, sequence))
        {
            return Err(error("this signal stop is no longer pending"));
        }
        if pass {
            self.resume(tid)?;
            self.paused.remove(&tid);
        } else {
            self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
        }
        Ok(())
    }

    fn resume(&mut self, tid: i32) -> Result<()> {
        if self.temporary.is_some_and(|p| {
            matches!(p.trap, ReturnTrap::Software)
                || (p.tid == tid && matches!(p.trap, ReturnTrap::Scratch))
        }) {
            return Err(error(
                "temporary return breakpoint cleanup is still pending",
            ));
        }
        self.initial_attach.remove(&tid);
        let Some(thread) = self.trace.threads.get(&tid) else {
            return Err(error("thread no longer exists"));
        };
        self.stop_sequences.remove(&tid);
        let Some(stop) = thread.stop else {
            return Ok(());
        };
        if self.programmed.get(&tid) != Some(&thread.identity)
            && self
                .points
                .values()
                .any(|p| p.kind != Kind::Software && !p.software_watch)
        {
            self.program(tid)?;
        }
        match stop {
            Stop::Software { address, .. } => {
                self.with_frozen(|live| {
                    live.trace
                        .step_software(tid, address, Instant::now() + DEADLINE)?;
                    Ok(())
                })?;
                if !matches!(
                    self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                    Some(Stop::Step | Stop::Interrupt)
                ) {
                    self.handled_stops.remove(&tid);
                    return Ok(());
                }
            }
            Stop::Breakpoint { .. } => {
                if cfg!(target_arch = "aarch64") {
                    breakpoint::disarm(tid)?;
                    let stepped = self.trace.step_one(tid, Instant::now() + DEADLINE);
                    if self
                        .trace
                        .threads
                        .get(&tid)
                        .is_some_and(|thread| thread.stop.is_some())
                    {
                        self.program(tid)?;
                    }
                    if !matches!(stepped?, Some(Stop::Step | Stop::Interrupt)) {
                        self.handled_stops.remove(&tid);
                        return Ok(());
                    }
                } else {
                    let pc = regs::read(tid)?.stack.get(regs::PC)?;
                    breakpoint::session_prepare_resume(
                        tid,
                        self.slots(tid)
                            .iter()
                            .any(|(_, p)| p.kind == Kind::Hardware && p.address == pc),
                    )?;
                }
            }
            _ => {}
        }
        self.handled_stops.remove(&tid);
        self.trace.resume(tid)
    }

    pub(super) fn continue_threads(&mut self, tid: Option<i32>) -> Result<()> {
        if let Some(tid) = tid {
            self.identity(tid)?;
        }
        for tid in self.original_tids(tid) {
            if !self.paused.contains(&tid)
                || self.callbacks.contains(&tid)
                || self.pending_signal(tid)
            {
                continue;
            }
            if self.traced(tid) {
                self.trace.stop_thread(tid, Instant::now() + DEADLINE)?;
            } else {
                self.resume(tid)?;
            }
            self.paused.remove(&tid);
            self.initial_attach.remove(&tid);
        }
        Ok(())
    }

    fn update_point(&mut self, id: u32, point: Option<Point>) -> Result<()> {
        self.with_frozen(|live| {
            let previous = live.points.remove(&id);
            if let Some(point) = point { live.points.insert(id, point); }
            let affected = previous.or(point).ok_or_else(|| error("breakpoint no longer exists"))?;
            let update = if affected.software_watch {
                Ok(())
            } else if affected.kind == Kind::Software {
                let old = previous.is_some_and(|p| p.active);
                let new = point.is_some_and(|p| p.active);
                if old == new { Ok(()) } else if new {
                    live.trace.patch(affected.address)
                } else {
                    live.trace.rewind_software_stops().and_then(|()|live.trace.unpatch(affected.address)).map(|()| {
                    for thread in live.trace.threads.values_mut() {
                        if matches!(thread.stop, Some(Stop::Software { address, .. }) if address == affected.address) {
                            thread.stop = Some(Stop::Interrupt);
                        }
                    }
                    })
                }
            } else {
                live.tids().into_iter().try_for_each(|tid| live.program(tid))
            };
            if let Err(err) = update {
                live.points.remove(&id);
                if let Some(previous) = previous { live.points.insert(id, previous); }
                if affected.kind != Kind::Software && !affected.software_watch {
                    for tid in live.tids() { let _ = live.program(tid); }
                }
                return Err(err);
            }
            Ok(())
        })
    }

    fn refresh_pending_points(&mut self) -> Result<()> {
        for id in self.pending_points.keys().copied().collect::<Vec<_>>() {
            self.refresh_pending_point(id)?;
        }
        Ok(())
    }

    fn refresh_pending_point(&mut self, id: u32) -> Result<()> {
        let pending = &self.pending_points[&id];
        if !pending.enabled {
            return Ok(());
        }
        if let Some(site) = &pending.site {
            if site.still_mapped(&self.root)? {
                return Ok(());
            }
            self.update_point(id, None)?;
            self.pending_points.get_mut(&id).unwrap().site = None;
        }
        let pending = &self.pending_points[&id];
        let resolved = symbols::unique_breakpoint_location(
            self.pid,
            &self.root,
            pending.module.as_deref(),
            &pending.name,
            None,
            0,
            true,
            &[],
        );
        let (address, Some(site)) = (match resolved {
            Ok(location) => location,
            Err(issue)
                if issue
                    .downcast_ref::<crate::Diagnostic>()
                    .is_some_and(|d| matches!(d.code, "SYMBOL_NOT_FOUND" | "AMBIGUOUS_SYMBOL")) =>
            {
                return Ok(());
            }
            Err(issue) => return Err(error(format!("resolve symbol in loaded mappings: {issue}"))),
        }) else {
            return Ok(());
        };
        if self.loader_hook != Some(address)
            && !self.points.values().any(|point| {
                point.active && point.kind == Kind::Software && point.address == address
            })
        {
            self.add_point(id, "software_breakpoint", address, &Value::Null)
                .map_err(|issue| error(format!("patch symbol at {}: {issue}", hex(address))))?;
            self.pending_points.get_mut(&id).unwrap().site = Some(site);
        }
        Ok(())
    }

    fn register_pending_point(
        &mut self,
        id: u32,
        name: &str,
        module: Option<String>,
    ) -> Result<()> {
        let had_loader_hook = self.loader_hook.is_some();
        let symbol = module.as_ref().map_or_else(
            || format!("{name:?}"),
            |module| format!("{module:?}!{name:?}"),
        );
        let mut operation = "stop target threads";
        let mut rollback = Ok(());
        let result = self.with_frozen(|live| {
            live.pending_points.insert(
                id,
                PendingPoint {
                    name: name.to_owned(),
                    module,
                    site: None,
                    enabled: true,
                },
            );
            operation = "install loader hook";
            let result = live.install_loader_hook().and_then(|()| {
                operation = "bind pending breakpoint";
                live.refresh_pending_point(id)?;
                operation = "verify target after binding";
                live.trace.poll()?;
                live.verify()
            });
            if result.is_err() {
                rollback = live.rollback_pending_point(id, had_loader_hook);
            } else {
                operation = "restore target threads";
            }
            result
        });
        if let Err(issue) = result {
            let state = if self.verify().is_err() {
                self.pending_points.remove(&id);
                self.points.remove(&id);
                if self.trace.threads.is_empty() || self.trace.exit.is_some() {
                    "target exited"
                } else {
                    "target process no longer exists"
                }
            } else {
                if self.pending_points.contains_key(&id) && rollback.is_ok() {
                    rollback =
                        self.with_frozen(|live| live.rollback_pending_point(id, had_loader_hook));
                }
                self.execution_state()
            };
            let mut message = format!(
                "pendingBreakpoint PID {} symbol {symbol}: {operation} failed ({state}): {issue}",
                self.pid
            );
            if let Err(cleanup) = rollback {
                message.push_str(&format!("; rollback failed: {cleanup}"));
            }
            return Err(error(message));
        }
        Ok(())
    }

    fn rollback_pending_point(&mut self, id: u32, had_loader_hook: bool) -> Result<()> {
        if self.points.contains_key(&id) {
            self.update_point(id, None)?;
        }
        self.pending_points.remove(&id);
        if !had_loader_hook && let Some(address) = self.loader_hook {
            self.trace.rewind_software_stops()?;
            self.trace.unpatch(address)?;
            for thread in self.trace.threads.values_mut() {
                if matches!(thread.stop, Some(Stop::Software { address: stopped_at, .. }) if stopped_at == address)
                {
                    thread.stop = Some(Stop::Interrupt);
                }
            }
            self.loader_hook = None;
        }
        Ok(())
    }

    fn install_loader_hook(&mut self) -> Result<()> {
        if self.loader_hook.is_some() || self.pending_points.is_empty() {
            return Ok(());
        }
        // The GNU loader also exposes its hook before DT_DEBUG is populated.
        let address = self.loader_rendezvous().map(|(addr, _)| addr).or_else(|| {
            symbols::unique_breakpoint_location(
                self.pid,
                &self.root,
                None,
                "_dl_debug_state",
                None,
                0,
                true,
                &[],
            )
            .ok()
            .map(|(addr, _)| addr)
        });
        let Some(address) = address else {
            return Ok(());
        };
        self.with_frozen(|live| {
            live.trace.patch(address)?;
            live.loader_hook = Some(address);
            Ok(())
        })
    }

    fn loader_rendezvous(&self) -> Option<(u64, u32)> {
        coredump::loader::rendezvous(&self.root, |at, bytes| self.trace.read_memory(at, bytes))
            .ok()
            .flatten()
    }

    fn add_point(&mut self, id: u32, kind: &str, address: u64, args: &Value) -> Result<()> {
        let software_watch = kind == "software_watchpoint";
        let kind = match kind {
            "software_breakpoint" => Kind::Software,
            "hardware_breakpoint" => Kind::Hardware,
            "hardware_watchpoint" | "software_watchpoint" => {
                let length = number(args, "length")? as usize;
                if !matches!(length, 1 | 2 | 4 | 8) || !address.is_multiple_of(length as u64) {
                    return Err(error(
                        "watchpoint length must be 1, 2, 4 or 8 and address aligned to it",
                    ));
                }
                let access = match args["access"].as_str() {
                    Some("write") => WatchAccess::Write,
                    Some("read") if software_watch || cfg!(target_arch = "aarch64") => {
                        WatchAccess::Read
                    }
                    Some("read") => {
                        return Err(error("NotSupport: x86 hardware cannot watch reads alone"));
                    }
                    Some("read_write") => WatchAccess::ReadWrite,
                    _ => return Err(error("invalid watchpoint access")),
                };
                Kind::Watch { length, access }
            }
            _ => return Err(error("unknown breakpoint type")),
        };
        if kind == Kind::Software
            && self
                .points
                .values()
                .any(|p| p.active && p.address == address && p.kind == kind)
        {
            return Err(error(
                "software breakpoint is already installed at this address",
            ));
        }
        let thread = args["tid"]
            .as_i64()
            .map(|tid| -> Result<_> {
                let tid = i32::try_from(tid)?;
                Ok((tid, self.identity(tid)?))
            })
            .transpose()?;
        let point = Point {
            kind,
            address,
            thread,
            active: true,
            software_watch,
            hits: 0,
        };
        self.update_point(id, Some(point))?;
        if let Kind::Watch { length, .. } = kind
            && let Ok(value) = self.trace.read_word(address, length)
        {
            self.watch_values.insert(id, value);
        }
        Ok(())
    }

    pub fn drain_io(&mut self) -> Result<()> {
        if let Some(stdio) = &mut self.trace.stdio {
            stdio.drain()?;
        }
        Ok(())
    }

    pub fn tick(&mut self, signals: &BTreeSet<i32>, locked: bool) -> Result<Vec<Event>> {
        self.trace.poll()?;
        // An uninterruptible system call can outlast timeout recovery.
        // Keep siblings frozen until any shared instruction has been restored.
        if let Some(point) = self.temporary
            && self
                .trace
                .threads
                .get(&point.tid)
                .is_none_or(|t| t.stop.is_some())
        {
            self.clear_return_point(point)?;
        }
        if matches!(self.temporary.map(|p| p.trap), Some(ReturnTrap::Software)) {
            return Ok(Vec::new());
        }
        if self.trace.awaiting_fork() {
            if let Some((pid, start, root, trace)) = self.trace.take_fork_child()? {
                let parent = self.pid;
                let old_threads = self.tids();
                let mut child = Self::new(pid, root, start, trace, false);
                child.paused.insert(pid);
                if let Some(io) = self.trace.take_output()? {
                    child.trace.watch_output(io)?;
                }
                child.dwarf = std::mem::take(&mut self.dwarf);
                if let Some(catch) = self.syscall_catches.get(&None).copied() {
                    child.syscall_catches.insert(None, catch);
                    child.trace.syscall_all = true;
                }
                child.pending_points = std::mem::take(&mut self.pending_points);
                for point in child.pending_points.values_mut() {
                    point.site = None;
                }
                self.close()?;
                *self = child;
                self.install_loader_hook()?;
                self.refresh_pending_points()?;
                return Ok(vec![Event::Fork {
                    parent,
                    old_threads,
                    tid: pid,
                }]);
            }
            return Ok(Vec::new());
        }
        let mut events = Vec::new();
        // A successful exec invalidates breakpoints and the scratch mapping.
        if self.trace.exec_observed() {
            self.trace.clear_patches();
            self.points.clear();
            self.loader_hook = None;
            for pending in self.pending_points.values_mut() {
                pending.site = None;
            }
            self.programmed.clear();
            self.watch_values.clear();
            self.branch_record.clear();
            self.linked.clear();
            self.dwarf.clear();
            self.raw_snapshot = None;
            self.scratch = None;
            self.trace.return_sites = Default::default();
            self.paused
                .retain(|tid| self.trace.threads.contains_key(tid));
            for (&tid, thread) in &mut self.trace.threads {
                if matches!(thread.stop, Some(Stop::Event(libc::PTRACE_EVENT_EXEC))) {
                    thread.stop = Some(Stop::ExecBoundary);
                    self.paused.insert(tid);
                    self.handled_stops.remove(&tid);
                    self.stop_sequences.remove(&tid);
                    events.push(Event::Exec {
                        tid,
                        executable: fs::read_link(self.root.join("exe")).ok(),
                    });
                }
            }
            self.install_loader_hook()?;
            self.refresh_pending_points()?;
        }
        self.trace.detach_foreign_children()?;
        if locked {
            self.paused.extend(
                self.trace.threads.iter().filter_map(|(&tid, t)| t.newborn.then_some(tid)),
            );
        }
        self.syscall_entries
            .retain(|tid, _| self.trace.threads.contains_key(tid));
        self.syscall_catches
            .retain(|tid, _| tid.is_none_or(|tid| self.trace.threads.contains_key(&tid)));
        self.trace
            .syscall_threads
            .retain(|tid| self.trace.threads.contains_key(tid));
        self.paused
            .retain(|tid| self.trace.threads.contains_key(tid));
        self.callbacks
            .retain(|tid| self.trace.threads.contains_key(tid));
        self.suppress.retain(|tid| self.callbacks.contains(tid));
        self.handled_stops
            .retain(|tid| self.trace.threads.contains_key(tid));
        self.branch_record.retain(|tid, (identity, _)| {
            self.trace
                .threads
                .get(tid)
                .is_some_and(|thread| thread.identity == *identity)
        });
        let retired = self
            .trace
            .retired
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default();
        for (tid, result) in retired {
            self.stop_sequences.remove(&tid);
            if tid != self.pid || !self.trace.threads.is_empty() {
                events.push(Event::Exit {
                    tid,
                    process: false,
                    result,
                });
            }
        }
        if self.trace.threads.is_empty() && !self.exit_reported {
            self.exit_reported = true;
            events.push(Event::Exit {
                tid: self.pid,
                process: true,
                result: self.trace.exit,
            });
        }
        for tid in self.tids() {
            if self.callbacks.contains(&tid) {
                continue;
            }
            let Some(stop) = self.trace.threads.get(&tid).and_then(|thread| thread.stop) else {
                continue;
            };
            if matches!(stop, Stop::Delivery(Signal::SIGCHLD))
                && !signals.contains(&(Signal::SIGCHLD as i32))
                && !self.paused.contains(&tid)
            {
                self.resume(tid)?;
                continue;
            }
            if matches!(stop, Stop::Software { address, .. } if Some(address) == self.loader_hook) {
                if self.loader_rendezvous().is_none_or(|(_, state)| state == 0) {
                    self.with_frozen(|live| live.refresh_pending_points())?;
                }
                self.resume(tid)?;
                continue;
            }
            if !self.handled_stops.contains(&tid) {
                let identity = self.identity(tid)?;
                let mut handled = true;
                let new_events: Vec<_> = match stop {
                    Stop::Software { address, .. } => self
                        .points
                        .iter()
                        .filter(|(_, p)| {
                            p.active
                                && p.kind == Kind::Software
                                && p.address == address
                                && p.thread.is_none_or(|thread| thread == (tid, identity))
                        })
                        .map(|(&id, _)| Event::Breakpoint {
                            tid,
                            id,
                            address,
                            watch: None,
                        })
                        .collect(),
                    Stop::Breakpoint { slots, address, .. } => {
                        let (hits, stepped) = self.hardware_hits(tid, slots, address)?;
                        // A real signal or breakpoint can interrupt the ARM watch step.
                        handled = !stepped
                            || matches!(
                                self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                                Some(Stop::Step)
                            );
                        hits
                    }
                    Stop::Syscall => {
                        let catches = [
                            self.syscall_catches.get(&Some(tid)),
                            self.syscall_catches.get(&None),
                        ];
                        super::syscalls::read_stop(tid, &mut self.syscall_entries, catches)?
                            .into_iter()
                            .map(|row| Event::Syscall { tid, row })
                            .collect()
                    }
                    Stop::Delivery(signal) => {
                        let fault = matches!(
                            signal,
                            Signal::SIGSEGV | Signal::SIGILL | Signal::SIGBUS | Signal::SIGFPE
                        )
                        .then(|| {
                            ptrace::getsiginfo(Pid::from_raw(tid))
                                .ok()
                                .filter(|info| info.si_code > 0)
                                .map(|info| unsafe { info.si_addr() } as u64)
                        })
                        .flatten();
                        vec![Event::Signal {
                            tid,
                            number: signal as i32,
                            fault,
                            callback: signals.contains(&(signal as i32)),
                        }]
                    }
                    Stop::UnnamedDelivery(number) => {
                        vec![Event::Signal {
                            tid,
                            number,
                            fault: None,
                            callback: signals.contains(&number),
                        }]
                    }
                    _ => Vec::new(),
                };
                if handled {
                    self.handled_stops.insert(tid);
                }
                if !new_events.is_empty() {
                    if matches!(stop, Stop::Software { .. }) {
                        self.trace.rewind_software_stops()?;
                    }
                    let callbacks = new_events.iter().any(|event| {
                        !matches!(
                            event,
                            Event::Signal {
                                callback: false,
                                ..
                            }
                        )
                    });
                    events.extend(new_events);
                    if callbacks {
                        self.callbacks.insert(tid);
                    } else {
                        self.paused.insert(tid);
                    }
                    continue;
                }
            }
            if !self.paused.contains(&tid) && !self.traced(tid) {
                self.resume(tid)?;
            }
        }
        if let Some(tid) = self.next_software_thread() {
            let new_events = self.observe_instruction(tid)?;
            if !new_events.is_empty() {
                self.callbacks.insert(tid);
                events.extend(new_events);
            }
        }
        Ok(events)
    }

    fn hardware_hits(
        &mut self,
        tid: i32,
        slots: u64,
        address: Option<u64>,
    ) -> Result<(Vec<Event>, bool)> {
        let points: Vec<_> = self
            .slots(tid)
            .into_iter()
            .enumerate()
            .filter(|(index, (_, point))| {
                if cfg!(target_arch = "x86_64") {
                    slots & (1 << index) != 0
                } else {
                    address.is_some_and(|at| match point.kind {
                        Kind::Watch { length, .. } => at
                            .checked_sub(point.address)
                            .is_some_and(|offset| offset < length as u64),
                        _ => at == point.address,
                    })
                }
            })
            .map(|(_, point)| point)
            .collect();
        let mut hits: Vec<_> = points
            .into_iter()
            .map(|(id, point)| {
                let watch = match point.kind {
                    Kind::Watch { length, access } if cfg!(target_arch = "aarch64") => {
                        Some(WatchHit::new(length, access, None, None))
                    }
                    Kind::Watch { length, access } => {
                        Some(self.watch_hit(id, point.address, length, access))
                    }
                    _ => None,
                };
                Event::Breakpoint {
                    tid,
                    id,
                    address: point.address,
                    watch,
                }
            })
            .collect();
        let step = cfg!(target_arch = "aarch64")
            && hits
                .iter()
                .any(|hit| matches!(hit, Event::Breakpoint { watch: Some(_), .. }));
        if step {
            self.with_frozen(|live| {
                // ARM reports the watched instruction before it accesses memory.
                for hit in &mut hits {
                    if let Event::Breakpoint {
                        address,
                        watch: Some(watch),
                        ..
                    } = hit
                    {
                        watch.before = live.trace.read_word(*address, watch.length).ok();
                    }
                }
                breakpoint::disarm(tid)?;
                let stopped = live.trace.step_one(tid, Instant::now() + DEADLINE);
                if live
                    .trace
                    .threads
                    .get(&tid)
                    .is_some_and(|thread| thread.stop.is_some())
                    && !live.trace.exec_observed()
                {
                    live.program(tid)?;
                }
                if matches!(stopped?, Some(Stop::Step)) {
                    for hit in &mut hits {
                        if let Event::Breakpoint {
                            address,
                            watch: Some(watch),
                            ..
                        } = hit
                        {
                            watch.after = live.trace.read_word(*address, watch.length).ok();
                            if watch.access.is_none()
                                && watch.before.zip(watch.after).is_some_and(|(a, b)| a != b)
                            {
                                watch.access = Some("write");
                            }
                        }
                    }
                }
                Ok(())
            })?;
        }
        Ok((hits, step))
    }

    fn watch_hit(
        &mut self,
        id: u32,
        address: u64,
        length: usize,
        configured: WatchAccess,
    ) -> WatchHit {
        let current = self.trace.read_word(address, length).ok();
        let before = self.watch_values.get(&id).copied();
        if let Some(value) = current {
            self.watch_values.insert(id, value);
        }
        WatchHit::new(length, configured, before, current)
    }

    fn traced(&self, tid: i32) -> bool {
        self.branch_record.contains_key(&tid)
            || self.points.values().any(|p| {
                p.active
                    && p.software_watch
                    && p.thread.is_none_or(|(target, identity)| {
                        target == tid && self.trace.threads[&tid].identity == identity
                    })
            })
    }

    pub(super) fn software_step_ready(&self) -> bool {
        self.trace.threads.iter().any(|(&tid, thread)| {
            thread.stop.is_some()
                && !self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
                && self.traced(tid)
        })
    }

    fn next_software_thread(&mut self) -> Option<i32> {
        let eligible = |&&tid: &&i32| {
            !self.paused.contains(&tid)
                && !self.callbacks.contains(&tid)
                && !self.trace.stepping(tid)
                && self.traced(tid)
        };
        let threads = self.trace.threads.keys();
        let tid = threads
            .clone()
            .filter(eligible)
            .copied()
            .find(|&tid| tid > self.last_software_tid)
            .or_else(|| threads.filter(eligible).copied().next())?;
        self.last_software_tid = tid;
        Some(tid)
    }

    fn observe_instruction(&mut self, tid: i32) -> Result<Vec<Event>> {
        self.with_frozen(|live| {
            let stop = live.trace.threads[&tid].stop;
            let deadline = Instant::now() + DEADLINE;
            // Give pending delivery and hardware stops their normal event handling.
            if !matches!(
                stop,
                Some(Stop::Interrupt | Stop::Step | Stop::ExecBoundary)
            ) {
                if live.handled_stops.contains(&tid) {
                    live.resume(tid)?;
                }
                return Ok(Vec::new());
            }
            let state = regs::read(tid)?;
            let pc = state.stack.get(regs::PC)?;
            let decoded = super::instruction::decode(&live.trace,pc,&state).ok();
            let identity = live.identity(tid)?;
            let watched: Vec<_> = live
                .points
                .iter()
                .filter(|(_, p)| {
                    p.active && p.software_watch
                        && p.thread.is_none_or(|target| target == (tid, identity))
                })
                .filter_map(|(&id, p)| {
                    let Kind::Watch { length, access } = p.kind else { return None; };
                    Some((id,p.address,length,access,live.trace.read_word(p.address,length).ok()?))
                })
                .collect();
            let stop = live.trace.step_one(tid, deadline);
            live.handled_stops.remove(&tid);
            if live.trace.stepping(tid) && Instant::now() >= deadline { return Ok(Vec::new()); }
            if !matches!(stop?,Some(Stop::Step)) { return Ok(Vec::new()); }
            if let Some((_,all)) = live.branch_record.get(&tid)
                && let Some(insn) = &decoded
                && insn.flow.is_branch()
                && live.branches.len() < 256
                && let Ok((next, _)) = regs::pc_sp(tid)
            {
                let mut registers = state.general;
                if !all {
                    registers.retain(|name,_| insn.registers.contains(name)
                        || matches!(name.as_str(),"rip"|"pc"|"eflags"|"pstate"));
                }
                live.branches.push(json!({"kind":"branch","tid":tid,"pc":hex(pc),"nextPc":hex(next),
                    "taken":next != pc + insn.length as u64,"mnemonic":insn.mnemonic,"registers":registers}));
            }
            let mut events = Vec::new();
            for (id,address,length,configured,before) in watched {
                let after = live.trace.read_word(address,length).ok();
                let memory = decoded.iter().flat_map(|insn|&insn.memory).filter(|access|access.overlaps(address,length));
                let read = memory.clone().any(|access|access.reads());
                let write = after.is_some_and(|after|after != before) || memory.clone().any(|access|access.writes());
                let access = match configured {
                    WatchAccess::Read if read => Some("read"),
                    WatchAccess::Write | WatchAccess::ReadWrite if write => Some("write"),
                    WatchAccess::ReadWrite if read => Some("read"),
                    _ => None,
                };
                if access.is_some() {
                    events.push(Event::Breakpoint {tid,id,address,watch:Some(WatchHit {length,before:Some(before),after,access})});
                }
            }
            Ok(events)
        })
    }

    pub fn take_branches(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.branches)
    }

    pub fn finish_callback(&mut self, tid: i32, pause: Option<bool>, pass: Option<bool>) {
        self.callbacks.remove(&tid);
        self.suppress.remove(&tid);
        if let Some(thread) = self.trace.threads.get_mut(&tid) {
            let signal = matches!(
                thread.stop,
                Some(Stop::Delivery(_) | Stop::UnnamedDelivery(_))
            );
            let pause = if signal && pass != Some(true) {
                pause.or(Some(true))
            } else {
                pause
            };
            match pause {
                Some(true) => {
                    self.paused.insert(tid);
                }
                Some(false) => {
                    self.paused.remove(&tid);
                }
                None => {}
            }
            if signal && pass == Some(false) {
                thread.stop = Some(Stop::Interrupt);
            }
        }
    }

    fn close(&mut self) -> Result<()> {
        self.close_with_signal_delivery(true)
    }

    pub(super) fn kill_and_detach(&mut self, signal: i32) -> Result<bool> {
        self.verify()?;
        let fd = Errno::result(unsafe { libc::syscall(libc::SYS_pidfd_open, self.pid, 0) })?;
        let pidfd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        self.verify()?;
        let cleanup = self.close_with_signal_delivery(false);
        let delivery = Errno::result(unsafe {
            libc::syscall(
                libc::SYS_pidfd_send_signal,
                pidfd.as_raw_fd(),
                signal,
                std::ptr::null::<libc::siginfo_t>(),
                0,
            )
        });
        match delivery {
            Err(Errno::ESRCH) => cleanup.map(|()| true),
            Ok(_) => {
                cleanup?;
                let mut poll = libc::pollfd {
                    fd: pidfd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // The process descriptor becomes readable once termination is confirmed.
                let timeout = if signal == libc::SIGKILL { 100 } else { 0 };
                Ok(unsafe { libc::poll(&mut poll, 1, timeout) } > 0
                    && poll.revents & libc::POLLIN != 0)
            }
            Err(issue) => Err(issue.into()),
        }
    }

    fn close_with_signal_delivery(&mut self, deliver_signals: bool) -> Result<()> {
        if let Some(point) = self.temporary
            && matches!(point.trap, ReturnTrap::Scratch)
        {
            if self.trace.threads.contains_key(&point.tid) {
                self.trace
                    .stop_thread(point.tid, Instant::now() + DEADLINE)?;
            }
            self.clear_return_point(point)?;
        }
        self.release_scratch();
        let cleanup = self.trace.close_with_signal_delivery(deliver_signals);
        if self.launched {
            let pid = Pid::from_raw(self.pid);
            if self.trace.exit.is_none() {
                let mut stdio = self.trace.take_output()?;
                if let Some(io) = &mut stdio {
                    let _ = io.drain();
                    self.trace.stdio = Some(io.archive_output());
                }
                let _ = thread::Builder::new()
                    .name("aidbg-reap".into())
                    .spawn(move || {
                        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
                        if let Some(io) = &mut stdio {
                            io.close_input();
                            while matches!(
                                waitpid(pid, Some(WaitPidFlag::WNOHANG)),
                                Ok(WaitStatus::StillAlive) | Err(Errno::EINTR)
                            ) {
                                let _ = io.drain();
                                thread::sleep(Duration::from_millis(20));
                            }
                        } else {
                            while matches!(waitpid(pid, None), Err(Errno::EINTR)) {}
                        }
                    });
            }
            self.launched = false;
        }
        if cleanup.ok() {
            Ok(())
        } else {
            Err(error(format!(
                "ptrace cleanup: {}",
                serde_json::to_string(&cleanup)?
            )))
        }
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

impl Target {
    pub(super) fn open_core(
        args: OpenCoreRequest,
        check: &impl Fn() -> Result<()>,
    ) -> Result<(Arc<Core>, Value)> {
        let path = Path::new(&args.path);
        if !path.is_absolute() {
            return Err(error("core_open requires an absolute server path"));
        }
        check()?;
        let core = core::open_path(path, check)?;
        let (target, info) = Core::open(
            "session-core".into(),
            path,
            core,
            CoreSymbols {
                executable: args.executable.map(PathBuf::from),
                debug_symbols: args.debug_symbols.map(PathBuf::from),
            },
            true,
            check,
        )?;
        check()?;
        let mut info = serde_json::to_value(info)?;
        if let Some(path) = &args.btf {
            info["btf"] = target.attach_btf(Path::new(path))?;
        }
        Ok((Arc::new(target), info))
    }

    pub(super) fn elf_info(target: Option<&Self>, args: &ElfInfoRequest) -> Result<Value> {
        elf_inspect::validate(args)?;
        if let Some(path) = &args.path {
            let file = core::open_path(Path::new(path), &|| Ok(()))
                .map_err(|issue| error(format!("elf_info: {path}: {issue}")))?;
            let mut result = Self::inspect_elf_file(&file)?.query(args, None)?;
            result["path"] = json!(path);
            return Ok(result);
        }
        if let Some(name) = &args.module {
            return match target {
                Some(Self::Live(live)) => live.elf_info(name, args),
                _ => Err(error("elf_info module requires a live target")),
            };
        }
        match target {
            Some(Self::Core(core)) if args.view.as_deref().unwrap_or("summary") == "summary" => {
                Ok(core.elf_summary.clone())
            }
            Some(Self::Core(core)) => {
                let mut result = core.elf.query(args, None)?;
                result["path"] = core.elf_summary["path"].clone();
                Ok(result)
            }
            _ => Err(error(
                "elf_info requires a current core, an absolute server path, or a live module",
            )),
        }
    }

    fn inspect_elf_file(file: &File) -> Result<Inspection> {
        let reader = ElfFile::from_file(file.try_clone()?, Arc::default())?;
        let mut elf = Inspection::read(&reader, elf_inspect::is_kernel_core(file))?;
        drop(reader);
        elf.scan_notes(file, false);
        Ok(elf)
    }

    pub fn live(&mut self) -> Result<&mut Live> {
        match self {
            Self::Live(live) => Ok(live),
            Self::Core(_) => Err(error("NotSupport: operation requires a live target")),
        }
    }

    fn pid(&self) -> i32 {
        match self {
            Self::Live(live) => live.pid,
            Self::Core(core) => core.session_pid(),
        }
    }

    pub fn snapshot(&mut self, request: crate::rpc::SessionSnapshotRequest) -> Result<Value> {
        let crate::rpc::SessionSnapshotRequest {
            tid,
            context,
            stop_timeout_ms,
            frame_limit,
            thread_limit,
            sync_symbols,
        } = request;
        let limit = frame_limit.unwrap_or(64) as usize;
        let thread_limit = thread_limit.map(|n| n as usize);
        let stop_timeout_ms = stop_timeout_ms.unwrap_or(1000);
        if stop_timeout_ms > 1000 || !(1..=64).contains(&limit) || thread_limit == Some(0) {
            return Err(error(
                "snapshot requires a stop budget of 0..=1000 ms, a frame limit of 1..=64 and a positive thread limit",
            ));
        }
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT_ID: AtomicU64 = AtomicU64::new(1);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed).to_string();
        if !sync_symbols && let Self::Live(live) = self {
            return live.snapshot_raw(&id, tid, context, stop_timeout_ms, limit, thread_limit);
        }
        let mut snapshot = match self {
            Self::Live(live) => {
                live.snapshot(tid, context, stop_timeout_ms, limit, thread_limit)?
            }
            Self::Core(core) => {
                let snapshot = Self::core_snapshot(core, tid, limit, thread_limit, sync_symbols)?;
                if !sync_symbols {
                    *core.last_snapshot.lock().unwrap() = Some(core::SnapshotSelection {
                        id: id.clone(),
                        timestamp: snapshot["timestamp"].clone(),
                        tid,
                        frame_limit: limit,
                        thread_limit,
                    });
                }
                snapshot
            }
        };
        snapshot["snapshotId"] = json!(id);
        snapshot["symbolStatus"] = json!(if sync_symbols {
            "synchronized"
        } else {
            "deferred"
        });
        Ok(snapshot)
    }

    pub fn snapshot_symbols(&self, id: &str) -> Result<Value> {
        match self {
            Self::Live(live) => live.resolve_snapshot(id),
            Self::Core(core) => Self::resolve_core(core, &Self::core_capture(core, id)?),
        }
    }

    fn core_capture(core: &Core, id: &str) -> Result<core::SnapshotSelection> {
        core.last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .filter(|capture| capture.id == id)
            .cloned()
            .ok_or_else(|| error("snapshot ID expired or unknown"))
    }

    fn resolve_core(core: &Core, capture: &core::SnapshotSelection) -> Result<Value> {
        let mut snapshot = Self::core_snapshot(
            core,
            capture.tid,
            capture.frame_limit,
            capture.thread_limit,
            true,
        )?;
        snapshot["snapshotId"] = json!(capture.id);
        snapshot["timestamp"] = capture.timestamp.clone();
        snapshot["symbolStatus"] = json!("resolved");
        Ok(snapshot)
    }

    pub(super) fn resolve_in_background(
        &self,
        id: &str,
    ) -> Result<Box<dyn FnOnce() -> Result<Value> + Send>> {
        match self {
            Self::Live(live) => {
                let raw = live.raw_capture(id)?;
                let (root, dwarf, start) = (live.root.clone(), live.dwarf.clone(), live.start);
                Ok(Box::new(move || {
                    LiveSymbols {
                        root: &root,
                        dwarf: &dwarf,
                        start,
                    }
                    .resolve(&raw)
                }))
            }
            Self::Core(core) => {
                let capture = Self::core_capture(core, id)?;
                let core = Arc::clone(core);
                Ok(Box::new(move || Self::resolve_core(&core, &capture)))
            }
        }
    }

    pub(super) fn lookup_in_background(
        &self,
        request: Lookup,
    ) -> Result<Box<dyn FnOnce() -> Result<Value> + Send>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                let (pid, root, start) = (live.pid, live.root.clone(), live.start);
                let lookup: Box<dyn FnOnce() -> Result<Value> + Send> = match request {
                    Lookup::SourceLine(address) => {
                        let dwarf = live.dwarf.clone();
                        let root = root.clone();
                        Box::new(move || live_source_location(pid, &root, &dwarf, start, address))
                    }
                    Lookup::SourceLines(addresses) => {
                        let dwarf = live.dwarf.clone();
                        let root = root.clone();
                        Box::new(move || {
                            let images = LiveSymbols {
                                root: &root,
                                dwarf: &dwarf,
                                start,
                            };
                            let mut batch = None;
                            let rows = addresses
                                .into_iter()
                                .map(|address| {
                                    if let Some(line) = images.attached_source(address)? {
                                        return Ok(json!({"file":line.file,"line":line.line}));
                                    }
                                    let batch = batch.get_or_insert_with(|| {
                                        symbols::inspect::SourceBatch::new(&root)
                                    });
                                    let line = match batch {
                                        Ok(batch) => batch.line(address),
                                        Err(err) => Err(error(err.to_string())),
                                    };
                                    live_source_row(pid, address, line)
                                })
                                .collect::<Result<Vec<_>>>()?;
                            Ok(Value::Array(rows))
                        })
                    }
                    Lookup::Symbol(name) => {
                        let linked = live.linked.clone();
                        Box::new(move || Ok(json!(SymbolLookup::Live(pid, &linked).unique(&name)?)))
                    }
                };
                Ok(Box::new(move || {
                    let verify = || {
                        if procfs::start_ticks(&root).ok() == Some(start) {
                            Ok(())
                        } else {
                            Err(error("target process no longer exists"))
                        }
                    };
                    verify()?;
                    let result = lookup();
                    verify()?;
                    result
                }))
            }
            Self::Core(core) => {
                let core = Arc::clone(core);
                Ok(Box::new(move || {
                    let target = Self::Core(core);
                    match request {
                        Lookup::SourceLine(address) => target.source_location(address),
                        Lookup::SourceLines(addresses) => addresses
                            .into_iter()
                            .map(|address| target.source_location(address))
                            .collect::<Result<Vec<_>>>()
                            .map(Value::Array),
                        Lookup::Symbol(name) => Ok(json!(
                            target.with_symbol_lookup(|lookup| lookup.unique(&name))?
                        )),
                    }
                }))
            }
        }
    }
    fn core_snapshot(
        core: &Core,
        tid: Option<i32>,
        limit: usize,
        thread_limit: Option<usize>,
        symbols: bool,
    ) -> Result<Value> {
        let tids: Vec<_> = match tid {
            Some(tid) => vec![tid],
            None => core.tids().collect(),
        };
        let mut threads = Vec::new();
        let thread_count = tids.len();
        for tid in tids.into_iter().take(thread_limit.unwrap_or(usize::MAX)) {
            let frames = if symbols {
                json!(core.session_frames(tid, limit)?)
            } else {
                core.raw_snapshot_frames(tid, limit)?
            };
            let locals = if symbols {
                flatten_frame_values(&frames[0])
            } else {
                Vec::new()
            };
            threads.push(json!({"tid":tid,"registers":core.session_registers(tid,false)?,"frames":frames,"locals":locals}));
        }
        let mut snapshot = json!({"timestamp":procfs::epoch_ms(), "threads":threads,
                    "mappings":if symbols {core.session_mappings()} else {json!([])}, "threadCount":thread_count,
                    "consistency":if tid.is_some() { "thread" } else { "all-stopped" }});
        snapshot["frameLimit"] = json!(limit);
        if let Some(limit) = thread_limit
            && thread_count > limit
        {
            snapshot["threadsOmitted"] = json!(thread_count - limit);
        }
        Ok(snapshot)
    }

    pub fn read(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        Self::check_read_range(address, length)?;
        let mut bytes = vec![0; length];
        self.read_into(address, &mut bytes)?;
        Ok(bytes)
    }

    fn check_read_range(address: u64, length: usize) -> Result<()> {
        if length > MAX_MEMORY || address.checked_add(length as u64).is_none() {
            return Err(error("memory access exceeds the maximum range"));
        }
        Ok(())
    }

    pub(super) fn read_into(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        Self::check_read_range(address, bytes.len())?;
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Live(live) => {
                live.verify()?;
                live.trace.read_memory(address, bytes)
            }
            Self::Core(core) => core.read_at(address, bytes),
        }
    }

    pub fn read_prefix(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        let mut bytes = vec![0; length];
        let count = match self {
            Self::Live(live) => {
                live.verify()?;
                read_process_prefix(live.pid, address, &mut bytes, || true)?
            }
            Self::Core(core) => core.read_prefix(address, &mut bytes)?,
        };
        bytes.truncate(count);
        Ok(bytes)
    }

    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        let live = self.live()?;
        live.verify()?;
        if bytes.is_empty() {
            return Ok(());
        }
        live.trace.write_memory(address, bytes)
    }

    fn with_symbol_lookup<T>(&self, query: impl FnOnce(SymbolLookup<'_>) -> Result<T>) -> Result<T> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                let result = query(SymbolLookup::Live(live.pid, &live.linked));
                live.verify()?;
                result
            }
            Self::Core(core) => query(SymbolLookup::Core(core)),
        }
    }

    fn symbols(&self, pattern: &str, mode: SymbolMatch, limit: u32) -> Result<Value> {
        Ok(json!(self.with_symbol_lookup(|lookup| lookup.rows(pattern, mode, None, limit))?))
    }

    pub(super) fn named_symbol(&self, name: &str) -> Result<Value> {
        self.with_symbol_lookup(|lookup| lookup.unique(name))?.ok_or_else(|| {
            error(format!("symbol {name:?} was not found in loaded modules. Use fmt.modules(), then try a full C++ signature or module!symbol. For a library that has yet to load, use dbg.pendingBreakpoint(name, callback, {{module}})."))
        })
    }

    fn address(&self, arg: &Value) -> Result<u64> {
        self.address_text(
            arg.as_str()
                .ok_or_else(|| error("expected an address or symbol name"))?,
        )
    }

    pub(super) fn address_text(&self, at: &str) -> Result<u64> {
        if at.starts_with("0x") {
            parse_address_text(at)
        } else {
            parse_address(&self.named_symbol(at)?["address"])
        }
    }

    pub(super) fn symbol_at(&self, address: u64) -> Result<Option<Value>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                symbols::symbol_at(live.pid, address)
            }
            Self::Core(core) => Ok(core.symbol_at(address)),
        }
    }

    fn storage_location(&self, address: u64) -> Result<Option<Value>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                Ok(symbols::resolve(live.pid, address, &[])?.storage_location())
            }
            Self::Core(core) => core.storage_location(address),
        }
    }

    fn source_location(&self, address: u64) -> Result<Value> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                live_source_location(live.pid, &live.root, &live.dwarf, live.start, address)
            }
            Self::Core(core) => Ok(source_row(core.source_line(address)?)),
        }
    }

    pub(super) fn disassemble(
        &self,
        address: u64,
        count: usize,
        end: Option<u64>,
        annotate: bool,
    ) -> Result<Vec<disassembly::SessionInstruction>> {
        if end.is_some_and(|end| end <= address) {
            return Err(error("disassembly end must exceed its start"));
        }
        let limit = if end.is_some_and(|end| end - address <= disassembly::MAX_FUNCTION_BYTES) {
            disassembly::MAX_FUNCTION_INSTRUCTIONS
        } else {
            disassembly::MAX_INSTRUCTIONS
        };
        if !(1..=limit).contains(&count) {
            return Err(error(format!("instruction count must be in 1..={limit}")));
        }
        let instructions = match self {
            Self::Core(core) => core.disassemble(address, count, end)?,
            Self::Live(live) => {
                live.verify()?;
                let mut instructions =
                    disassembly::session_instructions(regs::ARCH, address, count, end, |bytes| {
                        Ok((live.trace.read_code_prefix(address, bytes)?, "live"))
                    })?;
                if annotate
                    && instructions.iter().any(|row| {
                        row.references.iter().any(|reference| {
                            matches!(
                                reference.kind,
                                "branch_target" | "indirect_slot" | "pc_relative" | "read"
                            )
                        })
                    })
                    && let Some(imports) = symbols::runtime_imports(live.pid, address)
                {
                    live.annotate_imports(&mut instructions, &imports);
                }
                instructions
            }
        };
        Ok(instructions)
    }

    pub(super) fn thread_ids(&self) -> Result<Vec<i32>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                Ok(live.tids())
            }
            Self::Core(core) => Ok(core.tids().collect()),
        }
    }

    pub(super) fn thread_status(&self, tid: i32) -> &'static str {
        match self {
            Self::Core(_) => "S",
            Self::Live(live) => match procfs::Status::read(&procfs::task_path(&live.root, tid))
                .ok()
                .and_then(|s| s.state())
                .as_deref()
            {
                Some("R") => "R",
                Some("D") => "D",
                Some("Z" | "X") | None => "Unexists",
                _ => "S",
            },
        }
    }

    pub(super) fn backtrace(&mut self, tid: i32, limit: usize) -> Result<Vec<SessionFrame>> {
        match self {
            Self::Live(live) => live.with_stopped(tid, |live| live.frames(tid, limit)),
            Self::Core(core) => core.session_frames(tid, limit),
        }
    }

    pub fn operation(
        &mut self,
        op: &str,
        args: Value,
        state_dir: &Path,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<Value> {
        let tid = || -> Result<i32> {
            Ok(i32::try_from(
                args["tid"]
                    .as_i64()
                    .ok_or_else(|| error("expected a thread ID"))?,
            )?)
        };
        let selector = || -> Result<Option<i32>> {
            if args["tid"] == "all" {
                Ok(None)
            } else {
                tid().map(Some)
            }
        };
        match op {
            "pid" => Ok(json!(self.pid())),
            "identity" => match self {
                Self::Live(live) => Ok(json!(live.identity(tid()?)?.to_string())),
                Self::Core(core) => {
                    let tid = tid()?;
                    if core.has_thread(tid) {
                        Ok(json!("core"))
                    } else {
                        Err(error("thread no longer exists"))
                    }
                }
            },
            "storageLocation" => Ok(json!(self.storage_location(parse_address(&args["address"])?)?)),
            "resolveStorage" => {
                let id = args["buildId"]
                    .as_str()
                    .filter(|id| id.len() <= 128 && symbols::may_be_build_id(id))
                    .ok_or_else(|| error("expected ELF build ID"))?;
                let name = args
                    .get("symbol")
                    .map(|v| {
                        v.as_str()
                            .filter(|s| !s.is_empty())
                            .ok_or_else(|| error("expected symbol name"))
                    })
                    .transpose()?;
                let offset = parse_address(&args["offset"])?;
                let instance = args.get("instance").map(parse_address).transpose()?;
                let address = match self {
                    Self::Live(live) => {
                        live.verify()?;
                        let (base, offset) = if let Some(name) = name {
                            let (base, offset) = symbols::symbol_module_offset(
                                live.pid, id, name, instance, offset,
                            )?;
                            (Some(base), offset)
                        } else {
                            (instance, offset)
                        };
                        symbols::resolve_module_offset(&live.root, id, offset, false, base)?
                    }
                    Self::Core(core) => core.resolve_storage(id, name, offset, instance)?,
                };
                // Module paths and build IDs share the underlying symbol filter. Verify the build explicitly.
                let verified = self.storage_location(address)?;
                if !verified
                    .as_ref()
                    .and_then(|v| v["buildId"].as_str())
                    .is_some_and(|actual| actual.eq_ignore_ascii_case(id))
                {
                    return Err(error(
                        "storage rule build ID mismatch; verify or migrate the rule",
                    ));
                }
                Ok(json!(hex(address)))
            }
            "resourcePressure" => {
                let live = self.live()?;
                live.verify()?;
                Ok(super::resources::pressure(&live.root, tid()?))
            }
            "rttiTypeName" => {
                let name = args["encoded"].as_str().unwrap_or_default();
                if name.is_empty()
                    || name.len() > 1024
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
                {
                    return Ok(Value::Null);
                }
                let decoded = crate::cpp_names::names(&format!("_ZTI{name}")).demangled_name;
                Ok(json!(
                    decoded
                        .as_deref()
                        .and_then(|s| s.strip_prefix("typeinfo for "))
                ))
            }
            "resourceIpc" | "resourceLocks" => {
                let live = self.live()?;
                live.verify()?;
                if op == "resourceIpc" {
                    Ok(super::resources::ipc(&live.root))
                } else {
                    Ok(super::resources::locks(
                        &live.root,
                        u32::try_from(number(&args, "fd")?)?,
                    ))
                }
            }
            "resourceContext" => {
                let live = self.live()?;
                live.verify()?;
                Ok(super::resources::context(&live.root))
            }
            "resourceThread" | "resourceMapping" => {
                let live = self.live()?;
                live.verify()?;
                if op == "resourceThread" {
                    super::resources::thread(&live.root, tid()?)
                } else {
                    super::resources::mapping(
                        &live.root,
                        parse_address(&args["address"])?,
                        args["pages"] == true,
                    )
                }
            }
            "resourceFds" => {
                let live = self.live()?;
                live.verify()?;
                let fd = args
                    .get("fd")
                    .map(|_| number(&args, "fd").and_then(|n| Ok(u32::try_from(n)?)))
                    .transpose()?;
                super::resources::descriptors(&live.root, fd)
            }
            "mappings" => match self {
                Self::Live(live) => live.mappings(),
                Self::Core(core) => Ok(core.session_mappings()),
            },
            "dataAt" => {
                let address = parse_address(&args["address"])?;
                let deadline = Instant::now() + Duration::from_millis(200);
                let live = match self {
                    Self::Core(core) => return Ok(json!(core.data_at(address, deadline))),
                    Self::Live(live) => live,
                };
                live.verify()?;
                let Some(hit) = symbols::symbol_at(live.pid, address)? else {
                    return Ok(Value::Null);
                };
                Ok(json!(symbols::inspect::live_data_at(
                    &live.root,
                    &live.trace,
                    address,
                    &hit,
                    deadline,
                )))
            }
            "symbolAt" => Ok(json!(self.symbol_at(parse_address(&args["address"])?)?)),
            "snapshot" => self.snapshot(serde_json::from_value(args)?),
            "snapshotSymbols" => self.snapshot_symbols(
                args["snapshotId"]
                    .as_str()
                    .ok_or_else(|| error("snapshotId must be a string"))?,
            ),
            "read" | "readPrefix" => {
                let length = usize::try_from(number(&args, "length")?)?;
                let address = parse_address(&args["address"])?;
                if length > MAX_MEMORY || address.checked_add(length as u64).is_none() {
                    return Err(error("memory read exceeds the maximum range"));
                }
                let result = if op == "read" {
                    self.read(address, length)
                } else {
                    self.read_prefix(address, length)
                };
                match result {
                    Ok(bytes) => Ok(json!(bytes)),
                    Err(err) if args["format"] == true => {
                        if let Self::Live(live) = self {
                            live.verify()?;
                        }
                        let local = err.is::<crate::unwind::MissingMemory>()
                            || err.downcast_ref::<nix::errno::Errno>().is_some_and(|code| {
                                matches!(*code, nix::errno::Errno::EFAULT | nix::errno::Errno::EIO)
                            })
                            || err
                                .downcast_ref::<crate::Diagnostic>()
                                .is_some_and(|diagnostic| diagnostic.code == "CORE_MEMORY_MISSING");
                        let message = err.to_string();
                        if local || message.starts_with("short remote read:") {
                            Ok(json!({"unreadable":message}))
                        } else {
                            Err(err)
                        }
                    }
                    Err(err) => Err(err),
                }
            }
            "xref" => {
                let address = |key: &str| args.get(key).map(parse_address).transpose();
                let optional_u32 = |key: &str| serde_json::from_value(args[key].clone());
                let request = SearchMemoryRequest {
                    pointer_value: Some(parse_address(&args["address"])?),
                    start: address("start")?,
                    end: address("end")?,
                    resume_from: address("resumeFrom")?,
                    instruction_references: args["instructionReferences"] == true,
                    alignment: optional_u32("alignment")?,
                    limit: optional_u32("limit")?,
                    max_scan_bytes: optional_u32("maxScanBytes")?,
                    ..Default::default()
                };
                match self {
                    Self::Live(live) => {
                        live.verify()?;
                        core::memory::search_live(live.pid, &request)
                    }
                    Self::Core(core) => core.search_memory(&request),
                }
            }
            "write" => {
                let bytes = serde_json::from_value::<Vec<u8>>(args["bytes"].clone())?;
                if bytes.len() > MAX_MEMORY {
                    return Err(error("memory write exceeds the maximum range"));
                }
                self.write(parse_address(&args["address"])?, &bytes)?;
                Ok(Value::Null)
            }
            "registers" => match self {
                Self::Live(live) => {
                    live.with_stopped(tid()?, |_| regs::api_read(tid()?, args["full"] == true))
                }
                Self::Core(core) => core.session_registers(tid()?, args["full"] == true),
            },
            "writeRegisters" => {
                self.live()?
                    .with_stopped(tid()?, |_| regs::api_write(tid()?, &args["values"]))?;
                Ok(Value::Null)
            }
            "locals" => match self {
                Self::Live(live) => {
                    let tid = tid()?;
                    live.with_stopped(tid, |live| {
                        let values =
                            live.frame_values(regs::read(tid)?.stack, Instant::now() + DEADLINE)?;
                        Ok(json!(flatten_frame_values(&values)))
                    })
                }
                Self::Core(core) => Ok(json!(flatten_frame_values(
                    &core.session_top_values(tid()?, Instant::now() + DEADLINE)?
                ))),
            },
            "eval" => {
                let text = args["expr"]
                    .as_str()
                    .ok_or_else(|| error("expected expression"))?;
                let tid = tid()?;
                let frame = usize::try_from(args["frame"].as_u64().unwrap_or_default())?;
                if let Some((name, arguments)) = inferior_expression(text) {
                    if frame != 0 {
                        return Err(error(
                            "Inferior function calls require frame 0. Select frame 0 to call a function.",
                        ));
                    }
                    return self.evaluate_call(tid, name, &arguments);
                }
                let report = match self {
                    Self::Live(live) => {
                        live.with_stopped(tid, |live| live.evaluate(tid, text.into(), frame))?
                    }
                    Self::Core(core) => core.inspect(
                        text,
                        &format!("session-core:{tid}:{frame}"),
                        Instant::now() + DEADLINE,
                        None,
                    ),
                };
                evaluation(report)
            }
            "typeOfVar" => {
                let name = args["name"]
                    .as_str()
                    .filter(|name| !name.is_empty() && name.len() <= 1024)
                    .ok_or_else(|| error("expected a variable name"))?;
                let tid = if args["tid"].is_null() {
                    self.pid()
                } else {
                    tid()?
                };
                let index = args["frame"].as_u64().unwrap_or_default() as usize;
                let local_only = args["localOnly"] == true;
                let deadline = Instant::now() + DEADLINE;
                let graph = match self {
                    Self::Live(live) => live.with_stopped(tid, |live| {
                        let Some(registers) = live.frame_registers(tid, index, deadline)? else {
                            return Ok(None);
                        };
                        let pc = registers.get(regs::PC)?;
                        for attached in live.dwarf.iter().rev() {
                            if let Some(link) = attached.link_address(pc)
                                && let Some(graph) = attached.image.scoped_variable_type_graph(
                                    name,
                                    Some(link),
                                    local_only,
                                    deadline,
                                )?
                            {
                                return Ok(Some(graph));
                            }
                        }
                        symbols::inspect::variable_type_at_pc(
                            &live.root, pc, name, local_only, deadline,
                        )
                    }),
                    Self::Core(core) => {
                        core.session_variable_type(tid, index, name, local_only, deadline)
                    }
                };
                match graph {
                    Ok(graph) => Ok(json!({"graph":graph})),
                    Err(err) if symbols::inspect::variable_query_limited(err.as_ref()) => {
                        Ok(json!({"diagnostic": format!("typeOfVar({name}): {err}")}))
                    }
                    Err(err) => Err(err),
                }
            }
            "pause" => Ok(json!(self.live()?.pause(selector()?)?)),
            "continue" => {
                self.live()?.continue_threads(selector()?)?;
                Ok(Value::Null)
            }
            "catchSyscall" => {
                let scope = selector()?;
                let live = self.live()?;
                let update = |live: &mut Live| {
                    if args["phase"].is_null() {
                        live.syscall_catches.remove(&scope);
                        if let Some(tid) = scope {
                            live.trace.syscall_threads.remove(&tid);
                            if !live.trace.syscall_all {
                                live.syscall_entries.remove(&tid);
                            }
                        } else {
                            live.trace.syscall_all = false;
                            live.syscall_entries
                                .retain(|tid, _| live.trace.syscall_threads.contains(tid));
                        }
                    } else {
                        let catch = super::syscalls::Catch::parse(&args)?;
                        if live.syscall_catches.is_empty() {
                            super::syscalls::verify_supported(scope.unwrap_or(live.pid))?;
                        }
                        live.syscall_catches.insert(scope, catch);
                        if let Some(tid) = scope {
                            live.trace.syscall_threads.insert(tid);
                        } else {
                            live.trace.syscall_all = true;
                        }
                    }
                    Ok(Value::Null)
                };
                match scope {
                    Some(tid) => live.with_stopped(tid, update),
                    None => live.with_frozen(update),
                }
            }
            "detach" => {
                self.live()?.close()?;
                Ok(Value::Null)
            }
            "syscall" => {
                let number = parse_address(&args["number"])?;
                let words = args["args"]
                    .as_array()
                    .ok_or_else(|| error("expected syscall arguments"))?
                    .iter()
                    .map(parse_address)
                    .collect::<Result<Vec<_>>>()?;
                let result = self.live()?.syscall(tid()?, number, &words)?;
                Ok(json!([(result as i64).to_string()]))
            }
            "stdio" => {
                let live = self.live()?;
                let io = live.trace.stdio.as_mut().ok_or_else(|| {
                    error("NotSupport: process I/O is only available for launched targets")
                })?;
                Ok(match args["operation"].as_str() {
                    Some("stdout") => io.read(0),
                    Some("stderr") => io.read(1),
                    Some("combined") => io.read(2),
                    Some("write") => json!(
                        io.write(
                            args["data"]
                                .as_str()
                                .ok_or_else(|| error("stdin accepts a string"))?
                        )?
                    ),
                    Some("close") => {
                        io.close_input();
                        Value::Null
                    }
                    _ => return Err(error("unknown process I/O operation")),
                })
            }
            "prepareScratchPad" => {
                self.live()?.prepare_scratch(None)?;
                Ok(Value::Null)
            }
            "allocate" | "free" | "protect" => self.live()?.memory_operation(tid()?, op, &args),
            "call" => self.live()?.call(tid()?, &args),
            "prepare" => {
                if let Self::Live(live) = self {
                    live.verify()?;
                    symbols::inspect::warm_dwarf(live.pid);
                    live.prepare_scratch(None)?;
                }
                Ok(Value::Null)
            }
            "lineToAddr" => {
                let file = Path::new(
                    args["file"]
                        .as_str()
                        .ok_or_else(|| error("expected a source path"))?,
                );
                let line = number(&args, "line")?;
                if file.as_os_str().is_empty() || file.as_os_str().len() > 4096 || line == 0 {
                    return Err(error("expected a source path and a positive line number"));
                }
                let address = match self {
                    Self::Live(live) => {
                        live.verify()?;
                        let mut attached_addresses = BTreeSet::new();
                        for attached in &live.dwarf {
                            for link in attached.image.line_addresses(file, line)? {
                                attached_addresses.extend(attached.runtime_address(link));
                            }
                        }
                        if !attached_addresses.is_empty() {
                            return Ok(json!(
                                (attached_addresses.len() == 1)
                                    .then(|| hex(*attached_addresses.first().unwrap()))
                            ));
                        }
                        match symbols::breakpoint_line(&live.root, file, line, None, None) {
                            Ok(site) => Some(site.address),
                            Err(err)
                                if err.downcast_ref::<crate::Diagnostic>().is_some_and(
                                    |diagnostic| diagnostic.code == "LINE_UNAVAILABLE",
                                ) =>
                            {
                                None
                            }
                            Err(err) => return Err(err),
                        }
                    }
                    Self::Core(core) => core.script_line_address(file, line)?,
                };
                Ok(json!(address.map(hex)))
            }
            "listSource" => {
                let radius = args["radius"].as_u64().unwrap_or(5);
                if radius > 50 {
                    return Err(error("source context must be between 0 and 50 lines"));
                }
                list_source(
                    self.source_location(parse_address(&args["address"])?)?,
                    radius,
                    args["sourcePaths"].as_array().map_or(&[], Vec::as_slice),
                )
            }
            "address" => Ok(json!(hex(self.address(&args["at"])?))),
            "symbolPage" => {
                let cursor = if args["cursor"].is_null() {
                    symbols::script_page::Cursor::default()
                } else {
                    serde_json::from_value(args["cursor"].clone())?
                };
                let (items, next) = match self {
                    Self::Live(live) => {
                        live.verify()?;
                        symbols::script_page::live(live.pid, cursor)?
                    }
                    Self::Core(core) => core.script_symbols(cursor)?,
                };
                Ok(json!({"items":items,"next":next}))
            }
            "linkedSymbols" => Ok(match self {
                Self::Live(live) => {
                    live.verify()?;
                    json!(
                        live.linked
                            .iter()
                            .flat_map(|(_, symbols)| symbols.iter())
                            .collect::<Vec<_>>()
                    )
                }
                Self::Core(_) => json!([]),
            }),
            "exactSymbols" => {
                let name = args["name"]
                    .as_str()
                    .ok_or_else(|| error("expected symbol name"))?;
                self.symbols(name, SymbolMatch::Exact, 2)
            }
            "sameNameSymbols" => {
                let name = args["name"]
                    .as_str()
                    .ok_or_else(|| error("expected a symbol name"))?;
                let limit = u32::try_from(number(&args, "limit")?)?;
                Ok(json!(self.with_symbol_lookup(|lookup| lookup.all_named(name, limit))?))
            }
            "assemble" => Ok(serde_json::to_value(code::assemble(
                self.address(&args["at"])?,
                args["src"]
                    .as_str()
                    .ok_or_else(|| error("expected assembly source"))?,
            )?)?),
            "addPoint" => {
                let address = self.address(&args["at"])?;
                self.live()?.add_point(
                    number(&args, "id")? as u32,
                    args["kind"].as_str().unwrap_or_default(),
                    address,
                    &args,
                )?;
                Ok(json!(hex(address)))
            }
            "point" => {
                let live = self.live()?;
                let id = number(&args, "id")? as u32;
                let remove = args["remove"] == true;
                let enable = args["enable"] == true;
                if live.pending_points.contains_key(&id) {
                    if !enable && live.points.contains_key(&id) {
                        live.update_point(id, None)?;
                    }
                    if remove {
                        live.pending_points.remove(&id);
                    } else {
                        let pending = live.pending_points.get_mut(&id).unwrap();
                        pending.enabled = enable;
                        if !enable {
                            pending.site = None;
                        } else {
                            live.refresh_pending_points()?;
                        }
                    }
                    return Ok(Value::Null);
                }
                let existing = live
                    .points
                    .get(&id)
                    .copied()
                    .ok_or_else(|| error("breakpoint no longer exists"))?;
                if enable
                    && !existing.active
                    && existing.kind == Kind::Software
                    && live.points.values().any(|point| {
                        point.active
                            && point.address == existing.address
                            && point.kind == Kind::Software
                    })
                {
                    return Err(error(
                        "a software breakpoint is already installed at this address",
                    ));
                }
                live.update_point(
                    id,
                    (!remove).then_some(Point {
                        active: enable,
                        ..existing
                    }),
                )?;
                Ok(Value::Null)
            }
            "addPendingPoint" => {
                let live = self.live()?;
                let id = u32::try_from(number(&args, "id")?)?;
                let name = args["name"]
                    .as_str()
                    .filter(|name| !name.is_empty() && name.len() <= 1024)
                    .ok_or_else(|| error("expected a symbol name of up to 1024 bytes"))?;
                let module = serde_json::from_value(args["module"].clone())?;
                live.register_pending_point(id, name, module)?;
                Ok(Value::Null)
            }
            "pendingPointAddress" => {
                let live = self.live()?;
                let id = u32::try_from(number(&args, "id")?)?;
                Ok(json!(
                    live.pending_points
                        .get(&id)
                        .and_then(|point| point.site.as_ref())
                        .map(|site| hex(site.address))
                ))
            }
            "stepPc" => {
                let tid = tid()?;
                self.live()?
                    .with_stopped(tid, |live| Ok(json!(hex(live.step_position(tid)?.0))))
            }
            "step" => {
                let live = self.live()?;
                let tid = tid()?;
                live.stop_sequences.remove(&tid);
                live.step(tid, &args)
            }
            "recordBranch" => {
                let tid = tid()?;
                let live = self.live()?;
                let identity = live.identity(tid)?;
                live.branch_record
                    .insert(tid, (identity, args["allReg"] == true));
                Ok(Value::Null)
            }
            "preventOtherStops" => {
                let tid = tid()?;
                let live = self.live()?;
                if live.callbacks.contains(&tid) {
                    live.suppress.insert(tid);
                }
                Ok(Value::Null)
            }
            "linkObjAt" => {
                if let Self::Core(_) = self {
                    return Err(error("NotSupport: linking requires a live target"));
                }
                let path = Path::new(
                    args["path"]
                        .as_str()
                        .ok_or_else(|| error("expected object file path"))?,
                );
                let base = parse_address(&args["address"])?;
                let (image, symbols) = super::link::relocate(path, base, |name| {
                    let rows = self.symbols(name, SymbolMatch::Exact, 2)?;
                    match rows.as_array().unwrap().as_slice() {
                        [] => Ok(None),
                        [symbol] => parse_address(&symbol["address"]).map(Some),
                        _ => Err(error(format!("ambiguous external object symbol {name}"))),
                    }
                })?;
                let live = self.live()?;
                let end = base + image.len() as u64;
                live.with_frozen(|live| {
                    if !modules::mapping_at(&live.root, base)?.is_some_and(|map| {
                        map.perms.as_bytes().get(1) == Some(&b'w') && end <= map.end
                    }) {
                        return Err(error(
                            "linked object must fit in one writable target mapping",
                        ));
                    }
                    live.trace.write_memory(base, &image)?;
                    live.linked
                        .retain(|(range, _)| range.end <= base || range.start >= end);
                    live.linked.push((base..end, symbols.into()));
                    Ok(())
                })?;
                Ok(Value::Null)
            }
            "coredump" => {
                let path = Path::new(
                    args["path"]
                        .as_str()
                        .ok_or_else(|| error("expected a core output path"))?,
                );
                self.live()?.coredump(
                    path,
                    args["kind"].as_str().unwrap_or_default(),
                    state_dir,
                    cancelled,
                )?;
                Ok(Value::Null)
            }
            "attachBtf" => {
                let file = args["file"].as_str().ok_or_else(|| error("expected a BTF path"))?;
                match self {
                    Self::Core(core) => core.attach_btf(Path::new(file)),
                    Self::Live(_) => Err(error("NotSupport: BTF requires a core target")),
                }
            }
            "btfTypeById" => {
                let id = u32::try_from(number(&args, "id")?)?;
                let source = args["source"].as_str().ok_or_else(|| error("expected a BTF source ID"))?;
                match self {
                    Self::Core(core) => Ok(json!(core.btf_type_by_id(id, source)?)),
                    Self::Live(_) => Err(error("NotSupport: BTF requires a core target")),
                }
            }
            "fromBtf" => Ok(json!(
                self.type_source().resolve_btf_type(
                    args["name"]
                        .as_str()
                        .ok_or_else(|| error("expected a BTF type name"))?,
                )?
            )),
            "attachDwarf" => {
                let file = args["file"]
                    .as_str()
                    .filter(|file| !file.is_empty())
                    .ok_or_else(|| error("expected DWARF file path"))?;
                let path = fs::canonicalize(file)?;
                let dwarf = match self {
                    Self::Live(live) => {
                        live.verify()?;
                        let dwarf = super::dwarf::AttachedDwarf::load(
                            path.clone(),
                            &args["position"],
                            |object, path| {
                                super::dwarf::infer_bias(
                                    &live.root,
                                    object,
                                    path,
                                    Instant::now() + DEADLINE,
                                )
                            },
                        )?;
                        dwarf
                    }
                    Self::Core(core) => {
                        let dwarf = super::dwarf::AttachedDwarf::load(
                            path.clone(),
                            &args["position"],
                            |object, path| core.infer_dwarf_bias(object, path),
                        )?;
                        dwarf
                    }
                };
                let mut core_guard;
                let files = match self {
                    Self::Live(live) => &mut live.dwarf,
                    Self::Core(core) => {
                        core_guard = core.attached_dwarf.write().unwrap();
                        &mut *core_guard
                    }
                };
                if files.len() >= 8 && !files.iter().any(|d| d.image.path == path) {
                    return Err(error("too many attached DWARF files"));
                }
                files.retain(|dwarf| dwarf.image.path != path);
                files.push(dwarf);
                Ok(Value::Null)
            }
            "fromDwarf" => Ok(json!(
                self.type_source().resolve_dwarf_type(
                    args["name"]
                        .as_str()
                        .ok_or_else(|| error("expected DWARF type name"))?,
                )?
            )),
            "types" => {
                let offset = args["offset"].as_u64().unwrap_or(0) as usize;
                let rows = self.type_source().type_graphs(
                    args["pattern"].as_str().unwrap_or("*"),
                    symbols::inspect::type_graph::TypeNameMatch::from_exact(args["exact"] == true),
                    args["typesOnly"] != true,
                    offset,
                    33,
                    args["module"].as_str(),
                )?;
                Ok(
                    json!({"items":rows.iter().take(32).map(|(name,graph)|json!({"name":name,"module":graph.module,"size":graph.size(),"graph":graph})).collect::<Vec<_>>(),
                          "next_offset":(rows.len()>32).then_some(offset+32)}),
                )
            }
            _ => Err(error(format!("NotSupport: {op}"))),
        }
    }

    fn evaluate_call(&mut self, tid: i32, name: &str, expressions: &[&str]) -> Result<Value> {
        if matches!(self, Self::Core(_)) {
            return Err(error("NotSupport: inferior calls require a live target"));
        }
        let mut graphs = self.type_source().type_graphs(
            name,
            symbols::inspect::type_graph::TypeNameMatch::Exact,
            true,
            0,
            2,
            None,
        )?;
        if graphs.len() != 1 {
            return Err(error(
                "inferior call requires a unique DWARF function declaration",
            ));
        }
        let graph = graphs.pop().unwrap().1;
        let (signature, returns, variadic) = graph.signature().ok_or_else(|| {
            error("NotSupport: inferior call requires scalar or pointer arguments")
        })?;
        if expressions.len() < signature.len()
            || (!variadic && expressions.len() != signature.len())
        {
            return Err(error("incorrect C argument count"));
        }
        let rows = self.symbols(name, SymbolMatch::Exact, 2)?;
        let [symbol] = rows.as_array().unwrap().as_slice() else {
            return Err(error("inferior call requires a unique function symbol"));
        };
        let live = self.live()?;
        let mut arguments = Vec::new();
        for (index, expression) in expressions.iter().enumerate() {
            let value = if let Ok(integer) = parse_c_integer(expression) {
                Value::String(integer.to_string())
            } else if let Ok(float) = expression.parse::<f64>() {
                json!(float)
            } else {
                live.with_stopped(tid, |live| {
                    evaluation(live.evaluate(tid, (*expression).into(), 0)?)
                })?["value"]
                    .clone()
            };
            let kind =
                signature
                    .get(index)
                    .copied()
                    .unwrap_or(if value.is_f64() { "f64" } else { "i32" });
            let bytes = encode_scalar(kind, &value)?;
            arguments.push(json!({"kind":kind,"bytes":bytes}));
        }
        let result = live.call(
            tid,
            &json!({"address":symbol["address"],"args":arguments,"returns":returns,
            "fixed":signature.len(),"variadic":variadic}),
        )?;
        let mut bytes = [0; 8];
        let raw: Vec<u8> = serde_json::from_value(result)?;
        bytes[..raw.len()].copy_from_slice(&raw);
        let value = decode_scalar(returns, bytes);
        Ok(
            json!({"type":returns,"value":value,"text":value.as_str().map_or_else(||value.to_string(),str::to_owned)}),
        )
    }

    pub(super) fn type_source(&self) -> TypeSource {
        match self {
            Self::Core(core) => TypeSource::Core(core.clone()),
            Self::Live(live) => TypeSource::Live {
                root: live.root.clone(),
                start: live.start,
                dwarf: live.dwarf.clone(),
            },
        }
    }
}

/// File-backed lookups only. The ptrace owner stays on the session thread.
pub(super) enum TypeSource {
    Core(Arc<Core>),
    Live {
        root: PathBuf,
        start: u64,
        dwarf: Vec<super::dwarf::AttachedDwarf>,
    },
}

impl TypeSource {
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
            Self::Core(core) => core.session_types(
                pattern,
                name_match,
                include_functions,
                offset,
                limit,
                deadline,
                module,
            ),
            Self::Live { root, start, dwarf } => {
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

    pub(super) fn resolve_btf_type(
        &self,
        name: &str,
    ) -> Result<symbols::inspect::type_graph::Graph> {
        match self {
            Self::Core(core) => core.btf_type(name),
            Self::Live { .. } => Err(error("NotSupport: BTF requires a core target")),
        }
    }

    pub(super) fn resolve_dwarf_type(
        &self,
        qualified: &str,
    ) -> Result<symbols::inspect::type_graph::Graph> {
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
        if matches.len() == 1 {
            return Ok(matches.pop().unwrap().1);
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
            "{reason}: {qualified:?}. Candidates: [{candidates}]. Use m.findTypes({name:?}) to list candidate names and modules, then use m.fromDwarf(\"module!Namespace::Type\") with the exact candidate name and module path."
        )))
    }
}

fn source_line_row(resolved: &Value) -> Value {
    let line = &resolved["source_line"];
    match (line["file"].as_str(), line["line"].as_u64()) {
        (Some(file), Some(line)) => json!({"file":file,"line":line}),
        _ => Value::Null,
    }
}

fn live_source_location(
    pid: i32,
    root: &Path,
    dwarf: &[super::dwarf::AttachedDwarf],
    start: u64,
    address: u64,
) -> Result<Value> {
    let images = LiveSymbols { root, dwarf, start };
    // Explicitly attached images keep precedence and their existing diagnostics.
    if let Some(line) = images.attached_source(address)? {
        return Ok(json!({"file":line.file,"line":line.line}));
    }
    live_source_row(
        pid,
        address,
        symbols::inspect::live_source_line(root, address),
    )
}

fn source_row(line: Option<symbols::Line>) -> Value {
    match line {
        Some(line) if line.line.is_some() => json!({"file":line.file,"line":line.line}),
        _ => Value::Null,
    }
}

fn live_source_row(pid: i32, address: u64, line: Result<Option<symbols::Line>>) -> Result<Value> {
    match line {
        Ok(line) => Ok(source_row(line)),
        // The direct reader supports a larger section budget than the shared cache.
        Err(_) => Ok(source_line_row(&serde_json::to_value(symbols::resolve(
            pid,
            address,
            &[],
        )?)?)),
    }
}

fn flatten_frame_values(frame: &Value) -> Vec<Value> {
    ["locals", "parameters"]
        .into_iter()
        .flat_map(|field| {
            frame[field]
                .as_object()
                .into_iter()
                .flat_map(|rows| rows.values())
        })
        .cloned()
        .collect()
}

fn list_source(location: Value, radius: u64, source_paths: &[Value]) -> Result<Value> {
    let Some((path, line)) = location["file"].as_str().zip(location["line"].as_u64()) else {
        return Ok(Value::Null);
    };
    let original = Path::new(path);
    let mut resolved = original.to_path_buf();
    for rule in source_paths {
        let from = rule["from"]
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| error("expected a source path prefix"))?;
        let to = rule["to"]
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| error("expected a source path replacement"))?;
        if let Ok(suffix) = original.strip_prefix(from) {
            resolved = Path::new(to).join(suffix);
            break;
        }
    }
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
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Value::Null),
        Err(err) => return Err(err.into()),
    };
    if !file.metadata()?.is_file() {
        return Ok(Value::Null);
    }
    const MAX_SOURCE_BYTES: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    file.take(MAX_SOURCE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_SOURCE_BYTES {
        return Err(error("source file exceeds 4 MiB"));
    }
    let lower = line.saturating_sub(radius).max(1);
    let upper = line.saturating_add(radius);
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<_> = text
        .lines()
        .enumerate()
        .map(|(index, text)| (index as u64 + 1, text))
        .skip_while(|(number, _)| *number < lower)
        .take_while(|(number, _)| *number <= upper)
        .map(|(number, text)| json!({"line":number,"text":text}))
        .collect();
    Ok(json!({"file":resolved,"originalFile":path,"line":line,"lines":lines}))
}

fn evaluation(report: Value) -> Result<Value> {
    let value = &report["result"];
    if value.is_null() {
        return Err(error(
            report["message"]
                .as_str()
                .or_else(|| report["issue"].as_str())
                .unwrap_or("expression could not be evaluated"),
        ));
    }
    let text = match &value["value"] {
        Value::String(text) => text.clone(),
        Value::Null => value["bytes"].as_str().unwrap_or("").to_owned(),
        value => value.to_string(),
    };
    Ok(json!({"type":value["type"]["name"], "value":value["value"], "text":text}))
}

fn number(args: &Value, key: &str) -> Result<u64> {
    args[key]
        .as_u64()
        .ok_or_else(|| error(format!("{key} must be a nonnegative integer")))
}

pub(super) fn parse_address(value: &Value) -> Result<u64> {
    let text = value
        .as_str()
        .ok_or_else(|| error("expected a bigint address"))?;
    parse_address_text(text)
}

pub(super) fn parse_address_text(text: &str) -> Result<u64> {
    Ok(u64::from_str_radix(
        text.strip_prefix("0x")
            .ok_or_else(|| error("expected a bigint address"))?,
        16,
    )?)
}

impl Live {
    fn step(&mut self, tid: i32, args: &Value) -> Result<Value> {
        if !self.paused.contains(&tid) && !self.callbacks.contains(&tid) {
            return Err(error(
                "thread is not controlled by the debugger. Use interrupt in GDB or await dbg.pauseThread(tid) in a script.",
            ));
        }
        let deadline = Instant::now() + DEADLINE;
        let mode = args["mode"].as_str().unwrap_or("step");
        let count = args["count"].as_u64().unwrap_or(1);
        if !(1..=10_000).contains(&count) {
            return Err(error("step count must be in 1..=10000"));
        }
        self.verify()?;
        self.identity(tid)?;
        let locked = args["locked"] == true;
        let all_stop = args["allStop"] == true;
        let execute = |live: &mut Self| {
            if all_stop && !locked {
                // GDB restarts the inferior, including siblings held by the previous stop.
                for peer in live.tids().into_iter().filter(|other| *other != tid) {
                    live.continue_threads(Some(peer))?;
                }
            }
            if mode == "step" {
                for _ in 0..count {
                    while !live.controlled_step(tid, deadline)? {}
                }
                return Ok(());
            }
            if matches!(mode, "until" | "untilFrame") {
                let target = parse_address(&args["at"])?;
                let frame_sp = (mode == "untilFrame")
                    .then(|| parse_address(&args["sp"]))
                    .transpose()?;
                return live.run_until(tid, target, frame_sp, None, locked, deadline);
            }
            if mode == "finish"
                && let Ok(rows) = live.frames_until(tid, 2, deadline)
                && let Some(caller) = rows.get(1)
                && caller.unwind_method == "cfi"
                && let Some(sp) = &caller.sp
            {
                return live.run_until(
                    tid,
                    parse_address(&json!(caller.pc))?,
                    Some(parse_address(&json!(sp))?),
                    None,
                    locked,
                    deadline,
                );
            }
            use disassembly::Flow;
            if !matches!(mode, "next" | "call" | "branch" | "finish") {
                return Err(error("unknown step mode"));
            }
            let follow = args["follow"] == true;
            let (decoder, width) = disassembly::decoder(regs::ARCH)?;
            let mut bytes = [0; 15];
            let mut remaining = count;
            loop {
                let (pc, sp) = live.step_position(tid)?;
                let got = live
                    .trace
                    .read_code_prefix(pc, &mut bytes[..width as usize])?;
                let decoded = decoder.disasm_count(&bytes[..got], pc, 1)?;
                let insn = decoded
                    .iter()
                    .next()
                    .ok_or_else(|| error("could not decode instruction"))?;
                let flow = disassembly::instruction_flow(regs::ARCH, insn.id());
                if (mode == "branch" && flow.is_branch())
                    || (mode == "call" && flow == Flow::Call && !follow)
                {
                    remaining -= 1;
                    if remaining == 0 {
                        return Ok(());
                    }
                }
                if matches!(mode, "next" | "finish") && flow == Flow::Call {
                    let return_pc = pc + insn.bytes().len() as u64;
                    let call = (mode == "next" && args["scratchpad"] == true).then_some(pc);
                    live.run_until(tid, return_pc, Some(sp), call, locked, deadline)?;
                } else if !live.controlled_step(tid, deadline)? {
                    continue;
                }
                if mode == "finish" && flow == Flow::Return {
                    return Ok(());
                }
                if mode == "next" || (mode == "call" && follow && flow == Flow::Call) {
                    remaining -= 1;
                    if remaining == 0 {
                        return Ok(());
                    }
                }
            }
        };
        let result = if locked && !all_stop {
            self.with_frozen_until(deadline, execute)
        } else {
            if locked {
                self.pause(None)?;
            }
            execute(self)
        };
        // Even an interrupted or timed-out GDB command must leave the inferior
        // stopped. Script thread control instead preserves sibling ownership.
        if all_stop && !self.trace.threads.is_empty() {
            if self.trace.threads.len() > 1 || !self.trace.threads.contains_key(&tid) {
                self.trace.freeze(Instant::now() + DEADLINE)?;
            }
            let peer = self.check_step_peers(tid, false);
            self.paused.extend(self.trace.threads.keys().copied());
            let event = match peer? {
                Some(peer) => Some(peer),
                None if result.is_err() && self.new_step_event(tid)? => Some(tid),
                None => None,
            };
            if let Some(stopped) = event
                && self.temporary.is_none()
                && !self.callbacks.contains(&stopped)
            {
                // The session tick will publish this stop into its normal event queue.
                return Ok(json!({"interrupted": stopped}));
            }
        }
        result?;
        if args["returnPc"] == true {
            return Ok(json!(hex(self.step_position(tid)?.0)));
        }
        Ok(Value::Null)
    }

    fn step_position(&self, tid: i32) -> Result<(u64, u64)> {
        let (pc, sp) = regs::pc_sp(tid)?;
        // x86 reports the address after INT3. step_software executes the original instruction.
        let pc = match self.trace.threads[&tid].stop {
            Some(Stop::Software { address, .. }) => address,
            _ => pc,
        };
        Ok((pc, sp))
    }

    fn run_until(
        &mut self,
        tid: i32,
        target: u64,
        sp: Option<u64>,
        mut call: Option<u64>,
        locked: bool,
        deadline: Instant,
    ) -> Result<()> {
        let mut fast = !self.traced(tid) && !self.suppress.contains(&tid);
        loop {
            let (pc, current_sp) = self.step_position(tid)?;
            if pc == target && sp.is_none_or(|sp| current_sp == sp) {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(error("step deadline reached"));
            }
            // Step off existing stops and recursive hits before rearming.
            let can_resume = match self.trace.threads[&tid].stop {
                Some(Stop::Step | Stop::Interrupt | Stop::ExecBoundary) => true,
                Some(Stop::Syscall) => self.handled_stops.contains(&tid),
                _ => false,
            };
            if fast && pc != target && can_resume {
                // Stepping off a user breakpoint may already have executed the call.
                let step_call = call.take().map(|at| pc == at);
                fast = self.continue_to(tid, target, sp, step_call, locked, deadline)?;
                continue;
            }
            if !fast && (self.trace.syscall_all || self.trace.syscall_threads.contains(&tid)) {
                // PTRACE_SINGLESTEP cannot deliver paired syscall stops.
                return Err(error(
                    "cannot preserve syscall capture without a temporary breakpoint; free a slot and disable instruction tracing or breakpoint suppression",
                ));
            }
            self.controlled_step(tid, deadline)?;
        }
    }

    /// Prefer thread-local slots. For a known return (not an arbitrary until
    /// address), frozen siblings also allow a temporary private code patch.
    fn continue_to(
        &mut self,
        tid: i32,
        target: u64,
        sp: Option<u64>,
        step_call: Option<bool>,
        locked: bool,
        deadline: Instant,
    ) -> Result<bool> {
        if self.temporary.is_some() {
            return Err(error(
                "previous temporary breakpoint cleanup is still pending",
            ));
        }
        let mut slots: Vec<_> = self
            .slots(tid)
            .into_iter()
            .map(|(_, point)| Some((point.address, point.kind)))
            .collect();
        if slots.contains(&Some((target, Kind::Hardware))) {
            return Ok(false);
        }
        let mut point = ReturnPoint {
            tid,
            identity: self.identity(tid)?,
            target,
            trap: ReturnTrap::Hardware(slots.len()),
        };
        slots.push(Some((target, Kind::Hardware)));
        self.programmed.remove(&tid);
        self.temporary = Some(point);
        if breakpoint::session_program(tid, &slots).is_err() {
            // A failed bank update may have disabled previously active slots.
            self.program(tid)?;
            self.temporary = None;
            let Some(sp) = sp else { return Ok(false) };
            if let Some(step_call) = step_call {
                return self.scratch_next(point, step_call, sp, locked, deadline);
            }
            return self.with_frozen_until(deadline, |live| {
                if !live.trace.patch_return(target)? {
                    return Ok(false);
                }
                point.trap = ReturnTrap::Software;
                live.temporary = Some(point);
                live.run_to_point(point, true, deadline)
            });
        }
        self.run_to_point(point, locked, deadline)
    }

    fn run_to_point(
        &mut self,
        point: ReturnPoint,
        locked: bool,
        deadline: Instant,
    ) -> Result<bool> {
        let tid = point.tid;
        self.handled_stops.remove(&tid);
        let result = self.wait_for_return_stop(tid, locked, deadline);
        if self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|t| t.stop.is_none())
        {
            self.trace.stop_thread(tid, Instant::now() + DEADLINE)?;
        }
        let hit = self.clear_return_point(point)?;
        result?;
        if hit {
            Ok(true)
        } else {
            Err(error(
                "step interrupted by a signal, breakpoint or target event",
            ))
        }
    }

    fn filtered_syscall(&mut self, tid: i32) -> Result<bool> {
        let catches = [
            self.syscall_catches.get(&Some(tid)),
            self.syscall_catches.get(&None),
        ];
        super::syscalls::consume_filtered_stop(tid, &mut self.syscall_entries, catches)
    }

    fn wait_for_return_stop(&mut self, tid: i32, locked: bool, deadline: Instant) -> Result<()> {
        loop {
            if Instant::now() >= deadline {
                return Err(error("step deadline reached"));
            }
            // Preserve the temporary slot and use PTRACE_SYSCALL when appropriate.
            self.trace.resume(tid)?;
            loop {
                self.trace.poll()?;
                self.trace.detach_foreign_children()?;
                if !locked && let Some(peer) = self.check_step_peers(tid, true)? {
                    return Err(error(format!("step interrupted by thread {peer}")));
                }
                if self
                    .trace
                    .threads
                    .get(&tid)
                    .is_none_or(|t| t.stop.is_some())
                {
                    break;
                }
                if Instant::now() >= deadline {
                    return Err(error("step deadline reached"));
                }
                self.trace.wait_for_change(deadline)?;
            }
            match self.trace.threads.get(&tid).and_then(|t| t.stop) {
                Some(Stop::Event(libc::PTRACE_EVENT_CLONE)) => continue,
                Some(Stop::Syscall) if self.filtered_syscall(tid)? => continue,
                Some(Stop::Syscall) => return Err(error("step interrupted by a syscall catch")),
                _ => return Ok(()),
            }
        }
    }

    fn new_step_event(&mut self, tid: i32) -> Result<bool> {
        if self.handled_stops.contains(&tid) {
            return Ok(false);
        }
        Ok(match self.trace.threads.get(&tid).and_then(|t| t.stop) {
            Some(Stop::Software { address }) => {
                Some(address) != self.loader_hook
                    && self.points.values().any(|p| {
                        p.active
                            && p.kind == Kind::Software
                            && p.address == address
                            && p.thread.is_none_or(|(id, _)| id == tid)
                    })
            }
            Some(Stop::Breakpoint { .. } | Stop::Delivery(_) | Stop::UnnamedDelivery(_)) => true,
            Some(Stop::Syscall) if self.filtered_syscall(tid)? => {
                self.handled_stops.insert(tid);
                false
            }
            Some(Stop::Syscall) => true,
            _ => false,
        })
    }

    // Leave user events untouched for dispatch. During a hardware run, service
    // internal syscall and clone stops so peers can still make progress.
    fn check_step_peers(&mut self, tid: i32, running: bool) -> Result<Option<i32>> {
        let stopped: Vec<_> = self
            .trace
            .threads
            .iter()
            .filter_map(|(&peer, t)| {
                if peer == tid || self.paused.contains(&peer) || self.callbacks.contains(&peer) {
                    None
                } else {
                    t.stop.map(|stop| (peer, stop, t.newborn))
                }
            })
            .collect();
        for (peer, stop, newborn) in stopped {
            if self.new_step_event(peer)? {
                return Ok(Some(peer));
            }
            if !running || self.traced(peer) {
                continue;
            }
            match stop {
                Stop::Interrupt if newborn => self.resume(peer)?,
                Stop::Event(libc::PTRACE_EVENT_CLONE) | Stop::Syscall => self.resume(peer)?,
                // Fork, exec or a shared code patch needs ordinary session handling.
                Stop::Event(_) | Stop::Software { .. } => {
                    return Err(error(format!("step interrupted by thread {peer}")));
                }
                _ => {}
            }
        }
        Ok(None)
    }

    fn clear_return_point(&mut self, point: ReturnPoint) -> Result<bool> {
        let ReturnPoint {
            tid,
            identity,
            target,
            trap,
        } = point;
        let same_thread = self
            .trace
            .threads
            .get(&tid)
            .is_some_and(|t| t.identity == identity)
            && !self.trace.exec_observed();
        if matches!(trap, ReturnTrap::Scratch) {
            let hit = same_thread && self.restore_scratch_return(tid)?;
            self.trace.redirected = None;
            self.temporary = None;
            return Ok(hit);
        }
        let ReturnTrap::Hardware(slot) = trap else {
            let hit = same_thread
                && matches!(self.trace.threads[&tid].stop, Some(Stop::Software { address }) if address == target);
            if hit {
                crate::software_breakpoint::set_pc(tid, target)?;
            }
            self.trace
                .remove_return_trap(target, Instant::now() + DEADLINE)?;
            self.temporary = None;
            if hit {
                self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
            }
            return Ok(hit);
        };
        if !same_thread {
            self.temporary = None;
            return Ok(false);
        }
        self.program(tid)?;
        self.temporary = None;
        if let Some(Stop::Breakpoint { slots, address }) = self.trace.threads[&tid].stop {
            let ours = if cfg!(target_arch = "x86_64") {
                slots == 1 << slot
            } else {
                address == Some(target)
            };
            if ours && self.step_position(tid)?.0 == target {
                self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Step);
                return Ok(true);
            }
        }
        Ok(false)
    }

    // False means that a suppressed breakpoint still has to be stepped over.
    fn controlled_step(&mut self, tid: i32, deadline: Instant) -> Result<bool> {
        let stop = self.trace.threads[&tid].stop;
        match stop {
            Some(Stop::Software { address, .. }) => {
                self.with_frozen_until(deadline, |live| {
                    live.trace.step_software(tid, address, deadline)
                })?;
            }
            Some(Stop::Breakpoint { .. }) => {
                breakpoint::disarm(tid)?;
                let stepped = self.trace.step_one(tid, deadline);
                if self
                    .trace
                    .threads
                    .get(&tid)
                    .is_some_and(|thread| thread.stop.is_some())
                {
                    self.program(tid)?;
                }
                stepped?;
            }
            _ => {
                self.trace.step_one(tid, deadline)?;
            }
        }
        self.handled_stops.remove(&tid);
        if let Some(peer) = self.check_step_peers(tid, false)? {
            return Err(error(format!("step interrupted by thread {peer}")));
        }
        if self.suppress.contains(&tid)
            && matches!(
                self.trace.threads.get(&tid).and_then(|thread| thread.stop),
                Some(Stop::Software { .. } | Stop::Breakpoint { .. })
            )
        {
            return Ok(false);
        }
        if !matches!(
            self.trace.threads.get(&tid).and_then(|thread| thread.stop),
            Some(Stop::Step | Stop::Interrupt)
        ) {
            return Err(error(
                "step interrupted by a signal, breakpoint or target exit",
            ));
        }
        Ok(true)
    }

    fn coredump(
        &mut self,
        path: &Path,
        kind: &str,
        state_dir: &Path,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        if !path.is_absolute() {
            return Err(error("coredump output must be an absolute server path"));
        }
        let mode = match kind {
            "minimal" => CoreMode::CoreLite,
            "stack-4k" => CoreMode::CoreStack4k,
            "stack" => CoreMode::CoreStack,
            "standard" => CoreMode::CoreStandard,
            "extended" => CoreMode::CoreExtended,
            "full" => CoreMode::CoreFull,
            _ => return Err(error("unknown coredump kind")),
        };
        let options =
            coredump::CaptureOptions::new(mode, coredump::DEFAULT_TIMEOUT_MS, None, None)?
                .for_process(self.start);
        self.with_frozen(|live| {
            live.trace.rewind_software_stops()?;
            let dump = coredump::prepare_with_trace(
                live.pid,
                mode,
                options,
                state_dir,
                &|| cancelled.load(std::sync::atomic::Ordering::Relaxed),
                || {},
                Some((&mut live.trace, None)),
            )?;
            let mut temp = tempfile::NamedTempFile::new_in(
                path.parent()
                    .ok_or_else(|| error("missing output directory"))?,
            )?;
            temp.write_all(&dump.header)?;
            io::copy(&mut File::open(dump.payload.path())?, &mut temp)?;
            temp.persist_noclobber(path)?;
            Ok(())
        })
    }
}

fn inferior_expression(expression: &str) -> Option<(&str, Vec<&str>)> {
    let (name, tail) = expression.trim().split_once('(')?;
    let name = name.trim();
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | ':'))
    {
        return None;
    }
    let parameters = tail.strip_suffix(')')?.trim();
    let mut depth = 0u32;
    let mut start = 0;
    let mut args = Vec::new();
    for (offset, ch) in parameters.char_indices() {
        match ch {
            '(' | '[' => depth = depth.checked_add(1)?,
            ')' | ']' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                args.push(parameters[start..offset].trim());
                start = offset + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return None;
    }
    if !parameters.is_empty() {
        args.push(parameters[start..].trim());
    }
    Some((name, args))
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

fn encode_scalar(kind: &str, value: &Value) -> Result<Vec<u8>> {
    let width = super::inferior::scalar_width(kind)?;
    let text = value
        .as_str()
        .map_or_else(|| value.to_string(), str::to_owned);
    let bits = match kind {
        "f32" => u64::from(text.parse::<f32>()?.to_bits()),
        "f64" => text.parse::<f64>()?.to_bits(),
        _ => {
            let n = parse_c_integer(&text)?;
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

fn decode_scalar(kind: &str, bytes: [u8; 8]) -> Value {
    let n = u64::from_le_bytes(bytes);
    match kind {
        "f32" => json!(f32::from_bits(n as u32)),
        "f64" => json!(f64::from_bits(n)),
        "ptr" => json!(hex(n)),
        "i64" => json!((n as i64).to_string()),
        "u64" => json!(n.to_string()),
        "i32" => json!(n as i32),
        "i16" => json!(n as i16),
        "i8" => json!(n as i8),
        "void" => Value::Null,
        _ => json!(n),
    }
}
