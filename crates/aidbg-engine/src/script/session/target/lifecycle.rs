use super::*;
impl Live {
    pub(super) fn new(
        pid: i32,
        root: PathBuf,
        start: u64,
        mut trace: Trace,
        launched: bool,
    ) -> Self {
        trace.retired = Some(Vec::new());
        Self {
            pid,
            start,
            root,
            trace,
            launched,
            raw_snapshot: None,
            batch_tid: None,
            batch_pause: None,
            exit_reported: false,

            fatal_stops: BTreeMap::new(),
            freeze_error: None,

            points: BTreeMap::new(),
            c_group:None,
            pending_points: BTreeMap::new(),
            loader_hook: None,

            syscall_catches: BTreeMap::new(),
            syscall_entries: BTreeMap::new(),
            programmed: BTreeMap::new(),
            cleanup: Default::default(),
            steps: BTreeMap::new(),
            inline_stops:BTreeMap::new(),
            step_sites: BTreeMap::new(),
            runtime_probes: Default::default(),
            stack_images: Default::default(),
            watch_values: BTreeMap::new(),

            linked: Vec::new(),
            c_types: Default::default(),
            dwarf: Vec::new(),
            auto_scratch: true,
            scratch: None,
            c_mapping: None,
            injection: None,
            call_result: None,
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
        let tracing_error = |issue| {
            let tracer = status.field("TracerPid").and_then(|s|s.parse::<i32>().ok()).filter(|&tid|tid>0);
            if let Some(tid) = tracer {
                if procfs::Status::read(&PathBuf::from(format!("/proc/{tid}")))
                    .is_ok_and(|s| s.field("Tgid")==Some(&std::process::id().to_string())) {
                    return error(format!("attach: pid {pid} already traced by this aidbg-server. Reuse the attached session or reconnect with connect({{session: <previous token>}})."));
                }
                return error(format!("attach: pid {pid} already traced by TID {tid} ({issue})"));
            }
            error(format!("attach: pid {pid}: cannot attach ({issue})"))
        };
        let mut trace = Trace::new(pid, &root, start).map_err(tracing_error)?;
        trace.monitor();
        symbols::inspect::warm_dwarf(pid);
        trace
            .freeze(Instant::now() + DEADLINE)
            .map_err(tracing_error)?;
        let mut live = Self::new(pid, root, start, trace, false);
        for t in live.trace.threads.values_mut() { t.control.hold = Some(Hold::Attach); }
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
        let (stdio, child_io) = crate::script::session::process_io::ProcessIo::new()?;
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
                    live.hold(pid, Hold::Debugger);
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

    pub(super) fn annotate_imports(
        &self,
        instructions: &mut [disassembly::SessionInstruction],
        imports: &symbols::RuntimeImports,
    ) {
        let deadline = Instant::now() + Duration::from_millis(200);
        let mut resolved = BTreeMap::new();
        let mut stubs = BTreeMap::new();
        let mut requested_slots = BTreeMap::new();
        let references = instructions.iter_mut().flat_map(|row| {
            let pc = row.address.0;
            row.references
                .iter_mut()
                .map(move |reference| (pc, reference))
        });
        for (pc, reference) in references {
            if Instant::now() >= deadline {
                break;
            }
            let target = reference.address.0;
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
                            address:aidbg_model::VAddr(address),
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
                slot:aidbg_model::VAddr(slot),
                requested: requested.to_owned(),
                plt,
                binding,
            });
        }
    }

    pub fn resume_initial(&mut self) -> Result<()> {
        if self.fatal_pending() { return Ok(()); }
        for tid in self.tids() {
            if matches!(
                self.trace.threads.get(&tid).and_then(|t| t.stop),
                Some(Stop::Interrupt | Stop::ExecBoundary)
            ) {
                self.resume(tid)?;
                self.unhold(tid);
            } else {
                // Let the normal event loop apply the policy for real stops.
                self.unhold(tid);
            }
        }
        self.trace.poll()?;
        Ok(())
    }

    pub fn execution_state(&self) -> &'static str {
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

    pub(super) fn elf_info(
        &self,
        name: &str,
        args: &ElfInfoRequest,
    ) -> Result<elf_report::ElfReport> {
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
            .map_err(|issue| error(format!("ELF inspection: {}: {issue}", path.display())))?;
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
        result.set_path(Some(path.to_string_lossy().into_owned()));
        Ok(result)
    }

    pub fn describe_status(&self) -> String {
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
        if self.cleanup_deadline().is_some() {
            writeln!(text, "Debugger cleanup pending. Retrying automatically.").unwrap();
            if let Some(e) = &self.cleanup.last_error { writeln!(text, "{e}").unwrap(); }
        }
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
        if let Some(issue) = &self.freeze_error {
            writeln!(text, "Incomplete signal freeze: {issue}").unwrap();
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
                write!(text, "  Thread {}: {reason}", row["tid"]).unwrap();
                if let Some(sequence)=row.get("sequence"){write!(text," (sequence {sequence})").unwrap()}
                text.push('\n');
            }
        }
        let grouped: BTreeSet<_> = self.points.iter()
            .filter_map(|(&id, point)| (id != point.owner).then_some(point.owner)).collect();
        for (label, watches) in [("Breakpoints", false), ("Watchpoints", true)] {
            let mut heading = false;
            let mut ordinal=BTreeMap::new();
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
                let label=if grouped.contains(&point.owner) {
                    let n=ordinal.entry(point.owner).or_insert(0);
                    *n+=1;
                    format!("{}.{}",point.owner,n)
                } else {id.to_string()};
                writeln!(
                    text,
                    "  #{label} {state} {}{:#x} hits={} ({})",
                    name.map(|name| format!("{name} at ")).unwrap_or_default(),
                    point.address,
                    self.pending_points.get(&id).map_or(point.hits, |p| p.hits),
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
        self.require_traced()?;
        self.trace.verify_identity()
    }

    pub(super) fn require_traced(&self) -> Result<()> {
        if self.trace.threads.is_empty() {
            return Err(error(
                "target process no longer exists. Check status for the last exit, then run or attach to inspect a live target.",
            ));
        }
        Ok(())
    }

    pub fn has_point(&self, id: u32) -> bool {
        self.points.contains_key(&id) || self.pending_points.contains_key(&id)
    }

    pub fn point_hit(&mut self, tid: i32, id: u32) -> Result<Option<(u32,u64)>> {
        // Another thread or location in this batch may have consumed a one-shot group.
        let Some(point) = self.points.get_mut(&id) else {
            return Ok(None);
        };
        let owner=point.owner;
        // Decide ownership before disarming a point that another
        // thread hit in the same batch. Only native GDB points retain stops.
        if point.native_gdb && let Some(thread) = self.trace.threads.get_mut(&tid) { thread.control.hold = Some(Hold::Debugger); }
        // A pending breakpoint survives unload/rebind of its concrete site.
        let count = self
            .pending_points
            .get_mut(&id)
            .map_or(&mut point.hits, |pending| &mut pending.hits);
        *count += 1;
        let hits = *count;
        if point.temporary {
            if self.pending_points.contains_key(&owner) {
                self.remove_pending_point(owner)?;
            } else {
                self.change_group(owner,true,false)?;
            }
        }
        Ok(Some((owner,hits)))
    }

    pub fn paused_stops(&self) -> Vec<Value> {
        self.stopped_tids().iter()
            .map(|tid| {
                let mut signal_name = None;
                let reason = match self.trace.threads.get(tid).and_then(|thread| thread.stop) {
                    Some(stop) if self.fatal_stops.contains_key(tid) => {
                        signal_name = delivery_number(stop).map(|n| Signal::try_from(n)
                            .map_or_else(|_| format!("SIG{n}"), |s| s.to_string()));
                        if self.freeze_error.is_some() { "fatal_signal_partial" } else { "fatal_signal" }
                    }
                    _ if self.fatal_pending() && !self.paused(*tid) && !self.owns_event_stop(*tid) => "signal_peer",
                    _ if self.cleanup.hardware.contains(&(*tid, self.trace.threads[tid].identity)) => "hardware_rollback",
                    _ if self.recovering_thread(*tid) => "step_cleanup",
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
                    _ if self.trace.threads[tid].control.hold == Some(Hold::Attach) => "attach",
                    _ => "pause",
                };
                let mut row = serde_json::to_value(Paused { tid: *tid, reason })
                    .expect("serializable Paused");
                if let Some(name) = signal_name {
                    row["signalName"] = serde_json::Value::from(name);
                    if let Some((sequence, _, _)) = self.pending_signal_snapshot(*tid) {
                        row["sequence"] = sequence.into();
                    }
                }
                row
            })
            .collect()
    }

    pub fn thread_running(&self, tid: i32) -> bool {
        self.trace.threads.get(&tid).is_some_and(|thread| thread.stop.is_none())
    }

    // A read batch is lazy: constant expressions and raw memory reads never
    // stop the target. Only adjacent reads of the same thread can share it.
    pub fn read_batch(&mut self, tid: Option<i32>) -> Result<()> {
        if self.batch_tid != tid || self.batch_pause.as_ref().is_some_and(|(_,end)| Instant::now() >= *end) {
            self.batch_tid = None;
            if let Some((scope,_)) = self.batch_pause.take() { self.release_read(scope)?; }
        }
        self.batch_tid = tid;
        Ok(())
    }

    pub(super) fn acquire_batch_read(&mut self, tid:i32, deadline:Instant) -> Result<()> {
        if self.batch_tid == Some(tid) && self.batch_pause.is_none() && self.thread_running(tid) {
            self.batch_pause = self.stop_for_read(tid,deadline)?
                .map(|stop| (stop, Instant::now() + Duration::from_millis(5)));
        }
        Ok(())
    }

    pub fn with_stopped<T>(
        &mut self,
        tid: i32,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        let deadline = Instant::now() + DEADLINE;
        self.acquire_batch_read(tid, deadline)?;
        self.with_stopped_until(tid, deadline, action)
    }

    pub(super) fn with_stopped_until<T>(
        &mut self,
        tid: i32,
        deadline: Instant,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.verify()?;
        let owned = self.stop_for_read(tid, deadline)?;
        let result = action(self);
        if let Some(stop) = owned { self.release_read(stop)?; }
        result
    }

    pub fn with_frozen<T>(&mut self, action: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        self.with_frozen_until(Instant::now() + DEADLINE, action)
    }

    pub(in crate::script::session) fn with_frozen_until<T>(
        &mut self,
        deadline: Instant,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        self.verify()?;
        let previous = self.stopped_before();
        let result = self.trace.freeze(deadline).and_then(|()| action(self));
        // Even a normally retryable setup error is terminal when any of
        // the original thread states could not be restored.
        if let Err(cleanup) = self.restore_temporary_stops(&previous) {
            return Err(match result {
                Ok(_) => cleanup,
                Err(failure) => error(format!("{failure}. Restoring temporary stops failed: {cleanup}")),
            });
        }
        result
    }

    pub fn tids(&self) -> Vec<i32> {
        self.trace.threads.keys().copied().collect()
    }

    pub(super) fn identity(&self, tid: i32) -> Result<u64> {
        self.trace
            .threads
            .get(&tid)
            .map(|thread| thread.identity)
            .ok_or_else(|| error("thread no longer exists"))
    }
}
impl Target {
    pub fn open_core(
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
            info["btf"] = serde_json::to_value(target.attach_btf(Path::new(path))?)?;
        }
        let target = Arc::new(target);
        symbols::inspect::warm_core(&target);
        Ok((target, info))
    }

    pub fn elf_info(
        target: Option<&Self>,
        args: &ElfInfoRequest,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<elf_report::ElfReport> {
        elf_inspect::validate(args)?;
        if let Some(path) = &args.path {
            let deadline = Instant::now() + Duration::from_secs(30);
            let file = core::open_path(Path::new(path), &|| {
                if cancelled.load(std::sync::atomic::Ordering::Relaxed)
                    || Instant::now() >= deadline
                {
                    Err(error("ELF inspection cancelled or timed out"))
                } else {
                    Ok(())
                }
            })
            .map_err(|issue| error(format!("ELF inspection: {path}: {issue}")))?;
            let mut result = Self::inspect_elf_file(&file)?.query(args, None)?;
            result.set_path(Some(path.to_string()));
            return Ok(result);
        }
        if let Some(name) = &args.module {
            return match target {
                Some(Self::Live(live)) => live.elf_info(name, args),
                _ => Err(error("ELF inspection module requires a live target")),
            };
        }
        match target {
            Some(Self::Core(core)) if args.view.as_deref().unwrap_or("summary") == "summary" => Ok(
                elf_report::ElfReport::Summary(Box::new(core.elf_summary.clone())),
            ),
            Some(Self::Core(core)) => {
                let mut result = core.elf.query(args, None)?;
                result.set_path(core.elf_summary.path.clone());
                Ok(result)
            }
            _ => Err(error(
                "ELF inspection requires a current core, an absolute server path, or a live module",
            )),
        }
    }

    pub(super) fn inspect_elf_file(file: &File) -> Result<Inspection> {
        let reader = ElfFile::from_file(file.try_clone()?, Arc::default())?;
        let mut elf = Inspection::read(&reader, elf_inspect::is_kernel_core(file))?;
        drop(reader);
        elf.scan_notes(file, false);
        Ok(elf)
    }

    pub fn live(&mut self) -> Result<&mut Live> {
        match self {
            Self::Live(live) => Ok(live),
            Self::Core(_) => Err(crate::unsupported("operation requires a live target")),
        }
    }

    pub fn pid(&self) -> i32 {
        match self {
            Self::Live(live) => live.pid,
            Self::Core(core) => core.session_pid(),
        }
    }

    pub fn snapshot(
        &mut self,
        request: crate::rpc::SessionSnapshotRequest,
    ) -> Result<api::Snapshot> {
        let crate::rpc::SessionSnapshotRequest {
            tid,
            context,
            stop_timeout_ms,
            frame_limit,
            thread_limit,
            danger_resolve_symbols_while_paused,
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
        if !danger_resolve_symbols_while_paused && let Self::Live(live) = self {
            return live.snapshot_raw(&id, tid, context, stop_timeout_ms, limit, thread_limit);
        }
        let mut snapshot = match self {
            Self::Live(live) => {
                live.snapshot(tid, context, stop_timeout_ms, limit, thread_limit)?
            }
            Self::Core(core) => {
                let snapshot = Self::core_snapshot(core, tid, limit, thread_limit, danger_resolve_symbols_while_paused)?;
                if !danger_resolve_symbols_while_paused {
                    *core.last_snapshot.lock().unwrap() = Some(core::SnapshotSelection {
                        id: id.clone(),
                        timestamp: snapshot.timestamp,
                        tid,
                        frame_limit: limit,
                        thread_limit,
                    });
                }
                snapshot
            }
        };
        snapshot.snapshot_id = Some(id);
        snapshot.symbol_status = Some(
            if danger_resolve_symbols_while_paused {
                "synchronized"
            } else {
                "deferred"
            }
            .into(),
        );
        Ok(snapshot)
    }

    pub fn snapshot_symbols(&self, id: &str) -> Result<api::Snapshot> {
        match self {
            Self::Live(live) => live.resolve_snapshot(id),
            Self::Core(core) => Self::resolve_core(core, &Self::core_capture(core, id)?),
        }
    }
}

#[derive(serde::Serialize)]
struct Paused<'a> {
    tid: i32,
    reason: &'a str,
}
