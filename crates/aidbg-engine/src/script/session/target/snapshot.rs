use super::*;
impl Live {
    pub(super) fn original_tids(&self, tid: Option<i32>) -> Vec<i32> {
        tid.map_or_else(|| self.tids(), |tid| vec![tid])
    }

    pub(super) fn snapshot(
        &mut self,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<api::Snapshot> {
        self.capture_snapshot(None, tid, context, stop_timeout_ms, limit, thread_limit)
    }

    pub fn snapshot_raw(
        &mut self,
        id: &str,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<api::Snapshot> {
        self.capture_snapshot(Some(id), tid, context, stop_timeout_ms, limit, thread_limit)
    }

    pub(super) fn capture_snapshot(
        &mut self,
        raw_id: Option<&str>,
        tid: Option<i32>,
        context: bool,
        stop_timeout_ms: u32,
        limit: usize,
        thread_limit: Option<usize>,
    ) -> Result<api::Snapshot> {
        self.verify()?;
        if let Some(tid) = tid {
            self.identity(tid)?;
        }
        let previous = self.stopped_before();
        let mut threads_requested: BTreeSet<_> = match tid {
            Some(tid) => BTreeSet::from([tid]),
            None => procfs::task_ids(&self.root)
                .unwrap_or_else(|_| self.tids())
                .into_iter()
                .collect(),
        };
        let started = Instant::now();
        let stop_deadline = started + Duration::from_millis(stop_timeout_ms.into());
        let subset = thread_limit.filter(|&n| n < threads_requested.len());
        let stopping = crate::snapshot_timing::phase("pause");
        let stop = if stop_timeout_ms == 0 {
            if threads_requested.iter().take(subset.unwrap_or(usize::MAX)).all(|t| previous.contains_key(t)) {
                Ok(())
            } else {
                Err(error("snapshot stop budget is zero"))
            }
        } else {
            match (tid, subset) {
                (Some(tid), _) => self.trace.stop_thread(tid, stop_deadline),
                (None, Some(count)) => threads_requested.iter().take(count)
                    .try_for_each(|&id| {
                        if Instant::now() >= stop_deadline { return Err(error("snapshot stop deadline reached")); }
                        self.trace.stop_thread(id, stop_deadline)
                    }),
                (None, None) => self.trace.freeze(stop_deadline),
            }
        };
        drop(stopping);
        if tid.is_none() && subset.is_none() {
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
                incomplete.push(api::Issue {
                    tid: None,
                    stage: "stop".into(),
                    error: err.to_string(),
                });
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
                    incomplete.push(api::Issue {
                        tid: Some(tid),
                        stage: "stop".into(),
                        error: "thread did not stop".into(),
                    });
                } else if Instant::now() >= deadline {
                    incomplete.push(api::Issue {
                        tid: Some(tid),
                        stage: "registers".into(),
                        error: "snapshot deadline reached".into(),
                    });
                } else {
                    match regs::read(tid) {
                        Ok(registers) => captured.push((tid, registers, Vec::new())),
                        Err(err) => incomplete.push(api::Issue {
                            tid: Some(tid),
                            stage: "registers".into(),
                            error: err.to_string(),
                        }),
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
                    let stack = CapturedThread::capture(live, registers.stack, budget, deadline);
                    if stack.stack.is_empty() {
                        incomplete.push(api::Issue {
                            tid: Some(tid),
                            stage: "stack".into(),
                            error: "stack bytes unavailable at capture".into(),
                        });
                    }
                    threads.push(api::ThreadSnapshot {
                        tid,
                        registers: regs::api_general(registers.general)?,
                        frames: stack.raw_frames(limit),
                        locals: vec![],
                    });
                    saved.push(stack);
                }
                captured_raw = Some(saved);
                None
            } else {
                let mappings = match crate::snapshot_timing::measure("mappings", || live.mappings())
                {
                    Ok(mappings) => mappings,
                    Err(err) => {
                        incomplete.push(api::Issue {
                            tid: None,
                            stage: "mappings".into(),
                            error: err.to_string(),
                        });
                        vec![]
                    }
                };
                let mut variable_images = None;
                if !captured.is_empty() {
                    match crate::snapshot_timing::measure("mappings", || {
                        live.symbol_source().frame_images()
                    }) {
                        Ok(mut images) => {
                            images.reuse_variable_context = stop.is_ok() && tid.is_none() && subset.is_none();
                            let count = captured.len();
                            for (index, (tid, registers, frames)) in captured.iter_mut().enumerate()
                            {
                                let tid = *tid;
                                let now = Instant::now();
                                let share = deadline.saturating_duration_since(now)
                                    / (count - index) as u32;
                                if share.is_zero() {
                                    incomplete.push(api::Issue {
                                        tid: Some(tid),
                                        stage: "frames".into(),
                                        error: "snapshot deadline reached".into(),
                                    });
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
                                            incomplete.push(api::Issue {
                                                tid: Some(tid),
                                                stage: "frames".into(),
                                                error: "snapshot unwind budget exhausted".into(),
                                            });
                                        }
                                    }
                                    Err(err) => incomplete.push(api::Issue {
                                        tid: Some(tid),
                                        stage: "frames".into(),
                                        error: err.to_string(),
                                    }),
                                }
                            }
                            variable_images = Some(images);
                        }
                        Err(err) => incomplete.push(api::Issue {
                            tid: None,
                            stage: "frames".into(),
                            error: err.to_string(),
                        }),
                    }
                }
                for (tid, registers, frames) in captured {
                    let mut rows = Vec::with_capacity(frames.len());
                    let mut skipped = false;
                    for (mut row, stack) in frames {
                        if Instant::now() < deadline {
                            crate::snapshot_timing::measure("variables", || {
                                if let Some(images) = variable_images.as_mut() {
                                    live.add_frame_values(&mut row, stack, images, deadline)?;
                                }
                                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
                            })?;
                        } else {
                            skipped = true;
                        }
                        rows.push(row);
                    }
                    if skipped {
                        incomplete.push(api::Issue {
                            tid: Some(tid),
                            stage: "variables".into(),
                            error: "snapshot deadline reached".into(),
                        });
                    }
                    let locals = api::locals(&rows);
                    threads.push(api::ThreadSnapshot {
                        tid,
                        registers: regs::api_general(registers.general)?,
                        frames: rows,
                        locals,
                    });
                }
                Some(mappings)
            };
            let mut snapshot = api::Snapshot {
                timestamp: aidbg_model::JsInt::try_from(i64::try_from(timestamp)?)?,
                threads,
                thread_count: threads_requested.len() as u32,
                consistency: if stop.is_err() {
                    "partial"
                } else if subset.is_some() {
                    "best-effort"
                } else if tid.is_some() {
                    "thread"
                } else {
                    "all-stopped"
                }
                .into(),
                mappings,
                snapshot_id: raw_id.map(str::to_owned),
                symbol_status: raw_id.map(|_| "deferred".into()),
                symbols_timestamp: None,
                frame_limit: Some(limit as u32),
                threads_omitted: thread_limit
                    .filter(|n| *n < threads_requested.len())
                    .map(|n| (threads_requested.len() - n) as u32),
                context: None,
                incomplete: None,
            };
            if !incomplete.is_empty() {
                snapshot.incomplete = Some(incomplete);
            }
            Ok(snapshot)
        };
        let result = collect(self);
        let cleanup =
            crate::snapshot_timing::measure("restore", || self.restore_temporary_stops(&previous));
        crate::snapshot_timing::details(|| {
            #[derive(serde::Serialize)]
            struct Detail<'a> {
                pid: i32,
                requested: usize,
                restore_ok: bool,
                state: String,
                stopped_before: Vec<i32>,
                stopped_after: Vec<i32>,
                captured_threads: usize,
                frames: usize,
                named_frames: usize,
                source_frames: usize,
                incomplete: Option<&'a Vec<api::Issue>>,
            }
            let report = result.as_ref().ok();
            let frames = report
                .into_iter()
                .flat_map(|s| &s.threads)
                .flat_map(|t| &t.frames);
            serde_json::to_value(Detail {
                pid: self.pid,
                requested: threads_requested.len(),
                restore_ok: cleanup.is_ok(),
                state: self.execution_state().to_string(),
                stopped_before: previous.keys().copied().collect(),
                stopped_after: self
                    .trace
                    .threads
                    .iter()
                    .filter_map(|(&id, t)| t.stop.map(|_| id))
                    .collect(),
                captured_threads: report.map_or(0, |s| s.threads.len()),
                frames: frames.clone().count(),
                named_frames: frames.clone().filter(|f| f.symbol.is_some()).count(),
                source_frames: frames
                    .filter(|f| f.file.is_some() && f.line.is_some())
                    .count(),
                incomplete: report.and_then(|s| s.incomplete.as_ref()),
            })
            .unwrap_or_default()
        });
        cleanup?;
        let mut snapshot = result?;
        // /proc inspection does not need a stop. Sample it after releasing our threads.
        if context {
            if Instant::now() < deadline {
                snapshot.context = Some(self.process_context());
            } else {
                snapshot.incomplete.get_or_insert_with(Vec::new).push(api::Issue {
                    tid: None, stage: "context".into(), error: "snapshot deadline reached".into(),
                });
            }
        }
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

    pub(super) fn symbol_source(&self) -> LiveSymbols<'_> {
        LiveSymbols {
            root: &self.root,
            dwarf: &self.dwarf,
            start: self.start,
        }
    }

    pub(super) fn raw_capture(&self, id: &str) -> Result<Arc<RawSnapshot>> {
        self.raw_snapshot
            .as_ref()
            .filter(|raw| raw.id == id)
            .cloned()
            .ok_or_else(|| error("snapshot ID is unavailable or superseded"))
    }

    pub fn resolve_snapshot(&self, id: &str) -> Result<api::Snapshot> {
        self.symbol_source().resolve(self.raw_capture(id)?.as_ref())
    }

    pub(super) fn process_context(&self) -> api::ProcessContext {
        let mut context = api::ProcessContext::default();
        if let Ok(status) = fs::read_to_string(self.root.join("status")) {
            for (k, v) in status.lines().filter_map(|l| l.split_once(':')) {
                match k {
                    "State" => context._state = Some(v.trim().into()),
                    "Threads" => context._threads = v.trim().parse().ok(),
                    "TracerPid" => context._tracer_pid = v.trim().parse().ok(),
                    _ => {}
                }
            }
        }
        let read = |key| {
            fs::read_to_string(self.root.join(key))
                .ok()
                .map(|v| v.trim().to_string())
        };
        context.syscall = read("syscall");
        context.wchan = read("wchan");
        if let Ok(entries) = fs::read_dir(self.root.join("fd")) {
            let fd: BTreeMap<_, _> = entries
                .filter_map(|entry| {
                    let entry = entry.ok()?;
                    let number = entry.file_name().to_str()?.parse::<u32>().ok()?;
                    let target = fs::read_link(entry.path()).ok()?;
                    Some((number.to_string(), target.to_string_lossy().into_owned()))
                })
                .collect();
            context.fd = Some(fd);
        }
        context
    }

    pub(super) fn mappings(&self) -> Result<Vec<aidbg_model::Mapping>> {
        self.verify()?;
        self.symbol_source().mappings()
    }

    pub fn stop_summary(
        &self,
        tid: i32,
        event: &aidbg_model::session::StopEvent,
    ) -> Option<String> {
        use std::fmt::Write;
        let kind = event.kind.as_str();
        if !matches!(kind, "breakpoint" | "watchpoint" | "signal") {
            return None;
        }
        let mut text = format!("Stopped: {}", event.signal_name.as_deref().unwrap_or(kind));
        if event.signal_name.as_deref() == Some("SIGSEGV")
            && let Ok(info) = ptrace::getsiginfo(Pid::from_raw(tid))
            && let Some(code) = match info.si_code {
                1 => Some("SEGV_MAPERR"),
                2 => Some("SEGV_ACCERR"),
                _ => None,
            }
        {
            write!(text, " ({code})").unwrap();
        }
        if let Some(id) = event.breakpoint_id {
            write!(text, " #{id}").unwrap();
        }
        if let Some(count) = event.hit_count {
            write!(text, " (hit {count})").unwrap();
        }
        let name = fs::read_to_string(procfs::task_path(&self.root, tid).join("comm")).ok();
        write!(text, "\nThread: {tid}").unwrap();
        if let Some(name) = name {
            write!(text, " {:?}", name.trim_end()).unwrap();
        }
        for (label, field) in [
            ("Fault address", event.fault_address),
            ("Address", event.address),
            ("Old value", event.before),
            ("New value", event.after),
        ] {
            if let Some(value) = field {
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
                if let Some((file, line)) = row.file.as_ref().zip(row.line.map(|l| l.get())) {
                    write!(text, " {file}:{line}").unwrap();
                }
                if index == 0
                    && kind == "breakpoint"
                    && let Some(values) = row.parameters.as_ref()
                {
                    for (name, value) in values.iter().take(8) {
                        if !matches!(value.value, aidbg_model::VarValue::Unavailable) {
                            let value = value.value.to_string();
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
            && let Ok(insn) = crate::script::session::instruction::decode(&self.trace, pc)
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

    // The target can load/unload libraries between two stops. Recheck maps
    // and backing files, but reuse verified ELF layouts and parsed CFI. Never
    // keep register, stack, or variable values across calls.
    pub(super) fn live_stack_images(&self)->Result<std::cell::RefMut<'_,FrameImages>> {
        let mut current=self.symbol_source().frame_images()?;
        let mut slot=self.stack_images.borrow_mut();
        if let Some(previous)=slot.take() && previous.modules==current.modules {
            current.images=previous.images;
            current.images.refresh(&self.root,&current.modules,current.executable.as_ref());
        }
        current.reuse_variable_context=true;
        *slot=Some(current);
        Ok(std::cell::RefMut::map(slot,|s|s.as_mut().unwrap()))
    }

    pub(super) fn frames(&self, tid: i32, limit: usize) -> Result<Vec<aidbg_model::Frame>> {
        self.frames_until(tid, limit, Instant::now() + DEADLINE)
    }

    pub(super) fn frames_until(
        &self,
        tid: i32,
        limit: usize,
        deadline: Instant,
    ) -> Result<Vec<aidbg_model::Frame>> {
        if limit==0 {return Ok(Vec::new())}
        let regs = regs::read(tid)?.stack;
        let mut images = self.live_stack_images()?;
        self.symbol_source()
            .unwind_frames(&self.trace, regs, limit, deadline, &mut images)?
            .0
            .into_iter()
            .map(|(mut row, registers)| {
                self.add_frame_values(&mut row, registers, &mut images, deadline)?;
                Ok(row)
            })
            .collect::<Result<_>>()
    }

    pub(super) fn add_frame_values(
        &self,
        row: &mut aidbg_model::Frame,
        frame: VariableFrame,
        images: &mut FrameImages,
        deadline: Instant,
    ) -> Result<()> {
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
        if let Ok(fields) = values {
            fields.apply(row)
        }
        Ok(())
    }

    pub(super) fn frame_values(
        &self,
        registers: regs::Registers,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        self.symbol_source().frame_values(&self.trace, registers, deadline)
    }

    pub(super) fn frame_registers(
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
        let images = &mut *self.live_stack_images()?;
        let mut selected = None;
        images.images.walk_prefix(
            &self.trace,
            registers,
            &images.modules,
            &self.root,
            images.executable.as_ref(),
            deadline,
            crate::unwind::WalkLimit::Registers(index.saturating_add(1)),
            |frame, registers| {
                if frame == index {
                    selected = Some(registers);
                }
            },
        );
        Ok(selected)
    }

    pub(super) fn evaluate(
        &self,
        tid: i32,
        expression: String,
        frame: usize,
    ) -> Result<api::Evaluation> {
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
        report.evaluation()
    }
}
impl LiveSymbols<'_> {
    pub(super) fn frame_values(
        &self,
        memory: &dyn crate::unwind::UnwindMemory,
        registers: regs::Registers,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        if Instant::now() >= deadline {
            return Err(error("frame inspection deadline"));
        }
        let original = symbols::inspect::stopped_dwarf(self.root, memory, registers);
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
                    .frame_values(memory, &frame, 64, deadline);
                if values.is_ok() {
                    return values;
                }
            }
        }
        let (dwarf, frame) = original?;
        dwarf.frame_values(memory, &frame, 64, deadline)
    }

}

impl Live {
    pub(super) fn symbol_query<T>(&self, resolve: impl FnOnce(LiveSymbols<'_>) -> Result<T> + Send + 'static) -> Query<T> {
        let (root, dwarf, start) = (self.root.clone(), self.dwarf.clone(), self.start);
        Box::new(move || {
            if procfs::start_ticks(&root).ok() != Some(start) {
                return Err(error("debugger target changed"));
            }
            resolve(LiveSymbols { root: &root, dwarf: &dwarf, start })
        })
    }
}

impl Target {
    pub(super) fn core_capture(core: &Core, id: &str) -> Result<core::SnapshotSelection> {
        core.last_snapshot
            .lock()
            .unwrap()
            .as_ref()
            .filter(|capture| capture.id == id)
            .cloned()
            .ok_or_else(|| error("snapshot ID expired or unknown"))
    }

    pub(super) fn resolve_core(
        core: &Core,
        capture: &core::SnapshotSelection,
    ) -> Result<api::Snapshot> {
        let mut snapshot = Self::core_snapshot(
            core,
            capture.tid,
            capture.frame_limit,
            capture.thread_limit,
            true,
        )?;
        snapshot.snapshot_id = Some(capture.id.clone());
        snapshot.timestamp = capture.timestamp;
        snapshot.symbol_status = Some("resolved".into());
        Ok(snapshot)
    }

    // A running thread only lends us a stop for copying. Workers never receive
    // a Trace, a live memory reader, or ownership of the user's snapshot slot.
    fn running_stack_query<T: 'static>(
        &mut self, tid: i32, limit: usize,
        resolve: impl FnOnce(LiveSymbols<'_>, CapturedThread) -> Result<T> + Send + 'static,
    ) -> Result<Option<Query<T>>> {
        let Self::Live(live) = self else { return Ok(None) };
        if limit == 0 || !live.thread_running(tid) { return Ok(None); }
        let deadline = Instant::now() + DEADLINE;
        let budget = limit.saturating_mul(4096).clamp(64 * 1024, 1024 * 1024);
        let captured = live.with_stopped(tid, |live| {
            let registers = live.frame_registers(tid, 0, deadline)?
                .ok_or_else(|| error("missing top frame"))?;
            Ok(CapturedThread::capture(live, registers, budget, deadline))
        })?;
        Ok(Some(live.symbol_query(move |symbols| resolve(symbols, captured))))
    }

    pub fn running_locals(&mut self, tid: i32) -> Result<Option<Query<Vec<aidbg_model::Variable>>>> {
        self.running_stack_query(tid, 1, |symbols, captured| {
            Ok(symbols.frame_values(&captured, captured.regs, Instant::now() + DEADLINE)?.visible())
        })
    }

    pub fn running_backtrace(&mut self, tid: i32, limit: usize) -> Result<Option<Query<Vec<aidbg_model::Frame>>>> {
        self.running_stack_query(tid, limit, move |symbols, captured| {
            let until = Instant::now() + DEADLINE;
            let mut images = symbols.frame_images()?;
            let (resolved, _) = symbols.unwind_frames(&captured, captured.regs, limit, until, &mut images)?;
            Ok(symbols.captured_frames(&captured, resolved, &mut images, until))
        })
    }

    pub fn resolve_in_background(
        &self,
        id: &str,
    ) -> Result<Box<dyn FnOnce() -> Result<api::Snapshot> + Send>> {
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

    pub fn lookup_in_background(
        &self,
        request: Lookup,
    ) -> Result<Box<dyn FnOnce() -> Result<api::LookupReply> + Send>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                let (pid, root, start) = (live.pid, live.root.clone(), live.start);
                let lookup: Box<dyn FnOnce() -> Result<api::LookupReply> + Send> = match request {
                    Lookup::SourceLine(address) => {
                        let dwarf = live.dwarf.clone();
                        let root = root.clone();
                        Box::new(move || {
                            live_source_location(pid, &root, &dwarf, start, address)
                                .map(api::LookupReply::Source)
                        })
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
                                        return Ok(source_row(Some(line)));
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
                            Ok(api::LookupReply::Sources(rows))
                        })
                    }
                    Lookup::Symbol(name) => {
                        let linked = live.extra_symbols();
                        Box::new(move || {
                            Ok(api::LookupReply::Symbol(
                                SymbolLookup::Live(pid, &linked).unique(&name)?,
                            ))
                        })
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
                        Lookup::SourceLine(address) => target
                            .source_location(address)
                            .map(api::LookupReply::Source),
                        Lookup::SourceLines(addresses) => addresses
                            .into_iter()
                            .map(|address| target.source_location(address))
                            .collect::<Result<Vec<_>>>()
                            .map(api::LookupReply::Sources),
                        Lookup::Symbol(name) => Ok(api::LookupReply::Symbol(
                            target.with_symbol_lookup(|lookup| lookup.unique(&name))?,
                        )),
                    }
                }))
            }
        }
    }

    pub(super) fn core_snapshot(
        core: &Core,
        tid: Option<i32>,
        limit: usize,
        thread_limit: Option<usize>,
        symbols: bool,
    ) -> Result<api::Snapshot> {
        let tids: Vec<_> = match tid {
            Some(tid) => vec![tid],
            None => core.tids().collect(),
        };
        let mut threads = Vec::new();
        let thread_count = tids.len();
        for tid in tids.into_iter().take(thread_limit.unwrap_or(usize::MAX)) {
            let frames = if symbols {
                core.session_frames(tid, limit)?
            } else {
                core.raw_snapshot_frames(tid, limit)?
            };
            let locals = api::locals(&frames);
            threads.push(api::ThreadSnapshot {
                tid,
                registers: core.session_registers(tid, false)?,
                frames,
                locals,
            });
        }
        Ok(api::Snapshot {
            timestamp: aidbg_model::JsInt::try_from(i64::try_from(procfs::epoch_ms())?)?,
            threads,
            thread_count: thread_count as u32,
            consistency: if tid.is_some() {
                "thread"
            } else {
                "all-stopped"
            }
            .into(),
            mappings: Some(if symbols {
                core.session_mappings()
            } else {
                vec![]
            }),
            snapshot_id: None,
            symbol_status: None,
            symbols_timestamp: None,
            frame_limit: Some(limit as u32),
            threads_omitted: thread_limit
                .filter(|n| *n < thread_count)
                .map(|n| (thread_count - n) as u32),
            context: None,
            incomplete: None,
        })
    }
}
