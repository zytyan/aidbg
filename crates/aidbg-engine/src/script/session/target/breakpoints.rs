use super::*;
/// A pause owns only the threads it stopped. Preserve earlier debugger stops,
/// and never release a recycled TID or a pending signal on scope exit.
pub struct ScopedPause {
    pub tids: Vec<i32>,
    owned: Vec<(i32, u64)>,
}

impl Live {
    pub fn pause_scope(&mut self, selected: Option<Vec<i32>>, deadline: Instant) -> Result<ScopedPause> {
        self.verify()?;
        let previous = self.trace.threads.iter()
            .filter_map(|(&tid, t)| t.stop.map(|_| tid)).collect();
        let acquire = (|| {
            let tids = match selected {
                Some(tids) => {
                    if tids.is_empty() || tids.iter().collect::<BTreeSet<_>>().len() != tids.len() {
                        return Err(error("expected a nonempty list of distinct thread IDs"));
                    }
                    for &tid in &tids { self.identity(tid)?; }
                    for &tid in &tids { self.trace.stop_thread(tid, deadline)?; }
                    tids
                }
                None => { self.trace.freeze(deadline)?; self.tids() }
            };
            if Instant::now() >= deadline { return Err(error("PAUSE_TIMEOUT")); }
            let mut owned = Vec::new();
            for &tid in &tids {
                let identity = self.identity(tid)?;
                if self.callbacks.contains(&tid) {
                    return Err(error("thread is controlled by a callback"));
                }
                if !self.paused.contains(&tid) {
                    if !matches!(self.trace.threads[&tid].stop, Some(Stop::Interrupt | Stop::Step)) {
                        return Err(error("thread has a pending target event"));
                    }
                    owned.push((tid, identity));
                }
            }
            self.paused.extend(tids.iter().copied());
            Ok(ScopedPause { tids, owned })
        })();
        if acquire.is_err() { self.restore_temporary_stops(&previous)?; }
        acquire
    }

    pub fn release_scope(&mut self, scope: ScopedPause) -> Result<()> {
        let mut result = Ok(());
        for tid in scope.tids {
            if let Err(err) = self.cancel_step(tid) { result = Err(err); }
        }
        for (tid, identity) in scope.owned {
            if self.identity(tid).ok() != Some(identity) { continue; }
            // New signals and breakpoints belong to the normal dispatch loop.
            if matches!(self.trace.threads[&tid].stop, Some(Stop::Interrupt | Stop::Step))
                && !self.callbacks.contains(&tid) && !self.traced(tid)
                && let Err(err) = self.resume(tid)
            {
                result = Err(err);
            }
            self.paused.remove(&tid);
        }
        result
    }

    pub fn pause(&mut self, tid: Option<i32>) -> Result<Vec<i32>> {
        self.verify()?;
        match tid {
            Some(tid) => self.trace.stop_thread(tid, Instant::now() + DEADLINE)?,
            None => self.trace.freeze(Instant::now() + DEADLINE)?,
        }
        let tids = self.original_tids(tid);
        self.paused.extend(tids.iter().copied());
        Ok(tids)
    }

    pub(super) fn slots(&self, tid: i32) -> Vec<(u32, Point)> {
        let Some(thread) = self.trace.threads.get(&tid) else {
            return vec![];
        };
        let identity = thread.identity;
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

    pub fn program(&mut self, tid: i32) -> Result<()> {
        let mut slots: Vec<_> = self
            .slots(tid)
            .into_iter()
            .map(|(_, point)| Some((point.address, point.kind)))
            .collect();
        // A user breakpoint can be edited by another callback while this thread
        // is running to a private return point. Preserve its hardware slot.
        let task = self.steps.get_mut(&tid);
        let mut extra = task.and_then(|task| task.hardware_slots());
        let base=slots.len();
        if let Some((_, addresses, guards)) = &extra {
            slots.extend(addresses.iter().chain(guards.iter()).map(|&pc|Some((pc,Kind::Hardware))));
        }
        breakpoint::session_program(tid, &slots)?;
        if let Some((slot, _, _)) = extra.take() { *slot = base; }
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

    pub(super) fn pending_signal(&self, tid: i32) -> bool {
        matches!(
            self.trace.threads.get(&tid).and_then(|thread| thread.stop),
            Some(Stop::Delivery(_) | Stop::UnnamedDelivery(_))
        )
    }

    pub fn pending_signal_snapshot(&self, tid: i32) -> Option<(u64, i32, String)> {
        if !self.paused.contains(&tid) || self.callbacks.contains(&tid) {
            return None;
        }
        let number = delivery_number(self.trace.threads.get(&tid)?.stop?)?;
        let sequence = *self.stop_sequences.get(&tid)?.last()?;
        let name = Signal::try_from(number).map_or_else(|_| format!("SIG{number}"), |s| s.to_string());
        Some((sequence, number, name))
    }

    pub fn decide_signal(&mut self, tid: i32, sequence: Option<u64>, decision: SignalDecision) -> Result<()> {
        if !self.paused.contains(&tid)
            || self.callbacks.contains(&tid)
            || !self.pending_signal(tid)
            || sequence.is_some_and(|sequence| !self.holds_stop(tid, sequence))
        {
            return Err(error("this signal stop is no longer pending"));
        }
        let held = self.fatal_stops.remove(&tid);
        let original = self.trace.threads[&tid].stop;
        // Invalidate every handle to this delivery together, even if a different
        // fatal stop delays the actual resume. A failed decision remains retryable.
        let sequences = self.stop_sequences.remove(&tid);
        if decision != SignalDecision::DeliverAndResume {
            self.trace.threads.get_mut(&tid).unwrap().stop = Some(Stop::Interrupt);
        }
        if decision != SignalDecision::DiscardAndStayPaused {
            if let Err(issue) = self.resume(tid) {
                if let Some(thread) = self.trace.threads.get_mut(&tid) {
                    thread.stop = original;
                }
                if let Some(identity) = held { self.fatal_stops.insert(tid, identity); }
                if let Some(stops) = sequences { self.stop_sequences.insert(tid, stops); }
                return Err(issue);
            }
            self.paused.remove(&tid);
        }
        if !self.fatal_pending() { self.freeze_error = None; }
        Ok(())
    }

    pub(super) fn resume(&mut self, tid: i32) -> Result<()> {
        self.inline_stops.remove(&tid);
        if self.fatal_pending() { return Ok(()); }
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
                .any(|p| p.kind != Kind::Software && !p.software_watch
                    && p.thread.is_none_or(|scope|scope==(tid,thread.identity)))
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

    pub fn continue_threads(&mut self, tid: Option<i32>) -> Result<()> {
        if self.fatal_pending() { return Ok(()); }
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

    // Debug registers are private to a thread. Keep only a small batch
    // interrupted while programming a lone probe. Real stops are dispatched
    // by the event loop, never resumed as part of this operation. New clones
    // stay stopped and get their slots from resume() before first execution.
    fn program_batches(&mut self) -> Result<()> {
        let deadline = Instant::now() + DEADLINE;
        let threads: Vec<_> = self.trace.threads.iter()
            .map(|(&tid,t)| (tid,t.identity,t.stop.is_none())).collect();
        // At most two batches in flight, covering at most half the group.
        // Put the next batch on its way to a stop while updating this one.
        let width = (threads.len()/4).clamp(1,4);
        let mut batches = threads.chunks(width).peekable();
        while let Some(batch) = batches.next() {
            if Instant::now() >= deadline { return Err(error("hardware breakpoint update timed out")); }
            self.trace.stop_batch(batch[0].0, batch[batch.len()-1].0, deadline)?;
            if let Some(next) = batches.peek() {
                self.trace.request_stops_in(next[0].0,next[next.len()-1].0)?;
            }
            for &(tid,identity,running) in batch {
                if self.identity(tid).ok()!=Some(identity) { continue; }
                if matches!(self.trace.threads[&tid].stop,Some(Stop::Event(libc::PTRACE_EVENT_EXEC))) {
                    return Err(error("target changed during hardware breakpoint update"));
                }
                self.program(tid)?;
                if running && matches!(self.trace.threads[&tid].stop, Some(Stop::Interrupt))
                    && !self.paused.contains(&tid) && !self.callbacks.contains(&tid) {
                    self.resume(tid)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn update_point(&mut self, id: u32, point: Option<Point>) -> Result<()> {
        if point.is_none_or(|p|!p.active) && let Some(old)=self.points.get(&id).copied()
            && old.kind==Kind::Software && !old.software_watch && old.active
            && !self.step_sites.contains_key(&old.address) {
            self.verify()?;
            if self.trace.remove_stopped_site(old.address)? {
                if let Some(p)=point {self.points.insert(id,p);} else {self.points.remove(&id);}
                return Ok(())
            }
        }
        let affected = self.points.get(&id).copied().or(point)
            .ok_or_else(|| error("breakpoint no longer exists"))?;
        let hardware = affected.kind != Kind::Software && !affected.software_watch;
        let selected = affected.thread.filter(|_| hardware);
        // Multiple sites, live steps and shared slot layouts keep their
        // original atomic update and rollback under a single freeze.
        if hardware && selected.is_none() && !affected.native_gdb && self.steps.is_empty()
            && self.temporary.is_none() && self.branch_record.is_empty()
            && self.points.keys().all(|&other| other==id)
            && self.trace.threads.len()>=4 && self.trace.threads.values().all(|t|!t.newborn)
            && !self.trace.exec_observed() && !self.trace.awaiting_fork()
            && self.trace.threads.values().any(|t|t.stop.is_none()) {
            self.verify()?;
            let held = self.trace.threads.iter().filter_map(|(&id,t)|t.stop.map(|_|id)).collect();
            let previous = self.points.remove(&id);
            if let Some(p) = point { self.points.insert(id,p); }
            if let Err(issue) = self.program_batches() {
                self.points.remove(&id);
                if let Some(p) = previous { self.points.insert(id,p); }
                let rollback = self.with_frozen(|live| {
                    if live.trace.exec_observed() { return Ok(()); }
                    live.tids().into_iter().try_for_each(|tid|live.program(tid))
                });
                let cleanup = self.restore_temporary_stops(&held);
                rollback.and(cleanup)?;
                return Err(issue);
            }
            return Ok(());
        }
        let apply = |live: &mut Self| {
            // The selected thread may exit before the interrupt is collected.
            // Its registers died with it, so only retire the logical probe.
            if let Some((tid,identity)) = selected && live.identity(tid).ok()!=Some(identity) {
                if point.is_some_and(|p|p.active) { return Err(error("breakpoint thread no longer exists")); }
                if let Some(p)=point { live.points.insert(id,p); } else { live.points.remove(&id); }
                return Ok(());
            }
            let previous = live.points.remove(&id);
            if let Some(point) = point { live.points.insert(id, point); }
            let update = if affected.software_watch {
                Ok(())
            } else if affected.kind == Kind::Software {
                let old = previous.is_some_and(|p| p.active);
                let new = point.is_some_and(|p| p.active);
                if old == new || live.step_sites.contains_key(&affected.address) { Ok(()) } else if new {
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
                live.original_tids(selected.map(|(tid,_)|tid)).into_iter().try_for_each(|tid| live.program(tid))
            };
            if let Err(err) = update {
                live.points.remove(&id);
                if let Some(previous) = previous { live.points.insert(id, previous); }
                if hardware {
                    for tid in live.original_tids(selected.map(|(tid,_)|tid)) { let _ = live.program(tid); }
                }
                return Err(err);
            }
            Ok(())
        };
        match selected {
            Some((tid,identity)) => {
                self.verify()?;
                if self.identity(tid).ok()!=Some(identity) || !self.thread_running(tid) {
                    return apply(self);
                }
                self.trace.stop_batch(tid,tid,Instant::now()+DEADLINE)?;
                let result = apply(self);
                if let Some(t) = self.trace.threads.get(&tid) && t.identity==identity
                    && matches!(t.stop,Some(Stop::Interrupt)) && !self.traced(tid)
                    && !self.paused.contains(&tid) && !self.callbacks.contains(&tid) {
                    self.resume(tid)?;
                }
                result
            }
            None => self.with_frozen(apply),
        }
    }

    pub(super) fn change_group(&mut self,owner:u32,remove:bool,enable:bool)->Result<()> {
        let sites:Vec<_>=self.points.iter().filter(|(_,p)|p.owner==owner).map(|(&id,&p)|(id,p)).collect();
        if sites.is_empty(){return Err(error("breakpoint no longer exists"))}
        if enable && sites.iter().any(|(_,p)|!p.active && p.kind==Kind::Software &&
            self.points.values().any(|q|q.active && q.kind==Kind::Software && q.address==p.address)) {
            return Err(error("a software breakpoint is already installed at this address"))
        }
        let apply=|live:&mut Self| {
            for (index,&(id,point)) in sites.iter().enumerate() {
                if let Err(issue)=live.update_point(id,(!remove).then_some(Point{active:enable,..point})) {
                    let mut cleanup=Ok(());
                    for &(id,previous) in sites[..index].iter().rev() {
                        cleanup=cleanup.and(live.update_point(id,Some(previous)));
                    }
                    cleanup?;
                    return Err(issue)
                }
            }
            Ok(())
        };
        if sites.len()==1 {apply(self)} else {self.with_frozen(apply)}?;
        if remove {
            for (id, _) in sites { self.watch_values.remove(&id); }
        }
        Ok(())
    }

    pub(super) fn refresh_pending_points(&mut self) -> Result<()> {
        for id in self.pending_points.keys().copied().collect::<Vec<_>>() {
            self.refresh_pending_point(id)?;
        }
        Ok(())
    }

    pub(super) fn refresh_pending_point(&mut self, id: u32) -> Result<()> {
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
                    .downcast_ref::<aidbg_model::ModelError>()
                    .is_some_and(|d| matches!(d.code.as_deref(), Some("SYMBOL_NOT_FOUND" | "AMBIGUOUS_SYMBOL"))) =>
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
            self.add_point(
                id,
                "software_breakpoint",
                address,
                &api::AddPointArgs { temporary: pending.temporary, ..Default::default() },
            )
            .map_err(|issue| error(format!("patch symbol at {}: {issue}", hex(address))))?;
            self.pending_points.get_mut(&id).unwrap().site = Some(site);
        }
        Ok(())
    }

    pub(super) fn register_pending_point(
        &mut self,
        id: u32,
        name: &str,
        module: Option<String>,
        temporary: bool,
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
                    temporary,
                    hits: 0,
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
                rollback = live.remove_pending_site(id, had_loader_hook);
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
                        self.with_frozen(|live| live.remove_pending_site(id, had_loader_hook));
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

    pub(super) fn remove_pending_point(&mut self, id: u32) -> Result<()> {
        // The loader trap is shared. Leaving it armed after the last removal
        // would keep stopping the process on unrelated dlopen/dlclose calls.
        if self.pending_points.len() == 1 && self.loader_hook.is_some() {
            self.with_frozen(|live| live.remove_pending_site(id, false))
        } else {
            self.remove_pending_site(id, true)
        }
    }

    fn remove_pending_site(&mut self, id: u32, keep_loader_hook: bool) -> Result<()> {
        if self.points.contains_key(&id) {
            self.update_point(id, None)?;
        }
        self.pending_points.remove(&id);
        if !keep_loader_hook && let Some(address) = self.loader_hook {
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

    pub(super) fn install_loader_hook(&mut self) -> Result<()> {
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

    pub(super) fn loader_rendezvous(&self) -> Option<(u64, u32)> {
        coredump::loader::rendezvous(&self.root, |at, bytes| self.trace.read_memory(at, bytes))
            .ok()
            .flatten()
    }

    pub(super) fn add_point(
        &mut self,
        id: u32,
        kind: &str,
        address: u64,
        args: &api::AddPointArgs,
    ) -> Result<()> {
        let software_watch = kind == "software_watchpoint";
        let kind = match kind {
            "software_breakpoint" => Kind::Software,
            "hardware_breakpoint" => Kind::Hardware,
            "hardware_watchpoint" | "software_watchpoint" => {
                let length = args.length.ok_or_else(|| error("missing length"))? as usize;
                if !matches!(length, 1 | 2 | 4 | 8) || !address.is_multiple_of(length as u64) {
                    return Err(error(
                        "watchpoint length must be 1, 2, 4 or 8 and address aligned to it",
                    ));
                }
                let access = match args.access.as_deref() {
                    Some("write") => WatchAccess::Write,
                    Some("read") if software_watch || cfg!(target_arch = "aarch64") => {
                        WatchAccess::Read
                    }
                    Some("read") => {
                        return Err(crate::unsupported("x86 hardware cannot watch reads alone"));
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
        let thread = args
            .tid
            .map(|tid| -> Result<_> { Ok((tid, self.identity(tid)?)) })
            .transpose()?;
        let point = Point {
            owner:if args.id==0 {id} else {args.id},
            native_gdb: args.native_gdb,
            temporary: args.temporary,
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
        if self.has_steps() && (self.trace.exec_observed() || self.trace.awaiting_fork()
            || self.steps.keys().any(|tid| !self.trace.threads.contains_key(tid)))
        {
            // Finish rejected promises before replacing the target or retiring their callbacks.
            return Ok(Vec::new());
        }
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
                child.auto_scratch = self.auto_scratch;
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
            self.stack_images.get_mut().take();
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
        if self.trace.foreign_software {
            return Err(error(
                "software breakpoints invalidated by a shared-address-space fork; detach and reattach",
            ));
        }
        if locked {
            self.paused.extend(
                self.trace
                    .threads
                    .iter()
                    .filter_map(|(&tid, t)| t.newborn.then_some(tid)),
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
        self.refresh_faults();
        if self.fatal_pending() || self.scheduler_locked() { return Ok(events); }
        for tid in self.tids() {
            if self.steps.contains_key(&tid) || self.callbacks.contains(&tid) {
                continue;
            }
            let Some(stop) = self.trace.threads.get(&tid).and_then(|thread| thread.stop) else {
                continue;
            };
            if let Some(number) = delivery_number(stop) && !self.handled_stops.contains(&tid) {
                let action = self.delivery(tid, number, signals);
                if action == Delivery::Forward {
                    self.resume(tid)?;
                    continue;
                }
                self.handled_stops.insert(tid);
                let callback = action == Delivery::Callback;
                events.push(self.signal_event(tid, number, callback));
                match action {
                    Delivery::Callback => { self.callbacks.insert(tid); }
                    Delivery::HoldThread => { self.paused.insert(tid); }
                    Delivery::HoldProcess => {
                        self.hold_fault(tid)?;
                        return Ok(events);
                    }
                    Delivery::Forward => unreachable!(),
                }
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
                        crate::script::session::syscalls::read_stop(
                            tid,
                            &mut self.syscall_entries,
                            catches,
                        )?
                        .into_iter()
                        .map(|row| Event::Syscall {
                            tid,
                            row: Box::new(row),
                        })
                        .collect()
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
                    events.extend(new_events);
                    self.callbacks.insert(tid);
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
}
