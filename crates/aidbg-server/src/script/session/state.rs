use super::*;
impl State {
    pub(super) fn wait_for_activity(
        &self,
        poll: &mut SessionPoll,
        script_waits: &BTreeMap<u64, ScriptWait>,
    ) -> Result<()> {
        let deadline = self
            .timers
            .values()
            .copied()
            .chain(self.waiting.values().map(|wait| wait.deadline))
            .chain(self.events.next_deadline())
            .chain(script_waits.values().map(|wait| wait.until))
            .min();
        let live = match &self.target {
            Some(Target::Live(live)) => Some(live),
            _ => None,
        };
        if live.is_some_and(Live::has_runnable_stop) {
            return Ok(());
        }
        let deadline = deadline.into_iter().chain(live.and_then(Live::cleanup_deadline)).min();
        let pid = live.map(|live| live.pid);
        if poll
            .active
            .as_ref()
            .is_none_or(|(generation, active_pid, _)| {
                (*generation, *active_pid) != (self.generation, pid)
            })
        {
            let poller = Poller::new()?;
            poller.add(&*self.wake, 0)?;
            if let Some(live) = live {
                poller.add(&live.trace.stops.poller, 1)?;
            }
            poll.active = Some((self.generation, pid, poller));
        }
        poll.active.as_ref().unwrap().2.wait(deadline)?;
        Ok(())
    }

    pub(super) fn status(&self) -> String {
        use std::fmt::Write;
        let mut text = format!("Session: {}\n", self.session_id);
        text.push_str(&match &self.target {
            Some(Target::Live(live)) => {
                let mut status = live.describe_status();
                if let Some(call) = live.call_status() { let _ = writeln!(status,"{call}"); }
                status
            },
            Some(Target::Core(core)) => {
                let summary = &core.elf_summary;
                let kind = if summary.source == "linux_live_kernel_core" {
                    "Linux live kernel core"
                } else {
                    "ELF core"
                };
                let notes = if summary.note_scan == "partial" { " (partial scan)" } else { "" };
                let pid = if core.session_pid() > 0 { format!(" (PID {})", core.session_pid()) } else { Default::default() };
                format!("Target: core{pid}\nState: core\nELF: {kind}, {} load segments, {} note segments, {} notes{notes}; thread registers {}\n",
                    summary.load_segments.map_or_else(||"unknown".to_owned(), |n|n.to_string()), summary.note_segments.map_or_else(||"unknown".to_owned(), |n|n.to_string()), summary.note_records,
                    summary.thread_registers)
            }
            None => String::from("Target: none\n"),
        });
        let fork = if self.follow_fork && self.suspended.is_some() { "parent during target call, then child" }
            else if self.follow_fork { "child" } else { "parent" };
        writeln!(text, "Fork policy: {fork}").unwrap();
        if matches!(self.target, Some(Target::Live(_))) {
            writeln!(text, "Signal policy: onSignal callbacks take priority. Pass caught, ignored, job control and shutdown signals. Freeze all threads for unhandled fatal signals.").unwrap();
        }
        writeln!(text, "Pending events: {}", self.events.len()).unwrap();
        let scripts = self
            .active_scripts
            .iter()
            .map(|id| id.to_string())
            .collect::<Vec<_>>();
        if !scripts.is_empty() {
            writeln!(text, "Active scripts: {}", scripts.join(", ")).unwrap();
        }
        if !self.signals.is_empty() {
            let names = self
                .signals
                .iter()
                .map(|&number| {
                    nix::sys::signal::Signal::try_from(number)
                        .map_or_else(|_| format!("SIG{number}"), |signal| signal.to_string())
                })
                .collect::<Vec<_>>();
            writeln!(text, "Signal callbacks: {}", names.join(", ")).unwrap();
        }
        if let Some(err) = &self.target_error {
            writeln!(text, "Target error: {err}").unwrap();
        }
        text.truncate(text.trim_end().len());
        text
    }

    pub(super) fn launch(&mut self, args: RunProcessRequest) -> Result<Value> {
        let pause = args.pause.unwrap_or(true);
        let launch_args = args.arg.join(" ");
        let enabled = args.scratchpad.unwrap_or(true);
        let mut target =
            crate::snapshot_timing::measure("launch_to_exec", || Live::launch(args.into()))?;
        target.auto_scratch = enabled;
        let scratchpad = ScratchpadStatus::prepare(&mut target, true);
        if !pause {
            target.resume_initial()?;
        }
        let pid = target.pid;
        let current = target.execution_state();
        let released = self.replace(Some(Target::Live(target)));
        self.shared.launch_args = Some(launch_args);
        Ok(serde_json::to_value(LaunchStatus {
            pid,
            state: current,
            reason: pause.then_some("exec"),
            released,
            scratchpad,
        })
        .expect("serializable LaunchStatus"))
    }

    pub(super) fn publish_types(&mut self, types: std::sync::Arc<target::cdef::Namespace>) {
        self.clear_eval_cache();
        if let Some(target) = &mut self.target { target.set_c_types(types.clone()); }
        self.c_types = types;
    }

    pub(super) fn debug_info_changed(&mut self) {
        self.type_revision += 1;
        // Imported layouts can be nested, including through pointers.
        // Invalidate the namespace as a unit if it depends on a target.
        if self.c_types.imports_target() {
            self.c_types = Default::default();
        }
        self.publish_types(self.c_types.clone());
    }

    // A script can survive fork/exec. Its callback grants, frame selections
    // and pending lookups belong to the old address space.
    pub(super) fn invalidate_address_space(&mut self) {
        self.type_files=Default::default();
        self.debug_info_changed();
        self.lookup_generation += 1;
        self.shared.reset();
        self.gdb.reset();
        self.contexts.clear();
        for (_, sequences) in std::mem::take(&mut self.dispatches) {
            for sequence in sequences { self.events.complete(sequence, false); }
        }
        self.pause = None;
        self.execution.set_pause_deadline(None);
        self.reported_signals.clear();
        self.dropped_signals = 0;
    }

    pub(super) fn replace(&mut self, target: Option<Target>) -> Vec<i32> {
        let mut released = Vec::new();
        if let Some(Target::Live(mut previous)) = std::mem::replace(&mut self.target, target) {
            released.push(previous.pid);
            if let Some(stdio) = &mut previous.trace.stdio {
                let _ = stdio.drain();
                self.released_output
                    .retain(|(pid, _, _)| *pid != previous.pid);
                self.released_output.push_back((
                    previous.pid,
                    stdio.archive_output(),
                    previous.trace.exit,
                ));
                if self.released_output.len() > 8 {
                    self.released_output.pop_front();
                }
            }
        }
        if let Some(Target::Live(live)) = &mut self.target {
            live.trace.follow_fork = self.follow_fork;
        }
        self.invalidate_address_space();
        self.shared = Default::default();
        self.generation += 1;
        crate::audit::record(||crate::audit::Event::Target{generation:self.generation,pid:self.target.as_ref().map(Target::pid)});
        self.target_change_script = None;
        self.signals.clear();
        self.events.reset();
        self.timers.clear();
        self.target_error = None;
        released
    }

    pub(super) fn record_script_outcome(&mut self, script_id: u64, outcome: &'static str) {
        crate::audit::record(||crate::audit::Event::Script{script:script_id,state:outcome});
        self.running.lock().unwrap().remove(&script_id);
        self.script_outcomes.insert(script_id, outcome);
        if self.script_outcomes.len() > 512 {
            self.script_outcomes.pop_first();
        }
    }

    pub(super) fn log(&mut self, script_id: u64, value: Value) {
        let outcome = match value["kind"].as_str() {
            Some("script_complete") => Some("completed"),
            Some("script_error") => Some("failed"),
            _ => None,
        };
        if let Some(outcome) = outcome {
            self.record_script_outcome(script_id, outcome);
        }
        Self::push_output(
            &mut self.output,
            &mut self.output_size,
            &mut self.output_dropped,
            script_id,
            value,
        );
    }

    pub(super) fn push_output(
        queue: &mut VecDeque<ScriptOutput>,
        size: &mut usize,
        dropped: &mut bool,
        script_id: u64,
        value: Value,
    ) {
        let json = value.to_string().into_bytes();
        if json.len() > MAX_OUTPUT - 16 {
            *dropped = true;
            return;
        }
        while *size + json.len() + 16 > MAX_OUTPUT {
            let Some(oldest) = queue.pop_front() else {
                *dropped = true;
                return;
            };
            *size -= oldest.json.len() + 16;
            *dropped = true;
        }
        *size += json.len() + 16;
        queue.push_back(ScriptOutput {
            script_id,
            json,
            control: matches!(
                value["kind"].as_str(),
                Some("script_complete" | "stop_summary")
            ),
        });
    }

    pub(super) fn complete_callback(
        &mut self,
        tid: i32,
        token: u64,
        decision: Option<target::SignalDecision>,
    ) {
        if let Some(call) = &mut self.suspended && call.tid == tid
            && call.sequences.as_ref().and_then(|seq|seq.first()) == Some(&token) {
            call.release = true;
            return;
        }
        if self.dispatches.get(&tid).and_then(|seq| seq.first()) != Some(&token) {
            return;
        };
        let Some(Target::Live(live)) = &mut self.target else {
            return;
        };
        crate::audit::record(||crate::audit::Event::Callback{tid,callback:token,probe:None,state:"end"});
        self.contexts.close_callback(&self.dispatches[&tid]);
        if let Err(err) = live.finish_callback(tid, decision) {
            self.target_error = Some(err.to_string());
        }
        let held = live.paused(tid);
        let mut summaries = Vec::new();
        for sequence in self.dispatches.remove(&tid).unwrap() {
            live.track_stop(tid, sequence);
            self.events.complete(sequence, held);
            if held
                && let Some(row) = self.events.row(sequence)
                && let Some(summary) = live.stop_summary(tid, row)
            {
                summaries.push((sequence, summary));
            }
            if let Some(report) = self
                .reported_signals
                .iter_mut()
                .find(|row| row.sequence == Some(sequence))
            {
                report.paused = Some(held);
            }
        }
        self.events.trim_history();
        if self.dispatches.is_empty() { self.execution.set_pause_deadline(self.active_deadline()); }
        for (sequence, text) in summaries {
            self.log(
                0,
                serde_json::to_value(StopSummary {
                    kind: "stop_summary",
                    text: &text,
                    sequence,
                    tid,
                })
                .expect("serializable StopSummary"),
            );
        }
    }

    pub(super) fn wait_timing(
        &self,
        script: Option<u64>,
        phase: &'static str,
    ) -> Option<crate::snapshot_timing::AsyncWait> {
        let script = script?;
        let request = self.source_maps.get(&script)?.request_id?;
        Some(crate::snapshot_timing::AsyncWait::new(
            request, script, phase,
        ))
    }

    pub(super) fn register_event(
        &mut self,
        request: events::Request,
    ) -> Result<aidbg_model::JsInt> {
        self.target.as_mut().ok_or_else(no_target)?.live()?;
        let timing = self.wait_timing(request.script_id, "event");
        let id = self.events.register(&request, timing)?;
        Ok(aidbg_model::JsInt::try_from(i64::try_from(id)?)?)
    }

    pub(super) fn report_error(
        &mut self,
        id: Option<u64>,
        kind: &str,
        message: String,
        stack: Option<String>,
    ) {
        self.report_script_error(id, kind, message, stack, None);
    }

    pub(super) fn report_script_error(
        &mut self,
        id: Option<u64>,
        kind: &str,
        mut message: String,
        stack: Option<String>,
        detail: Option<Value>,
    ) {
        if let Some(detail) = &detail
            && detail["code"] == "SCRIPT_OUT_OF_MEMORY"
        {
            message = format!(
                "SCRIPT_OUT_OF_MEMORY (heap {} of {} bytes, server total {} bytes, available {} bytes, heap may increase by {} bytes). Use dbg.setScriptHeapLimit(bytes).",
                detail["used_bytes"],
                detail["limit_bytes"],
                detail["server_total_bytes"],
                detail["server_available_bytes"],
                detail["additional_bytes"],
            );
        } else if let Some(detail) = &detail {
            message = format!(
                "{} after {} ms (limit {} ms, {} target bytes read in {})",
                detail["code"].as_str().unwrap(),
                detail["elapsed_ms"],
                detail["limit_ms"],
                detail["bytes_read"],
                detail["phase"].as_str().unwrap(),
            );
        }
        let mut report = serde_json::to_value(ScriptError {
            kind,
            error: &message,
            message: &message,
        })
        .expect("serializable ScriptError");
        if let Some(detail) = detail {
            report["diagnostic"] = detail;
        }
        let mut origin = None;
        if let Some(stack) = stack {
            let (stack, script, location) = source_map::remap(&stack, &self.source_maps);
            origin = script;
            report["stack"] = serde_json::Value::from(stack);
            if let Some(location) = location {
                if let Some(line) = script
                    .and_then(|id| self.source_maps.get(&id))
                    .and_then(|map| map.source_line(location.line))
                {
                    report["sourceLine"] = serde_json::Value::from(line);
                }
                report["file"] = serde_json::Value::from(location.file);
                report["line"] = serde_json::Value::from(location.line);
                report["column"] = serde_json::Value::from(location.column);
            }
        }
        let id = id.or(origin);
        if let Some(id) = id {
            report["scriptId"] = serde_json::Value::from(id);
        }
        self.log(id.unwrap_or_default(), report);
    }
}

#[derive(serde::Serialize)]
struct LaunchStatus<'a> {
    pid: i32,
    state: &'a str,
    reason: Option<&'static str>,
    released: Vec<i32>,
    #[serde(flatten)]
    scratchpad: ScratchpadStatus,
}

#[derive(serde::Serialize)]
struct StopSummary<'a> {
    kind: &'a str,
    text: &'a str,
    sequence: u64,
    tid: i32,
}

#[derive(serde::Serialize)]
struct ScriptError<'a> {
    kind: &'a str,
    error: &'a str,
    message: &'a str,
}

#[derive(serde::Serialize)]
pub(super) struct ScratchpadStatus {
    scratchpad: bool,
    scratchpad_skipped: bool,
    scratchpad_error: Option<String>,
}

impl ScratchpadStatus {
    pub(super) fn prepare(live: &mut Live, retry: bool) -> Self {
        let skipped = !live.auto_scratch;
        let result = if skipped || live.scratch.is_some() {
            Ok(())
        } else {
            crate::snapshot_timing::measure("scratchpad", || live.prepare_scratch(None))
                .or_else(|err| {
                    if !retry { return Err(err); }
                    crate::snapshot_timing::count("scratchpad_retry");
                    crate::snapshot_timing::measure("scratchpad_retry", || live.prepare_scratch(None))
                })
        };
        Self {
            scratchpad: live.scratch.is_some(),
            scratchpad_skipped: skipped,
            scratchpad_error: result.err().map(|err| err.to_string()),
        }
    }
}
