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
        if live.is_some_and(Live::software_step_ready) {
            return Ok(());
        }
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
            Some(Target::Live(live)) => live.describe_status(),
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
        let fork = if self.follow_fork { "child" } else { "parent" };
        writeln!(text, "Fork policy: {fork}").unwrap();
        if matches!(self.target, Some(Target::Live(_))) {
            let sigchld = if self.signals.contains(&(nix::libc::SIGCHLD)) {
                "script callback"
            } else {
                "pass to target"
            };
            writeln!(text, "Signal policy: stop on delivery (SIGCHLD: {sigchld})").unwrap();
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
        let pause = args.pause;
        let mut target =
            crate::snapshot_timing::measure("launch_to_exec", || Live::launch(args.into()))?;
        let scratchpad =
            crate::snapshot_timing::measure("scratchpad", || target.prepare_scratch(None)).or_else(
                |_| {
                    crate::snapshot_timing::count("scratchpad_retry");
                    crate::snapshot_timing::measure("scratchpad_retry", || {
                        target.prepare_scratch(None)
                    })
                },
            );
        if !pause {
            target.resume_initial()?;
        }
        let pid = target.pid;
        let current = target.execution_state();
        let released = self.replace(Some(Target::Live(target)));
        Ok(serde_json::to_value(LaunchStatus {
            pid,
            state: current,
            reason: pause.then_some("exec"),
            released,
            scratchpad: scratchpad.is_ok(),
            scratchpad_error: scratchpad.err().map(|err| err.to_string()),
        })
        .expect("serializable LaunchStatus"))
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
        self.shared = Default::default();
        self.gdb.reset();
        self.generation += 1;
        self.lookup_generation += 1;
        self.target_change_script = None;
        self.signals.clear();
        self.events.reset();
        self.dispatches.clear();
        self.reported_signals.clear();
        self.dropped_signals = 0;
        self.timers.clear();
        self.target_error = None;
        released
    }

    pub(super) fn record_script_outcome(&mut self, script_id: u64, outcome: &'static str) {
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
        pause: Option<bool>,
        pass: Option<bool>,
    ) {
        let Some(sequences) = self
            .dispatches
            .get(&tid)
            .filter(|sequences| sequences.first() == Some(&token))
        else {
            return;
        };
        let interested = sequences
            .iter()
            .any(|&sequence| self.events.interested(sequence));
        let pause = pause.or(interested
            .then_some(true)
            .filter(|_| sequences.iter().any(|&seq| self.events.is_breakpoint(seq))));
        let Some(Target::Live(live)) = &mut self.target else {
            return;
        };
        live.finish_callback(tid, pause, pass);
        let held = live.paused.contains(&tid);
        if held {
            self.shared.locked = false;
        }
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
        let target = &self.target;
        let timing = self.wait_timing(request.script_id, "event");
        let (id, resume) = self.events.register(&request, timing, |tid, sequence| {
            matches!(target.as_ref(), Some(Target::Live(live)) if live.holds_stop(tid, sequence))
        })?;
        if let Some((tid, token)) = request.handoff_tid.zip(request.handoff) {
            if self
                .dispatches
                .get(&{ tid })
                .and_then(|values| values.first())
                .copied()
                != Some(token)
            {
                self.events.remove(id);
                return Err(error("the callback no longer controls this stop"));
            }
            let pass = request.pass;
            self.complete_callback(tid, token, Some(pass.is_none()), pass);
        }
        if resume {
            self.shared.locked = false;
            let live = self.target.as_mut().unwrap().live()?;
            if let Err(err) = live.continue_threads(request.tid) {
                self.events.remove(id);
                return Err(err);
            }
        }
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
    scratchpad: bool,
    scratchpad_error: Option<String>,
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
