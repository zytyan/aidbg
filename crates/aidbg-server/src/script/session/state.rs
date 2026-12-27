use super::*;
impl State {
    pub(super) fn wait_for_activity(
        &self,
        poll: &mut SessionPoll,
        deadline: Option<Instant>,
    ) -> Result<()> {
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
        if let Some(status)=self.c.status() {let _=writeln!(text,"{status}");}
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
        let fork = if self.follow_fork && self.calling.load(Ordering::Acquire) { "parent during target call, then child" }
            else if self.follow_fork { "child" } else { "parent" };
        writeln!(text, "Fork policy: {fork}").unwrap();
        if matches!(self.target, Some(Target::Live(_))) {
            writeln!(text, "Signal policy: Pass caught, ignored, job control and shutdown signals. Freeze all threads for unhandled fatal signals.").unwrap();
        }
        writeln!(text, "Pending events: {}", self.events.len()).unwrap();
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

    // Never attach a plan or a saved frame to a replacement address space.
    pub(super) fn invalidate_address_space(&mut self) {
        self.c.invalidate();
        self.debug_info_changed();
        self.lookup_generation += 1;
        self.shared.reset();
        self.gdb.reset();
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
        self.events.reset();
        self.target_error = None;
        released
    }

    pub(super) fn record_script_outcome(&mut self, script_id: u64, outcome: &'static str) {
        self.script_outcomes.insert(script_id, outcome);
        if self.script_outcomes.len() > 512 {
            self.script_outcomes.pop_first();
        }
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
