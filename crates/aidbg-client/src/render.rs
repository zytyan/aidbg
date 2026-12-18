use super::*;
impl Presentation {
    pub(super) fn activity(
        &mut self,
        data: &SessionReply,
        session: &SessionState,
        tool: &str,
        ordinary: &mut Vec<String>,
        blocks: &mut Vec<String>,
    ) {
        let full = tool == "status";
        if let Some(prompt) = fatal_signal_prompt(data) {
            blocks.push(prompt);
        }
        let target = &session.target;
        let has_session = data.session.is_some();
        let result = &data.result;
        let launched = tool == "run" && result["pid"].is_number();
        let output = &data.output;
        let id = result["script_id"].as_u64();
        let status = result["status"].as_str().unwrap_or_default();
        let running: BTreeSet<_> = data.running_scripts.iter().copied().collect();
        let mut participants = self.asynchronous.clone();
        participants.extend(running.iter().copied());
        participants.extend(id);
        let mut terminal = HashSet::new();
        let mut summarized = HashSet::new();
        let mut summarized_threads = HashSet::new();
        for row in output {
            let value = &row.value;
            if matches!(
                value.kind(),
                Some(Kind::Console | Kind::Fmt | Kind::OperationResult | Kind::ScriptError)
            ) {
                participants.insert(row.script_id);
            }
        }
        let mut group = None;
        for row in output {
            let value = match &row.value {
                OutputItem::Frame(f) => f,
                OutputItem::Raw(v) => {
                    blocks.push(format!(
                        "* {}",
                        v["text"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| readable(v, true))
                    ));
                    continue;
                }
            };
            let script = row.script_id;
            let kind = value.kind;
            match kind {
                Kind::Console | Kind::Fmt => {
                    if participants.len() > 1 && group != Some(script) {
                        ordinary.push(format!("[Script #{script}]"));
                        group = Some(script);
                    }
                    if let Some(text) = value.text.as_deref() {
                        ordinary.push(text.to_owned());
                    } else {
                        ordinary.push(
                            value
                                .values
                                .as_deref()
                                .unwrap_or_default()
                                .iter()
                                .map(|value| readable(value, false))
                                .collect::<Vec<_>>()
                                .join(" "),
                        );
                    }
                    continue;
                }
                Kind::OperationResult => {
                    if let Some(text) = value.text.as_deref() {
                        blocks.push(text.to_owned());
                    }
                }
                Kind::ScriptComplete | Kind::ScriptCancelled | Kind::ScriptError => {
                    terminal.insert(script);
                    let was_async = self.asynchronous.remove(&script)
                        || tool == "script_wait" && id == Some(script);
                    match kind {
                        Kind::ScriptComplete if was_async => {
                            blocks.push(format!("* Script #{script} completed."))
                        }
                        Kind::ScriptCancelled => {
                            blocks.push(format!("* Script #{script} cancelled."))
                        }
                        Kind::ScriptError => {
                            let heading =
                                if was_async || participants.len() > 1 || id != Some(script) {
                                    format!("* Script #{script} failed")
                                } else {
                                    String::from("Script failed")
                                };
                            blocks.push(runtime_error(&heading, value));
                        }
                        _ => continue,
                    }
                }
                Kind::CallbackError => {
                    blocks.push(runtime_error("* Debugger callback failed", value))
                }
                Kind::StopSummary => {
                    if let Some(seq) = value.sequence {
                        summarized.insert(seq);
                    }
                    if let Some(tid) = value.tid {
                        summarized_threads.insert(tid);
                    }
                    blocks.push(format!("* {}", value.text.as_deref().unwrap_or_default()));
                }
                _ => {
                    if let Some(text) = value.text.as_deref() {
                        blocks.push(format!("* {text}"));
                    } else {
                        blocks.push(format!(
                            "* {}",
                            value.message.as_deref().unwrap_or("Diagnostic")
                        ));
                    }
                }
            }
        }

        if let Some(script) = id
            && !terminal.contains(&script)
        {
            match status {
                "completed" if tool == "script_wait" || self.asynchronous.remove(&script) => {
                    blocks.push(format!("* Script #{script} completed."))
                }
                "cancelled" => {
                    self.asynchronous.remove(&script);
                    blocks.push(format!("* Script #{script} cancelled."));
                }
                "failed" => {
                    self.asynchronous.remove(&script);
                    blocks.push(format!("* Script #{script} failed."));
                }
                "accepted" | "wait_timeout" if !running.contains(&script) && !has_session => {
                    blocks.push(format!("Script #{script} submitted."))
                }
                _ => {}
            }
        }

        for input in &data.waiting_inputs {
            let handler = &input.handler;
            let script = session.input_scripts.get(handler).copied();
            let heading = script
                .map(|id| format!("Script #{id} awaiting input"))
                .unwrap_or_else(|| "Awaiting input".into());
            let payload = readable(input.payload.as_ref().unwrap_or(&Value::Null), false);
            let excerpt = clip(&payload, 1536);
            let note = if excerpt.len() < payload.len() {
                " <request preview truncated>"
            } else {
                ""
            };
            blocks.push(format!(
                "* {heading}\n  Request {handler}: {excerpt}{note}"
            ));
        }
        for wait in &data.waiting_events {
            let heading = wait
                .script_id
                .map(|id| format!("Script #{id} waiting"))
                .unwrap_or_else(|| "Waiting".into());
            let event = match Some(wait.kind.as_str()) {
                Some("hit") => "a breakpoint or watchpoint hit",
                Some("thread_exit") => "thread exit",
                Some("process_exit") => "process exit",
                _ => "a target stop",
            };
            let thread = wait
                .tid
                .map(|tid| format!(" on thread {tid}"))
                .unwrap_or_default();
            blocks.push(format!("* {heading} for {event}{thread}."));
        }
        for &script in &running {
            let awaiting = data
                .waiting_events
                .iter()
                .any(|wait| wait.script_id == Some(script))
                || session.input_scripts.values().any(|v| *v == script);
            if !awaiting
                && (!full || result.as_str().is_none())
                && (Some(script) == id || !self.asynchronous.contains(&script))
            {
                let timeout =
                    if Some(script) == id && tool == "script_wait" && status == "wait_timeout" {
                        " Completion wait timed out."
                    } else {
                        ""
                    };
                blocks.push(format!("Script #{script} running.{timeout}"));
            }
        }
        if !full {
            let previous: Vec<_> = self.asynchronous.iter().copied().collect();
            for script in previous {
                if let Some(outcome) = session.outcomes.get(&script) {
                    self.asynchronous.remove(&script);
                    blocks.push(format!("* Script #{script} {outcome}."));
                }
            }
        }
        self.asynchronous.extend(
            running
                .into_iter()
                .filter(|id| !session.outcomes.contains_key(id)),
        );

        let signals: Vec<_> = data
            .signals
            .iter()
            .map(|s| StopEvent {
                kind: s.kind.clone(),
                sequence: Some(s.sequence),
                tid: Some(s.tid),
                paused: Some(s.paused),
                signal_name: Some(s.signal_name.clone()),
                fault_address: s.fault_address,
                ..Default::default()
            })
            .collect();
        let mut events: Vec<_> = session.events.iter().chain(&signals).collect();
        events.sort_by_key(|e| e.sequence);
        let mut newest = self.last_event;
        // Completed probe hits are history. Reserve the critical budget for live
        // stops and failures, and show the current command before this history.
        let mut history = std::collections::BTreeMap::new();
        let mut pending_header = false;
        for event in events {
            let sequence = event.sequence;
            if full || sequence.is_none_or(|seq| newest.is_none_or(|last| seq > last)) {
                if full || sequence.is_none_or(|seq| !summarized.contains(&seq)) {
                    if event.paused == Some(false)
                        && matches!(event.kind.as_str(), "breakpoint" | "watchpoint")
                        && let Some(id) = event.breakpoint_id
                    {
                        let (count, tids, last) = history.entry((event.kind.as_str(), id))
                            .or_insert_with(|| (0usize, BTreeSet::new(), event));
                        *count += 1;
                        tids.extend(event.tid);
                        *last = event;
                    } else {
                        if full && !pending_header {
                            blocks.push("Pending event details".into());
                            pending_header = true;
                        }
                        blocks.push(event_text(event, full));
                    }
                }
                if let Some(tid) = event.tid {
                    summarized_threads.insert(tid);
                }
                newest = newest.max(sequence);
            }
        }
        if !full {
            self.last_event = newest;
        }

        if !full {
            let stops = &data.paused_stops;
            if stops != &self.stopped {
                for stop in stops {
                    if !self.stopped.contains(stop)
                        && !summarized_threads.contains(&stop.tid)
                        && !matches!(stop.reason.as_str(), "attach" | "exec" | "signal_peer" | "fatal_signal" | "fatal_signal_partial")
                    {
                        blocks.push(event_text(
                            &StopEvent {
                                tid: Some(stop.tid),
                                kind: stop.reason.clone(),
                                signal_name: stop.signal_name.clone(),
                                ..Default::default()
                            },
                            false,
                        ));
                    }
                }
                if (tool == "attach" || launched)
                    && !data.paused_threads.is_empty()
                {
                    let tids = data
                        .paused_threads
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    blocks.push(format!("Stopped threads: {tids}"));
                }
                self.stopped = stops.clone();
            }
            if has_session && target != &self.target {
                if !launched
                    && tool != "attach"
                    && tool != "core_open"
                    && let Some(t) = target
                {
                    blocks.push(format!("* Target PID {}: {}.", display(t.pid), t.state));
                }
                self.target = target.clone();
            }
        }

        if let Some(process) = &data.process_output {
            for p in process
                .released
                .iter()
                .flatten()
                .chain(std::iter::once(process))
            {
                append_process_output(p, ordinary, blocks);
            }
        }
        let mut groups: Vec<_> = history.into_values().collect();
        groups.sort_unstable_by_key(|(count, _, last)| std::cmp::Reverse((*count, last.sequence)));
        const MAX_GROUPS: usize = 16;
        for (count, tids, last) in groups.iter().take(MAX_GROUPS) {
            let mut text = event_text(last, full);
            if *count > 1 {
                write!(text, "\n  {count} hits across {} thread{} in this history (latest shown).", tids.len(), if tids.len()==1 { "" } else { "s" }).unwrap();
            }
            ordinary.push(text);
        }
        if groups.len() > MAX_GROUPS {
            ordinary.push(format!("* {} more probes in structured event history.", groups.len() - MAX_GROUPS));
        }
        if data.output_dropped || full && session.output_dropped {
            blocks.push("* Script output was dropped from its buffer.".into());
        }
        blocks.extend(self.followups(data));
        if session.more_output {
            blocks.push(
                "* More script output is buffered.".into(),
            );
        }
        if let Some(count) = Some(data.dropped_events).filter(|&count| count > 0) {
            blocks.push(format!(
                "* Stop history lost {count} older events on this target."
            ));
        }
        if let Some(count) = Some(data.dropped_signals).filter(|&count| count > 0) {
            blocks.push(format!(
                "* Signal reports lost {count} older entries on this target."
            ));
        }
        if data.event_queue_full {
            blocks
                .push("* Event queue full. Check status and narrow the breakpoint conditions.".into());
        }
        if let Some(message) = data.target_error.as_deref() {
            blocks.push(format!("* Target error: {message}"));
        }
    }
}
fn display<T: ToString>(v: Option<T>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "null".into())
}
fn append_process_output(
    process: &ProcessOutput,
    ordinary: &mut Vec<String>,
    blocks: &mut Vec<String>,
) {
    let Some(pid) = process.pid else { return };
    if process.truncated {
        let bytes = (process.dropped_bytes > 0).then_some(process.dropped_bytes);
        blocks.push(match bytes {
            Some(bytes) => {
                format!("* Process {pid} output was dropped from its buffer ({bytes} bytes).")
            }
            None => format!("* Process {pid} output was dropped from its buffer."),
        });
    }

    for (stream, text) in &process.chunks {
        ordinary.push(format!("Process {pid} {stream}\n{text}"));
    }
    if process.more {
        let bytes = format!(" ({} bytes)", process.more_bytes);
        blocks.push(format!(
            "* More output is buffered for process {pid}{bytes}."
        ));
    }
}

fn event_text(event: &StopEvent, full: bool) -> String {
    let tid = display(event.tid);
    let kind = event.kind.as_str();
    let detail = event.signal_name.as_deref().unwrap_or(kind);
    let mut text = match kind {
        "exit" => {
            let subject = if event.scope.as_deref() == Some("process") {
                "Process"
            } else {
                "Thread"
            };
            let reason = event
                .code
                .map(|code| format!(" with code {code}"))
                .or_else(|| event.signal.map(|signal| format!(" from signal {signal}")))
                .unwrap_or_default();
            format!("* {subject} {tid} exited{reason}.")
        }
        "fork" => format!(
            "* Process {} forked child {tid}.",
            display(event.parent_pid)
        ),
        "exec" => format!(
            "* Thread {tid} executed {}.",
            display(event.executable.as_ref())
        ),
        _ => {
            let id = event
                .breakpoint_id
                .map(|id| format!(" #{id}"))
                .unwrap_or_default();
            let verb = if event.paused == Some(false) {
                "reported"
            } else {
                "stopped"
            };
            format!("* Thread {tid} {verb}: {detail}{id}")
        }
    };

    for (v, label) in [
        (event.address, "Address"),
        (event.fault_address, "Fault address"),
        (event.before, "Old value"),
        (event.after, "New value"),
    ] {
        if let Some(v) = v {
            write!(text, "\n  {label}: {v}").unwrap();
        }
    }
    for (v, label) in [(&event.name, "Syscall"), (&event.phase, "Phase")] {
        if let Some(v) = v {
            write!(text, "\n  {label}: {v}").unwrap();
        }
    }
    if full && let Some(sequence) = event.sequence {
        write!(text, " [event {sequence}]").unwrap();
    }
    text
}
