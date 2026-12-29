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
        let mut summarized = HashSet::new();
        let mut summarized_threads = HashSet::new();
        for row in output {
            match &row.value {
                OutputItem::Frame(f) if f.kind==Kind::StopSummary=>{
                    summarized.extend(f.sequence);
                    summarized_threads.extend(f.tid);
                    blocks.push(format!("* {}",f.text.as_deref().unwrap_or_default()));
                }
                value=>if let Some(text)=value.text(){ordinary.push(text.to_owned())},
            }
        }
        if let Some(id)=id {
            let phase=result["phase"].as_str().unwrap_or("unknown");
            let status=result["status"].as_str().unwrap_or(phase);
            let mut heading=format!("C #{id} {phase}");
            if result["rc"].is_number(){write!(heading,"  rc={}",result["rc"]).unwrap()}
            if let Some(names)=result["definitions"].as_array().filter(|a|!a.is_empty()){
                write!(heading,"  definitions {}",names.iter().map(scalar).collect::<Vec<_>>().join(", ")).unwrap()
            }
            if let Some(count)=result["calls"]["dispatched"].as_u64() {
                if count>0 {
                    write!(heading,"  target calls {}/{count} returned",result["calls"]["returned"]).unwrap()
                }else if result["terminal"]==true {
                    heading.push_str("  0 target calls");
                    if result["tid"].is_number() && result["rc"].is_number()
                        && result["hits"]["observed"]==0 && result["pauses"]["requests"]==0 {
                        heading.push_str("  VM functions stay local with tid. To call one in the target use aidbg_run_in_target(fn(args)).");
                    }
                }
            }
            if result["pauses"]["requests"].as_u64().unwrap_or_default()>0 {
                let p=&result["pauses"];
                write!(heading,"  {} pause {} ms, {} blocks, {} new stops, {} µs total, {} µs max, {} outstanding",
                    scalar(&p["scope"]),p["timeout_ms"],p["entered"],p["new_stops"],p["total_us"],p["longest_us"],p["outstanding"]).unwrap()
            }
            let h=&result["hits"];
            if let Some(us)=h["listen_us"].as_u64().filter(|&us|us>0) {
                write!(heading,"  listening time {}.{:03} ms",us/1000,us%1000).unwrap()
            }
            if h["observed"].as_u64().unwrap_or_default()>0 {
                write!(heading,"  hits {}/{} delivered, longest hit pause {} µs",h["delivered"],h["observed"],h["longest_us"]).unwrap()
            }else if h["listen_us"].as_u64().is_some_and(|us|us>0) && result["terminal"]==true {
                heading.push_str("  0 hits")
            }
            match h["watch_pc"].as_str(){
                Some("after_access")=>heading.push_str("  Watch PC points after the access. 'before' is the previous sample."),
                Some("at_access")=>heading.push_str("  Watch PC identifies the accessing instruction."),
                _=>{}
            }
            if h["return_entries"].as_u64().unwrap_or_default()>0{
                write!(heading,"  returns {}/{} matched, {} unmatched",h["returns"],h["return_entries"],h["unreturned"]).unwrap()
            }
            if h["syscall_stops"].as_u64().unwrap_or_default()>0{
                write!(heading,"  {} syscall stops, {} unpaired, {} µs filtered",h["syscall_stops"],h["unpaired_syscalls"],h["filtered_us"]).unwrap()
            }
            if result["terminal"]==true && result["restored"]==true{heading.push_str("  cleanup complete")}
            if h["retained_signals"].as_u64().unwrap_or_default()>0{
                write!(heading,"  {} retained signal stops observed. Check status for pending signals.",h["retained_signals"]).unwrap()
            }
            if status!=phase {write!(heading,"  {status}").unwrap()}
            if result["terminal"]!=true || result["more"]==true{write!(heading,"  next={}",result["next"]).unwrap()}
            blocks.push(heading);
            if let Some(sites)=result["active"]["sites"].as_array() {
                blocks.push(format!("Armed round {} for {} ({} ms remaining).",result["active"]["round"],
                    sites.iter().map(scalar).collect::<Vec<_>>().join(", "),result["active"]["remaining_ms"]));
            }
            let mut out=String::new();
            let mut stream="";
            for row in rows(&result["records"]){
                if let Some(kind @ ("stdout" | "stderr")) = row["kind"].as_str() {
                    if stream != kind {
                        if !out.is_empty() { ordinary.push(std::mem::take(&mut out)); }
                        stream = kind;
                        if kind == "stderr" { out.push_str("stderr\n"); }
                    }
                    out.push_str(row["text"].as_str().unwrap_or_default());
                }
            }
            if !out.is_empty(){ordinary.push(out)}
            if result["terminal"]==true{self.asynchronous.remove(&id);}
        }
        if let Some(message)=result["error"].as_str(){
            if let Some(file)=result["file"].as_str(){blocks.push(file.into())}
            blocks.push(message.to_owned());
        }
        if !full {
            self.asynchronous.retain(|script|{
                if let Some(outcome)=session.outcomes.get(script) {
                    blocks.push(format!("C #{script} {outcome}. Read it with script_wait({{script_id:{script}}})."));
                    false
                }else{true}
            });
        }
        self.asynchronous.extend(data.running_scripts.iter().copied());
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
            blocks.push("* GDB output was dropped from its buffer.".into());
        }
        blocks.extend(self.followups(data));
        if session.more_output {
            blocks.push(
                "* More GDB output is buffered.".into(),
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
