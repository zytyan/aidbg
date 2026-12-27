use super::*;
impl State {
    pub(super) fn send_reply(
        &mut self,
        reply: oneshot::Sender<ToolReply>,
        result: Result<Value>,
    ) {
        if !reply.is_closed() {
            let mut message =
                crate::snapshot_timing::measure("reply_encoding", || {
                    self.tool_reply(result, true)
                });
            let mut stream_budget: usize = 8 * 1024;
            let output_cursor = match self.target.as_ref() {
                Some(Target::Live(live)) => live.trace.stdio.as_ref().map(|stdio| {
                    let (mut value, cursor) = stdio.mcp_output(true, stream_budget);
                    stream_budget = stream_budget.saturating_sub(process_output_size(&value));
                    value["pid"] = serde_json::Value::from(live.pid);
                    append_exit_status(&mut value, live.trace.exit);
                    message.process_output_json = value.to_string().into_bytes();
                    cursor
                }),
                _ => None,
            };
            let mut released_cursors = Vec::new();
            {
                let mut released = Vec::new();
                for (index, (pid, stdio, _)) in self.released_output.iter().enumerate() {
                    let (mut value, cursor) = stdio.mcp_output(true, stream_budget);
                    stream_budget = stream_budget.saturating_sub(process_output_size(&value));
                    if value["more"] == true
                        || value["chunks"]
                            .as_array()
                            .is_some_and(|chunks| !chunks.is_empty())
                        || value["truncated"] == true
                    {
                        value["pid"] = serde_json::Value::from(*pid);
                        released.push(value);
                        released_cursors.push((index, cursor));
                    }
                }
                if !released.is_empty() {
                    let mut process = serde_json::from_slice::<Value>(&message.process_output_json)
                        .unwrap_or_default();
                    process["released"] =
                        serde_json::to_value(&released).expect("serializable report");
                    message.process_output_json = process.to_string().into_bytes();
                }
            }
            match reply.send(message) {
                Ok(()) => {
                    for (index, cursor) in released_cursors {
                        self.released_output[index].1.acknowledge(cursor);
                    }
                    if let Some(cursor) = output_cursor
                        && let Some(Target::Live(live)) = self.target.as_mut()
                        && let Some(stdio) = &mut live.trace.stdio
                    {
                        stdio.acknowledge(cursor);
                    }
                }
                Err(message) => {
                    self.output_size += message
                        .session_output
                        .iter()
                        .map(|row| row.json.len() + 16)
                        .sum::<usize>();
                    for row in message.session_output.into_iter().rev() {
                        self.output.push_front(QueuedOutput::encoded(row));
                    }
                    self.output_dropped |= message.output_dropped;
                    self.reported_signals =
                        serde_json::from_slice(&message.signals_json).unwrap_or_default();
                }
            }
        }
    }

    pub(super) fn tool_reply(
        &mut self,
        result: Result<Value>,
        collect_output: bool,
    ) -> ToolReply {
        let (result_json, error, diagnostic) = match result {
            Ok(value) => (value.to_string().into_bytes(), None, Vec::new()),
            Err(err) => {
                let d = crate::into_model_error(err);
                let message = if d.kind == aidbg_model::ErrorKind::NotSupport {
                    format!("{:?}: {}", d.kind, d.message)
                } else {
                    d.to_string()
                };
                (
                    Vec::new(),
                    Some(message),
                    serde_json::to_vec(&d).expect("serializable error"),
                )
            }
        };
        let session_output = if collect_output {
            take_page(&mut self.output, &mut self.output_size)
        } else { Vec::new() };
        let session = {
            let (pid, state) = match &self.target {
                Some(Target::Live(live)) => (Some(live.pid), live.execution_state()),
                Some(Target::Core(core)) => (Some(core.session_pid()), "core"),
                None => (None, ""),
            };
            let events = self.events.pending().collect::<Vec<_>>();
            Some(SessionState {
                pid,
                state: state.into(),
                events: serde_json::to_vec(&events).expect("serializable report"),
                outcomes: self
                    .script_outcomes
                    .iter()
                    .map(|(id, v)| (*id, (*v).to_owned()))
                    .collect(),
                output_dropped: self.output_dropped,
                has_more_output: !self.output.is_empty(),
            })
        };
        ToolReply {
                session,
                diagnostic,
                result_json,
                error,
                paused_threads: match &self.target {
                    Some(Target::Live(live)) => {
                        live.stopped_tids().into_iter().collect()
                    }
                    _ => Vec::new(),
                },
                paused_stops_json: match &self.target {
                    Some(Target::Live(live)) => {
                        serde_json::to_vec(&live.paused_stops()).expect("serializable report")
                    }
                    _ => Vec::new(),
                },
                session_output,
                output_dropped: collect_output && std::mem::take(&mut self.output_dropped),
                running_scripts: self.c.active_ids(),
                c_tasks_json: Vec::new(),
                target_error: self.target_error.clone(),
                signals_json: if collect_output {
                    serde_json::to_vec(&self.reported_signals.drain(..).collect::<Vec<_>>())
                        .expect("serializable report")
                } else {
                    Vec::new()
                },
                pending_events: self.events.len() as u32,
                dropped_events: self.events.dropped(),
                dropped_signals: self.dropped_signals,
                event_queue_full: self.events.len() >= events::QUEUE_LIMIT,
                process_output_json: Vec::new(),
                elf_summary_json: Vec::new(),
        }
    }

    // A C page is wholly owned by the requested task. Repeated polls must
    // never drain debugger output or acknowledge a process stream.
    pub(super) fn send_observation(&mut self, reply:oneshot::Sender<ToolReply>, result:Result<Value>) {
        if !reply.is_closed() { let _ = reply.send(self.tool_reply(result, false)); }
    }
}

fn take_page(output: &mut VecDeque<QueuedOutput>, output_size: &mut usize) -> Vec<SessionOutput> {
    let mut page = Vec::new();
    let mut bytes = 0;
    while let Some(row) = output.front() {
        if bytes > 0 && !row.control && bytes + row.size > TEXT_OUTPUT_BATCH { break; }
        let row = output.pop_front().unwrap();
        *output_size -= row.size;
        if !row.control { bytes += row.size; }
        page.push(row.into_wire());
    }
    page
}

#[test]
fn oversized_gdb_rows_remain_whole() {
    let mut rows = VecDeque::new();
    let mut size = 0;
    let mut dropped = false;
    for n in [1, TEXT_OUTPUT_BATCH, 1, MAX_OUTPUT - 12] {
        State::push_output(&mut rows, &mut size, &mut dropped, QueuedOutput::fmt("x".repeat(n)));
    }
    assert!(dropped);
    for left in (0..3).rev() {
        assert_eq!(take_page(&mut rows, &mut size).len(), 1);
        assert_eq!(rows.len(), left);
    }
    assert_eq!(size, 0);
}
