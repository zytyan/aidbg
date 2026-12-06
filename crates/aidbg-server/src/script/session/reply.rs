use super::*;
impl State {
    pub(super) fn send_reply(
        &mut self,
        reply: oneshot::Sender<ToolReply>,
        mut result: Result<Value>,
        pending: &[Pending<'_>],
    ) {
        if !reply.is_closed() {
            if let Ok(value) = &mut result
                && matches!(value["status"].as_str(), Some("accepted" | "wait_timeout"))
                && let Some(outcome) = value["script_id"]
                    .as_u64()
                    .and_then(|id| self.script_outcomes.get(&id))
            {
                value["status"] = serde_json::to_value(outcome).expect("serializable report");
            }
            let (mut message, collected) =
                crate::snapshot_timing::measure("reply_encoding", || {
                    self.tool_reply(result, pending, true)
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
                        .script_output
                        .iter()
                        .map(|row| row.json.len() + 16)
                        .sum::<usize>();
                    for (position, row) in collected.into_iter().zip(message.script_output) {
                        self.output.insert(position, row);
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
        pending: &[Pending<'_>],
        collect_output: bool,
    ) -> (ToolReply, Vec<usize>) {
        let diagnostic = result
            .as_ref()
            .err()
            .map(|e| {
                let mut d = e
                    .downcast_ref::<aidbg_model::ModelError>()
                    .cloned()
                    .unwrap_or_else(|| {
                        aidbg_model::ModelError::new(aidbg_model::ErrorKind::Backend, e.to_string())
                    });
                if let Some(old) = e.downcast_ref::<crate::Diagnostic>() {
                    d.code = Some(old.code.into());
                    d.hint = old.hint.map(String::from)
                }
                serde_json::to_vec(&d).expect("diagnostic contains only strings")
            })
            .unwrap_or_default();
        let (result_json, error) = match result {
            Ok(value) => (value.to_string().into_bytes(), None),
            Err(err) => (Vec::new(), Some(err.to_string())),
        };
        let (script_output, collected, more) = take_page(
            &mut self.output,
            &mut self.output_size,
            &self.script_waiting,
            collect_output,
        );
        let session = {
            let target = match &self.target {
                Some(Target::Live(live)) => serde_json::to_value(TargetStatus {
                    pid: live.pid,
                    state: (live.execution_state()),
                })
                .expect("serializable TargetStatus"),
                Some(Target::Core(core)) => serde_json::to_value(TargetStatus {
                    pid: core.session_pid(),
                    state: "core",
                })
                .expect("serializable TargetStatus"),
                None => Value::Null,
            };
            let events = self.events.pending().collect::<Vec<_>>();
            Some(SessionState {
                pid: target["pid"].as_i64().map(|p| p as i32),
                state: target["state"].as_str().unwrap_or_default().to_owned(),
                events: serde_json::to_value(&events)
                    .expect("serializable report")
                    .to_string()
                    .into_bytes(),
                input_scripts: self
                    .waiting
                    .iter()
                    .filter_map(|(k, v)| v.script_id.map(|id| (k.clone(), id)))
                    .collect(),
                outcomes: self
                    .script_outcomes
                    .iter()
                    .map(|(id, v)| (*id, (*v).to_owned()))
                    .collect(),
                output_dropped: self.output_dropped,
                has_more_output: more,
            })
        };
        (
            ToolReply {
                session,
                diagnostic,
                result_json,
                error,
                paused_threads: match &self.target {
                    Some(Target::Live(live)) => {
                        live.paused.union(&live.callbacks).copied().collect()
                    }
                    _ => Vec::new(),
                },
                paused_stops_json: match &self.target {
                    Some(Target::Live(live)) => serde_json::to_value(live.paused_stops())
                        .expect("serializable report")
                        .to_string()
                        .into_bytes(),
                    _ => Vec::new(),
                },
                waiting_inputs: self
                    .waiting
                    .iter()
                    .map(|(handler, state)| WaitingInput {
                        handler: handler.clone(),
                        tid: state.tid,
                        payload_json: state.payload.to_string().into_bytes(),
                    })
                    .collect(),
                script_output,
                output_dropped: collect_output && std::mem::take(&mut self.output_dropped),
                running_scripts: pending.iter().map(|script| script.id).collect(),
                target_error: self.target_error.clone(),
                waiting_events_json: serde_json::to_value(self.events.status())
                    .expect("serializable report")
                    .to_string()
                    .into_bytes(),
                signals_json: if collect_output {
                    serde_json::to_value(self.reported_signals.drain(..).collect::<Vec<_>>())
                        .expect("serializable report")
                        .to_string()
                        .into_bytes()
                } else {
                    Vec::new()
                },
                pending_events: self.events.len() as u32,
                dropped_events: self.events.dropped(),
                dropped_signals: self.dropped_signals,
                event_queue_full: self.events.len() >= events::QUEUE_LIMIT,
                process_output_json: Vec::new(),
                elf_summary_json: Vec::new(),
            },
            collected,
        )
    }
}

fn take_page(
    output: &mut VecDeque<ScriptOutput>,
    output_size: &mut usize,
    waiting: &BTreeSet<u64>,
    collect_output: bool,
) -> (Vec<ScriptOutput>, Vec<usize>, bool) {
    let mut script_output = Vec::new();
    let mut collected = Vec::new();
    let mut bytes = 0;
    let mut more = false;
    for position in 0..if collect_output { output.len() } else { 0 } {
        let row = output.pop_front().unwrap();
        let size = row.json.len() + 16;
        let reserved = waiting.contains(&row.script_id);
        // Keep a single preformatted entry intact, even if it exceeds the batch budget.
        if !reserved && (bytes == 0 || row.control || bytes + size <= TEXT_OUTPUT_BATCH) && !more {
            *output_size -= size;
            if !row.control {
                bytes += size;
            }
            collected.push(position);
            script_output.push(row);
        } else {
            more |= !reserved;
            output.push_back(row);
        }
    }
    (script_output, collected, more)
}

#[test]
fn reserved_and_oversized_rows() {
    let mut rows = VecDeque::new();
    let mut size = 0;
    let mut dropped = false;
    for (id, n) in [(1, 1), (2, TEXT_OUTPUT_BATCH), (3, 1), (4, MAX_OUTPUT - 12)] {
        State::push_output(
            &mut rows,
            &mut size,
            &mut dropped,
            id,
            serde_json::Value::from("x".repeat(n)),
        );
    }
    assert!(dropped);
    assert_eq!(rows.len(), 3);
    let (page, _, more) = take_page(&mut rows, &mut size, &BTreeSet::from([1, 2, 3]), true);
    assert!(page.is_empty() && !more);
    let (page, positions, more) = take_page(&mut rows, &mut size, &BTreeSet::from([1]), true);
    assert_eq!(page[0].script_id, 2);
    assert_eq!(positions, [1]);
    assert!(more);
    let (page, _, more) = take_page(&mut rows, &mut size, &BTreeSet::new(), true);
    assert_eq!(page.iter().map(|r| r.script_id).collect::<Vec<_>>(), [1, 3]);
    assert!(!more && size == 0);
}

#[derive(serde::Serialize)]
struct TargetStatus<'a> {
    pid: i32,
    state: &'a str,
}
