use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;

use crate::presentation::{TEXT_BUDGET, clip, readable, rows, scalar, snapshot_text};
const STRUCTURED_BUDGET: usize = 2 * 1024 * 1024;

fn limited_blocks(blocks: Vec<String>, limit: usize) -> (String, bool) {
    let mut text = String::new();
    for block in blocks {
        let separator = usize::from(!text.is_empty() && !text.ends_with('\n'));
        let left = limit.saturating_sub(text.len() + separator);
        if block.len() > left {
            let fragment = clip(&block, left);
            if !fragment.is_empty() {
                if separator > 0 {
                    text.push('\n');
                }
                text.push_str(fragment);
            }
            return (text, true);
        }
        if separator > 0 && !block.is_empty() {
            text.push('\n');
        }
        text.push_str(&block);
    }
    (text, false)
}

fn limited_text(ordinary: Vec<String>, critical: Vec<String>) -> String {
    const NOTICE: &str = "* Output truncated for display.";
    let budget = TEXT_BUDGET - NOTICE.len() - 4;
    let (important, important_clipped) = limited_blocks(critical, budget);
    let (text, clipped) = limited_blocks(ordinary, budget.saturating_sub(important.len() + 2));
    let mut parts = vec![text.as_str(), important.as_str()];
    if clipped || important_clipped {
        parts.push(NOTICE);
    }
    parts
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn structured_fits(value: &Value) -> bool {
    struct Limit(usize);
    impl std::io::Write for Limit {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("structured output limit reached"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Limit(STRUCTURED_BUDGET), value).is_ok()
}

pub fn document(data: Value) -> CallToolResult {
    let mut reply = CallToolResult::success(Vec::new());
    reply.structured_content = Some(data);
    reply
}

pub fn document_error(data: Value) -> CallToolResult {
    let mut reply = CallToolResult::error(Vec::new());
    reply.structured_content = Some(data);
    reply
}

pub fn error(text: &str) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(limited_text(
        vec![text.into()],
        vec![],
    ))])
}

#[derive(Default)]
pub struct Presentation {
    remainder: std::collections::VecDeque<(Value, usize)>,
    remainder_bytes: usize,
    asynchronous: BTreeSet<u64>,
    stopped: Value,
    target: Value,
    last_event: Option<u64>,
}

impl Presentation {
    pub fn render(
        &mut self,
        mut reply: CallToolResult,
        tool: &str,
        path: Option<&str>,
        structured: bool,
    ) -> CallToolResult {
        let Some(mut data) = reply.structured_content.take() else {
            return reply;
        };
        if tool == "docs" {
            if structured {
                return if reply.is_error == Some(true) {
                    document_error(data)
                } else {
                    document(data)
                };
            }
            let content = vec![ContentBlock::text(
                data["text"].as_str().unwrap_or_default(),
            )];
            return if reply.is_error == Some(true) {
                CallToolResult::error(content)
            } else {
                CallToolResult::success(content)
            };
        }
        if tool == "status" {
            if !self.remainder.is_empty() {
                data["session"]["moreOutput"] = serde_json::Value::from(true);
            }
        } else if let Some(output) = data.get_mut("output").and_then(Value::as_array_mut) {
            let mut dropped = false;
            for row in output.drain(..) {
                let size = row.to_string().len();
                self.remainder_bytes += size;
                self.remainder.push_back((row, size));
            }
            let mut used = 0;
            let budget = if structured {
                1024 * 1024
            } else {
                TEXT_BUDGET / 2
            };
            while let Some((row, bytes)) = self.remainder.front() {
                let size = if matches!(
                    row["value"]["kind"].as_str(),
                    Some("script_complete" | "stop_summary")
                ) {
                    0
                } else if structured {
                    *bytes
                } else {
                    row["value"]["text"]
                        .as_str()
                        .map(str::len)
                        .unwrap_or(*bytes)
                };
                if size > 0 && used > 0 && used + size > budget {
                    break;
                }
                let (row, bytes) = self.remainder.pop_front().unwrap();
                self.remainder_bytes -= bytes;
                if structured
                    && matches!(
                        row["value"]["kind"].as_str(),
                        Some("operation_result" | "script_cancelled")
                    )
                {
                    continue;
                }
                used += size;
                output.push(row);
            }
            while self.remainder_bytes > 16 * 1024 * 1024 || self.remainder.len() > 65_536 {
                let (_, bytes) = self.remainder.pop_front().unwrap();
                self.remainder_bytes -= bytes;
                dropped = true;
            }
            if dropped {
                data["output_dropped"] = serde_json::Value::from(true);
            }
            if !self.remainder.is_empty() {
                data["session"]["moreOutput"] = serde_json::Value::from(true);
            }
        }
        if structured
            && let Some(process) = data
                .get_mut("process_output")
                .filter(|p| p["chunks"].is_array())
        {
            for stream in ["stdout", "stderr"] {
                let text: String = rows(&process["chunks"])
                    .iter()
                    .filter(|r| r[0] == stream)
                    .filter_map(|r| r[1].as_str())
                    .collect();
                process[stream] = serde_json::Value::from(text);
            }
        }
        if tool == "ps"
            && let Some(items) = data
                .pointer_mut("/result/items")
                .and_then(Value::as_array_mut)
        {
            for row in items {
                if let Some(name) = row.as_object_mut().and_then(|o| o.remove("displayName"))
                    && !structured
                {
                    row["name"] = name;
                }
            }
        }
        let structured_overflow = structured && !structured_fits(&data);
        let mut failed = reply.is_error.unwrap_or(false);
        let result = &data["result"];
        let id = result["script_id"].as_u64();
        let status = result["status"].as_str().unwrap_or_default();
        failed |= matches!(status, "check_failed" | "failed");
        if let Some(id) = id
            && rows(&data["output"])
                .iter()
                .any(|row| row["script_id"] == id && row["value"]["kind"] == "script_error")
        {
            failed = true;
        }
        if structured && !structured_overflow {
            return if failed {
                document_error(data)
            } else {
                document(data)
            };
        }

        let output = rows(&data["output"]);
        let has_session = data["session"].is_object();
        let session: aidbg_model::session::SessionState = if has_session {
            match serde_json::from_value(data["session"].clone()) {
                Ok(v) => v,
                Err(e) => return error(&e.to_string()),
            }
        } else {
            Default::default()
        };
        let full = tool == "status";
        let mut blocks = Vec::new();
        let mut ordinary = Vec::new();
        if structured_overflow {
            failed = true;
            blocks.push(
                "* Structured output exceeded 2 MiB. Request a smaller scope or page.".into(),
            );
        }

        if let Some(message) = data["error"].as_str() {
            blocks.push(message.to_owned());
            if let Ok(d) =
                serde_json::from_value::<aidbg_model::ModelError>(data["diagnostic"].clone())
            {
                blocks.extend(d.code);
                blocks.extend(d.hint);
                blocks.extend(d.candidates);
            }
        }
        if matches!(tool, "connect" | "status")
            && let Some(client) = data["client_version"].as_str()
        {
            let server = data["server_version"].as_str().unwrap_or("unknown");
            blocks.push(format!("aidbg client {client}, server {server}"));
            if let Some(warning) = data["version_warning"].as_str() {
                blocks.push(warning.into());
            }
        }
        let target = &serde_json::to_value(&session.target).expect("serializable report");
        let launch = if tool == "run" {
            result
        } else {
            &result["run"]
        };
        if let Some(pid) = launch["pid"].as_i64() {
            let path = path.map(|path| format!(": {path}")).unwrap_or_default();
            blocks.push(format!(
                "Started process {pid}{path}\nState: {}",
                state(target, launch)
            ));
            if let Some(warning) = launch["scratchpad_error"].as_str() {
                blocks.push(format!("* Scratchpad unavailable: {warning}"));
            }
        } else if tool == "attach"
            && let Some(pid) = result["pid"].as_i64()
        {
            blocks.push(format!(
                "Attached to PID {pid}.\nState: {}",
                state(target, result)
            ));
            if let Some(warning) = result["scratchpad_error"].as_str() {
                blocks.push(format!("* Scratchpad unavailable: {warning}"));
            }
        }

        let released = if launch["pid"].is_number() {
            &launch["released"]
        } else {
            &result["released"]
        };
        if !rows(released).is_empty() {
            let pids = rows(released)
                .iter()
                .map(scalar)
                .collect::<Vec<_>>()
                .join(", ");
            blocks.push(format!("* Released previous target PID(s): {pids}."));
        }

        match tool {
            "connect" if !failed => {
                *self = Self::default();
                blocks.push(format!(
                    "Connected to {}.\nSession: {}",
                    data["socket"]
                        .as_str()
                        .or(data["endpoint"].as_str())
                        .unwrap_or("aidbg-server"),
                    scalar(&data["session"])
                ));
            }
            "debug_args" => ordinary.push(data.to_string()),
            "script_run" | "script_wait" | "gdb" => {}
            "run" | "attach" => {}
            "send_input" | "interrupt_input" if result["handler"].is_string() => {
                let verb = if tool == "send_input" {
                    "Answered"
                } else {
                    "Interrupted"
                };
                blocks.push(format!("{verb} {}.", scalar(&result["handler"])));
            }
            "elf_info" if result["items"].is_array() => ordinary.push(elf_page(result)),
            "core_open" if result["elf"].is_object() => {
                let mut result = result.clone();
                if let Some(elf) = result["elf"].as_object_mut() {
                    elf.remove("core_diagnostics");
                }
                ordinary.push(readable(&result, true));
            }
            "ps" | "syscall_table" if !result.is_null() => {
                ordinary.push(table(result, tool));
            }
            "snapshot" | "snapshot_symbols" => ordinary.push(match result.as_str() {
                Some(text) => text.to_owned(),
                None => snapshot_text(result),
            }),
            _ if !result.is_null() => ordinary.push(readable(result, true)),
            _ => {}
        }

        if status == "check_failed" {
            blocks.push(diagnostics(id, rows(&result["diagnostics"])));
        }

        let running: BTreeSet<_> = rows(&data["running_scripts"])
            .iter()
            .filter_map(Value::as_u64)
            .collect();
        let mut participants = self.asynchronous.clone();
        participants.extend(running.iter().copied());
        participants.extend(id);
        let mut terminal = HashSet::new();
        let mut summarized = HashSet::new();
        let mut summarized_threads = HashSet::new();
        for row in output {
            let value = &row["value"];
            if matches!(
                value["kind"].as_str(),
                Some("console" | "fmt" | "operation_result" | "script_error")
            ) {
                participants.extend(row["script_id"].as_u64());
            }
        }
        let mut group = None;
        for row in output {
            let value = &row["value"];
            let script = row["script_id"].as_u64().unwrap_or_default();
            let kind = value["kind"].as_str().unwrap_or_default();
            match kind {
                "console" | "fmt" => {
                    if participants.len() > 1 && group != Some(script) {
                        ordinary.push(format!("[Script #{script}]"));
                        group = Some(script);
                    }
                    if let Some(text) = value["text"].as_str() {
                        ordinary.push(text.to_owned());
                    } else {
                        ordinary.push(
                            rows(&value["values"])
                                .iter()
                                .map(|value| readable(value, false))
                                .collect::<Vec<_>>()
                                .join(" "),
                        );
                    }
                    continue;
                }
                "operation_result" => {
                    if let Some(text) = value["text"].as_str() {
                        blocks.push(text.to_owned());
                    }
                }
                "script_complete" | "script_cancelled" | "script_error" => {
                    terminal.insert(script);
                    let was_async = self.asynchronous.remove(&script)
                        || tool == "script_wait" && id == Some(script);
                    match kind {
                        "script_complete" if was_async => {
                            blocks.push(format!("* Script #{script} completed."))
                        }
                        "script_cancelled" => blocks.push(format!("* Script #{script} cancelled.")),
                        "script_error" => {
                            if id == Some(script) {
                                failed = true;
                            }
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
                "callback_error" => blocks.push(runtime_error("* Debugger callback failed", value)),
                "stop_summary" => {
                    if let Some(seq) = value["sequence"].as_u64() {
                        summarized.insert(seq);
                    }
                    if let Some(tid) = value["tid"].as_i64() {
                        summarized_threads.insert(tid);
                    }
                    blocks.push(format!("* {}", scalar(&value["text"])));
                }
                _ => {
                    if let Some(text) = value["text"].as_str() {
                        blocks.push(format!("* {text}"));
                    } else {
                        blocks.push(format!("* {}", readable(value, true)));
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

        for input in rows(&data["waiting_inputs"]) {
            let handler = scalar(&input["handler"]);
            let script = session.input_scripts.get(&handler).copied();
            let heading = script
                .map(|id| format!("Script #{id} awaiting input"))
                .unwrap_or_else(|| "Awaiting input".into());
            let payload = readable(&input["payload"], false);
            let excerpt = clip(&payload, 1536);
            let note = if excerpt.len() < payload.len() {
                " <request preview truncated>"
            } else {
                ""
            };
            blocks.push(format!(
                "* {heading}\n  Request {handler}: {excerpt}{note}\n  Reply with send_input."
            ));
        }
        for wait in rows(&data["waiting_events"]) {
            let heading = wait["scriptId"]
                .as_u64()
                .map(|id| format!("Script #{id} waiting"))
                .unwrap_or_else(|| "Waiting".into());
            let event = match wait["kind"].as_str() {
                Some("hit") => "a breakpoint or watchpoint hit",
                Some("thread_exit") => "thread exit",
                Some("process_exit") => "process exit",
                _ => "a target stop",
            };
            let thread = wait["tid"]
                .as_i64()
                .map(|tid| format!(" on thread {tid}"))
                .unwrap_or_default();
            blocks.push(format!("* {heading} for {event}{thread}."));
        }
        for &script in &running {
            let awaiting = rows(&data["waiting_events"])
                .iter()
                .any(|wait| wait["scriptId"] == script)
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

        let summaries = serde_json::to_value(&session.events).expect("serializable report");
        let mut events: Vec<_> = rows(&summaries)
            .iter()
            .chain(rows(&data["signals"]))
            .collect();
        events.sort_by_key(|row| row["sequence"].as_u64());
        let mut newest = self.last_event;
        if full && !events.is_empty() {
            blocks.push("Pending event details".into());
        }
        for event in events {
            let sequence = event["sequence"].as_u64();
            if full || sequence.is_none_or(|seq| newest.is_none_or(|last| seq > last)) {
                if full || sequence.is_none_or(|seq| !summarized.contains(&seq)) {
                    blocks.push(event_text(event, full));
                }
                if let Some(tid) = event["tid"].as_i64() {
                    summarized_threads.insert(tid);
                }
                newest = newest.max(sequence);
            }
        }
        if !full {
            self.last_event = newest;
        }

        if !full {
            let stops = &data["paused_stops"];
            if stops.is_array() && stops != &self.stopped {
                for stop in rows(stops) {
                    if !rows(&self.stopped).contains(stop)
                        && stop["tid"]
                            .as_i64()
                            .is_none_or(|tid| !summarized_threads.contains(&tid))
                        && !matches!(stop["reason"].as_str(), Some("attach" | "exec"))
                    {
                        blocks.push(event_text(stop, false));
                    }
                }
                if (tool == "attach" || launch["pid"].is_number())
                    && !rows(&data["paused_threads"]).is_empty()
                {
                    let tids = rows(&data["paused_threads"])
                        .iter()
                        .map(scalar)
                        .collect::<Vec<_>>()
                        .join(", ");
                    blocks.push(format!("Stopped threads: {tids}"));
                }
                self.stopped = stops.clone();
            }
            if has_session && target != &self.target {
                if launch["pid"].is_null()
                    && tool != "attach"
                    && tool != "core_open"
                    && !target.is_null()
                {
                    blocks.push(format!(
                        "* Target PID {}: {}.",
                        scalar(&target["pid"]),
                        scalar(&target["state"])
                    ));
                }
                self.target = target.clone();
            }
        }

        let process = &data["process_output"];
        for process in rows(&process["released"])
            .iter()
            .chain(std::iter::once(process))
        {
            append_process_output(process, &mut ordinary, &mut blocks);
        }
        if data["output_dropped"] == true || full && session.output_dropped {
            blocks.push("* Script output was dropped from its buffer.".into());
        }
        if session.more_output {
            blocks.push(
                "* More script output is buffered. Use another collecting call to read it.".into(),
            );
        }
        if let Some(count) = data["dropped_events"].as_u64().filter(|&count| count > 0) {
            blocks.push(format!(
                "* Stop history lost {count} older events on this target."
            ));
        }
        if let Some(count) = data["dropped_signals"].as_u64().filter(|&count| count > 0) {
            blocks.push(format!(
                "* Signal reports lost {count} older entries on this target."
            ));
        }
        if data["event_queue_full"] == true {
            blocks
                .push("* Event queue full. Use dbg.waitStops() to consume retained events.".into());
        }
        if let Some(message) = data["target_error"].as_str() {
            blocks.push(format!("* Target error: {message}"));
        }
        let text = if blocks.is_empty() && ordinary.is_empty() {
            String::from("OK")
        } else {
            limited_text(ordinary, blocks)
        };
        let content = vec![ContentBlock::text(text)];
        let mut reply = if failed {
            CallToolResult::error(content)
        } else {
            CallToolResult::success(content)
        };
        if status == "check_failed" && structured_fits(result) {
            reply.structured_content = Some(result.clone());
        }
        reply
    }
}

fn append_process_output(process: &Value, ordinary: &mut Vec<String>, blocks: &mut Vec<String>) {
    if process["pid"].is_null() {
        return;
    }
    let pid = scalar(&process["pid"]);
    if process["truncated"] == true {
        let bytes = process["dropped_bytes"].as_u64().filter(|&bytes| bytes > 0);
        blocks.push(match bytes {
            Some(bytes) => {
                format!("* Process {pid} output was dropped from its buffer ({bytes} bytes).")
            }
            None => format!("* Process {pid} output was dropped from its buffer."),
        });
    }
    for chunk in rows(&process["chunks"]) {
        ordinary.push(format!(
            "Process {pid} {}\n{}",
            scalar(&chunk[0]),
            scalar(&chunk[1])
        ));
    }
    // Earlier servers send one string per stream.
    for stream in ["stdout", "stderr"] {
        if let Some(text) = process[stream].as_str().filter(|s| !s.is_empty()) {
            ordinary.push(format!("Process {pid} {stream}\n{text}"));
        }
    }
    if process["more"] == true {
        let bytes = process["more_bytes"]
            .as_u64()
            .map(|n| format!(" ({n} bytes)"))
            .unwrap_or_default();
        blocks.push(format!(
            "* More output is buffered for process {pid}{bytes}. Use another collecting call to read it."
        ));
    }
}

fn state<'a>(target: &'a Value, result: &'a Value) -> &'a str {
    target["state"]
        .as_str()
        .or(result["state"].as_str())
        .unwrap_or("unknown")
}

fn runtime_error(heading: &str, value: &Value) -> String {
    let mut text = format!(
        "{heading}:\n{}",
        value["message"]
            .as_str()
            .or(value["error"].as_str())
            .unwrap_or("Unknown error")
    );
    if let (Some(file), Some(line), Some(excerpt)) = (
        value["file"].as_str(),
        value["line"].as_u64(),
        value["sourceLine"].as_str(),
    ) {
        write!(text, "\n{file}:{line}").unwrap();
        if let Some(column) = value["column"].as_u64() {
            write!(text, ":{column}").unwrap();
            append_source_excerpt(&mut text, excerpt, column, 1);
        } else {
            write!(text, "\n  {excerpt}").unwrap();
        }
    }
    if let Some(stack) = value["stack"].as_str().filter(|s| !s.is_empty()) {
        write!(text, "\n{stack}").unwrap();
    }
    text
}

fn append_source_excerpt(text: &mut String, excerpt: &str, column: u64, width: u64) {
    let mut remaining = column.saturating_sub(1);
    let mut prefix = String::new();
    for ch in excerpt.chars() {
        if remaining == 0 {
            break;
        }
        remaining = remaining.saturating_sub(ch.len_utf16() as u64);
        prefix.push(if ch == '\t' { '\t' } else { ' ' });
    }
    let available = excerpt.chars().count().saturating_sub(prefix.len());
    let width = width.min(available as u64).max(1) as usize;
    write!(text, "\n  {excerpt}\n  {prefix}{}", "^".repeat(width)).unwrap();
}

fn diagnostics(script: Option<u64>, rows: &[Value]) -> String {
    let mut text = script
        .map(|id| format!("Script #{id}: compilation failed"))
        .unwrap_or_else(|| "Compilation failed".into());
    let mut seen = HashSet::new();
    let mut ordered: Vec<_> = rows.iter().collect();
    ordered.sort_by_key(|row| (row["file"].as_str(), row["range"]["start"].as_u64()));
    for row in ordered {
        let file = row["file"].as_str().unwrap_or("script.ts");
        let file = file.strip_prefix("/aidbg/").unwrap_or(file);
        let message = row["message"].as_str().unwrap_or("Unknown diagnostic");
        let code = row["code"].as_str().unwrap_or_default();
        let code_prefix =
            if row["source"] == "typescript" && code.bytes().all(|n| n.is_ascii_digit()) {
                "TS"
            } else {
                ""
            };
        let severity = row["severity"].as_str().unwrap_or("error");
        let range = &row["range"];
        let location = range["line"].as_u64().zip(range["column"].as_u64());
        if !seen.insert((file, location, code, message)) {
            continue;
        }
        let location_text = location
            .map(|(line, col)| format!(":{line}:{col}"))
            .unwrap_or_default();
        write!(
            text,
            "\n{file}{location_text}: {severity} {code_prefix}{code}: {message}"
        )
        .unwrap();
        if let Some((end_line, end_col)) =
            range["end_line"].as_u64().zip(range["end_column"].as_u64())
        {
            write!(text, " [end {end_line}:{end_col}]").unwrap();
        }
        if let Some(excerpt) = row["source_line"].as_str() {
            write!(text, "\n  {}", clip(excerpt, 240)).unwrap();
        }
    }
    text
}

fn event_text(event: &Value, full: bool) -> String {
    let tid = scalar(&event["tid"]);
    let kind = event["kind"]
        .as_str()
        .or(event["reason"].as_str())
        .unwrap_or("stop");
    let detail = event["signalName"].as_str().unwrap_or(kind);
    let mut text = match kind {
        "exit" => {
            let subject = if event["scope"] == "process" {
                "Process"
            } else {
                "Thread"
            };
            let reason = event["code"]
                .as_i64()
                .map(|code| format!(" with code {code}"))
                .or_else(|| {
                    event["signal"]
                        .as_i64()
                        .map(|signal| format!(" from signal {signal}"))
                })
                .unwrap_or_default();
            format!("* {subject} {tid} exited{reason}.")
        }
        "fork" => format!(
            "* Process {} forked child {tid}.",
            scalar(&event["parentPid"])
        ),
        "exec" => format!("* Thread {tid} executed {}.", scalar(&event["executable"])),
        _ => {
            let id = event["breakpointId"]
                .as_u64()
                .map(|id| format!(" #{id}"))
                .unwrap_or_default();
            let verb = if event["paused"] == false {
                "reported"
            } else {
                "stopped"
            };
            format!("* Thread {tid} {verb}: {detail}{id}")
        }
    };
    for (key, label) in [
        ("address", "Address"),
        ("faultAddress", "Fault address"),
        ("before", "Old value"),
        ("after", "New value"),
        ("name", "Syscall"),
        ("phase", "Phase"),
    ] {
        if !event[key].is_null() {
            write!(text, "\n  {label}: {}", scalar(&event[key])).unwrap();
        }
    }
    if full && let Some(sequence) = event["sequence"].as_u64() {
        write!(text, " [event {sequence}]").unwrap();
    }
    text
}

fn elf_page(result: &Value) -> String {
    let view = result["view"].as_str().unwrap_or_default();
    let fields: &[&str] = match view {
        "segments" => &[
            "index",
            "type",
            "permissions",
            "virtual_address",
            "runtime_address",
            "file_offset",
            "file_size",
            "memory_size",
            "alignment",
        ],
        "sections" => &[
            "index",
            "name",
            "type",
            "flags",
            "virtual_address",
            "runtime_address",
            "file_offset",
            "size",
            "alignment",
            "file_state",
        ],
        "notes" => &[
            "index",
            "file_offset",
            "owner",
            "type",
            "description_size",
            "decode_state",
        ],
        "address" => &["segment_index", "file_offset", "state"],
        _ => return readable(result, true),
    };
    let items = rows(&result["items"]);
    let total = result["total"].as_u64().unwrap_or_default();
    let offset = result["offset"].as_u64().unwrap_or_default();
    let mut text = format!("ELF {view} ({total} matching rows)");
    for key in ["path", "virtual_address", "runtime_address", "note_scan"] {
        if let Some(value) = result[key].as_str() {
            write!(text, "\n{key}: {value}").unwrap();
        }
    }
    if let Some(base) = result["instance"]["base"].as_str() {
        write!(
            text,
            "\ninstance: {base}, load bias {}",
            scalar(&result["instance"]["load_bias"])
        )
        .unwrap();
    }
    for issue in rows(&result["diagnostics"]) {
        write!(
            text,
            "\n* {}: {}",
            scalar(&issue["code"]),
            scalar(&issue["message"])
        )
        .unwrap();
    }
    if items.is_empty() {
        return text;
    }
    let fields = fields
        .iter()
        .filter(|&&field| items.iter().any(|item| item.get(field).is_some()))
        .copied()
        .collect::<Vec<_>>();
    write!(text, "\n{}", fields.join("  ").to_uppercase()).unwrap();
    let mut shown = 0;
    for item in items {
        let line = fields
            .iter()
            .map(|&field| match &item[field] {
                Value::Null => "-".into(),
                Value::String(value) => value.escape_debug().to_string(),
                value => scalar(value),
            })
            .collect::<Vec<_>>()
            .join("  ");
        if text.len() + line.len() + 1 > TEXT_BUDGET / 2 {
            break;
        }
        write!(text, "\n{line}").unwrap();
        shown += 1;
    }
    let next = offset + shown;
    if next < total {
        write!(text, "\nNext offset: {next}").unwrap();
    }
    text
}

fn table(result: &Value, tool: &str) -> String {
    let rows = if tool == "ps" {
        rows(&result["items"])
    } else {
        rows(&result["syscalls"])
    };
    if rows.is_empty() {
        return if tool == "ps" {
            "No matching processes."
        } else {
            "No matching syscalls."
        }
        .into();
    }
    let preferred = if tool == "ps" {
        &["pid", "ppid", "tid", "name", "threads", "argv0", "args"][..]
    } else {
        &["id", "name", "parameters"][..]
    };
    let fields: Vec<_> = preferred
        .iter()
        .copied()
        .filter(|field| rows.iter().any(|row| row.get(field).is_some()))
        .collect();
    if fields.is_empty()
        || rows.iter().any(|row| {
            row.as_object()
                .is_none_or(|map| map.keys().any(|k| !fields.contains(&k.as_str())))
        })
    {
        return readable(result, true);
    }
    let mut text = fields.join("  ").to_uppercase();
    for (index, row) in rows.iter().enumerate() {
        let cells: Vec<_> = fields
            .iter()
            .map(|field| {
                let value = &row[field];
                if value.is_null() {
                    return String::from("-");
                }
                if *field == "argv0" {
                    return value.to_string();
                }
                if *field == "args" {
                    return value
                        .as_array()
                        .map(|args| {
                            args.iter()
                                .map(Value::to_string)
                                .collect::<Vec<_>>()
                                .join(" ")
                        })
                        .unwrap_or_else(|| scalar(value));
                }
                readable(value, false)
            })
            .collect();
        let line = cells.join("  ");
        if text.len() + line.len() + 1 > TEXT_BUDGET / 2 {
            let next = result["offset"].as_u64().unwrap_or_default() + index as u64;
            if index == 0 {
                write!(
                    text,
                    "\n{}\n* Row truncated for display.",
                    clip(&line, 2048)
                )
                .unwrap();
            }
            write!(
                text,
                "\n* Output truncated: {} more rows.",
                result["total"]
                    .as_u64()
                    .map(|total| total.saturating_sub(next + u64::from(index == 0)))
                    .unwrap_or((rows.len() - index - usize::from(index == 0)) as u64)
            )
            .unwrap();
            if tool == "ps" {
                write!(
                    text,
                    "\nMore results at offset {}.",
                    next + u64::from(index == 0)
                )
                .unwrap();
            }
            return text;
        }
        write!(text, "\n{line}").unwrap();
    }
    if let Some(next) = result["next_offset"].as_u64() {
        write!(text, "\nMore results at offset {next}.").unwrap();
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn status_leaves_paginated_output_in_its_session() {
        let mut first = Presentation::default();
        let reply = document(
            json!({"output":[{"value":{"kind":"console","text":"x".repeat(TEXT_BUDGET)}},{"value":{"kind":"console","text":"rest"}}]}),
        );
        first.render(reply, "script_run", None, false);
        let empty = || document(json!({"output":[],"session":{"moreOutput":false}}));
        let status = first
            .render(empty(), "status", None, true)
            .structured_content
            .unwrap();
        assert_eq!(status["session"]["moreOutput"], true);
        assert!(status["output"].as_array().unwrap().is_empty());
        let other = Presentation::default()
            .render(empty(), "script_wait", None, true)
            .structured_content
            .unwrap();
        assert_eq!(other["session"]["moreOutput"], false);
        let next = first
            .render(empty(), "script_wait", None, true)
            .structured_content
            .unwrap();
        assert_eq!(next["output"][0]["value"]["text"], "rest");
        assert_eq!(first.remainder_bytes, 0);
    }

    #[test]
    fn global_budget_preserves_stop_and_reports_utf8_clipping() {
        let reply = document(json!({
            "output": [
                {"value":{"kind":"console", "text":"火".repeat(TEXT_BUDGET)}},
                ], "session":{"moreOutput":true,
                    "events":[{"sequence":1,"kind":"signal","tid":10,"paused":true,
                        "name":"SIGSEGV","faultAddress":"0x18"}]},
            "process_output":{"pid":10,"chunks":[["stdout","more"]],"more":true,"truncated":true}
        }));
        let result = Presentation::default().render(reply, "script_run", None, false);
        let text = &result.content[0].as_text().unwrap().text;
        assert!(text.len() <= TEXT_BUDGET);
        assert!(text.contains("Output truncated for display"));
        assert!(text.contains("Fault address: 0x18"));
        assert!(text.contains("output is buffered") && text.contains("dropped from its buffer"));
        assert!(result.structured_content.is_none());
    }

    #[test]
    fn structured_output_has_a_resource_limit() {
        let reply = document(json!({
            "result":"x".repeat(STRUCTURED_BUDGET),
            "paused_stops":[{"tid":9,"reason":"signal","signalName":"SIGSEGV"}],
        }));
        let result = Presentation::default().render(reply, "script_run", None, true);
        let text = &result.content[0].as_text().unwrap().text;
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        assert!(text.contains("Structured output exceeded 2 MiB"));
        assert!(text.contains("SIGSEGV"));
        assert!(text.len() <= TEXT_BUDGET);
    }

    #[test]
    fn snapshot_reports_omitted_threads_and_frame_limits() {
        let frame = json!({"pc":"0x1000","symbol":"f"});
        let thread = json!({"tid":1, "frames": vec![frame; 13]});
        let snapshot = json!({
            "threadCount":256,"threadsOmitted":224,
            "frameLimit":13,"threads":vec![thread; 32], "consistency":"all-stopped"
        });
        let output = snapshot_text(&snapshot);
        assert!(
            output.contains("Threads: 256")
                && output.contains("Thread capture limit omitted 224 threads")
        );
        assert!(output.contains("Frame capture limit reached"));
        assert!(output.len() < TEXT_BUDGET);
    }

    #[test]
    fn full_queue_warning_preserves_all_pending_events_and_status_can_show_them_again() {
        let mut presentation = Presentation::default();
        let reply = || {
            document(json!({
                "event_queue_full": true,
                "session":{"events":[
                        {"sequence":5,"kind":"breakpoint","breakpointId":1,"tid":42,"paused":true},
                        {"sequence":6,"kind":"watchpoint","breakpointId":2,"tid":42,"paused":true}
                    ]}
            }))
        };
        let ordinary = presentation.render(reply(), "ps", None, false);
        let text = &ordinary.content[0].as_text().unwrap().text;
        assert!(text.contains("Event queue full"));
        assert!(text.contains("breakpoint #1") && text.contains("watchpoint #2"));
        let repeat = presentation.render(reply(), "ps", None, false);
        assert!(
            !repeat.content[0]
                .as_text()
                .unwrap()
                .text
                .contains("breakpoint #1")
        );
        let status = presentation.render(reply(), "status", None, false);
        let text = &status.content[0].as_text().unwrap().text;
        assert!(text.contains("[event 5]") && text.contains("[event 6]"));
        assert!(!status.is_error.unwrap());
    }
}
