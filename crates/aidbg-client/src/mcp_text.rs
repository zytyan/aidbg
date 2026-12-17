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
    remainder: std::collections::VecDeque<(Output, usize)>,
    remainder_bytes: usize,
    asynchronous: BTreeSet<u64>,
    stopped: Vec<PausedStop>,
    target: Option<SessionTarget>,
    last_event: Option<u64>,
}

use aidbg_model::session::*;
use aidbg_protocol::reply::{Kind, Output, OutputFrame, OutputItem, SessionReply};
#[path = "output_buffer.rs"]
mod output_buffer;
#[path = "render.rs"]
mod render;
#[path = "result_text.rs"]
mod result_text;
use result_text::*;
#[cfg(test)]
#[path = "reply_tests.rs"]
mod reply_tests;

pub fn local(mut reply: CallToolResult, tool: &str, structured: bool) -> CallToolResult {
    let Some(data) = reply.structured_content.take() else {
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

    let failed = reply.is_error == Some(true);
    if structured {
        if !structured_fits(&data) {
            return error("Structured output exceeded 2 MiB");
        }
        return if failed {
            document_error(data)
        } else {
            document(data)
        };
    }
    let mut blocks = Vec::new();
    if failed {
        blocks.push(scalar(&data["error"]));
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

    if tool == "connect" && !failed {
        blocks.push(format!(
            "Connected to {}.\nSession: {}",
            data["socket"]
                .as_str()
                .or(data["endpoint"].as_str())
                .unwrap_or("aidbg-server"),
            scalar(&data["session"])
        ));
    }
    if tool == "debug_args" {
        blocks.push(data.to_string());
    }
    let content = vec![ContentBlock::text(limited_text(vec![], blocks))];
    if failed {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    }
}

fn fatal_signal_prompt(data: &SessionReply) -> Option<String> {
    let stop = data.paused_stops.iter().find(|s|
        matches!(s.reason.as_str(), "fatal_signal" | "fatal_signal_partial"))?;
    let signal = stop.signal_name.as_deref()?;
    let tid = stop.tid;
    let freeze = if stop.reason == "fatal_signal_partial" {
        "Some threads may still be running.".to_owned()
    } else {
        format!("All threads paused ({}).", data.paused_threads.len())
    };
    Some(format!("Fatal {signal} pending on thread {tid}. {freeze} Watchdog risk. Inspect with dbg.thread({tid}).backtrace(8). dbg.thread({tid}).deliverSignalAndResume() or detach may terminate the process. Use discardSignalAndStayPaused() to discard and inspect, or discardSignalAndResume() to discard and resume. An unchanged fault may recur."))
}

fn check_failure_prompt(data: &SessionReply) -> &'static str {
    if data.paused_stops.iter().any(|stop| stop.reason == "exec") {
        "This script did not run. Threads are paused at launch. Fix it and retry script_run on this process. Set up probes before continuing."
    } else if !data.paused_threads.is_empty() {
        "This script did not run. Threads are paused. Check status for the stop reason before retrying script_run. No resume in this script took effect."
    } else {
        "This script did not run. Fix it and retry script_run in the same session."
    }
}

// Generate follow-up calls from session state, shared by text and structured output.
impl Presentation {
    fn followups(&self, data: &SessionReply) -> Vec<String> {
        let mut prompts = Vec::new();
        let session = data.session.as_ref();
        let current = data.result["script_id"].as_u64();
        if data.result["symbolStatus"] == "deferred"
            && let Some(id) = data.result["snapshotId"].as_str() {
            prompts.push(format!("Resolve captured frames with snapshot_symbols({{snapshot_id: {}}}).", serde_json::json!(id)));
        }
        for input in &data.waiting_inputs {
            let handler = serde_json::json!(input.handler);
            prompts.push(format!(r#"reply_to_ask({{handler: {handler}, data: "your answer"}}) or reject_ask({{handler: {handler}, msg: "cancelled"}})"#));
        }
        let buffered = session.is_some_and(|s| s.more_output)
            || data.process_output.as_ref().is_some_and(|p| p.more || p.released.iter().flatten().any(|r| r.more));
        let collect = if buffered {
            self.remainder.front().map(|(r,_)|r.script_id)
                .or_else(|| data.output.last().map(|r|r.script_id))
                .or(current.filter(|_| data.result["status"] != "check_failed"))
                .or_else(|| data.running_scripts.first().copied())
        } else { None };
        if let Some(id) = collect {
            prompts.push(format!("Collect buffered output with script_wait({{script_id: {id}, result_wait_ms: 0}})."));
        } else if buffered {
            prompts.push(r#"Collect buffered session output with script_run({src: "void 0"})."#.into());
        }
        let pending = matches!(data.result["status"].as_str(),Some("accepted"|"wait_timeout"));
        for id in data.running_scripts.iter().copied().chain(current.filter(|id| pending && !data.running_scripts.contains(id))) {
            if Some(id) == collect || session.is_some_and(|s| s.input_scripts.values().any(|v| *v == id))
                || (!data.waiting_inputs.is_empty() && session.is_none_or(|s| s.input_scripts.is_empty())) {
                continue;
            }
            prompts.push(format!("Wait with script_wait({{script_id: {id}, result_wait_ms: 1000}})."));
        }
        prompts
    }
}

fn structured_reply(
    followups: Vec<String>,
    result: &SessionReply,
    tool: &str,
    version: Option<&str>,
) -> serde_json::Result<Value> {
    let mut prompts = Vec::new();
    let rejected = result.result["status"] == "check_failed";
    if rejected {
        prompts.push(check_failure_prompt(result));
    }
    let fatal = fatal_signal_prompt(result);
    if let Some(prompt) = fatal.as_deref() {
        prompts.push(prompt);
    } else if !rejected && result.paused_stops.iter().any(|stop| stop.reason == "exec") {
        prompts.push("Paused at exec. Set probes, then use gdb({command: \"continue\"}).");
    } else if !rejected && !result.paused_threads.is_empty() {
        prompts.push(
            "Target threads are paused by the debugger. Use GDB continue for an intentional GDB stop, or inspect dbg.thread(tid).backtrace(8) before choosing deliverSignalAndResume(), discardSignalAndStayPaused() or discardSignalAndResume().",
        );
    }
    prompts.extend(followups.iter().map(String::as_str));
    if result.output_dropped {
        prompts.push("Older script output was dropped after the 1 MiB buffer filled.");
    }
    if result.event_queue_full {
        prompts.push(
            "The target event queue is full. Check status and narrow the breakpoint conditions.",
        );
    }

    let mut data = serde_json::to_value(result)?;
    data["prompts"] = serde_json::to_value(prompts)?;
    if tool == "status" {
        crate::report_versions(&mut data, version);
    }
    if let Some(process) = &result.process_output {
        for stream in ["stdout", "stderr"] {
            let text: String = process
                .chunks
                .iter()
                .filter(|(k, _)| k == stream)
                .map(|(_, s)| s.as_str())
                .collect();
            data["process_output"][stream] = text.into();
        }
    }
    Ok(data)
}

impl Presentation {
    pub fn render(
        &mut self,
        mut data: SessionReply,
        tool: &str,
        path: Option<&str>,
        structured: bool,
        version: Option<&str>,
    ) -> CallToolResult {
        self.page(&mut data, tool, structured);
        if tool == "ps"
            && let Some(items) = data.result.get_mut("items").and_then(Value::as_array_mut)
        {
            for row in items {
                if let Some(name) = row.as_object_mut().and_then(|o| o.remove("displayName"))
                    && !structured
                {
                    row["name"] = name;
                }
            }
        }

        let result = &data.result;
        let id = result["script_id"].as_u64();
        let status = result["status"].as_str().unwrap_or_default();

        let mut failed = data.error.is_some()
            || matches!(status, "check_failed" | "failed")
            || data
                .output
                .iter()
                .any(|r| Some(r.script_id) == id && r.value.kind() == Some(Kind::ScriptError));
        if structured {
            let doc = match structured_reply(self.followups(&data), &data, tool, version) {
                Ok(v) => v,
                Err(e) => return error(&e.to_string()),
            };
            if structured_fits(&doc) {
                return if failed {
                    document_error(doc)
                } else {
                    document(doc)
                };
            }
        }
        let empty = SessionState::default();
        let session = data.session.as_ref().unwrap_or(&empty);
        let full = tool == "status";
        let mut blocks = Vec::new();
        let mut ordinary = Vec::new();
        if structured {
            failed = true;
            blocks.push(
                "* Structured output exceeded 2 MiB. Request a smaller scope or page.".into(),
            );
        }

        if let Some(message) = &data.error {
            blocks.push(message.clone());
            if let Some(d) = &data.diagnostic {
                blocks.extend(d.code.iter().chain(&d.hint).chain(&d.candidates).cloned());
            }
        }
        if full {
            let client = crate::aidbg::BUILD_VERSION;
            blocks.push(format!(
                "aidbg client {client}, server {}",
                version.unwrap_or("unknown")
            ));
            if let Some(w) = crate::version_warning(client, version) {
                blocks.push(w.into());
            }
        }
        let target = &session.target;
        if tool == "run" && let Some(pid) = result["pid"].as_i64() {
            let path = path.map(|path| format!(": {path}")).unwrap_or_default();
            blocks.push(format!(
                "Started process {pid}{path}\nState: {}",
                state(target, result)
            ));
            if result["reason"] == "exec" && data.paused_stops.iter().any(|stop| stop.reason == "exec") {
                blocks.push("Paused at exec. Set probes, then use gdb({command: \"continue\"}).".into());
            }
            if result["scratchpad_skipped"] == true { blocks.push("Scratchpad preparation skipped.".into()); }
            if let Some(warning) = result["scratchpad_error"].as_str() {
                blocks.push(format!("* Scratchpad unavailable: {warning}"));
            }
        } else if tool == "attach"
            && let Some(pid) = result["pid"].as_i64()
        {
            blocks.push(format!(
                "Attached to PID {pid}.\nState: {}",
                state(target, result)
            ));
            if result["scratchpad_skipped"] == true { blocks.push("Scratchpad preparation skipped.".into()); }
            if let Some(warning) = result["scratchpad_error"].as_str() {
                blocks.push(format!("* Scratchpad unavailable: {warning}"));
            }
        }

        let released = &result["released"];
        if !rows(released).is_empty() {
            let pids = rows(released)
                .iter()
                .map(scalar)
                .collect::<Vec<_>>()
                .join(", ");
            blocks.push(format!("* Released previous target PID(s): {pids}."));
        }

        match tool {
            "script_run" | "script_wait" | "gdb" => {}
            "run" | "attach" => {}
            "reply_to_ask" | "reject_ask" if result["handler"].is_string() => {
                let verb = if tool == "reply_to_ask" {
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
            blocks.push(diagnostics(id, rows(&result["diagnostics"]), check_failure_prompt(&data)));
        }

        self.activity(&data, session, tool, &mut ordinary, &mut blocks);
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

fn state<'a>(target: &'a Option<SessionTarget>, result: &'a Value) -> &'a str {
    target
        .as_ref()
        .map(|t| t.state.as_str())
        .or(result["state"].as_str())
        .unwrap_or("unknown")
}
