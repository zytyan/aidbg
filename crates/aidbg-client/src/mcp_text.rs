use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fmt::Write;

use crate::presentation::{TEXT_BUDGET, clip, readable, rows, scalar};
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
use aidbg_protocol::reply::{Kind, Output, OutputItem, SessionReply};
#[path = "output_buffer.rs"]
mod output_buffer;
#[path = "render.rs"]
mod render;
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
    Some(format!("Fatal {signal} pending on thread {tid}. {freeze} Watchdog risk. Inspect with gdb thread {tid} and bt. Continuing or detaching may deliver the fatal signal and terminate the target."))
}

impl Presentation {
    fn followups(&self, data:&SessionReply)->Vec<String>{
        let result=&data.result;
        let mut prompts=Vec::new();
        if let Some(id)=result["script_id"].as_u64(){
            if result["more"]==true {
                prompts.push(format!("More records available. Use script_wait({{script_id:{id}, after:{}, result_wait_ms:0}}).", result["next"]));
            }else if result["terminal"]!=true{
                if result["status"]=="armed" && result["active"].is_object(){
                    prompts.push("Trigger normal business activity now. For a launch stopped at exec, send gdb({command:\"continue\"}) first.".into());
                }
                if result["calls"]["pending"].is_string() || result["calls"]["unknown"]==true {
                    prompts.push("A native call may still have effects. Do not resubmit it.".into());
                }
                prompts.push(format!("Use script_wait({{script_id:{id},result_wait_ms:1000}}) or script_cancel({{script_id:{id}}})."));
            }
        }
        for &id in &data.running_scripts{
            if result["script_id"].as_u64()!=Some(id){
                prompts.push(format!("C #{id} active. Check script_wait({{script_id:{id},result_wait_ms:0}})."));
            }
        }
        if data.session.as_ref().is_some_and(|s|s.more_output) || data.process_output.as_ref().is_some_and(|p|p.more) {
            prompts.push("For buffered GDB or process output use another GDB command when idle.".into());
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
    let fatal = fatal_signal_prompt(result);
    if let Some(prompt) = fatal.as_deref() {
        prompts.push(prompt);
    } else if result.paused_stops.iter().any(|stop| stop.reason == "exec") {
        prompts.push("Paused at exec. To observe startup use c_run with until=armed before gdb({command: \"continue\"}).");
    } else if !result.paused_threads.is_empty() {
        prompts.push(
            "Inspect status before resuming paused threads. Continuing a fault may terminate the process.",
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
        let result = &data.result;
        let mut failed = data.error.is_some() || result["error"].is_string();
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
                blocks.push("Paused at exec. To observe startup use c_run with until=armed before gdb({command: \"continue\"}).".into());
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
            "c_run" | "script_wait" | "script_cancel" | "gdb" | "run" | "attach" => {}
            "shell" if result.is_object() => {
                let status = if result["timed_out"] == true { "Timed out".to_owned() }
                    else if result["signal"].is_number() { format!("Signal {}", result["signal"]) }
                    else { format!("Exit {}", result["exit_code"]) };
                blocks.push(format!("{status} ({} ms)", result["elapsed_ms"]));
                for stream in ["stdout", "stderr"] {
                    if result[format!("{stream}_truncated")] == true {
                        blocks.push(format!("{stream} truncated at 64 KiB."));
                    }
                    if let Some(text) = result[stream].as_str().filter(|s| !s.is_empty()) {
                        ordinary.push(format!("{stream}:\n{text}"));
                    }
                }
            }
            "core_open" if result["elf"].is_object() => {
                let mut result = result.clone();
                if let Some(elf) = result["elf"].as_object_mut() {
                    elf.remove("core_diagnostics");
                }
                ordinary.push(readable(&result, true));
            }
            _ if !result.is_null() => ordinary.push(readable(result, true)),
            _ => {}
        }

        self.activity(&data, session, tool, &mut ordinary, &mut blocks);
        let text = if blocks.is_empty() && ordinary.is_empty() {
            String::from("OK")
        } else {
            limited_text(ordinary, blocks)
        };
        let content = vec![ContentBlock::text(text)];
        if failed {CallToolResult::error(content)} else {CallToolResult::success(content)}
    }
}

fn state<'a>(target: &'a Option<SessionTarget>, result: &'a Value) -> &'a str {
    target
        .as_ref()
        .map(|t| t.state.as_str())
        .or(result["state"].as_str())
        .unwrap_or("unknown")
}
