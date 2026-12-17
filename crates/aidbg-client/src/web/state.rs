use crate::{LinkHealth, ServerAddress, connection::version_warning};
use aidbg_model::{
    ModelError,
    session::{ElfSummary, PausedStop, SessionTarget, SignalReport, StopEvent, WaitingEvent},
};
use aidbg_protocol::{
    BUILD_VERSION,
    reply::{Kind, OutputItem, SessionReply},
};
use axum::http::StatusCode;
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::sync::broadcast;

const MAX_TIMELINE: usize = 200;
const MAX_OUTPUTS: usize = 500;
const MAX_CODE_PREVIEW: usize = 16 * 1024;
const MAX_TEXT_PREVIEW: usize = 8 * 1024;

#[derive(Clone, Serialize, Default)]
pub(crate) struct ConnectionView {
    pub connected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_preview: Option<String>,
    pub client_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version_warning: Option<String>,
    pub health: String,
}

#[derive(Clone, Serialize)]
pub(crate) struct WaitingInputView {
    pub handler: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

#[derive(Clone, Serialize, Default)]
pub(crate) struct StatusView {
    pub text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<SessionTarget>,
    pub paused_threads: Vec<i32>,
    pub paused_stops: Vec<PausedStop>,
    pub waiting_inputs: Vec<WaitingInputView>,
    pub waiting_events: Vec<WaitingEvent>,
    pub signals: Vec<SignalReport>,
    pub events: Vec<StopEvent>,
    pub running_scripts: Vec<u64>,
    pub outcomes: BTreeMap<u64, String>,
    pub pending_events: u32,
    pub event_queue_full: bool,
    pub dropped_events: u64,
    pub dropped_signals: u64,
    pub output_dropped: bool,
    pub more_output: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_error: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Clone, Serialize)]
pub(crate) struct OutputEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub stream: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_id: Option<u64>,
    pub text: String,
}

#[derive(Clone, Serialize)]
pub(crate) struct TimelineEntry {
    pub id: u64,
    pub timestamp_ms: u64,
    pub source: String,
    pub tool: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diagnostic: Option<ModelError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result_text: Option<String>,
    pub outputs: Vec<OutputEntry>,
}

#[derive(Clone, Serialize)]
pub(crate) struct DisasmLine {
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mnemonic: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operands: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    pub text: String,
}

#[derive(Clone, Serialize)]
pub(crate) struct DisasmView {
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tid: Option<i32>,
    pub lines: Vec<DisasmLine>,
    pub raw: String,
    pub updated_at_ms: u64,
}

#[derive(Clone, Serialize)]
pub(crate) struct ScriptRecord {
    pub id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script_id: Option<u64>,
    pub source: String,
    pub status: String,
    pub submitted_at_ms: u64,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_handler: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub waiting_event: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Serialize)]
pub(crate) struct UiSnapshot {
    pub revision: u64,
    pub watchers: usize,
    pub writable: bool,
    pub auth_required: bool,
    pub mode: String,
    pub connection: ConnectionView,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<StatusView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disasm: Option<DisasmView>,
    pub scripts: Vec<ScriptRecord>,
    pub timeline: Vec<TimelineEntry>,
    pub outputs: Vec<OutputEntry>,
}

struct Inner {
    revision: u64,
    next_event_id: u64,
    next_output_id: u64,
    next_script_rec_id: u64,
    mode: String,
    writable: bool,
    token: Option<String>,
    connection: ConnectionView,
    status: Option<StatusView>,
    status_fingerprint: String,
    snapshot: Option<Value>,
    disasm: Option<DisasmView>,
    scripts: VecDeque<ScriptRecord>,
    timeline: VecDeque<TimelineEntry>,
    outputs: VecDeque<OutputEntry>,
}

pub(crate) struct WebHub {
    inner: RwLock<Inner>,
    watchers: AtomicUsize,
    tx: broadcast::Sender<String>,
}

pub(crate) struct WatcherGuard {
    hub: Arc<WebHub>,
}

impl Drop for WatcherGuard {
    fn drop(&mut self) {
        self.hub.watchers.fetch_sub(1, Ordering::Relaxed);
        self.hub.broadcast_current();
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn clip_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(max_bytes);
    format!("{}… (truncated)", &text[..end])
}

fn mask_session(token: &str) -> String {
    if token.len() <= 12 {
        return token.to_owned();
    }
    format!("{}…{}", &token[..8], &token[token.len() - 4..])
}

fn health_label(health: LinkHealth) -> &'static str {
    match health {
        LinkHealth::Ready => "ready",
        LinkHealth::Verify => "verify",
        LinkHealth::Lost => "lost",
    }
}

fn address_label(address: &ServerAddress) -> String {
    match address {
        ServerAddress::Socket(path) => path.display().to_string(),
        ServerAddress::Tcp(url) => url.clone(),
    }
}

fn extract_status(reply: &SessionReply, previous_text: &str, previous_elf: &Option<ElfSummary>) -> StatusView {
    let session = reply.session.as_ref();
    let input_scripts = session.map(|s| &s.input_scripts);
    let waiting_inputs = reply
        .waiting_inputs
        .iter()
        .map(|input| WaitingInputView {
            handler: input.handler.clone(),
            tid: input.tid,
            script_id: input_scripts.and_then(|map| map.get(&input.handler).copied()),
            payload: input.payload.clone(),
        })
        .collect();
    let text = reply
        .result
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| previous_text.to_owned());
    StatusView {
        text,
        target: session.and_then(|s| s.target.clone()),
        paused_threads: reply.paused_threads.clone(),
        paused_stops: reply.paused_stops.clone(),
        waiting_inputs,
        waiting_events: reply.waiting_events.clone(),
        signals: reply.signals.clone(),
        events: session.map(|s| s.events.clone()).unwrap_or_default(),
        running_scripts: reply.running_scripts.clone(),
        outcomes: session.map(|s| s.outcomes.clone()).unwrap_or_default(),
        pending_events: reply.pending_events,
        event_queue_full: reply.event_queue_full,
        dropped_events: reply.dropped_events,
        dropped_signals: reply.dropped_signals,
        output_dropped: reply.output_dropped || session.is_some_and(|s| s.output_dropped),
        more_output: session.is_some_and(|s| s.more_output),
        elf: reply.elf.clone().or_else(|| previous_elf.clone()),
        target_error: reply.target_error.clone(),
        updated_at_ms: now_ms(),
    }
}

fn status_fingerprint(status: &StatusView) -> String {
    let mut copy = status.clone();
    copy.updated_at_ms = 0;
    serde_json::to_string(&copy).unwrap_or_default()
}

fn format_result_preview(tool: &str, result: &Value) -> Option<String> {
    if result.is_null() {
        return None;
    }
    if let Some(text) = result.as_str() {
        return (!text.is_empty()).then(|| clip_utf8(text, MAX_TEXT_PREVIEW));
    }
    if matches!(tool, "snapshot" | "snapshot_symbols") {
        let count = result["threads"].as_array().map(|a| a.len()).unwrap_or(0);
        let id = result["snapshotId"].as_str().unwrap_or("-");
        let sym = result["symbolStatus"].as_str().unwrap_or("captured");
        return Some(format!("snapshot {id}: {count} thread(s), symbols={sym}"));
    }
    if let Some(text) = result.get("text").and_then(Value::as_str) {
        return Some(clip_utf8(text, MAX_TEXT_PREVIEW));
    }
    let rendered = serde_json::to_string_pretty(result).ok()?;
    Some(clip_utf8(&rendered, MAX_TEXT_PREVIEW))
}

fn extract_outputs(reply: &SessionReply, next_id: &mut u64, ts: u64) -> Vec<OutputEntry> {
    let mut entries = Vec::new();
    for row in &reply.output {
        let (stream, text) = match &row.value {
            OutputItem::Frame(frame) => {
                let stream = match frame.kind {
                    Kind::Console => "console",
                    Kind::Fmt => "fmt",
                    Kind::OperationResult => "result",
                    Kind::ScriptError | Kind::CallbackError => "error",
                    Kind::StopSummary => "event",
                    Kind::ScriptComplete | Kind::ScriptCancelled | Kind::Diagnostic | Kind::Action => "event",
                };
                let text = if let Some(text) = frame.text.as_deref() {
                    text.to_owned()
                } else if let Some(msg) = frame.message.as_deref().or(frame.error.as_deref()) {
                    let mut s = msg.to_owned();
                    if let (Some(file), Some(line)) = (frame.file.as_deref(), frame.line) {
                        s.push_str(&format!("\n{file}:{line}"));
                    }
                    if let Some(src) = frame.source_line.as_deref() {
                        s.push_str(&format!("\n  {src}"));
                    }
                    if let Some(stack) = frame.stack.as_deref().filter(|v| !v.is_empty()) {
                        s.push_str(&format!("\n{stack}"));
                    }
                    s
                } else if let Some(vals) = &frame.values {
                    vals.iter()
                        .map(|v| crate::presentation::readable(v, false))
                        .collect::<Vec<_>>()
                        .join(" ")
                } else {
                    match frame.kind {
                        Kind::ScriptComplete => "Script completed".into(),
                        Kind::ScriptCancelled => "Script cancelled".into(),
                        Kind::ScriptError => "Script error".into(),
                        Kind::CallbackError => "Callback error".into(),
                        Kind::StopSummary => "Stop summary".into(),
                        Kind::Diagnostic => "Diagnostic".into(),
                        Kind::Action => "Action".into(),
                        Kind::Console | Kind::Fmt | Kind::OperationResult => String::new(),
                    }
                };
                (stream.to_owned(), text)
            }
            OutputItem::Raw(v) => (
                "event".to_owned(),
                v["text"]
                    .as_str()
                    .map(str::to_owned)
                    .unwrap_or_else(|| crate::presentation::readable(v, true)),
            ),
        };
        if !text.is_empty() {
            *next_id += 1;
            entries.push(OutputEntry {
                id: *next_id,
                timestamp_ms: ts,
                stream,
                script_id: (row.script_id != 0).then_some(row.script_id),
                text: clip_utf8(&text, MAX_TEXT_PREVIEW),
            });
        }
    }
    if let Some(proc_out) = &reply.process_output {
        for (stream, chunk) in &proc_out.chunks {
            if !chunk.is_empty() {
                *next_id += 1;
                entries.push(OutputEntry {
                    id: *next_id,
                    timestamp_ms: ts,
                    stream: stream.clone(),
                    script_id: None,
                    text: clip_utf8(chunk, MAX_TEXT_PREVIEW),
                });
            }
        }
    }
    entries
}

impl WebHub {
    pub(crate) fn new(mode: &str, writable: bool, token: Option<String>) -> Arc<Self> {
        let (tx, _) = broadcast::channel(64);
        Arc::new(Self {
            inner: RwLock::new(Inner {
                revision: 1,
                next_event_id: 0,
                next_output_id: 0,
                next_script_rec_id: 0,
                mode: mode.to_owned(),
                writable,
                token,
                connection: ConnectionView {
                    connected: false,
                    client_version: BUILD_VERSION.to_owned(),
                    health: "disconnected".to_owned(),
                    ..Default::default()
                },
                status: None,
                status_fingerprint: String::new(),
                snapshot: None,
                disasm: None,
                scripts: VecDeque::new(),
                timeline: VecDeque::new(),
                outputs: VecDeque::new(),
            }),
            watchers: AtomicUsize::new(0),
            tx,
        })
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<String> {
        self.tx.subscribe()
    }

    pub(crate) fn watcher_count(&self) -> usize {
        self.watchers.load(Ordering::Relaxed)
    }

    pub(crate) fn enter_watcher(self: &Arc<Self>) -> WatcherGuard {
        self.watchers.fetch_add(1, Ordering::Relaxed);
        self.broadcast_current();
        WatcherGuard { hub: self.clone() }
    }

    pub(crate) fn authorize_write(&self, provided_token: Option<&str>) -> std::result::Result<(), (StatusCode, String)> {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        if !inner.writable {
            return Err((
                StatusCode::FORBIDDEN,
                "Web UI is in read-only mode. Start with --web-writable / --writable or provide a token.".into(),
            ));
        }
        if let Some(expected) = inner.token.as_deref()
            && provided_token != Some(expected)
        {
            return Err((
                StatusCode::UNAUTHORIZED,
                "Valid X-Aidbg-Token is required for write actions.".into(),
            ));
        }
        Ok(())
    }

    pub(crate) fn snapshot(&self) -> UiSnapshot {
        let inner = self.inner.read().unwrap_or_else(|e| e.into_inner());
        UiSnapshot {
            revision: inner.revision,
            watchers: self.watchers.load(Ordering::Relaxed),
            writable: inner.writable,
            auth_required: inner.token.is_some(),
            mode: inner.mode.clone(),
            connection: inner.connection.clone(),
            status: inner.status.clone(),
            snapshot: inner.snapshot.clone(),
            disasm: inner.disasm.clone(),
            scripts: inner.scripts.iter().cloned().collect(),
            timeline: inner.timeline.iter().cloned().collect(),
            outputs: inner.outputs.iter().cloned().collect(),
        }
    }

    pub(crate) fn snapshot_json(&self) -> String {
        serde_json::to_string(&self.snapshot()).unwrap_or_else(|_| "{}".into())
    }

    fn broadcast_current(&self) {
        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(self.snapshot_json());
        }
    }

    pub(crate) fn on_connected(
        &self,
        source: &str,
        address: &ServerAddress,
        session_token: &str,
        server_version: Option<&str>,
        resumed: bool,
    ) {
        let addr = address_label(address);
        let preview = mask_session(session_token);
        let ts = now_ms();
        {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.connection = ConnectionView {
                connected: true,
                address: Some(addr.clone()),
                session_preview: Some(preview.clone()),
                client_version: BUILD_VERSION.to_owned(),
                server_version: server_version.map(str::to_owned),
                version_warning: version_warning(BUILD_VERSION, server_version).map(str::to_owned),
                health: "ready".to_owned(),
            };
            inner.next_event_id += 1;
            let id = inner.next_event_id;
            inner.timeline.push_front(TimelineEntry {
                id,
                timestamp_ms: ts,
                source: source.to_owned(),
                tool: "connect".to_owned(),
                summary: format!(
                    "{} {addr} (session {preview})",
                    if resumed { "Resumed" } else { "Connected" }
                ),
                code: None,
                ok: true,
                error: None,
                diagnostic: None,
                result_text: None,
                outputs: Vec::new(),
            });
            while inner.timeline.len() > MAX_TIMELINE {
                inner.timeline.pop_back();
            }
            inner.revision += 1;
        }
        self.broadcast_current();
    }

    pub(crate) fn on_health(&self, health: LinkHealth) {
        let label = health_label(health);
        let changed = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            if inner.connection.health != label {
                inner.connection.health = label.to_owned();
                if health == LinkHealth::Lost {
                    inner.connection.connected = false;
                }
                inner.revision += 1;
                true
            } else {
                false
            }
        };
        if changed {
            self.broadcast_current();
        }
    }

    pub(crate) fn observe_passive_status(&self, reply: &SessionReply) {
        let changed = {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let prev_text = inner
                .status
                .as_ref()
                .map(|s| s.text.as_str())
                .unwrap_or_default();
            let prev_elf = inner.status.as_ref().and_then(|s| s.elf.clone());
            let next = extract_status(reply, prev_text, &prev_elf);
            let scripts_changed = sync_scripts_from_status(&mut inner, &next);
            let fp = status_fingerprint(&next);
            if fp != inner.status_fingerprint || inner.status.is_none() || scripts_changed {
                inner.status_fingerprint = fp;
                inner.status = Some(next);
                inner.revision += 1;
                true
            } else {
                false
            }
        };
        if changed {
            self.broadcast_current();
        }
    }

    pub(crate) fn observe_reply(
        &self,
        source: &str,
        tool: &str,
        summary: Option<String>,
        code: Option<String>,
        reply: &SessionReply,
    ) {
        let ts = now_ms();
        {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            let prev_text = if tool == "status" {
                ""
            } else {
                inner
                    .status
                    .as_ref()
                    .map(|s| s.text.as_str())
                    .unwrap_or_default()
            };
            let prev_elf = if matches!(tool, "run" | "attach" | "core_open") {
                None
            } else {
                inner.status.as_ref().and_then(|s| s.elf.clone())
            };
            let next_status = extract_status(reply, prev_text, &prev_elf);
            let script_code = code.clone();
            let script_summary = summary.clone();
            if tool == "script_run" {
                record_script_submission(
                    &mut inner,
                    source,
                    script_summary.unwrap_or_else(|| "script_run".into()),
                    script_code,
                    reply,
                    ts,
                );
            }
            sync_scripts_from_status(&mut inner, &next_status);
            inner.status_fingerprint = status_fingerprint(&next_status);
            inner.status = Some(next_status);

            if matches!(tool, "run" | "attach" | "core_open") && reply.error.is_none() {
                inner.snapshot = None;
                inner.disasm = None;
            }
            if matches!(tool, "snapshot" | "snapshot_symbols")
                && reply.error.is_none()
                && reply.result.is_object()
                && reply.result.get("threads").is_some()
            {
                inner.snapshot = Some(reply.result.clone());
            }

            let mut next_out_id = inner.next_output_id;
            let outputs = extract_outputs(reply, &mut next_out_id, ts);
            inner.next_output_id = next_out_id;
            for item in &outputs {
                inner.outputs.push_back(item.clone());
            }
            while inner.outputs.len() > MAX_OUTPUTS {
                inner.outputs.pop_front();
            }

            let ok = reply.error.is_none() && reply.diagnostic.is_none();
            let result_text = format_result_preview(tool, &reply.result);
            inner.next_event_id += 1;
            let id = inner.next_event_id;
            inner.timeline.push_front(TimelineEntry {
                id,
                timestamp_ms: ts,
                source: source.to_owned(),
                tool: tool.to_owned(),
                summary: summary.unwrap_or_else(|| tool.to_owned()),
                code: code.map(|c| clip_utf8(&c, MAX_CODE_PREVIEW)),
                ok,
                error: reply.error.clone(),
                diagnostic: reply.diagnostic.clone(),
                result_text,
                outputs,
            });
            while inner.timeline.len() > MAX_TIMELINE {
                inner.timeline.pop_back();
            }
            inner.revision += 1;
        }
        self.broadcast_current();
    }

    pub(crate) fn set_disasm(&self, target: String, tid: Option<i32>, raw: String) -> DisasmView {
        let view = DisasmView {
            target,
            tid,
            lines: parse_disasm(&raw),
            raw,
            updated_at_ms: now_ms(),
        };
        {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.disasm = Some(view.clone());
            inner.revision += 1;
        }
        self.broadcast_current();
        view
    }

    pub(crate) fn observe_error(
        &self,
        source: &str,
        tool: &str,
        summary: Option<String>,
        code: Option<String>,
        error: &str,
    ) {
        let ts = now_ms();
        {
            let mut inner = self.inner.write().unwrap_or_else(|e| e.into_inner());
            inner.next_event_id += 1;
            let id = inner.next_event_id;
            inner.timeline.push_front(TimelineEntry {
                id,
                timestamp_ms: ts,
                source: source.to_owned(),
                tool: tool.to_owned(),
                summary: summary.unwrap_or_else(|| tool.to_owned()),
                code: code.map(|c| clip_utf8(&c, MAX_CODE_PREVIEW)),
                ok: false,
                error: Some(error.to_owned()),
                diagnostic: None,
                result_text: None,
                outputs: Vec::new(),
            });
            while inner.timeline.len() > MAX_TIMELINE {
                inner.timeline.pop_back();
            }
            inner.revision += 1;
        }
        self.broadcast_current();
    }
}

fn record_script_submission(
    inner: &mut Inner,
    source: &str,
    summary: String,
    code: Option<String>,
    reply: &SessionReply,
    ts: u64,
) {
    let script_id = reply.result.get("script_id").and_then(Value::as_u64);
    let raw_status = reply
        .result
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let has_err = reply.error.is_some()
        || reply.diagnostic.is_some()
        || reply
            .result
            .get("diagnostics")
            .and_then(Value::as_array)
            .is_some_and(|a| !a.is_empty());
    let status = match raw_status {
        "completed" => "completed",
        "check_failed" => "compile_error",
        "failed" => "failed",
        "cancelled" => "cancelled",
        "accepted" | "wait_timeout" | "waiting_input" => "running",
        _ if has_err && script_id.is_none() => "compile_error",
        _ if has_err => "failed",
        _ => "completed",
    }
    .to_owned();
    let error = reply.error.clone().or_else(|| {
        reply
            .result
            .get("diagnostics")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty())
            .map(|a| {
                a.iter()
                    .map(|row| {
                        let msg = row["message"].as_str().unwrap_or("diagnostic");
                        match (
                            row["range"]["line"].as_u64(),
                            row["range"]["column"].as_u64(),
                        ) {
                            (Some(line), Some(col)) => format!("L{line}:{col} {msg}"),
                            _ => msg.to_owned(),
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
    });
    if let Some(sid) = script_id
        && let Some(existing) = inner.scripts.iter_mut().find(|s| s.script_id == Some(sid))
    {
        existing.status = status;
        if existing.code.is_none() {
            existing.code = code.map(|c| clip_utf8(&c, MAX_CODE_PREVIEW));
        }
        if error.is_some() {
            existing.error = error;
        }
        return;
    }
    inner.next_script_rec_id += 1;
    let id = inner.next_script_rec_id;
    inner.scripts.push_front(ScriptRecord {
        id,
        script_id,
        source: source.to_owned(),
        status,
        submitted_at_ms: ts,
        summary,
        code: code.map(|c| clip_utf8(&c, MAX_CODE_PREVIEW)),
        waiting_handler: None,
        waiting_event: None,
        error,
    });
    while inner.scripts.len() > MAX_TIMELINE {
        inner.scripts.pop_back();
    }
}

fn sync_scripts_from_status(inner: &mut Inner, status: &StatusView) -> bool {
    let mut changed = false;
    let ts = status.updated_at_ms;
    // Ensure any running script known to the server is present even if submitted before Web connected
    for &sid in &status.running_scripts {
        if !inner.scripts.iter().any(|s| s.script_id == Some(sid)) {
            inner.next_script_rec_id += 1;
            let id = inner.next_script_rec_id;
            inner.scripts.push_front(ScriptRecord {
                id,
                script_id: Some(sid),
                source: "mcp".into(),
                status: "running".into(),
                submitted_at_ms: ts,
                summary: format!("Script #{sid}"),
                code: None,
                waiting_handler: None,
                waiting_event: None,
                error: None,
            });
            changed = true;
        }
    }
    for rec in inner.scripts.iter_mut() {
        let Some(sid) = rec.script_id else { continue };
        let waiting_handler = status
            .waiting_inputs
            .iter()
            .find(|w| w.script_id == Some(sid))
            .map(|w| w.handler.clone());
        let waiting_event = status
            .waiting_events
            .iter()
            .find(|e| e.script_id == Some(sid))
            .map(|e| match e.tid {
                Some(tid) => format!("{} (tid {tid})", e.kind),
                None => e.kind.clone(),
            });
        let next_status = if waiting_handler.is_some() {
            "awaiting_input".to_owned()
        } else if status.running_scripts.contains(&sid) {
            "running".to_owned()
        } else if let Some(outcome) = status.outcomes.get(&sid) {
            if outcome == "check_failed" { "compile_error".into() } else { outcome.clone() }
        } else {
            rec.status.clone()
        };
        if rec.status != next_status
            || rec.waiting_handler != waiting_handler
            || rec.waiting_event != waiting_event
        {
            rec.status = next_status;
            rec.waiting_handler = waiting_handler;
            rec.waiting_event = waiting_event;
            changed = true;
        }
    }
    changed
}

fn is_hex_bytes(segment: &str) -> bool {
    let mut parts = segment.split(' ');
    let mut count = 0usize;
    for part in parts.by_ref() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        count += 1;
    }
    count > 0
}

pub(crate) fn parse_disasm(raw: &str) -> Vec<DisasmLine> {
    let mut lines = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((addr, rest)) = trimmed.split_once("  ")
            && addr.starts_with("0x")
            && addr[2..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            let (body, comment) = match rest.split_once("  ; ") {
                Some((b, c)) => (b, Some(c.to_owned())),
                None => (rest, None),
            };
            let (bytes, insn) = match body.split_once("  ") {
                Some((maybe_bytes, after)) if is_hex_bytes(maybe_bytes) => {
                    (Some(maybe_bytes.to_owned()), after.trim())
                }
                _ => (None, body.trim()),
            };
            let (mnemonic, operands) = match insn.split_once(char::is_whitespace) {
                Some((m, ops)) => (
                    Some(m.to_owned()),
                    (!ops.trim().is_empty()).then(|| ops.trim().to_owned()),
                ),
                None if !insn.is_empty() => (Some(insn.to_owned()), None),
                None => (None, None),
            };
            lines.push(DisasmLine {
                kind: "insn".into(),
                address: Some(addr.to_owned()),
                bytes,
                mnemonic,
                operands,
                comment,
                text: trimmed.to_owned(),
            });
            continue;
        }
        if let Some((addr, sym)) = trimmed.split_once(' ')
            && addr.starts_with("0x")
            && addr[2..].bytes().all(|b| b.is_ascii_hexdigit())
            && sym.starts_with('<')
            && sym.ends_with('>')
        {
            lines.push(DisasmLine {
                kind: "header".into(),
                address: Some(addr.to_owned()),
                bytes: None,
                mnemonic: None,
                operands: None,
                comment: None,
                text: trimmed.to_owned(),
            });
            continue;
        }
        let kind = if trimmed.contains(':') && !trimmed.starts_with("Function ") && !trimmed.starts_with("Requested ") {
            "source"
        } else {
            "note"
        };
        lines.push(DisasmLine {
            kind: kind.into(),
            address: None,
            bytes: None,
            mnemonic: None,
            operands: None,
            comment: None,
            text: trimmed.to_owned(),
        });
    }
    lines
}
