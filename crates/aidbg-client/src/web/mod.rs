use crate::{ConnectArgs, Connection, DEFAULT_SCRIPT_WAIT_MS, Mcp, ScriptWaitArgs, CancelArgs};
use aidbg_protocol::{reply::SessionReply, rpc::*};
use axum::{
    Router,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{
        Html, IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, post},
};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{convert::Infallible, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::broadcast};

pub(crate) mod state;
pub(crate) use state::WebHub;

const INDEX_HTML: &str = include_str!("index.html");
const POLL_INTERVAL: Duration = Duration::from_millis(1500);

#[derive(Clone)]
pub(crate) struct WebConfig {
    pub listen: SocketAddr,
    pub writable: bool,
    pub token: Option<String>,
}

#[derive(Clone)]
struct AppState {
    mcp: Mcp,
    hub: Arc<WebHub>,
}

pub(crate) struct RunningWeb {
    pub addr: SocketAddr,
    pub task: tokio::task::JoinHandle<()>,
    pub poller: tokio::task::JoinHandle<()>,
}

impl RunningWeb {
    pub(crate) fn abort(self) {
        self.poller.abort();
        self.task.abort();
    }
}

pub(crate) async fn start(
    mcp: Mcp,
    hub: Arc<WebHub>,
    listen: SocketAddr,
) -> crate::Result<RunningWeb> {
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("Cannot bind web UI on {listen}: {e}"))?;
    let addr = listener.local_addr()?;
    let app = router(AppState {
        mcp: mcp.clone(),
        hub: hub.clone(),
    });
    let poller = tokio::spawn(passive_poller(mcp, hub));
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok(RunningWeb { addr, task, poller })
}

// Only explicit Web POST operations participate. Passive polling remains invisible.
tokio::task_local! {
    static WEB_CALL: (crate::audit::Audit,u64);
}

async fn trace_post(State(state):State<AppState>,request:axum::extract::Request,next:axum::middleware::Next)->Response {
    if request.method()==axum::http::Method::POST && let Some(log)=&state.mcp.audit {
        let call=log.next();
        let session=state.mcp.current_connection().await.and_then(|c|c.feed.map(|f|f.session));
        log.data("web_call",json!({"session_id":session,"call":call,"path":request.uri().path()}));
        let response=WEB_CALL.scope((log.clone(),call),next.run(request)).await;
        log.data("web_result",json!({"call":call,"http_status":response.status().as_u16()}));
        return response;
    }
    next.run(request).await
}
pub(super) fn call_id()->Option<u64>{ WEB_CALL.try_with(|(_,id)|*id).ok() }

fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/api/state", get(get_state))
        .route("/api/events", get(sse_events))
        .route("/api/refresh", post(refresh_status))
        .route("/api/connect", post(api_connect))
        .route("/api/run", post(api_run))
        .route("/api/attach", post(api_attach))
        .route("/api/core_open", post(api_core_open))
        .route("/api/snapshot", post(api_snapshot))
        .route("/api/snapshot_symbols", post(api_snapshot_symbols))
        .route("/api/gdb", post(api_gdb))
        .route("/api/disasm", post(api_disasm))
        .route("/api/c_run", post(api_c_run))
        .route("/api/signal", post(api_signal))
        .route("/api/script_wait", post(api_script_wait))
        .route("/api/script_cancel", post(api_script_cancel))
        .route("/api/c_clear", post(api_c_clear))
        .route("/api/control", post(api_control))
        .layer(axum::middleware::from_fn_with_state(state.clone(),trace_post))
        .with_state(state)
}

async fn passive_poller(mcp: Mcp, hub: Arc<WebHub>) {
    let mut interval = tokio::time::interval(POLL_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        if hub.watcher_count() == 0 {
            continue;
        }
        let Some(conn) = mcp.current_connection().await else {
            continue;
        };
        if conn.verify(false).await.is_err() {
            continue;
        }
        if let Ok(resp) = conn
            .client
            .clone()
            .status(conn.request(HeartbeatRequest {
                create_session: None, c_protocol: aidbg_protocol::C_PROTOCOL,
            }))
            .await
            && let Ok(reply) = SessionReply::decode(resp.into_inner())
        {
            hub.observe_passive_status(&reply);
        }
    }
}

fn json_response(status: StatusCode, body: impl Serialize) -> Response {
    let payload = serde_json::to_string(&body).unwrap_or_else(|_| "{}".into());
    (
        status,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        payload,
    )
        .into_response()
}

fn json_error(status: StatusCode, message: impl Into<String>) -> Response {
    json_response(status, json!({ "ok": false, "error": message.into() }))
}

fn parse_json<T: for<'de> Deserialize<'de>>(
    body: &Bytes,
) -> std::result::Result<T, Box<Response>> {
    let _=WEB_CALL.try_with(|(log,call)| {
        if let Ok(args)=serde_json::from_slice::<serde_json::Value>(body) {
            log.data("web_args",json!({"call":call,"arguments":args}));
        }
    });
    if body.is_empty() {
        return serde_json::from_slice(b"{}").map_err(|e| {
            Box::new(json_error(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON body: {e}"),
            ))
        });
    }
    serde_json::from_slice(body).map_err(|e| {
        Box::new(json_error(
            StatusCode::BAD_REQUEST,
            format!("Invalid JSON body: {e}"),
        ))
    })
}

fn token_from_headers(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("x-aidbg-token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer "))
        })
}

fn check_write(hub: &WebHub, headers: &HeaderMap) -> std::result::Result<(), Box<Response>> {
    hub.authorize_write(token_from_headers(headers))
        .map_err(|(status, msg)| Box::new(json_error(status, msg)))
}

async fn require_connection(mcp: &Mcp) -> std::result::Result<Connection, Box<Response>> {
    let conn = mcp.current_connection().await.ok_or_else(|| {
        Box::new(json_error(
            StatusCode::BAD_REQUEST,
            "Not connected to aidbg-server. Connect first.",
        ))
    })?;
    if let Err(status) = conn.verify(false).await {
        return Err(Box::new(json_error(
            StatusCode::BAD_GATEWAY,
            format!("Server connection unavailable: {}", status.message()),
        )));
    }
    Ok(conn)
}

async fn handle_reply(
    hub: &WebHub,
    tool: &str,
    summary: String,
    code: Option<String>,
    response: std::result::Result<tonic::Response<ToolReply>, tonic::Status>,
) -> Response {
    if let Ok(resp)=&response {
        let _=WEB_CALL.try_with(|(log,call)|log.reply(*call,resp.get_ref()));
    }
    match response {
        Ok(resp) => match SessionReply::decode(resp.into_inner()) {
            Ok(reply) => {
                hub.observe_reply("web", tool, Some(summary), code, &reply);
                let ok = reply.error.is_none() && reply.diagnostic.is_none() && !reply.result["error"].is_string();
                json_response(
                    StatusCode::OK,
                    json!({
                        "ok": ok,
                        "reply": reply,
                    }),
                )
            }
            Err(err) => {
                let msg = err.to_string();
                hub.observe_error("web", tool, Some(summary), code, &msg);
                json_error(StatusCode::BAD_GATEWAY, msg)
            }
        },
        Err(status) => {
            let msg = status.message().to_owned();
            hub.observe_error("web", tool, Some(summary), code, &msg);
            json_error(StatusCode::BAD_GATEWAY, msg)
        }
    }
}

async fn index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn get_state(State(state): State<AppState>) -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
        state.hub.snapshot_json(),
    )
        .into_response()
}

async fn sse_events(
    State(state): State<AppState>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let guard = state.hub.enter_watcher();
    let initial = state.hub.snapshot_json();
    let rx = state.hub.subscribe();
    let hub = state.hub.clone();

    let stream = futures_util::stream::unfold(
        (Some(initial), rx, guard, hub),
        |(mut pending, mut rx, guard, hub)| async move {
            if let Some(first) = pending.take() {
                let ev = Event::default().event("state").data(first);
                return Some((Ok(ev), (None, rx, guard, hub)));
            }
            match rx.recv().await {
                Ok(data) => {
                    let ev = Event::default().event("state").data(data);
                    Some((Ok(ev), (None, rx, guard, hub)))
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    let ev = Event::default().event("state").data(hub.snapshot_json());
                    Some((Ok(ev), (None, rx, guard, hub)))
                }
                Err(broadcast::error::RecvError::Closed) => None,
            }
        },
    );

    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

async fn refresh_status(State(state): State<AppState>) -> Response {
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    match conn
        .client
        .clone()
        .status(conn.request(HeartbeatRequest {
            create_session: None, c_protocol: aidbg_protocol::C_PROTOCOL,
        }))
        .await
    {
        Ok(resp) => match SessionReply::decode(resp.into_inner()) {
            Ok(reply) => {
                state.hub.observe_passive_status(&reply);
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
                    state.hub.snapshot_json(),
                )
                    .into_response()
            }
            Err(err) => json_error(StatusCode::BAD_GATEWAY, err.to_string()),
        },
        Err(status) => json_error(StatusCode::BAD_GATEWAY, status.message()),
    }
}

#[derive(Deserialize)]
struct WebConnectReq {
    socket: Option<PathBuf>,
    endpoint: Option<String>,
    session: Option<String>,
    #[serde(default)]
    new_session: bool,
}

async fn api_connect(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebConnectReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    match state
        .mcp
        .open_connection_from(
            "web",
            ConnectArgs {
                socket: req.socket,
                endpoint: req.endpoint,
                session: req.session,
                new_session: req.new_session,
            },
        )
        .await
    {
        Ok(result) => {
            if let Some(conn) = state.mcp.current_connection().await
                && let Ok(resp) = conn
                    .client
                    .clone()
                    .status(conn.request(HeartbeatRequest {
                        create_session: None, c_protocol: aidbg_protocol::C_PROTOCOL,
                    }))
                    .await
                && let Ok(reply) = SessionReply::decode(resp.into_inner())
            {
                state.hub.observe_passive_status(&reply);
            }
            json_response(StatusCode::OK, json!({ "ok": true, "result": result }))
        }
        Err(err) => {
            let msg = err.to_string();
            state
                .hub
                .observe_error("web", "connect", Some("connect".into()), None, &msg);
            json_error(StatusCode::BAD_REQUEST, msg)
        }
    }
}

#[derive(Deserialize)]
struct WebRunReq {
    pause: Option<bool>,
    path: String,
    #[serde(default)]
    arg: Vec<String>,
    scratchpad: Option<bool>,
}

async fn api_run(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebRunReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!("run {}", req.path);
    let resp = conn
        .client
        .clone()
        .run(conn.request(RunProcessRequest {
            path: req.path,
            arg: req.arg,
            pause: req.pause,
            scratchpad: req.scratchpad,
        }))
        .await;
    handle_reply(&state.hub, "run", summary, None, resp).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebAttachReq {
    pid: i32,
    scratchpad: Option<bool>,
}

async fn api_attach(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebAttachReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!("attach pid {}", req.pid);
    let resp = conn
        .client
        .clone()
        .attach(conn.request(AttachRequest {
            pid: req.pid,
            scratchpad: req.scratchpad,
        }))
        .await;
    handle_reply(&state.hub, "attach", summary, None, resp).await
}

#[derive(Deserialize)]
struct WebCoreReq {
    path: String,
    executable: Option<String>,
    debug_symbols: Option<String>,
    btf: Option<String>,
}

async fn api_core_open(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebCoreReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!("core_open {}", req.path);
    let resp = conn
        .client
        .clone()
        .core_open(conn.request(OpenCoreRequest {
            path: req.path,
            executable: req.executable,
            debug_symbols: req.debug_symbols,
            btf: req.btf,
        }))
        .await;
    handle_reply(&state.hub, "core_open", summary, None, resp).await
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct WebSnapshotReq {
    tid: Option<i32>,
    #[serde(default)]
    danger_resolve_symbols_while_paused: bool,
    #[serde(default)]
    context: bool,
    frame_limit: Option<u32>,
    thread_limit: Option<u32>,
    stop_timeout_ms: Option<u32>,
}

fn default_true() -> bool {
    true
}

async fn api_snapshot(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebSnapshotReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!(
        "snapshot (danger_resolve_symbols_while_paused={}{})",
        req.danger_resolve_symbols_while_paused,
        req.tid.map(|t| format!(", tid={t}")).unwrap_or_default()
    );
    let resp = conn
        .client
        .clone()
        .snapshot(conn.request(SessionSnapshotRequest {
            tid: req.tid,
            context: req.context,
            stop_timeout_ms: req.stop_timeout_ms,
            danger_resolve_symbols_while_paused: req.danger_resolve_symbols_while_paused,
            frame_limit: req.frame_limit,
            thread_limit: req.thread_limit,
        }))
        .await;
    handle_reply(&state.hub, "snapshot", summary, None, resp).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSnapshotSymbolsReq {
    snapshot_id: String,
}

async fn api_snapshot_symbols(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) { return *resp; }
    let req: WebSnapshotSymbolsReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!("snapshot_symbols {}", req.snapshot_id);
    let resp = conn.client.clone().snapshot_symbols(conn.request(SessionSnapshotSymbolsRequest {
        snapshot_id: req.snapshot_id,
    })).await;
    handle_reply(&state.hub, "snapshot_symbols", summary, None, resp).await
}

#[derive(Deserialize)]
struct WebGdbReq {
    command: String,
}

async fn api_gdb(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebGdbReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if !req
        .command
        .chars()
        .any(|ch| !ch.is_whitespace() && ch != ';')
        || req.command.len() > 4096
    {
        return json_error(
            StatusCode::BAD_REQUEST,
            "GDB command must be nonempty and at most 4096 bytes.",
        );
    }
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let summary = format!("gdb: {}", req.command.trim());
    let code = Some(req.command.clone());
    let resp = conn
        .client
        .clone()
        .gdb(conn.request(GdbRequest {
            interactive: true,
            command: req.command,
        }))
        .await;
    handle_reply(&state.hub, "gdb", summary, code, resp).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebScriptReq {
    src: String,
    tid:Option<i32>,
    until:Option<String>,
    result_wait_ms: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebSignalReq { tid: i32, sequence: u64, action: String }

async fn api_signal(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    use signal_request::Action;
    if let Err(resp) = check_write(&state.hub, &headers) { return *resp }
    let req: WebSignalReq = match parse_json(&body) { Ok(v) => v, Err(r) => return *r };
    let action = match req.action.as_str() {
        "discard" => Action::Discard,
        "discard_resume" => Action::DiscardResume,
        "deliver_resume" => Action::DeliverResume,
        _ => return json_error(StatusCode::BAD_REQUEST, "Unknown signal action."),
    };
    let conn = match require_connection(&state.mcp).await { Ok(c) => c, Err(r) => return *r };
    let resp = conn.client.clone().decide_signal(conn.request(SignalRequest {
        tid: req.tid, sequence: req.sequence, action: action as i32
    })).await;
    handle_reply(&state.hub, "decide_signal",
        format!("TID {} stop #{} {}", req.tid, req.sequence, req.action), None, resp).await
}

async fn api_c_run(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebScriptReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    if req.src.trim().is_empty() {
        return json_error(StatusCode::BAD_REQUEST, "C source must not be empty.");
    }
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let first_line = req
        .src
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("script")
        .trim();
    let summary = format!("c_run: {first_line}");
    let code = Some(req.src.clone());
    let resp = conn
        .submit_c(CRunRequest {
            tid:req.tid,until:req.until.unwrap_or_else(||"done".into()),
            source: Some(c_run_request::Source::Src(req.src)),
            result_wait_ms: req.result_wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS).min(300_000),
            ..Default::default()
        })
        .await;
    handle_reply(&state.hub, "c_run", summary, code, resp).await
}

async fn api_script_wait(State(state):State<AppState>,headers:HeaderMap,body:Bytes)->Response{
    if let Err(resp)=check_write(&state.hub,&headers){return *resp}
    let req:ScriptWaitArgs=match parse_json(&body){Ok(v)=>v,Err(r)=>return *r};
    let conn=match require_connection(&state.mcp).await{Ok(c)=>c,Err(r)=>return *r};
    let resp=conn.client.clone().script_wait(conn.request(WaitScriptRequest{
        script_id:req.script_id,after:req.after,result_wait_ms:req.result_wait_ms.unwrap_or(0)
    })).await;
    handle_reply(&state.hub,"script_wait",format!("C #{}",req.script_id),None,resp).await
}
async fn api_script_cancel(State(state):State<AppState>,headers:HeaderMap,body:Bytes)->Response{
    if let Err(resp)=check_write(&state.hub,&headers){return *resp}
    let req:CancelArgs=match parse_json(&body){Ok(v)=>v,Err(r)=>return *r};
    let conn=match require_connection(&state.mcp).await{Ok(c)=>c,Err(r)=>return *r};
    let resp=conn.client.clone().script_cancel(conn.request(CancelScriptRequest{script_id:req.script_id})).await;
    handle_reply(&state.hub,"script_cancel",format!("Cancel #{}",req.script_id),None,resp).await
}
async fn api_c_clear(State(state):State<AppState>,headers:HeaderMap)->Response{
    if let Err(resp)=check_write(&state.hub,&headers){return *resp}
    let conn=match require_connection(&state.mcp).await{Ok(c)=>c,Err(r)=>return *r};
    let resp=conn.client.clone().c_clear(conn.request(ClearCRequest{})).await;
    handle_reply(&state.hub,"c_clear","Clear C definitions".into(),None,resp).await
}

#[derive(Deserialize, Default)]
struct WebDisasmReq {
    address: Option<String>,
    tid: Option<i32>,
    bytes_len: Option<u32>,
    #[serde(default = "default_true")]
    raw_bytes: bool,
}

fn extract_gdb_text(reply: &SessionReply, last_only: bool) -> String {
    let mut parts = Vec::new();
    for row in &reply.output {
        if let Some(text) = row.value.text()
            && !text.is_empty()
        {
            parts.push(text);
        }
    }
    if !parts.is_empty() {
        if last_only {
            return (*parts.last().unwrap()).to_owned();
        }
        return parts.join("\n");
    }
    reply.result.as_str().unwrap_or_default().to_owned()
}

async fn api_disasm(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebDisasmReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let target = req
        .address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("$pc")
        .to_owned();
    let has_prefix = req.tid.is_some();
    let prefix = req
        .tid
        .map(|tid| format!("thread {tid}; "))
        .unwrap_or_default();
    let flag = if req.raw_bytes { "/r " } else { "" };
    let len = req.bytes_len.unwrap_or(256).clamp(16, 2048);

    // Try whole-function disassembly first when no explicit byte length was forced;
    // fall back to an explicit byte window from target so symbol-less addresses always work.
    let primary_cmd = if req.bytes_len.is_some() {
        format!("{prefix}disassemble {flag}{target}, +{len}")
    } else {
        format!("{prefix}disassemble {flag}{target}")
    };
    let mut response = conn
        .client
        .clone()
        .gdb(conn.request(GdbRequest {
            interactive: true,
            command: primary_cmd,
        }))
        .await;
    let decoded = match response {
        Ok(r) => SessionReply::decode(r.into_inner()),
        Err(status) => return json_error(StatusCode::BAD_GATEWAY, status.message()),
    };
    let mut reply = match decoded {
        Ok(r) => r,
        Err(err) => return json_error(StatusCode::BAD_GATEWAY, err.to_string()),
    };
    let mut raw = extract_gdb_text(&reply, has_prefix);
    if (reply.error.is_some() || raw.trim().is_empty()) && req.bytes_len.is_none() {
        let fallback_cmd = format!("{prefix}disassemble {flag}{target}, +{len}");
        response = conn
            .client
            .clone()
            .gdb(conn.request(GdbRequest {
                interactive: true,
                command: fallback_cmd,
            }))
            .await;
        if let Ok(r) = response
            && let Ok(fb) = SessionReply::decode(r.into_inner())
        {
            reply = fb;
            raw = extract_gdb_text(&reply, has_prefix);
        }
    }
    if let Some(err) = &reply.error {
        return json_response(
            StatusCode::OK,
            json!({ "ok": false, "error": err, "reply": reply }),
        );
    }
    let disasm = state.hub.set_disasm(target, req.tid, raw);
    json_response(StatusCode::OK, json!({ "ok": true, "disasm": disasm }))
}

#[derive(Deserialize)]
struct WebControlReq {
    action: String,
    tid: Option<i32>,
}

fn build_control_cmd(tid: Option<i32>, gdb_action: &str) -> String {
    match tid {
        Some(tid) if !matches!(gdb_action, "interrupt") => {
            if matches!(gdb_action, "next" | "step" | "nexti" | "stepi" | "finish") {
                format!("thread {tid}; frame 0; {gdb_action}")
            } else {
                format!("thread {tid}; {gdb_action}")
            }
        }
        _ if matches!(gdb_action, "next" | "step" | "nexti" | "stepi" | "finish") => {
            format!("frame 0; {gdb_action}")
        }
        _ => gdb_action.to_owned(),
    }
}

fn is_missing_source_line_error(reply: &SessionReply) -> bool {
    reply
        .error
        .as_deref()
        .is_some_and(|e| e.contains("No source at this PC") || e.contains("No source-line"))
}

async fn api_control(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(resp) = check_write(&state.hub, &headers) {
        return *resp;
    }
    let req: WebControlReq = match parse_json(&body) {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let conn = match require_connection(&state.mcp).await {
        Ok(c) => c,
        Err(resp) => return *resp,
    };
    let (gdb_action, fallback_action) = match req.action.as_str() {
        "pause" => ("interrupt", None),
        "resume" => ("continue", None),
        "next" => ("next", Some("nexti")),
        "step" => ("step", Some("stepi")),
        "nexti" => ("nexti", None),
        "stepi" => ("stepi", None),
        "finish" => ("finish", None),
        other => {
            return json_error(
                StatusCode::BAD_REQUEST,
                format!(
                    "Unsupported control action {other:?}; expected pause, resume, next, step, nexti, stepi, or finish."
                ),
            );
        }
    };
    let mut command = build_control_cmd(req.tid, gdb_action);
    let resp = conn
        .client
        .clone()
        .gdb(conn.request(GdbRequest {
            interactive: true,
            command: command.clone(),
        }))
        .await;

    let mut used_fallback: Option<&'static str> = None;
    let final_reply = match resp {
        Ok(r) => match SessionReply::decode(r.into_inner()) {
            Ok(reply) => {
                if let Some(fb) = fallback_action
                    && is_missing_source_line_error(&reply)
                {
                    command = build_control_cmd(req.tid, fb);
                    used_fallback = Some(fb);
                    match conn
                        .client
                        .clone()
                        .gdb(conn.request(GdbRequest {
                            interactive: true,
                            command: command.clone(),
                        }))
                        .await
                    {
                        Ok(r2) => match SessionReply::decode(r2.into_inner()) {
                            Ok(reply2) => reply2,
                            Err(err) => {
                                let msg = err.to_string();
                                state
                                    .hub
                                    .observe_error("web", "control", Some(command), None, &msg);
                                return json_error(StatusCode::BAD_GATEWAY, msg);
                            }
                        },
                        Err(status) => {
                            let msg = status.message().to_owned();
                            state
                                .hub
                                .observe_error("web", "control", Some(command), None, &msg);
                            return json_error(StatusCode::BAD_GATEWAY, msg);
                        }
                    }
                } else {
                    reply
                }
            }
            Err(err) => {
                let msg = err.to_string();
                state
                    .hub
                    .observe_error("web", "control", Some(command), None, &msg);
                return json_error(StatusCode::BAD_GATEWAY, msg);
            }
        },
        Err(status) => {
            let msg = status.message().to_owned();
            state
                .hub
                .observe_error("web", "control", Some(command), None, &msg);
            return json_error(StatusCode::BAD_GATEWAY, msg);
        }
    };

    let summary = match used_fallback {
        Some(fb) => format!("control: {} → {fb} (no source line)", req.action),
        None => format!("control: {command}"),
    };
    state
        .hub
        .observe_reply("web", "control", Some(summary), Some(command), &final_reply);
    let ok = final_reply.error.is_none() && final_reply.diagnostic.is_none();
    json_response(
        StatusCode::OK,
        json!({
            "ok": ok,
            "fallback": used_fallback,
            "reply": final_reply,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use aidbg_model::session::{SessionState, SessionTarget};
    use serde_json::Value;

    #[test]
    fn write_policy_enforces_readonly_and_token() {
        let ro = WebHub::new("mcp", false, None);
        assert_eq!(ro.authorize_write(None).unwrap_err().0, StatusCode::FORBIDDEN);

        let authed = WebHub::new("web", true, Some("secret123".into()));
        assert_eq!(
            authed.authorize_write(None).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            authed.authorize_write(Some("wrong")).unwrap_err().0,
            StatusCode::UNAUTHORIZED
        );
        assert!(authed.authorize_write(Some("secret123")).is_ok());

        let open = WebHub::new("web", true, None);
        assert!(open.authorize_write(None).is_ok());
    }

    #[test]
    fn hub_broadcasts_to_multiple_watchers_and_dedups_passive_status() {
        let hub = WebHub::new("mcp", true, None);
        let mut w1 = hub.subscribe();
        let mut w2 = hub.subscribe();
        let g1 = hub.enter_watcher();
        let g2 = hub.enter_watcher();
        assert_eq!(hub.watcher_count(), 2);

        // Drain watcher count updates
        while w1.try_recv().is_ok() {}
        while w2.try_recv().is_ok() {}

        let reply = SessionReply {
            result: Value::from("Target: pid 42 (paused)"),
            session: Some(SessionState {
                target: Some(SessionTarget {
                    pid: Some(42),
                    state: "paused".into(),
                }),
                ..Default::default()
            }),
            paused_threads: vec![42],
            ..Default::default()
        };
        hub.observe_passive_status(&reply);
        let m1: Value = serde_json::from_str(&w1.try_recv().expect("watcher 1 update")).unwrap();
        let m2: Value = serde_json::from_str(&w2.try_recv().expect("watcher 2 update")).unwrap();
        assert_eq!(m1["status"]["target"]["pid"], 42);
        assert_eq!(m2["status"]["paused_threads"][0], 42);
        assert_eq!(m1["timeline"].as_array().unwrap().len(), 0);

        // Identical passive status should not trigger redundant broadcasts
        hub.observe_passive_status(&reply);
        assert!(w1.try_recv().is_err());

        drop(g1);
        drop(g2);
        assert_eq!(hub.watcher_count(), 0);
    }

    #[test]
    fn hub_records_timeline_outputs_and_snapshot() {
        let hub = WebHub::new("mcp", true, None);
        let snap_reply = SessionReply {
            result: json!({
                "snapshotId": "snap-1",
                "symbolStatus": "resolved",
                "threads": [{ "tid": 100, "frames": [] }]
            }),
            ..Default::default()
        };
        hub.observe_reply("mcp", "snapshot", Some("snapshot".into()), None, &snap_reply);
        let snap = hub.snapshot();
        assert_eq!(snap.timeline.len(), 1);
        assert_eq!(snap.timeline[0].source, "mcp");
        assert_eq!(snap.timeline[0].tool, "snapshot");
        assert_eq!(snap.snapshot.unwrap()["snapshotId"], "snap-1");
    }

    #[test]
    fn parse_disasm_handles_headers_bytes_operands_and_comments() {
        let raw = "\
0x555555555140 <main+0x0>\n\
0x555555555140  f3 0f 1e fa  endbr64 \n\
0x555555555144  48 83 ec 18  sub rsp, 0x18\n\
0x555555555148  e8 b3 fe ff ff  call 0x555555555000  ; branch_target 0x555555555000 <puts@plt>\n";
        let lines = state::parse_disasm(raw);
        assert_eq!(lines.len(), 4);
        assert_eq!(lines[0].kind, "header");
        assert_eq!(lines[1].kind, "insn");
        assert_eq!(lines[1].bytes.as_deref(), Some("f3 0f 1e fa"));
        assert_eq!(lines[1].mnemonic.as_deref(), Some("endbr64"));
        assert_eq!(lines[1].operands, None);
        assert_eq!(lines[2].mnemonic.as_deref(), Some("sub"));
        assert_eq!(lines[2].operands.as_deref(), Some("rsp, 0x18"));
        assert_eq!(lines[3].mnemonic.as_deref(), Some("call"));
        assert_eq!(
            lines[3].comment.as_deref(),
            Some("branch_target 0x555555555000 <puts@plt>")
        );
    }
}
