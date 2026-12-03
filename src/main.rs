use aidbg::{Result, rpc::*, script_source, script_types};
use clap::{Parser, Subcommand};
use rmcp::{
    ServiceExt, handler::server::wrapper::Parameters, model::CallToolResult, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tonic::{Code, Request, Status, metadata::AsciiMetadataValue};

mod mcp_text;

const API_URI: &str = "aidbg://debugger.d.ts";
const NODE_API_URI: &str = "aidbg://node.d.ts";

const START_SERVER: &str =
    "Start aidbg-server on the Linux debugging host. For a local Unix socket:

  state_dir=\"$(mktemp -d)\"
  aidbg-server --state-dir \"$state_dir\" --socket \"$state_dir/aidbg.sock\"

For TCP (including Windows clients), use a trusted network or SSH forwarding:

  state_dir=\"$(mktemp -d)\"
  aidbg-server --state-dir \"$state_dir\" --listen HOST:PORT

Configure the MCP host to run aidbg with args [\"mcp\"]. Then call the connect tool
with socket set to the absolute socket path or endpoint set to http://HOST:PORT.
Set AIDBG_SERVER to a socket path or HTTP endpoint to use connect without an address.
Reuse the session token to resume after a client restart within the 30-second lease.";

#[derive(Parser)]
#[command(version = aidbg::BUILD_VERSION, about = "Expose the aidbg debugger over MCP stdio", after_help = START_SERVER)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start the MCP stdio process.
    #[command(after_help = START_SERVER)]
    Mcp,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConnectArgs {
    #[schemars(description = "Absolute path to the server Unix socket")]
    socket: Option<PathBuf>,
    #[schemars(description = "TCP endpoint in the form http://HOST:PORT")]
    endpoint: Option<String>,
    #[schemars(
        description = "Session token to reuse within 30 seconds (24–128 ASCII letters, digits, hyphens, or underscores)"
    )]
    session: Option<String>,
    /// Explicitly start a fresh session. A supplied token must be unused.
    #[serde(default)]
    new_session: bool,
}

#[derive(Deserialize, JsonSchema)]
struct DebugArgs {
    #[serde(flatten)]
    arguments: BTreeMap<String, Value>,
}

#[derive(Deserialize, JsonSchema)]
struct RunArgs {
    path: String,
    #[serde(default)]
    arg: Vec<String>,
    /// Keep the target paused after launch.
    #[serde(default)]
    pause: bool,
}
#[derive(Deserialize, JsonSchema)]
struct AttachArgs {
    pid: i32,
    /// Keep the target paused after attach.
    #[serde(default)]
    pause: bool,
}
#[derive(Deserialize, JsonSchema)]
struct DocsArgs {
    /// Omit for the Quick Start and topic index. Use all for complete declarations.
    section: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct GdbArgs {
    command: String,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptArgs {
    /// Inline TypeScript module source. Supply exactly one of src, client, or server.
    src: Option<String>,
    /// Path to a UTF-8 .ts file on the MCP client. Relative paths use the client's working directory.
    client: Option<PathBuf>,
    /// Path to a UTF-8 .ts file on the debugger server. Relative paths use the server's working directory.
    server: Option<String>,
    /// Wait after checking and submitting the script, from 0 to 300000 ms. A timeout leaves it running.
    wait_ms: Option<u32>,
    /// Optionally launch a new target before checking and executing the script.
    run: Option<RunArgs>,
}
#[derive(Deserialize, JsonSchema)]
struct ScriptWaitArgs {
    script_id: u64,
    /// Completion wait in milliseconds, up to 300000. Defaults to 5000.
    wait_ms: Option<u32>,
}
#[derive(Deserialize, JsonSchema)]
struct CoreArgs {
    path: String,
    executable: Option<String>,
    debug_symbols: Option<String>,
    /// Optional raw BTF or ELF .BTF from the kernel that produced the core. Absolute server path.
    btf: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
struct InputArgs {
    handler: String,
    data: String,
}
#[derive(Deserialize, JsonSchema)]
struct InterruptArgs {
    handler: String,
    msg: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
struct SnapshotSymbolsArgs {
    snapshot_id: String,
}
#[derive(Deserialize, JsonSchema)]
struct SnapshotArgs {
    /// Maximum frames collected per thread (1 through 64, default 64).
    frame_limit: Option<u32>,
    /// Maximum threads collected (positive, default all).
    thread_limit: Option<u32>,
    /// Resolve modules, symbols and locals during capture.
    #[serde(default)]
    sync_symbols: bool,
    tid: Option<i32>,
    /// Pause budget in milliseconds, 0 through 1000. Zero samples existing stops.
    stop_timeout_ms: Option<u32>,
    #[serde(default)]
    context: bool,
}
#[derive(Deserialize, JsonSchema)]
struct PsArgs {
    #[serde(default)]
    #[schemars(description = "List individual threads and their TIDs")]
    threads: bool,
    #[schemars(
        description = "Case-insensitive substring in the PID, process name or command line"
    )]
    pattern: Option<String>,
    limit: Option<u32>,
    #[serde(default)]
    offset: u32,
    #[serde(default)]
    #[schemars(description = "Choose pid, ppid, name, threads, tid, argv0 or args")]
    fields: Vec<String>,
}

#[derive(Deserialize, JsonSchema)]
struct SyscallArgs {
    id: Option<u64>,
    name: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
enum ForkPolicy {
    Parent,
    Child,
}

#[derive(Deserialize, JsonSchema)]
struct ForkPolicyArgs {
    mode: ForkPolicy,
}

#[derive(Deserialize, JsonSchema)]
struct PerfArgs {
    pid: i32,
    #[serde(default)]
    hotspot: bool,
    #[serde(default)]
    stack: bool,
    duration_ms: Option<u32>,
    frequency_hz: Option<u32>,
    tid: Option<i32>,
}

#[derive(Clone, Default)]
struct Mcp {
    connection: Arc<Mutex<Option<Connection>>>,
}

const SESSION_LOST: &str = "The debugger session is unavailable. Call connect with new_session=true, then select the target again.";

#[derive(Clone, PartialEq, Eq)]
enum ServerAddress {
    Socket(PathBuf),
    Tcp(String),
}

impl ServerAddress {
    fn configured() -> Result<Self> {
        match std::env::var("AIDBG_SERVER") {
            Ok(value) if value.starts_with("http://") => return Ok(Self::Tcp(value)),
            Ok(value) if PathBuf::from(&value).is_absolute() => {
                return Ok(Self::Socket(value.into()));
            }
            Ok(_) | Err(std::env::VarError::NotUnicode(_)) => {
                return Err(
                    "AIDBG_SERVER must be an absolute Unix socket path or http://HOST:PORT".into(),
                );
            }
            Err(std::env::VarError::NotPresent) => {}
        }
        #[cfg(unix)]
        if let Some(home) = std::env::var_os("HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
        {
            let path = home.join(".aidbg/aidbg.sock");
            if path.exists() {
                return Ok(Self::Socket(path));
            }
        }
        Err("No server address. Supply socket or endpoint, or configure AIDBG_SERVER.".into())
    }

    async fn open(&self) -> Result<Client> {
        let endpoint = match self {
            Self::Socket(path) => endpoint(Some(path), None),
            Self::Tcp(url) => endpoint(None, Some(url)),
        }?
        .expect("a server address was supplied");
        let address = match self {
            Self::Socket(path) => path.display().to_string(),
            Self::Tcp(url) => url.clone(),
        };
        connect(endpoint)
            .await
            .map_err(|issue| format!("Cannot connect to {address} ({issue})").into())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkHealth {
    Ready,
    Verify,
    Lost,
}

#[derive(Clone)]
struct Connection {
    client: Client,
    server: ServerAddress,
    session: AsciiMetadataValue,
    server_version: Option<String>,
    health: Arc<Mutex<LinkHealth>>,
    presentation: Arc<Mutex<mcp_text::Presentation>>,
    text_output: bool,
}

fn version_warning(client: &str, server: Option<&str>) -> Option<&'static str> {
    match server {
        Some(server) if server != client => Some("The aidbg client and server builds differ."),
        None => {
            Some("The server did not report its version. Verified session recovery is unavailable.")
        }
        _ => None,
    }
}

fn report_versions(data: &mut Value, version: Option<&str>) {
    data["client_version"] = json!(aidbg::BUILD_VERSION);
    data["server_version"] = json!(version);
    if let Some(warning) = version_warning(aidbg::BUILD_VERSION, version) {
        data["version_warning"] = json!(warning);
    }
}

async fn heartbeat(
    client: &Client,
    session: &AsciiMetadataValue,
    create_session: bool,
) -> std::result::Result<Option<String>, Status> {
    let mut request = Request::new(HeartbeatRequest {
        create_session: Some(create_session),
    });
    request
        .metadata_mut()
        .insert("aidbg-session", session.clone());
    let timeout = Duration::from_secs(2);
    request.set_timeout(timeout);
    let response = tokio::time::timeout(timeout, client.clone().heartbeat(request))
        .await
        .map_err(|_| Status::deadline_exceeded("Debugger heartbeat timed out"))??;
    Ok(response.into_inner().server_version)
}

impl Connection {
    fn request<T>(&self, value: T) -> Request<T> {
        let mut request = Request::new(value);
        request
            .metadata_mut()
            .insert("aidbg-session", self.session.clone());
        request
            .metadata_mut()
            .insert("aidbg-session-v1", "1".parse().unwrap());
        if self.text_output {
            request
                .metadata_mut()
                .insert("aidbg-presentation", "text".parse().unwrap());
        }
        request
    }

    async fn verify(&self, periodic: bool) -> std::result::Result<(), Status> {
        let mut health = self.health.lock().await;
        if *health == LinkHealth::Lost {
            return Err(Status::not_found(SESSION_LOST));
        }
        if *health == LinkHealth::Ready && !periodic {
            return Ok(());
        }
        if *health == LinkHealth::Verify && self.server_version.is_none() {
            *health = LinkHealth::Lost;
            return Err(Status::not_found(SESSION_LOST));
        }
        // tonic reconnects the underlying channel when the transport fails.
        // Probe with the same token before dispatching any further commands.
        match heartbeat(&self.client, &self.session, false).await {
            Ok(Some(_)) => {
                *health = LinkHealth::Ready;
                Ok(())
            }
            Ok(None) if self.server_version.is_none() => Ok(()),
            Ok(None) => {
                *health = LinkHealth::Lost;
                Err(Status::not_found(SESSION_LOST))
            }
            Err(issue) => {
                *health = if issue.code() == Code::NotFound {
                    LinkHealth::Lost
                } else {
                    LinkHealth::Verify
                };
                Err(issue)
            }
        }
    }

    async fn observe(&self, result: &Value) {
        let next = match result["error_code"].as_str() {
            Some("SESSION_LOST") => LinkHealth::Lost,
            Some("TRANSPORT_ERROR") => LinkHealth::Verify,
            _ => return,
        };
        let mut health = self.health.lock().await;
        if *health != LinkHealth::Lost {
            *health = next;
        }
    }
}

fn add_argument_keys(data: &mut Value, keys: &[String]) {
    let message = data["error"]
        .as_str()
        .unwrap_or("Invalid connect arguments");
    data["error"] = json!(format!(
        "{message} Received argument keys: {}.",
        json!(keys)
    ));
    data["argument_keys"] = json!(keys);
}

fn rpc_error(issue: Status, dispatched: bool) -> CallToolResult {
    let mut result = json!({"error": issue.message()});
    match issue.code() {
        Code::NotFound => result["error_code"] = json!("SESSION_LOST"),
        Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown => {
            result["error_code"] = json!("TRANSPORT_ERROR");
            result["error"] = if dispatched {
                json!(format!(
                    "Debugger transport failed: {}. The command may have executed. Check status before retrying.",
                    issue.message()
                ))
            } else {
                json!(format!(
                    "Debugger server is temporarily unreachable: {}. Retry status to check the connection.",
                    issue.message()
                ))
            };
        }
        _ => {}
    }
    mcp_text::document_error(result)
}

impl rmcp::ServerHandler for Mcp {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(rmcp::model::ServerCapabilities::builder().enable_tools().enable_resources().build())
            .with_server_info(rmcp::model::Implementation::new("aidbg", aidbg::BUILD_VERSION))
            .with_instructions("Call docs for the script API and connect to select a debugger server. Use run and attach to debug programs, and use a shell tool for shell commands. Use script_run for TypeScript debugging. Only top-level script code runs automatically. Tool results are plain text by default. Follow any reported script waits or debugger events and use status to inspect the current session.")
    }

    fn list_tools(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> impl std::future::Future<
        Output = std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData>,
    > + Send
    + '_ {
        async {
            Ok(rmcp::model::ListToolsResult::with_all_items(
                Self::tool_router()
                    .list_all()
                    .into_iter()
                    .chain(Connection::tool_router().list_all())
                    .map(|mut tool| {
                        let schema = Arc::make_mut(&mut tool.input_schema);
                        if !schema.get("properties").is_some_and(Value::is_object) {
                            schema.insert("properties".into(), json!({}));
                        }
                        schema.get_mut("properties").unwrap().as_object_mut().unwrap().insert(
                            "output_format".into(),
                            json!({"type":"string","enum":["text","structured"],"default":"text",
                                "description":"Leave unset for human-readable text. Structured output is for programmatic consumers."}),
                        );
                        tool
                    })
                    .collect(),
            ))
        }
    }

    async fn list_resources(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListResourcesResult, rmcp::ErrorData> {
        Ok(rmcp::model::ListResourcesResult::with_all_items(vec![
            rmcp::model::Resource::new(API_URI, "aidbg TypeScript API")
                .with_mime_type("text/plain"),
            rmcp::model::Resource::new(NODE_API_URI, "aidbg file and path module APIs")
                .with_mime_type("text/plain"),
        ]))
    }

    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ReadResourceResponse, rmcp::ErrorData> {
        let text = match request.uri.as_str() {
            API_URI => script_types::DEBUGGER_DECLARATIONS,
            NODE_API_URI => script_types::NODE_DECLARATIONS,
            _ => return Err(rmcp::ErrorData::invalid_params("unknown resource", None)),
        };
        Ok(
            rmcp::model::ReadResourceResult::new(vec![rmcp::model::ResourceContents::text(
                text,
                request.uri,
            )])
            .into(),
        )
    }

    async fn call_tool(
        &self,
        mut request: rmcp::model::CallToolRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
        use rmcp::handler::server::tool::ToolCallContext;
        let connect_keys = (request.name == "connect").then(|| {
            request
                .arguments
                .as_ref()
                .into_iter()
                .flatten()
                .map(|(key, _)| key.clone())
                .collect::<Vec<_>>()
        });
        let format = request
            .arguments
            .as_mut()
            .and_then(|args| args.remove("output_format"));
        let structured = match format.as_ref().and_then(Value::as_str) {
            Some("structured") => true,
            Some("text") => false,
            None if format.is_none() => false,
            _ => {
                let text = "output_format must be text or structured";
                if let Some(keys) = &connect_keys {
                    let mut data = json!({"error": text});
                    add_argument_keys(&mut data, keys);
                    return Ok(mcp_text::Presentation::default()
                        .render(mcp_text::document_error(data), "connect", None, false)
                        .into());
                }
                return Ok(mcp_text::error(text).into());
            }
        };
        let name = request.name.clone();
        if !Self::tool_router().has_route(&name) && !Connection::tool_router().has_route(&name) {
            return Err(rmcp::ErrorData::invalid_params(
                format!(
                    "Unknown aidbg tool {name:?}. Discover tool names and arguments with tools/list. Use gdb for debugger commands, script_run for TypeScript, or docs for API examples."
                ),
                None,
            ));
        }
        let path = request
            .arguments
            .as_ref()
            .and_then(|args| {
                if name == "script_run" {
                    args.get("run").and_then(|run| run.get("path"))
                } else {
                    args.get("path")
                }
            })
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut connection = self.connection.lock().await.clone();
        if let Some(connection) = &mut connection {
            connection.text_output = !structured;
        }
        if matches!(
            name.as_ref(),
            "connect" | "docs" | "debug_args" | "elf_info"
        ) && request.arguments.is_none()
        {
            request.arguments = Some(Default::default());
        }
        let local = Self::tool_router().has_route(&name);
        let response = if local {
            match Self::tool_router()
                .call(ToolCallContext::new(self, request, context))
                .await
            {
                Ok(response) => response,
                Err(error) if connect_keys.is_some() => {
                    mcp_text::document_error(json!({"error": error.message})).into()
                }
                Err(error) => return Err(error),
            }
        } else if let Some(connection) = &connection {
            match connection.verify(false).await {
                Ok(()) => {
                    Connection::tool_router()
                        .call(ToolCallContext::new(connection, request, context))
                        .await?
                }
                Err(issue) => rpc_error(issue, false).into(),
            }
        } else {
            mcp_text::document_error(json!({
                "error": "Call connect with a server socket or endpoint first."
            }))
            .into()
        };
        let rmcp::model::CallToolResponse::Complete(mut result) = response else {
            return Ok(response);
        };
        if let Some(keys) = connect_keys
            && result.is_error == Some(true)
        {
            let data = result.structured_content.get_or_insert_with(|| {
                let message = result.content.iter().find_map(|block| block.as_text())
                    .map_or("Invalid connect arguments", |text| text.text.as_str());
                json!({"error": message})
            });
            add_argument_keys(data, &keys);
        }
        if let Some(data) = &mut result.structured_content {
            if let Some(connection) = &connection
                && !local
            {
                connection.observe(data).await;
                if name == "status" {
                    report_versions(data, connection.server_version.as_deref());
                }
            }
        }
        let rendered = if let Some(connection) = &connection
            && !local
        {
            connection.presentation.lock().await.render(
                result,
                &name,
                path.as_deref(),
                structured,
            )
        } else {
            mcp_text::Presentation::default().render(
                result,
                &name,
                path.as_deref(),
                structured,
            )
        };
        Ok(rendered.into())
    }
}

#[tool_router]
impl Mcp {
    #[tool(
        description = "Read the aidbg Quick Start, one API section, or the complete script declarations."
    )]
    async fn docs(&self, Parameters(args): Parameters<DocsArgs>) -> CallToolResult {
        match args.section.as_deref() {
            None => mcp_text::document(json!({
                "text": format!("{}\n{}", script_types::QUICK_START, script_types::section_index()),
                "full_api": API_URI,
            })),
            Some("all") => {
                let declarations = script_types::declarations();
                mcp_text::document(json!({
                    "text": format!("{declarations}\n\n{}\n\nFull API: {API_URI}", script_types::NODE_DECLARATIONS),
                    "declarations": declarations,
                    "modules": script_types::NODE_DECLARATIONS,
                    "full_api": API_URI,
                }))
            }
            Some(name) => match script_types::section(name) {
                Some(text) => {
                    mcp_text::document(json!({"text":text,"section":name,"full_api":API_URI}))
                }
                None => {
                    let name = &name[..name.floor_char_boundary(128.min(name.len()))];
                    let error = format!("Unknown docs section {name:?}.");
                    mcp_text::document_error(json!({
                        "text":format!("{error}\n\n{}", script_types::section_index()),
                        "error":error,
                    }))
                }
            },
        }
    }

    #[tool(
        description = "Echo the JSON arguments received by aidbg for MCP diagnostics. Avoid sending secrets. The standard output_format selector is consumed by MCP."
    )]
    async fn debug_args(&self, Parameters(args): Parameters<DebugArgs>) -> CallToolResult {
        let keys = args.arguments.keys().cloned().collect::<Vec<_>>();
        mcp_text::document(json!({"argument_keys": keys, "arguments": args.arguments}))
    }

    #[tool(
        description = "Connect to an aidbg-server using an explicit socket or endpoint, AIDBG_SERVER, or the default local socket. Calls to the current address reuse its session when available. Supply a returned session token to resume, or set new_session=true to start fresh."
    )]
    async fn connect(&self, Parameters(args): Parameters<ConnectArgs>) -> CallToolResult {
        match self.open_connection(args).await {
            Ok(result) => mcp_text::document(result),
            Err(error) => match error.downcast::<Status>() {
                Ok(status) => rpc_error(*status, false),
                Err(error) => mcp_text::document_error(json!({"error": error.to_string()})),
            },
        }
    }

    async fn open_connection(&self, args: ConnectArgs) -> Result<Value> {
        let explicit_address = match (args.socket, args.endpoint) {
            (Some(_), Some(_)) => return Err("Supply either socket or endpoint.".into()),
            (Some(path), None) => Some(ServerAddress::Socket(path)),
            (None, Some(url)) => Some(ServerAddress::Tcp(url)),
            (None, None) => None,
        };
        let mut active = self.connection.lock().await;
        let reuse = args.session.is_none() && !args.new_session;
        let server = match (explicit_address, active.as_ref()) {
            (Some(server), _) => server,
            (None, Some(current)) => current.server.clone(),
            (None, None) => ServerAddress::configured()?,
        };
        let existing = active.as_ref().filter(|current| current.server == server);
        let previous_token = if reuse {
            existing.map(|current| current.session.clone())
        } else {
            None
        };
        let (session, create) = match (args.session, previous_token) {
            (Some(session), _) => (session.parse()?, args.new_session),
            (None, Some(session)) => (session, false),
            (None, None) => {
                let file = tempfile::Builder::new()
                    .prefix("session-")
                    .rand_bytes(32)
                    .tempfile()?;
                (
                    file.path().file_name().unwrap().to_string_lossy().parse()?,
                    true,
                )
            }
        };
        let client = server.open().await?;
        let server_version = heartbeat(&client, &session, create).await?;
        if !create && server_version.is_none() {
            return Err("The server cannot verify session recovery. Call connect with new_session=true or upgrade aidbg-server.".into());
        }
        let mut result = json!({
            "status": "connected", "session": session.to_str()?, "resumed": !create,
        });
        match &server {
            ServerAddress::Socket(path) => result["socket"] = json!(path),
            ServerAddress::Tcp(url) => result["endpoint"] = json!(url),
        }
        report_versions(&mut result, server_version.as_deref());
        let presentation = existing
            .filter(|current| current.session == session)
            .map_or_else(Arc::default, |current| current.presentation.clone());
        *active = Some(Connection {
            client,
            server,
            session,
            server_version,
            health: Arc::new(Mutex::new(LinkHealth::Ready)),
            presentation,
            text_output: false,
        });
        Ok(result)
    }
}

fn reply(
    response: std::result::Result<tonic::Response<ToolReply>, tonic::Status>,
) -> CallToolResult {
    let result = match response {
        Ok(response) => response.into_inner(),
        Err(error) => return rpc_error(error, true),
    };
    let inputs: Vec<_> = result
        .waiting_inputs
        .iter()
        .map(|input| {
            let mut row = json!({"handler":input.handler,"tid":input.tid});
            if let Ok(payload) = serde_json::from_slice::<Value>(&input.payload_json) {
                row["payload"] = payload;
            }
            row
        })
        .collect();
    let output: Vec<_> = result.script_output.iter().map(|entry| {
        json!({"script_id":entry.script_id, "value":serde_json::from_slice::<Value>(&entry.json).unwrap_or(Value::Null)})
    }).collect();
    let mut prompts = Vec::new();
    if !result.paused_threads.is_empty() {
        prompts.push(
            "Target threads are paused by the debugger. Use dbg.resumeThread(tid) to resume, or dbg.thread(tid).passToTarget(...) to handle a pending signal.",
        );
    }
    if !inputs.is_empty() {
        prompts.push("Scripts are waiting for input. Use send_input or interrupt_input with the listed handler.");
    }
    if !result.running_scripts.is_empty() {
        prompts.push("Scripts are still running. Each tool call reports their current state and any new output.");
    }
    if result.output_dropped {
        prompts.push("Older script output was dropped after the 1 MiB buffer filled.");
    }
    let waiting_events =
        serde_json::from_slice::<Value>(&result.waiting_events_json).unwrap_or_else(|_| json!([]));
    let signals =
        serde_json::from_slice::<Value>(&result.signals_json).unwrap_or_else(|_| json!([]));
    if result.event_queue_full {
        prompts.push(
            "The target event queue is full. Use dbg.waitStops() to consume retained events.",
        );
    }
    let mut document = json!({
        "result":serde_json::from_slice::<Value>(&result.result_json).unwrap_or(Value::Null),
        "error":result.error,
        "paused_threads":result.paused_threads,
        "paused_stops":serde_json::from_slice::<Value>(&result.paused_stops_json).unwrap_or_else(|_| json!([])),
        "waiting_inputs":inputs,
        "running_scripts":result.running_scripts,
        "waiting_events":waiting_events,
        "signals":signals,
        "process_output":serde_json::from_slice::<Value>(&result.process_output_json).unwrap_or(Value::Null),
        "pending_events":result.pending_events,
        "event_queue_full":result.event_queue_full,
        "dropped_events":result.dropped_events,
        "dropped_signals":result.dropped_signals,
        "output":output,
        "output_dropped":result.output_dropped,
        "target_error":result.target_error,
        "prompts":prompts,
    });
    if let Ok(summary) = serde_json::from_slice::<Value>(&result.elf_summary_json) {
        document["elf"] = summary;
    }
    if result.error.is_some() {
        mcp_text::document_error(document)
    } else {
        mcp_text::document(document)
    }
}

#[tool_router]
impl Connection {
    #[tool(
        description = "List native Linux syscall IDs and six ordered parameter slots. Optionally filter by ID or name."
    )]
    async fn syscall_table(&self, Parameters(args): Parameters<SyscallArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .syscall_table(self.request(SyscallTableRequest {
                    id: args.id,
                    name: args.name,
                }))
                .await,
        )
    }

    #[tool(
        description = "Launch a program under the debugger. Set pause to true to stop at exec. Use a shell tool for shell commands."
    )]
    async fn run(&self, Parameters(args): Parameters<RunArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .run(self.request(RunProcessRequest {
                    path: args.path,
                    arg: args.arg,
                    pause: args.pause,
                }))
                .await,
        )
    }

    #[tool(description = "Read the current debugger session and target state without pausing it.")]
    async fn status(&self) -> CallToolResult {
        reply(
            self.client
                .clone()
                .status(self.request(HeartbeatRequest {
                    create_session: None,
                }))
                .await,
        )
    }

    #[tool(
        description = "Attach the debugger to an existing Linux process. By default fork tracing follows the parent."
    )]
    async fn attach(&self, Parameters(args): Parameters<AttachArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .attach(self.request(AttachRequest {
                    pid: args.pid,
                    pause: args.pause,
                }))
                .await,
        )
    }

    #[tool(
        description = "Run GDB commands. Use help for forms, x/80i main or disassemble /m main for instructions, info sharedlibrary for libraries. Separate commands with ; or newline. c waits for a stop, resume returns immediately."
    )]
    async fn gdb(&self, Parameters(args): Parameters<GdbArgs>) -> CallToolResult {
        if !args
            .command
            .chars()
            .any(|ch| !ch.is_whitespace() && ch != ';')
            || args.command.len() > 4096
        {
            return mcp_text::document_error(
                json!({"error":"GDB command must include a nonempty command and be at most 4096 bytes"}),
            );
        }
        reply(
            self.client
                .clone()
                .script_run(self.request(RunScriptRequest {
                    src: Some(format!("await fmt.gdb({});", json!(args.command))),
                    server: None,
                    wait_ms: 5_000,
                    run: None,
                }))
                .await,
        )
    }

    #[tool(
        description = "Type-check and execute a TypeScript module on the debugger server. Supply exactly one of src (inline), client (client .ts path), or server (server .ts path). Exports are available on $ across calls."
    )]
    async fn script_run(&self, Parameters(args): Parameters<ScriptArgs>) -> CallToolResult {
        let (src, server) = match (args.src, args.client, args.server) {
            (Some(src), None, None) => (Some(src), None),
            (None, None, Some(path)) => (None, Some(path)),
            (None, Some(path), None) => {
                match tokio::task::spawn_blocking(move || {
                    script_source::read(&path)
                        .map_err(|err| format!("cannot read client script {path:?}: {err}"))
                })
                .await
                .unwrap_or_else(|err| Err(err.to_string()))
                {
                    Ok(src) => (Some(src), None),
                    Err(err) => return mcp_text::document_error(json!({"error":err})),
                }
            }
            _ => {
                return mcp_text::document_error(
                    json!({"error":"supply exactly one of src, client, or server"}),
                );
            }
        };
        reply(
            self.client
                .clone()
                .script_run(self.request(RunScriptRequest {
                    src,
                    server,
                    wait_ms: args.wait_ms.unwrap_or(if self.text_output {
                        100
                    } else if args.run.is_some() {
                        5000
                    } else {
                        0
                    }),
                    run: args.run.map(|run| RunProcessRequest {
                        path: run.path,
                        arg: run.arg,
                        pause: run.pause,
                    }),
                }))
                .await,
        )
    }

    #[tool(
        description = "Wait for a submitted script by ID and collect its current output. A wait timeout leaves the script running."
    )]
    async fn script_wait(&self, Parameters(args): Parameters<ScriptWaitArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .script_wait(self.request(WaitScriptRequest {
                    script_id: args.script_id,
                    wait_ms: args.wait_ms.unwrap_or(5000),
                }))
                .await,
        )
    }

    #[tool(
        description = "Inspect the current core, an absolute server path, or a live module. Views: summary, segments, sections, notes, address. Use type and name to filter, limit and offset to page. Use an instance base for a module loaded multiple times. The address view accepts a hexadecimal address; add runtime=true to look up a live module runtime address."
    )]
    async fn elf_info(&self, Parameters(args): Parameters<ElfInfoRequest>) -> CallToolResult {
        reply(self.client.clone().elf_info(self.request(args)).await)
    }

    #[tool(
        description = "Open an ELF core (plain or zstd). Optionally load matching DWARF or BTF from server paths."
    )]
    async fn core_open(&self, Parameters(args): Parameters<CoreArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .core_open(self.request(OpenCoreRequest {
                    path: args.path,
                    executable: args.executable,
                    debug_symbols: args.debug_symbols,
                    btf: args.btf,
                }))
                .await,
        )
    }

    #[tool(description = "Deliver data to a handler waiting for an ask response.")]
    async fn send_input(&self, Parameters(args): Parameters<InputArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .send_input(self.request(SendInputRequest {
                    handler: args.handler,
                    data: args.data,
                }))
                .await,
        )
    }

    #[tool(description = "Reject a handler's ask promise with a message.")]
    async fn interrupt_input(&self, Parameters(args): Parameters<InterruptArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .interrupt_input(self.request(InterruptInputRequest {
                    handler: args.handler,
                    msg: args.msg,
                }))
                .await,
        )
    }

    #[tool(
        description = "Capture registers and raw stack frames. Use snapshot_symbols with the returned ID for later symbol lookup, or sync_symbols for synchronized symbols, locals and mappings."
    )]
    async fn snapshot(&self, Parameters(args): Parameters<SnapshotArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .snapshot(self.request(SessionSnapshotRequest {
                    frame_limit: args.frame_limit,
                    thread_limit: args.thread_limit,
                    tid: args.tid,
                    stop_timeout_ms: args.stop_timeout_ms,
                    sync_symbols: args.sync_symbols,
                    context: args.context,
                }))
                .await,
        )
    }

    #[tool(
        description = "Resolve the latest deferred snapshot using its captured stack and current module mappings."
    )]
    async fn snapshot_symbols(
        &self,
        Parameters(args): Parameters<SnapshotSymbolsArgs>,
    ) -> CallToolResult {
        reply(
            self.client
                .clone()
                .snapshot_symbols(self.request(SessionSnapshotSymbolsRequest {
                    snapshot_id: args.snapshot_id,
                }))
                .await,
        )
    }

    #[tool(description = "Sample a process. Select exactly one of hotspot or stack.")]
    async fn perf(&self, Parameters(args): Parameters<PerfArgs>) -> CallToolResult {
        let request = SessionProfileRequest {
            pid: args.pid,
            hotspot: args.hotspot,
            stack: args.stack,
            duration_ms: args.duration_ms,
            frequency_hz: args.frequency_hz,
            tid: args.tid,
        };
        reply(self.client.clone().perf(self.request(request)).await)
    }

    #[tool(description = "Set the active target's fork policy.")]
    async fn set_fork_policy(
        &self,
        Parameters(args): Parameters<ForkPolicyArgs>,
    ) -> CallToolResult {
        let mode = match args.mode {
            ForkPolicy::Parent => "parent",
            ForkPolicy::Child => "child",
        };
        reply(
            self.client
                .clone()
                .set_fork_policy(self.request(ForkPolicyRequest { mode: mode.into() }))
                .await,
        )
    }

    #[tool(
        description = "List processes. Use threads for individual TIDs and fields to include argv0 or command-line arguments."
    )]
    async fn ps(&self, Parameters(args): Parameters<PsArgs>) -> CallToolResult {
        reply(
            self.client
                .clone()
                .ps(self.request(ProcessListRequest {
                    threads: args.threads,
                    pattern: args.pattern,
                    limit: args.limit,
                    offset: args.offset,
                    fields: args.fields,
                }))
                .await,
        )
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Mcp => serve_mcp().await,
    }
}

async fn serve_mcp() -> Result<()> {
    let mcp = Mcp::default();
    let heartbeat = mcp.clone();
    let task = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let active = heartbeat.connection.lock().await.clone();
            if let Some(active) = active {
                let _ = active.verify(true).await;
            }
        }
    });
    let service = mcp.serve(rmcp::transport::stdio()).await?;
    tokio::select! {
        result = service.waiting() => { result?; }
        result = tokio::signal::ctrl_c() => { result?; }
    }
    task.abort();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_distinguish_matching_mismatched_and_legacy_servers() {
        assert_eq!(version_warning("0.10.1+a", Some("0.10.1+a")), None);
        assert!(
            version_warning("0.10.1+a", Some("0.10.1+b"))
                .unwrap()
                .contains("differ")
        );
        assert!(
            version_warning("0.10.1+a", None)
                .unwrap()
                .contains("did not report")
        );
    }
}
