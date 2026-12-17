mod script_types;
use aidbg_protocol as aidbg;
mod presentation;
use aidbg::{Result, rpc::*, script_source};
use clap::{Parser, Subcommand};
use rmcp::{
    ServiceExt, handler::server::wrapper::Parameters, model::CallToolResult, tool, tool_router,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tonic::{Code, Request, Status, metadata::AsciiMetadataValue};

mod mcp_text;
mod audit;

const API_URI: &str = "aidbg://debugger.d.ts";
const NODE_API_URI: &str = "aidbg://node.d.ts";
const DEFAULT_SCRIPT_WAIT_MS: u32 = 90_000;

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

const DEFAULT_WEB_ADDR: &str = "127.0.0.1:28765";

#[derive(Subcommand)]
enum Command {
    /// Summarize an audit JSONL file locally without contacting the server.
    Audit {
        #[command(subcommand)]
        command: audit::Command,
    },
    /// Start the MCP stdio process, optionally exposing a Web GUI.
    #[command(after_help = START_SERVER)]
    Mcp {
        /// Record local JSONL including scripts, replies and target data. Requires a new file.
        #[arg(long)]
        audit_log: Option<PathBuf>,
        /// Expose the Web GUI on HOST:PORT (defaults to 127.0.0.1:28765 when passed without a value).
        #[arg(long, num_args = 0..=1, default_missing_value = DEFAULT_WEB_ADDR, require_equals = false)]
        web: Option<SocketAddr>,
        /// Force the Web GUI into read-only observation mode.
        #[arg(long, conflicts_with = "web_writable")]
        web_readonly: bool,
        /// Allow write operations from the Web GUI (default on loopback; required on non-loopback unless --web-token is set).
        #[arg(long)]
        web_writable: bool,
        /// Require X-Aidbg-Token (or Bearer token) for Web GUI write operations.
        #[arg(long)]
        web_token: Option<String>,
    },
    /// Start a standalone Web GUI client without MCP stdio.
    Web {
        /// Listen address for the Web GUI.
        #[arg(long, default_value = DEFAULT_WEB_ADDR)]
        listen: SocketAddr,
        /// Absolute path to the server Unix socket.
        #[arg(long, conflicts_with = "endpoint")]
        socket: Option<PathBuf>,
        /// TCP endpoint in the form http://HOST:PORT.
        #[arg(long)]
        endpoint: Option<String>,
        /// Session token to reuse within the 30-second lease.
        #[arg(long)]
        session: Option<String>,
        /// Explicitly start a fresh session on connect.
        #[arg(long)]
        new_session: bool,
        /// Force the Web GUI into read-only observation mode.
        #[arg(long, conflicts_with = "writable")]
        readonly: bool,
        /// Allow write operations from the Web GUI (default on loopback; required on non-loopback unless --token is set).
        #[arg(long)]
        writable: bool,
        /// Require X-Aidbg-Token (or Bearer token) for Web GUI write operations.
        #[arg(long)]
        token: Option<String>,
    },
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
// Diagnostic echo intentionally accepts arbitrary field names.
struct DebugArgs {
    #[serde(flatten)]
    arguments: BTreeMap<String, Value>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    path: String,
    #[serde(default)]
    arg: Vec<String>,
    /// Stop at exec by default. Set false to start running immediately.
    #[serde(default = "enabled_by_default")]
    pause: bool,
    /// Set false to disable automatic scratchpad allocation.
    #[serde(default = "enabled_by_default")]
    scratchpad: bool,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct AttachArgs {
    pid: i32,
    /// Defaults to true on first attach. Omit on reattach to keep the current setting.
    scratchpad: Option<bool>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct DocsArgs {
    /// Omit for the Quick Start. Use guide for worked examples and the topic index, all for declarations.
    section: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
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
    /// Path to a UTF-8 .ts file on the debugger server. Its source is sent to the client for compilation. Relative paths use the server's working directory.
    server: Option<String>,
    /// Wait after checking and submitting the script, from 0 to 300000 ms. Defaults to 90000. A timeout leaves it running.
    result_wait_ms: Option<u32>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScriptWaitArgs {
    script_id: u64,
    /// Completion wait in milliseconds, up to 300000. Defaults to 90000.
    result_wait_ms: Option<u32>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct CoreArgs {
    path: String,
    executable: Option<String>,
    debug_symbols: Option<String>,
    /// Optional raw BTF or ELF .BTF from the kernel that produced the core. Absolute server path.
    btf: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InputArgs {
    handler: String,
    data: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct InterruptArgs {
    handler: String,
    msg: Option<String>,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SnapshotSymbolsArgs {
    snapshot_id: String,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct SnapshotArgs {
    /// Maximum frames collected per thread (1 through 64, default 64).
    frame_limit: Option<u32>,
    /// Maximum threads collected (positive, default all).
    thread_limit: Option<u32>,
    /// Danger: keep threads paused during symbol and local variable lookup. May trigger a watchdog.
    #[serde(default)]
    danger_resolve_symbols_while_paused: bool,
    tid: Option<i32>,
    /// Pause budget in milliseconds, 0 through 1000. Zero samples existing stops.
    stop_timeout_ms: Option<u32>,
    #[serde(default)]
    context: bool,
}
#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
struct SyscallArgs {
    id: Option<u64>,
    name: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "lowercase")]
enum ForkPolicy {
    Parent,
    Child,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ForkPolicyArgs {
    mode: ForkPolicy,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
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
    audit: Option<audit::Audit>,
    connection: Arc<Mutex<Option<Connection>>>,
    web: Option<Arc<web::WebHub>>,
}

impl Mcp {
    async fn current_connection(&self) -> Option<Connection> {
        self.connection.lock().await.clone()
    }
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
        #[cfg(unix)]
        if let Self::Socket(path) = self {
            return connect_unix(path)
                .await
                .map_err(|e| format!("Cannot connect to {} ({e})", path.display()).into());
        }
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
    feed: Option<Arc<audit::Feed>>,
    compiler: Arc<compile::CompilerThread>,
    client: Client,
    server: ServerAddress,
    session: AsciiMetadataValue,
    server_version: Option<String>,
    health: Arc<Mutex<LinkHealth>>,
    presentation: Arc<Mutex<mcp_text::Presentation>>,
    web: Option<Arc<web::WebHub>>,
}

mod connection;
use connection::*;
fn add_argument_keys(data: &mut Value, keys: &[String]) {
    let message = data["error"]
        .as_str()
        .unwrap_or("Invalid connect arguments");
    data["error"] = serde_json::Value::from(format!(
        "{message} Received argument keys: {}.",
        serde_json::to_string(&keys).expect("argument names")
    ));
    data["argument_keys"] = serde_json::to_value(keys).expect("serializable report");
}

#[derive(Clone, Copy, serde::Serialize)]
#[serde(rename_all="SCREAMING_SNAKE_CASE")]
enum ClientErrorCode { SessionLost, TransportError }

#[derive(serde::Serialize)]
struct ClientError {
    #[serde(rename="error_code",skip_serializing_if="Option::is_none")]
    code: Option<ClientErrorCode>,
    error: String,
}
impl ClientError {
    fn rpc(issue: Status, dispatched: bool) -> Self {
        let mut error = issue.message().to_owned();
        let code = match issue.code() {
            Code::NotFound => Some(ClientErrorCode::SessionLost),
            Code::Unavailable | Code::DeadlineExceeded | Code::Cancelled | Code::Unknown => {
                error = if dispatched {
                    format!("Debugger transport failed: {error}. The command may have executed. Check status before retrying.")
                } else {
                    format!("Debugger server is temporarily unreachable: {error}. Retry status to check the connection.")
                };
                Some(ClientErrorCode::TransportError)
            }
            _ => None,
        };
        Self {code,error}
    }
}

impl rmcp::ServerHandler for Mcp {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        rmcp::model::ServerConfig::new(rmcp::model::ServerCapabilities::builder().enable_tools().enable_resources().build())
            .with_server_info(rmcp::model::Implementation::new("aidbg", aidbg::BUILD_VERSION))
            .with_instructions(script_types::QUICK_START)
    }

    async fn list_tools(
        &self,
        _: Option<rmcp::model::PaginatedRequestParams>,
        _: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> std::result::Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        Ok(rmcp::model::ListToolsResult::with_all_items(
                Self::router()
                    .list_all()
                    .into_iter()
                    .chain(Connection::router().list_all())
                    .map(|mut tool| {
                        let schema = Arc::make_mut(&mut tool.input_schema);
                        if matches!(tool.name.as_ref(), "script_run" | "script_wait") {
                            let wait = &mut schema.get_mut("properties").unwrap()["result_wait_ms"];
                            wait["maximum"] = json!(300_000);
                            wait["default"] = json!(DEFAULT_SCRIPT_WAIT_MS);
                        }
                        if tool.name == "docs" {
                            schema.get_mut("properties").unwrap()["section"] = json!({
                                "type": "string", "enum": script_types::sections(),
                                "description": "Omit for Quick Start. Use guide for examples and all for declarations."
                            });
                        }
                        if tool.name == "script_run" {
                            let sources = ["src", "client", "server"].map(|key| json!({
                                "required":[key], "properties":{(key):{"type":"string"}}
                            }));
                            schema.insert("oneOf".into(), json!(sources));
                        }
                        if !schema.get("properties").is_some_and(Value::is_object) {
                            schema.insert("properties".into(), serde_json::Value::Object(Default::default()));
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
                    let mut data = crate::error_document(text);
                    add_argument_keys(&mut data, keys);
                    return Ok(mcp_text::local(mcp_text::document_error(data), "connect", false)
                        .into());
                }
                return Ok(mcp_text::error(text).into());
            }
        };
        let name = request.name.clone();
        if let Some(args) = &request.arguments {
            let hint = match name.as_ref() {
                "docs" if args.keys().any(|k| k != "section")
                    || args.get("section").is_some_and(|s| !s.is_string()) => {
                    Some(format!("docs accepts only an optional section. {}", script_types::section_index()))
                }
                "script_run" => args.keys().find(|k| !matches!(k.as_str(), "src"|"client"|"server"|"result_wait_ms"))
                    .map(|key| {
                        let key = &key[..key.floor_char_boundary(128.min(key.len()))];
                        format!(r#"unknown field `{key}`. Use script_run({{src: "console.log(dbg.pid)", result_wait_ms: 1000}}). For a file use client or server instead of src."#)
                    }),
                _ => None,
            };
            if let Some(message) = hint {
                return Ok(if structured { mcp_text::document_error(error_document(&message)) }
                    else { mcp_text::error(&message) }.into());
            }
        }
        if name == "attach" && request.arguments.as_ref().is_some_and(|args| args.contains_key("pause")) {
            let hint = "attach has no pause option. Use attach({pid}) to leave the service running. For a short stop use await dbg.thread(tid).withPauseThis(t => t.backtrace(8)).";
            return Ok(if structured { mcp_text::document_error(error_document(hint)) } else { mcp_text::error(hint) }.into());
        }
        if !Self::router().has_route(&name) && !Connection::router().has_route(&name) {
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
            .and_then(|args| args.get("path"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        if matches!(
            name.as_ref(),
            "connect" | "docs" | "debug_args" | "elf_info"
        ) && request.arguments.is_none()
        {
            request.arguments = Some(Default::default());
        }
        let local = Self::router().has_route(&name);
        let connection = if local {
            None
        } else {
            self.connection.lock().await.clone()
        };
        let response = if local {
            match Self::router()
                .call(ToolCallContext::new(self, request, context))
                .await
            {
                Ok(response) => response,
                Err(error) if connect_keys.is_some() => {
                    mcp_text::document_error(crate::error_document(&error.message)).into()
                }
                Err(error) => return Err(error),
            }
        } else if let Some(connection) = &connection {
            let (summary, code) = summarize_mcp_call(&name, request.arguments.as_ref());
            return match connection.verify(false).await {
                Ok(()) => tools::REQUEST.scope(
                    tools::RequestMeta {
                        call: connection.feed.as_ref().map(|feed| {
                            let call=feed.log.next();
                            feed.log.data("dispatch",json!({"session_id":feed.session,"call":call,"rpc_id":context.id,"tool":name}));
                            call
                        }),
                        tool: name.to_string(),
                        path,
                        structured,
                        summary,
                        code,
                    },
                    Connection::router().call(ToolCallContext::new(connection, request, context)),
                )
                .await,
                Err(issue) => {
                    if let Some(hub) = &connection.web {
                        hub.observe_error(
                            "mcp",
                            &name,
                            Some(summary),
                            code,
                            issue.message(),
                        );
                    }
                    Ok(connection
                        .transport_error(issue, false, &name, structured)
                        .await
                        .into())
                }
            };
        } else {
            mcp_text::document_error(crate::error_document(
                "Call connect with a server socket or endpoint first.",
            ))
            .into()
        };
        let rmcp::model::CallToolResponse::Complete(mut result) = response else {
            return Ok(response);
        };
        if let Some(keys) = connect_keys
            && result.is_error == Some(true)
        {
            let data = result.structured_content.get_or_insert_with(|| {
                let message = result
                    .content
                    .iter()
                    .find_map(|block| block.as_text())
                    .map_or("Invalid connect arguments", |text| text.text.as_str());
                crate::error_document(message)
            });
            add_argument_keys(data, &keys);
        }
        let rendered = mcp_text::local(result,&name,structured);
        Ok(rendered.into())
    }
}

#[tool_router]
impl Mcp {
    #[tool(
        description = "Quick Start: docs({}). Examples: docs({section: \"guide\"}). Symbols and memory: docs({section: \"debugger\"}). All declarations: docs({section: \"all\"})."
    )]
    async fn docs(&self, Parameters(args): Parameters<DocsArgs>) -> CallToolResult {
        #[derive(serde::Serialize, Default)]
        struct Docs<'a> {
            text: String,
            full_api: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            section: Option<&'a str>,
            #[serde(skip_serializing_if = "Option::is_none")]
            declarations: Option<String>,
            #[serde(skip_serializing_if = "Option::is_none")]
            modules: Option<&'static str>,
        }
        let mut doc = Docs {
            full_api: API_URI,
            ..Default::default()
        };
        match args.section.as_deref() {
            None => doc.text = script_types::QUICK_START.into(),
            Some("all") => {
                let declarations = script_types::declarations();
                doc.text = format!(
                    "{declarations}\n\n{}\n\nFull API: {API_URI}",
                    script_types::NODE_DECLARATIONS
                );
                doc.declarations = Some(declarations.to_string());
                doc.modules = Some(script_types::NODE_DECLARATIONS);
            }
            Some(name) => match script_types::section(name) {
                Some(text) => {
                    doc.section = Some(name);
                    doc.text = text.to_string();
                }
                None => {
                    let name = &name[..name.floor_char_boundary(128.min(name.len()))];
                    let error = format!("Unknown docs section {name:?}.");
                    let mut report = error_document(&error);
                    report["text"] = format!("{error}\n\n{}", script_types::section_index()).into();
                    return mcp_text::document_error(report);
                }
            },
        }
        mcp_text::document(serde_json::to_value(doc).expect("documentation contains only strings"))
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
                Ok(status) => mcp_text::document_error(serde_json::to_value(ClientError::rpc(*status,false)).unwrap()),
                Err(error) => mcp_text::document_error(crate::error_document(&(error.to_string()))),
            },
        }
    }

    async fn open_connection(&self, args: ConnectArgs) -> Result<Value> {
        self.open_connection_from("mcp", args).await
    }

    async fn open_connection_from(&self, source: &str, args: ConnectArgs) -> Result<Value> {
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
                let mut bytes = [0u8; 32];
                getrandom::fill(&mut bytes).map_err(|e| format!("session entropy: {e}"))?;
                let mut token = String::with_capacity(64);
                for b in bytes {
                    use std::fmt::Write;
                    write!(&mut token, "{b:02x}")?;
                }
                (token.parse()?, true)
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
            ServerAddress::Socket(path) => {
                result["socket"] = serde_json::to_value(path).expect("serializable report")
            }
            ServerAddress::Tcp(url) => result["endpoint"] = serde_json::Value::from(url.as_str()),
        }
        report_versions(&mut result, server_version.as_deref());
        let presentation = existing
            .filter(|current| current.session == session)
            .map_or_else(Arc::default, |current| current.presentation.clone());
        let session_str = session.to_str()?.to_owned();
        let server_clone = server.clone();
        let version_clone = server_version.clone();
        let feed=if let Some(log)=&self.audit {
            log.secret(&session_str);
            if let ServerAddress::Tcp(endpoint)=&server {log.secret(endpoint);}
            if let Some(old)=active.as_ref() && let Some(feed)=&old.feed && (old.server!=server || old.session!=session) {
                feed.drain(old).await;
            }
            Some(existing.filter(|c|c.session==session).and_then(|c|c.feed.clone())
                .unwrap_or_else(||Arc::new(audit::Feed::new(log.clone()))))
        } else {None};
        let connection = Connection {
            feed,
            compiler: Default::default(),
            client,
            server,
            session,
            server_version,
            health: Arc::new(Mutex::new(LinkHealth::Ready)),
            presentation,
            web: self.web.clone(),
        };
        if let Some(feed)=&connection.feed {
            feed.log.data("connected",json!({"session_id":feed.session,"source":source,"server":version_clone,"resumed":!create}));
            if let Err(e)=feed.poll(&connection,false).await {
                feed.log.data("gap",json!({"session_id":feed.session,"initial_read":e.code().to_string()}));
                eprintln!("Server audit unavailable: {}",e.code());
            }
        }
        *active=Some(connection);
        drop(active);
        if let Some(hub) = &self.web {
            hub.on_connected(
                source,
                &server_clone,
                &session_str,
                version_clone.as_deref(),
                !create,
            );
        }
        Ok(result)
    }
}

mod tools;
mod compile;
mod web;

fn summarize_mcp_call(
    name: &str,
    args: Option<&serde_json::Map<String, Value>>,
) -> (String, Option<String>) {
    let Some(args) = args else {
        return (name.to_owned(), None);
    };
    match name {
        "gdb" => {
            let cmd = args.get("command").and_then(Value::as_str).unwrap_or("");
            (format!("gdb: {}", cmd.trim()), Some(cmd.to_owned()))
        }
        "script_run" => {
            if let Some(src) = args.get("src").and_then(Value::as_str) {
                let first = src
                    .lines()
                    .find(|l| !l.trim().is_empty())
                    .unwrap_or("inline script")
                    .trim();
                (format!("script_run: {first}"), Some(src.to_owned()))
            } else if let Some(path) = args.get("client").and_then(Value::as_str) {
                (format!("script_run client:{path}"), None)
            } else if let Some(path) = args.get("server").and_then(Value::as_str) {
                (format!("script_run server:{path}"), None)
            } else {
                ("script_run".into(), None)
            }
        }
        "run" => (
            format!(
                "run {}",
                args.get("path").and_then(Value::as_str).unwrap_or("")
            ),
            None,
        ),
        "attach" => (
            format!(
                "attach pid {}",
                args.get("pid").and_then(Value::as_i64).unwrap_or(0)
            ),
            None,
        ),
        "core_open" => (
            format!(
                "core_open {}",
                args.get("path").and_then(Value::as_str).unwrap_or("")
            ),
            None,
        ),
        "reply_to_ask" => (
            format!(
                "reply_to_ask {} → {}",
                args.get("handler").and_then(Value::as_str).unwrap_or(""),
                args.get("data").and_then(Value::as_str).unwrap_or("")
            ),
            None,
        ),
        "reject_ask" => (
            format!(
                "reject_ask {}",
                args.get("handler").and_then(Value::as_str).unwrap_or("")
            ),
            None,
        ),
        _ => (name.to_owned(), None),
    }
}

fn resolve_writable(
    listen: SocketAddr,
    readonly: bool,
    writable: bool,
    token: &Option<String>,
) -> bool {
    if readonly {
        false
    } else if writable || token.is_some() {
        true
    } else {
        listen.ip().is_loopback()
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    match Args::parse().command {
        Command::Audit{command:audit::Command::Report{path}} => audit::report(path),
        Command::Mcp {
            audit_log, web,
            web_readonly,
            web_writable,
            web_token,
        } => {
            let web_cfg = web.map(|listen| web::WebConfig {
                writable: resolve_writable(listen, web_readonly, web_writable, &web_token),
                listen,
                token: web_token,
            });
            if let Some(path)=audit_log {
                let (log,writer)=audit::Audit::open(path)?;
                if let Some(secret)=web_cfg.as_ref().and_then(|cfg|cfg.token.as_ref()) {log.secret(secret);}
                eprintln!("Local audit enabled. This file may contain source, memory and process output.");
                let result=serve_mcp(web_cfg,Some(log.clone())).await;
                log.close();
                writer.join().map_err(|_| "audit writer failed")??;
                result
            } else {serve_mcp(web_cfg,None).await}
        }
        Command::Web {
            listen,
            socket,
            endpoint,
            session,
            new_session,
            readonly,
            writable,
            token,
        } => {
            let cfg = web::WebConfig {
                writable: resolve_writable(listen, readonly, writable, &token),
                listen,
                token,
            };
            serve_web(
                cfg,
                ConnectArgs {
                    socket,
                    endpoint,
                    session,
                    new_session,
                },
            )
            .await
        }
    }
}

fn spawn_heartbeat(mcp: Mcp) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        loop {
            interval.tick().await;
            let active = mcp.connection.lock().await.clone();
            if let Some(active) = active {
                let _ = active.verify(true).await;
            }
        }
    })
}

async fn serve_mcp(web_cfg: Option<web::WebConfig>,audit:Option<audit::Audit>) -> Result<()> {
    let hub = web_cfg
        .as_ref()
        .map(|cfg| web::WebHub::new("mcp", cfg.writable, cfg.token.clone()));
    let mcp = Mcp {
        connection: Arc::new(Mutex::new(None)),
        audit:audit.clone(), web: hub.clone(),
    };
    let running_web = match (web_cfg, hub) {
        (Some(cfg), Some(hub)) => {
            let started = web::start(mcp.clone(), hub, cfg.listen).await?;
            let access = if !cfg.writable {
                "read-only"
            } else if cfg.token.is_some() {
                "writable (token required)"
            } else {
                "writable"
            };
            eprintln!("aidbg Web UI listening on http://{} ({access})", started.addr);
            Some(started)
        }
        _ => None,
    };
    let task = spawn_heartbeat(mcp.clone());
    let reader = audit.as_ref().map(|log| {
        let mcp=mcp.clone();
        let log=log.clone();
        tokio::spawn(async move {
            let mut failed=false;
            loop {
                tokio::time::sleep(Duration::from_millis(150)).await;
                if let Some(conn)=mcp.current_connection().await && let Some(feed)=&conn.feed {
                    match feed.poll(&conn,false).await {
                        Err(e) if !failed=>{
                            failed=true;
                            log.data("audit_disconnected",json!({"session_id":feed.session,"error":e.code().to_string()}));
                        }
                        Ok(()) if failed=>{failed=false;log.data("audit_reconnected",json!({"session_id":feed.session}));}
                        _=>{}
                    }
                }
            }
        })
    });
    let (input,output)=rmcp::transport::stdio();
    let service = mcp.clone().serve((audit::Tap::new(input,audit.clone()),audit::Tap::new(output,audit))).await?;
    tokio::select! {
        result = service.waiting() => { result?; }
        result = tokio::signal::ctrl_c() => { result?; }
    }
    task.abort();
    if let Some(web) = running_web {
        web.abort();
    }
    if let Some(reader)=reader {
        reader.abort();
        let _=reader.await;
        if let Some(conn)=mcp.current_connection().await && let Some(feed)=&conn.feed {feed.drain(&conn).await;}
    }
    Ok(())
}

async fn serve_web(cfg: web::WebConfig, initial_connect: ConnectArgs) -> Result<()> {
    let hub = web::WebHub::new("web", cfg.writable, cfg.token.clone());
    let mcp = Mcp {
        connection: Arc::new(Mutex::new(None)),
        audit:None, web: Some(hub.clone()),
    };
    let explicit = initial_connect.socket.is_some()
        || initial_connect.endpoint.is_some()
        || initial_connect.session.is_some();
    if explicit {
        mcp.open_connection_from("web", initial_connect).await?;
    } else if ServerAddress::configured().is_ok() {
        let _ = mcp.open_connection_from("web", initial_connect).await;
    }
    if let Some(conn) = mcp.current_connection().await
        && let Ok(resp) = conn
            .client
            .clone()
            .status(conn.request(HeartbeatRequest {
                create_session: None,
            }))
            .await
        && let Ok(reply) = aidbg_protocol::reply::SessionReply::decode(resp.into_inner())
    {
        hub.observe_passive_status(&reply);
    }
    let started = web::start(mcp.clone(), hub, cfg.listen).await?;
    let access = if !cfg.writable {
        "read-only"
    } else if cfg.token.is_some() {
        "writable (token required)"
    } else {
        "writable"
    };
    eprintln!("aidbg Web UI listening on http://{} ({access})", started.addr);
    let task = spawn_heartbeat(mcp);
    tokio::signal::ctrl_c().await?;
    task.abort();
    started.abort();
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

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct ElfInfoArgs {
    path: Option<String>,
    view: Option<String>,
    r#type: Option<String>,
    name: Option<String>,
    address: Option<String>,
    limit: Option<u32>,
    offset: Option<u32>,
    module: Option<String>,
    instance: Option<String>,
    runtime: Option<bool>,
}

impl Connection {
    fn router() -> &'static rmcp::handler::server::router::tool::ToolRouter<Self> {
        static ROUTER: std::sync::OnceLock<
            rmcp::handler::server::router::tool::ToolRouter<Connection>,
        > = std::sync::OnceLock::new();
        ROUTER.get_or_init(Self::tool_router)
    }
}

impl Mcp {
    fn router() -> &'static rmcp::handler::server::router::tool::ToolRouter<Self> {
        static ROUTER: std::sync::OnceLock<rmcp::handler::server::router::tool::ToolRouter<Mcp>> =
            std::sync::OnceLock::new();
        ROUTER.get_or_init(Self::tool_router)
    }
}

fn error_document(message: &str) -> serde_json::Value {
    #[derive(serde::Serialize)]
    struct Failure<'a> {
        error: &'a str,
    }
    serde_json::to_value(Failure { error: message }).expect("string error")
}

fn enabled_by_default() -> bool { true }
