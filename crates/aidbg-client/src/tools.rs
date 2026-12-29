use super::*;
use aidbg_protocol::reply::SessionReply;

#[derive(Clone)]
pub(super) struct RequestMeta {
    pub call:Option<u64>,
    pub tool: String,
    pub path: Option<String>,
    pub structured: bool,
    pub summary: String,
    pub code: Option<String>,
}

tokio::task_local! {
    pub(super) static REQUEST: RequestMeta;
}

fn local_error(message: &str) -> CallToolResult {
    REQUEST.with(|req| {
        if req.structured {
            mcp_text::document_error(crate::error_document(message))
        } else {
            mcp_text::error(message)
        }
    })
}

impl Connection {
    async fn finish_reply(
        &self,
        response: std::result::Result<tonic::Response<ToolReply>, Status>,
    ) -> CallToolResult {
        let req = REQUEST.with(Clone::clone);
        let wire = match response {
            Ok(r) => r.into_inner(),
            Err(e) => {
                if let Some(hub) = &self.web {
                    hub.observe_error("mcp", &req.tool, Some(req.summary), req.code, e.message());
                }
                return self.transport_error(e, true, &req.tool, req.structured).await;
            }
        };
        if let (Some(feed),Some(call))=(&self.feed,req.call) {feed.log.reply(call,&wire);}
        let reply = match SessionReply::decode(wire) {
            Ok(r) => r,
            Err(e) => {
                let msg = e.to_string();
                if let Some(hub) = &self.web {
                    hub.observe_error("mcp", &req.tool, Some(req.summary), req.code, &msg);
                }
                return local_error(&msg);
            }
        };
        if let Some(hub) = &self.web {
            hub.observe_reply("mcp", &req.tool, Some(req.summary), req.code, &reply);
        }
        self.presentation.lock().await.render(
            reply,
            &req.tool,
            req.path.as_deref(),
            req.structured,
            self.server_version.as_deref(),
        )
    }
}

#[tool_router(vis = "pub(super)")]
impl Connection {
    #[tool(
        description = "Run /bin/sh -c on the aidbg-server host with server privileges, without a terminal or stdin. Example: {\"command\":\"ps -eo pid,ppid,comm,args\"}. Returns stdout and stderr (64 KiB each), exit_code, signal, elapsed_ms and timed_out. Timeout kills the command process group."
    )]
    async fn shell(&self, Parameters(args): Parameters<ShellArgs>) -> CallToolResult {
        self.finish_reply(self.client.clone().shell(self.request(ShellRequest {
            command: args.command,
            cwd: args.cwd,
            timeout_ms: args.timeout_ms,
        })).await).await
    }

    #[tool(
        description = "Start a server executable paused at exec. For the first hit submit c_run with until=armed, then gdb continue after armed. Set pause:false to run immediately. Set scratchpad:false to skip allocation."
    )]
    async fn run(&self, Parameters(args): Parameters<RunArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .run(self.request(RunProcessRequest {
                    path: args.path,
                    arg: args.arg,
                    pause: Some(args.pause),
                    scratchpad: Some(args.scratchpad),
                }))
                .await,
        )
        .await
    }

    #[tool(description = "Read session and target state without pausing or consuming output. To collect buffered script output use script_wait({script_id, result_wait_ms:0}).")]
    async fn status(&self) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .status(self.request(HeartbeatRequest {
                    create_session: None, c_protocol: aidbg::C_PROTOCOL,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Use attach({pid}) on an existing service. Leave the service running. No continue needed. Set scratchpad:false to skip allocation. Fork tracing follows the parent."
    )]
    async fn attach(&self, Parameters(args): Parameters<AttachArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .attach(self.request(AttachRequest {
                    pid: args.pid,
                    scratchpad: args.scratchpad,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "GDB inspection. Separate commands with ; or newline. Try ptype /o Packet; whatis work; info scope work for layout, prototype and parameter names. Use show architecture, p work for its entry address, p packet.length, info threads, thread apply all bt, info locals, info args, x/16xb &packet, info line work, info symbol 0xPC, x/8i work, disassemble /m main or info sharedlibrary. set $p=&packet persists. Use info signals SIGUSR1 to check delivery. For temporary stops and event capture use c_run. Standalone call fn(args) executes real code on the selected thread and may block. Use c_run with a verified tid and prototype for out parameters. Resume a launch stop with continue. Check status for held signals."
    )]
    async fn gdb(&self, Parameters(args): Parameters<GdbArgs>) -> CallToolResult {
        if !args
            .command
            .chars()
            .any(|ch| !ch.is_whitespace() && ch != ';')
            || args.command.len() > 4096
        {
            return local_error(
                "GDB command must include a nonempty command and be at most 4096 bytes",
            );
        }
        self.finish_reply(
            self.client
                .clone()
                .gdb(self.request(GdbRequest {
                    command: args.command,
                    interactive: false,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Run C in the debugger VM. Attach first, then submit the actual query directly, e.g. c_run({src:\"extern Packet packet; int main(void){return packet.length;}\"}). DWARF supplies layouts and file-scope enum constants such as conn_closed. For a target array use extern Port ports[]; with a known count. Supply the bound for sizeof ports. Include standard C headers. Reads, arrays, strlen and snprintf need no tid. For two samples use <unistd.h> and usleep(100000) outside stops. Without main the file registers definitions. For normal traffic c_run({src:...}) waits for results. In main with <aidbg.h> use aidbg_listen { aidbg_breakpoint(\"work\") { target_local item; if (!item || !item->ready) continue; printf(\"%u\",item->id); aidbg_bt(3); return 0; } aidbg_timeout(2s) { break; } }. Use actual parameter names. aidbg_bt(3) includes the caller. At entry aidbg_arg(i) returns void *. For multiple sites put all aidbg_breakpoint blocks in one listener. Optional tid(t1,t2), hardware or software follow the location. Default timeout 60s. Use aidbg_pause(one(tid),50) { aidbg_bt(6); } for a short pause. For authorized target calls verify the prototype, effects and Linux tid. Combine reads, a call and output in one main with that tid. Even with tid, atoi(s) runs in the VM. aidbg_run_in_target(atoi(s)) forces only the outer call. Check the target call count. Use a literal aidbg_gdb(\"ptype /o Packet; p ports[i].id\"); with C variables or DWARF globals. In a hit aidbg_gdb(\"p item->id; p sequence; p/x $pc\"); reads frame names directly. List threads with aidbg_foreach(t in aidbg_threads()) printf(\"%d\\n\",t.tid); See docs({section:\"c\"}) for aidbg_frame, aidbg_watchpoint, aidbg_return, target_signal and aidbg_catch_syscall."
    )]
    async fn c_run(&self, Parameters(args): Parameters<CArgs>) -> CallToolResult {
        if args.tid.is_some_and(|t|t<=0) {return local_error("tid must be a positive Linux TID")}
        if args.result_wait_ms.is_some_and(|n|n>300_000) {return local_error("result_wait_ms must be in 0..300000")}
        let client_file=args.client.as_ref().map(|p|p.to_string_lossy().into_owned());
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
                    Err(err) => return local_error(&err),
                }
            }
            _ => {
                return local_error("supply exactly one of src, client, or server");
            }
        };
        self.finish_reply(
            self.submit_c(CRunRequest {
                client_file,
                source: src
                    .map(c_run_request::Source::Src)
                    .or_else(|| server.map(c_run_request::Source::Server)),
                result_wait_ms: args.result_wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                tid:args.tid,
                until:args.until.unwrap_or_else(||"done".to_owned()),
                ..Default::default()
            })
            .await,
        )
        .await
    }

    #[tool(
        description = "Read a C task by script_id without re-executing it. Omit after to wait for completion. Use after:0 for the first events, then after:next for later pages. A wait_timeout only ends this wait."
    )]
    async fn script_wait(&self, Parameters(args): Parameters<ScriptWaitArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .script_wait(self.request(WaitScriptRequest {
                    script_id: args.script_id,
                    after:args.after,
                    result_wait_ms: args.result_wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Open an ELF core (plain or zstd). Optionally load matching DWARF or BTF from server paths."
    )]
    async fn core_open(&self, Parameters(args): Parameters<CoreArgs>) -> CallToolResult {
        self.finish_reply(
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
        .await
    }

    #[tool(description = "Cancel one C task. Check terminal and restored. A dispatched native call must reach a safe return before cleanup. Repeated cancellation is safe.")]
    async fn script_cancel(&self, Parameters(args): Parameters<CancelArgs>) -> CallToolResult {
        self.finish_reply(self.client.clone().script_cancel(self.request(CancelScriptRequest{script_id:args.script_id})).await).await
    }

    #[tool(description = "Clear C definitions and persistent C storage on an idle target. Does not free allocations made by the target.")]
    async fn c_clear(&self) -> CallToolResult {
        self.finish_reply(self.client.clone().c_clear(self.request(ClearCRequest{})).await).await
    }
}
