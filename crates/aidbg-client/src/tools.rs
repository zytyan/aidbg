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
        description = "List native Linux syscall IDs and six ordered parameter slots. Optionally filter by ID or name."
    )]
    async fn syscall_table(&self, Parameters(args): Parameters<SyscallArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .syscall_table(self.request(SyscallTableRequest {
                    id: args.id,
                    name: args.name,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Start paused at exec. Set breakpoints, then use continue. Set pause:false to run immediately. Set scratchpad:false to skip allocation."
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
                    create_session: None,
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
        description = "Inspect with GDB. This MCP tool rejects interrupt, stepping and breakpoint creation. For step, next, until, si, ni or finish use script_run with await dbg.thread(tid).withPauseThis(async () => { await fmt.gdb(\"ni; x/i $pc\"); }). Use snapshot for stacks. In script_run use dbg.softwareBreakpointOnce for one hit or dbg.hardwareBreakpoint for repeated hits. Wait with createCompletion() and remove the probe in finally. Use apropos REGEXP to find commands, help for forms, info proc cmdline for arguments, info threads for names and locations, info locals or info args with an optional name regexp, list +/- to page and list . for the selected frame, info sources/types [REGEXP] for debug names, info source for compilation details, info scope LOCATION for declarations, find/b START,+LEN,BYTE for memory, clear LOCATION to remove breakpoints, show substitute-path [PATH] for source mappings, unset substitute-path [FROM] to remove them, x/80i main or disassemble /m main for instructions, info sharedlibrary for libraries. Separate commands with ; or newline. set $p=&packet persists on this target. Try p $p->length, p $, show convenience, show values. Send each block in one request, e.g. set $i=0; while $i<3; p packet.tail[$i]; set $i=$i+1; end. Loops share 4096 steps or 250 ms. c/continue/resume return immediately after resuming. Execution control must come last. Inspection lookup errors print and subsequent commands continue. Inspect status for stops."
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
        description = "TypeScript · p packet.length · script_run({src: \"const s = await dbg.requireSymbol('packet'); console.log(m.fromDwarf('Packet').at(s.address).length.$read());\"}). One of src, client or server. Session exports: $.name. More examples: docs({})."
    )]
    async fn script_run(&self, Parameters(args): Parameters<ScriptArgs>) -> CallToolResult {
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
            self.submit_script(RunScriptRequest {
                client_file,
                source: src
                    .map(run_script_request::Source::Src)
                    .or_else(|| server.map(run_script_request::Source::Server)),
                result_wait_ms: args.result_wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                ..Default::default()
            })
            .await,
        )
        .await
    }

    #[tool(
        description = "Wait by script_id and collect buffered session output. waiting_input needs reply_to_ask or reject_ask. wait_timeout leaves the script running. Use result_wait_ms:0 to poll."
    )]
    async fn script_wait(&self, Parameters(args): Parameters<ScriptWaitArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .script_wait(self.request(WaitScriptRequest {
                    script_id: args.script_id,
                    result_wait_ms: args.result_wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Inspect the current core, an absolute server path, or a live module. Views: summary, segments, sections, notes, address. Use type and name to filter, limit and offset to page. Use an instance base for a module loaded multiple times. The address view accepts a hexadecimal address; add runtime=true to look up a live module runtime address."
    )]
    async fn elf_info(&self, Parameters(args): Parameters<ElfInfoArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .elf_info(self.request(ElfInfoRequest {
                    path: args.path,
                    view: args.view,
                    r#type: args.r#type,
                    name: args.name,
                    address: args.address,
                    limit: args.limit,
                    offset: args.offset,
                    module: args.module,
                    instance: args.instance,
                    runtime: args.runtime,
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

    #[tool(description = "Deliver data to a handler waiting for an ask response.")]
    async fn reply_to_ask(&self, Parameters(args): Parameters<InputArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .reply_to_ask(self.request(ReplyToAskRequest {
                    handler: args.handler,
                    data: args.data,
                }))
                .await,
        )
        .await
    }

    #[tool(description = "Reject a handler's ask promise with a message.")]
    async fn reject_ask(&self, Parameters(args): Parameters<InterruptArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .reject_ask(self.request(RejectAskRequest {
                    handler: args.handler,
                    msg: args.msg,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Capture registers and raw stack frames. Use snapshot_symbols with the returned ID for later symbol lookup, or explicitly opt into danger_resolve_symbols_while_paused to hold threads during lookup (watchdog risk)."
    )]
    async fn snapshot(&self, Parameters(args): Parameters<SnapshotArgs>) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .snapshot(self.request(SessionSnapshotRequest {
                    frame_limit: args.frame_limit,
                    thread_limit: args.thread_limit,
                    tid: args.tid,
                    stop_timeout_ms: args.stop_timeout_ms,
                    danger_resolve_symbols_while_paused: args.danger_resolve_symbols_while_paused,
                    context: args.context,
                }))
                .await,
        )
        .await
    }

    #[tool(
        description = "Resolve the latest deferred snapshot using its captured stack and current module mappings."
    )]
    async fn snapshot_symbols(
        &self,
        Parameters(args): Parameters<SnapshotSymbolsArgs>,
    ) -> CallToolResult {
        self.finish_reply(
            self.client
                .clone()
                .snapshot_symbols(self.request(SessionSnapshotSymbolsRequest {
                    snapshot_id: args.snapshot_id,
                }))
                .await,
        )
        .await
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
        self.finish_reply(self.client.clone().perf(self.request(request)).await)
            .await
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
        self.finish_reply(
            self.client
                .clone()
                .set_fork_policy(self.request(ForkPolicyRequest { mode: mode.into() }))
                .await,
        )
        .await
    }

    #[tool(
        description = "List processes. Use threads for individual TIDs and fields to include argv0 or command-line arguments."
    )]
    async fn ps(&self, Parameters(args): Parameters<PsArgs>) -> CallToolResult {
        self.finish_reply(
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
        .await
    }
}
