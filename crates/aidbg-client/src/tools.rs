use super::*;
pub(super) fn reply(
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
    let decoded = match aidbg_protocol::reply::SessionReply::decode(&result) {
        Ok(v) => v,
        Err(e) => return mcp_text::document_error(crate::error_document(&(e.to_string()))),
    };
    if result.event_queue_full {
        prompts.push(
            "The target event queue is full. Use dbg.waitStops() to consume retained events.",
        );
    }
    let mut document = json!({
        "session":decoded.session,"diagnostic":decoded.diagnostic,
        "result":serde_json::from_slice::<Value>(&result.result_json).unwrap_or(Value::Null),
        "error":result.error,
        "paused_threads":result.paused_threads,
        "paused_stops":decoded.paused_stops,
        "waiting_inputs":inputs,
        "running_scripts":result.running_scripts,
        "waiting_events":decoded.waiting_events,
        "signals":decoded.signals,
        "process_output":decoded.process_output,
        "pending_events":result.pending_events,
        "event_queue_full":result.event_queue_full,
        "dropped_events":result.dropped_events,
        "dropped_signals":result.dropped_signals,
        "output":output,
        "output_dropped":result.output_dropped,
        "target_error":result.target_error,
        "prompts":prompts,
    });
    if let Some(summary) = decoded.elf {
        document["elf"] = serde_json::to_value(&summary).expect("serializable report");
    }
    if result.error.is_some() {
        mcp_text::document_error(document)
    } else {
        mcp_text::document(document)
    }
}

#[tool_router(vis = "pub(super)")]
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
        description = "Run GDB commands. Use help for forms, x/80i main or disassemble /m main for instructions, info sharedlibrary for libraries. Separate commands with ; or newline. c/continue/resume return immediately after resuming. Execution control must come last. Inspect status for stops."
    )]
    async fn gdb(&self, Parameters(args): Parameters<GdbArgs>) -> CallToolResult {
        if !args
            .command
            .chars()
            .any(|ch| !ch.is_whitespace() && ch != ';')
            || args.command.len() > 4096
        {
            return mcp_text::document_error(crate::error_document(
                "GDB command must include a nonempty command and be at most 4096 bytes",
            ));
        }
        reply(
            self.client
                .clone()
                .gdb(self.request(GdbRequest {
                    command: args.command,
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
                    Err(err) => return mcp_text::document_error(crate::error_document(&err)),
                }
            }
            _ => {
                return mcp_text::document_error(crate::error_document(
                    "supply exactly one of src, client, or server",
                ));
            }
        };
        reply(
            self.client
                .clone()
                .script_run(
                    self.request(RunScriptRequest {
                        source: src
                            .map(run_script_request::Source::Src)
                            .or_else(|| server.map(run_script_request::Source::Server)),
                        wait_ms: args.wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                        run: args.run.map(|run| RunProcessRequest {
                            path: run.path,
                            arg: run.arg,
                            pause: run.pause,
                        }),
                    }),
                )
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
                    wait_ms: args.wait_ms.unwrap_or(DEFAULT_SCRIPT_WAIT_MS),
                }))
                .await,
        )
    }

    #[tool(
        description = "Inspect the current core, an absolute server path, or a live module. Views: summary, segments, sections, notes, address. Use type and name to filter, limit and offset to page. Use an instance base for a module loaded multiple times. The address view accepts a hexadecimal address; add runtime=true to look up a live module runtime address."
    )]
    async fn elf_info(&self, Parameters(args): Parameters<ElfInfoArgs>) -> CallToolResult {
        reply(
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
