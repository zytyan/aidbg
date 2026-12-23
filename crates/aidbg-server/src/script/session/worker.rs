use super::*;
pub(super) struct Activity {
    pub holding: Arc<AtomicBool>,
    pub calling: Arc<AtomicBool>,
}
pub(super) fn run(
    state_dir: PathBuf,
    session_id: String,
    commands: CommandReceiver,
    cancelled: Arc<AtomicBool>,
    wake: Arc<Wake>,
    running: Arc<Mutex<BTreeSet<u64>>>,
    Activity {holding,calling}: Activity,
) -> Result<()> {
    let mut poll = SessionPoll::default();
    let execution = Rc::new(Execution::new(holding));
    let flag = cancelled.clone();
    let runtime = Runtime::new()?;
    files::install(&runtime);
    runtime.set_memory_limit(heap::DEFAULT_LIMIT);
    runtime.set_max_stack_size(512 * 1024);
    let context = Context::full(&runtime)?;
    let _interrupt = InterruptGuard(&runtime);
    let watchdog = execution.clone();
    let raw_context = context.as_raw();
    // This session runs JavaScript only in this context, which outlives all
    // evaluations and pending job dispatches that can invoke the watchdog.
    runtime.set_interrupt_handler(Some(Box::new(move || unsafe {
        watchdog.interrupted(&flag, raw_context.as_ptr())
    })));
    let state = Rc::new(RefCell::new(State {
        calling, suspended: None, type_files:Default::default(),type_revision:0, c_types:Default::default(),
        execution: execution.clone(),
        pause: None,
        next_pause: 0,
        contexts: Default::default(),
        shared: Default::default(),
        gdb: Default::default(),
        session_id,
        wake: wake.clone(),
        target: None,
        released_output: VecDeque::new(),
        follow_fork: false,
        generation: 0,
        lookup_generation: 0,
        target_change_script: None,
        state_dir,
        cancelled: cancelled.clone(),
        waiting: BTreeMap::new(),
        next_handler: 0,
        output: VecDeque::new(),
        output_size: 0,
        output_dropped: false,
        script_outcomes: BTreeMap::new(),
        running,
        script_waiting: BTreeSet::new(),
        active_scripts: BTreeSet::new(),
        target_error: None,
        signals: BTreeSet::new(),
        events: events::Queue::default(),
        dispatches: BTreeMap::new(),
        reported_signals: VecDeque::new(),
        dropped_signals: 0,
        started: Instant::now(),
        source_maps: BTreeMap::new(),
        feedback: Default::default(),
        timers: BTreeMap::new(),
        next_timer: 0,
    }));
    let checker = check::Checker::new(wake.clone())?;
    let mut checking: Option<check::Checking> = None;
    context.with(|ctx| {
        let _jobs = JobsGuard(ctx.clone());
        ctx.store_userdata(files::Jobs::new(wake.clone())).map_err(|_| error("cannot initialize filesystem jobs"))?;
        let mut pending = Vec::new();
        let mut exports = Exports::default();
        let mut next_script = 0;
        let mut opening: Option<core_open::Opening> = None;
        let mut script_waits = BTreeMap::<u64, ScriptWait>::new();
        ctx.store_userdata(heap::Heap::default())
            .map_err(|_| error("could not register the script heap quota"))?;
        let bindings = host::bindings(&ctx, &state, &execution)?;
        let api: Object = runtime::install(&ctx).catch(&ctx).map_err(|err| error(err.to_string()))?;
        let initialize: Function = api.get("initialize")?;
        let generation_state = state.clone();
        let generation = Function::new(ctx.clone(), move || generation_state.borrow().generation)?;
        let address_state = state.clone();
        let address_generation = Function::new(ctx.clone(), move || address_state.borrow().lookup_generation)?;
        let type_state = state.clone();
        let type_revision = Function::new(ctx.clone(), move || type_state.borrow().type_revision)?;
        bindings.set("typeRevision", type_revision)?;
        let background = snapshot_worker(&ctx,state.clone())?;
        let lookup = lookup_worker(&ctx, state.clone())?;
        let search = memory::core_search(&ctx, state.clone(), execution.clone())?;
        initialize.call::<_, ()>((bindings, regs::ARCH, generation, background, search, lookup, address_generation))?;
        let observer: Function = api.get("jsonBigInt")?;
        // SAFETY: QuickJS retains its own reference in this function's context.
        unsafe { rquickjs::qjs::JS_SetJSONBigIntObserver(ctx.as_raw().as_ptr(), observer.as_raw()) };
        inspection::install(&ctx, &api, &state)?;
        disassembly_view::install(&ctx, &api, &state)?;
        memory::install(&ctx, &api, &state, &execution)?;
        native_value::install(&ctx, &api)?;
        let dispatch: Function = api.get("dispatch")?;
        let expire: Function = api.get("expirePause")?;
        let call_result: Function = api.get("callResult")?;
        let step_result: Function = api.get("stepResult")?;
        let event_result: Function = api.get("eventResult")?;
        let poll_waiters: Function = api.get("pollWaiters")?;
        let fire_timer: Function = api.get("fireTimer")?;
        let forget_points: Function = api.get("forgetPoints")?;
        let input: Function = api.get("input")?;
        let publish: Function = api.get("publish")?;
        let reset: Function = api.get("reset")?;
        let progress_steps = || {
            let Some(completed) = state.borrow_mut().poll_steps()? else { return Ok(false) };
            if completed.is_empty() {
                // Keep dispatching other threads while JS awaits a controlled step.
                tick(&state, &dispatch, &input, &forget_points, &call_result, &ctx)?;
            } else {
                // Let the owner inspect its stop before dispatching new same-thread events.
                for step in completed { step_result.call::<_, ()>((step.id, step.error))?; }
            }
            Ok(true)
        };
        let dispatch_and_wake = |exports: &mut Exports, pending: &mut _| -> Result<()> {
            execution.begin(false, "callback");
            tick(&state, &dispatch, &input, &forget_points, &call_result, &ctx)?;
            // A hit can start an async step in the same turn that a timer
            // expires. Finish stop cleanup before resuming outer waiters.
            if execution.pause_deadline.get().is_some() {
                pump(&ctx, &state, &expire, &publish, exports, pending, &progress_steps)?;
            }
            poll_waiters.call::<_, ()>(())?;
            fire_timers(&state, &fire_timer)
        };
        let mut current_generation = 0;
        while !cancelled.load(Ordering::Relaxed) || state.borrow().suspended.is_some() {
            wake.clear()?;
            dispatch_and_wake(&mut exports, &mut pending)?;
            files::poll(&ctx,&state)?;
            pump(&ctx, &state, &expire, &publish, &mut exports, &mut pending, &progress_steps)?;
            resolve_events(&state,&event_result)?;
            pump(&ctx, &state, &expire, &publish, &mut exports, &mut pending, &progress_steps)?;
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            let mut state_ref = state.borrow_mut();
            let ready_waits: Vec<_> = script_waits.extract_if(.., |id, wait| {
                let awaiting_input = state_ref.waiting.values().any(|input| input.script_id == Some(*id));
                let status = state_ref.script_outcomes.get(id).copied()
                    .or_else(|| awaiting_input.then_some("waiting_input")
                        .or_else(|| (Instant::now() >= wait.until).then_some("wait_timeout")));
                if let Some(status) = status {
                    wait.response["status"] = serde_json::Value::from(status);
                }
                wait.reply.is_closed() || status.is_some()
            }).collect();
            for (id, wait) in ready_waits {
                state_ref.script_waiting.remove(&id);
                state_ref.send_reply(wait.reply, Ok(wait.response), &pending);
            }
            drop(state_ref);
            let mut checked = None;
            let message = if let Some(result) = checking.as_mut().and_then(check::Checking::poll) {
                let message = checking.take().unwrap().message;
                match result {
                    Ok(value) => checked = Some(value),
                    Err(err) => {
                        state.borrow_mut().send_reply(message.reply, Err(err), &pending);
                        continue;
                    }
                }
                Some(message)
            } else if let Some(result) = opening.as_mut().and_then(core_open::Opening::poll) {
                let job = opening.take().unwrap();
                let Some(message) = job.commit(result, &mut state.borrow_mut()) else { continue };
                Some(message)
            } else {
                commands.pop(opening.is_some(), checking.is_some())
            };
            let Some(Message { call, cancel, mut command, reply, mut submitted }) = message else {
                if !cancelled.load(Ordering::Relaxed) || state.borrow().suspended.is_some() {
                    state.borrow().wait_for_activity(&mut poll, &script_waits)?;
                }
                continue;
            };
            if cancelled.load(Ordering::Relaxed) || reply.is_closed() { continue; }
            let _call = crate::audit::enter(call.clone());
            if matches!(command, Command::Status) {
                let _timing = crate::snapshot_timing::begin("status", None);
                let mut state = state.borrow_mut();
                let mut text = crate::snapshot_timing::measure("status", || state.status());
                if opening.is_some() { text.push_str("\nOpening core"); }
                let mut response = state.tool_reply(Ok(serde_json::Value::from(text)), &pending, false).0;
                if let Some(Target::Core(core)) = &state.target {
                    response.elf_summary_json = serde_json::to_vec(&core.elf_summary).unwrap();
                }
                let _ = reply.send(response);
                continue;
            }
            if matches!(command, Command::Core(_) | Command::Run(_) | Command::Attach(..))
                && state.borrow().suspended.is_some() {
                state.borrow_mut().send_reply(reply, Err(error("Target call in progress. Wait for its return before replacing the target.")), &pending);
                continue;
            }
            if let Command::Core(args) = command {
                crate::audit::record(||crate::audit::Event::Command{name:"core_open",script:None});

                match core_open::start(args, cancel.clone(), cancelled.clone(), wake.clone()) {
                    Ok(result) => opening = Some(core_open::Opening::new(call, result, reply,cancel, state.borrow().generation)),
                    Err(err) => state.borrow_mut().send_reply(reply, Err(err), &pending),
                }
                continue;
            }
            execution.begin(false, "callback");
            // Share the async suspension, return and timeout path with fmt.gdb.
            // Encode the complete command as data, never interpolate expression source.
            if let Command::Gdb(request) = &command
                && aidbg_expr::standalone_call(&request.command).is_some()
            {
                let command_json = serde_json::to_string(&request.command).expect("string");
                command = Command::Script(crate::rpc::RunScriptRequest {
                    source: Some(run_script_request::Source::Src(format!("await fmt.gdb({command_json});"))),
                    result_wait_ms: 5000,
                    ..Default::default()
                }, None);
            }
            let result_wait_ms = match &command {
                Command::Script(request, _) => request.result_wait_ms,
                Command::ScriptWait(_,ms) => *ms,
                _ => 0,
            };
            let snapshot_output=|snapshot:target::api::Snapshot|->Result<Value>{Ok(serde_json::to_value(snapshot)?)};
            let (operation,script_id) = match &command {
                Command::Run(_) => ("run",None), Command::Attach(..) => ("attach",None),
                Command::Shell(_) => ("shell",None),
                Command::Core(_) => ("core_open",None), Command::Snapshot(..) => ("snapshot",None), Command::SnapshotSymbols(_) => ("snapshot_symbols",None),
                Command::Gdb(_) => ("gdb",None),
                Command::Script(..) => ("script_run",Some(next_script)),
                Command::ScriptWait(id,_) => ("script_wait",Some(*id)),
                Command::Input(..) => ("input",None),
                Command::Status => ("status",None), Command::Result(_) => ("result",None),
            };
            crate::audit::record(||crate::audit::Event::Command {
                name: if checked.is_some() { "script_checked" } else {operation},
                script:checked.as_ref().map(|c| c.script.id).or(script_id),
            });
            let mut _timing = match &mut checked {
                Some(job) => {
                    let mut timing = job.script.timing.take();
                    if let Some(t) = &mut timing { t.resume(); }
                    timing
                }
                None => crate::snapshot_timing::begin(operation,script_id),
            };
            if let Command::Script(request, observer) = &mut command
                && checked.is_none() && result_wait_ms <= 300_000
            {
                let job = (|| {
                    if request.rejected_launch.is_some() {
                        return Err(error("Call run({path}) separately before script_run({src})."));
                    }
                    let file=match &request.source {
                        Some(run_script_request::Source::Server(path))=>Some(format!("server:{path}")),
                        _=>request.client_file.take().map(|path|format!("client:{path}")),
                    };
                    let src = match request.source.take() {
                        Some(run_script_request::Source::Server(path)) => script_source::read(Path::new(&path))
                            .map_err(|err| error(format!("cannot read server script {path:?}: {err}")))?,
                        Some(run_script_request::Source::Src(src)) => src,
                        _ => return Err(error("supply exactly one of src or server")),
                    };
                    if src.len() > MAX_SOURCE_BYTES { return Err(error("script source exceeds 64 KiB")); }
                    if pending.len() >= MAX_PENDING { return Err(error("too many running scripts")); }
                    let generation = current_generation;
                    let id = next_script;
                    next_script += 1;
                    state.borrow_mut().feedback.start(id,file);
                    let current = state.borrow();
                    checker.submit(check::Submission {
                        id, src, generation, lookup_generation:current.lookup_generation,
                        type_revision:current.type_revision,namespace:current.c_types.clone(),warnings:vec![],prepared:Vec::new(),
                        globals:exports.declarations(), timing:_timing.take(),
                    }, &current, cancel.clone(), observer.take())
                })();
                match job {
                    Ok(result) => checking = Some(check::Checking {
                        message: Message {call,cancel,command,reply,submitted}, result,
                    }),
                    Err(err) => state.borrow_mut().send_reply(reply, Err(err), &pending),
                }
                continue;
            }
            let result = (|| -> Result<Value> {
                if result_wait_ms > 300_000 { return Err(error("result_wait_ms must be in 0..=300000")); }
                match command {
                    Command::Gdb(request) => state.borrow_mut().execute_gdb(request.command, request.interactive),
                    Command::Run(args) => state.borrow_mut().launch(args),
                    Command::Status => unreachable!(),
                    Command::Attach(pid, scratchpad) => {
                        let mut session = state.borrow_mut();
                        let (current, scratchpad, released) = if let Some(Target::Live(live)) = &mut session.target
                            && live.pid == pid && live.verify().is_ok()
                        {
                            // Reattaching never releases an existing exec, signal or manual stop.
                            if let Some(enabled) = scratchpad { live.auto_scratch = enabled; }
                            let status = state::ScratchpadStatus::prepare(live, false);
                            (live.execution_state(), status, Vec::new())
                        } else {
                            let mut live = crate::snapshot_timing::measure("attach", || Live::attach(pid))?;
                            live.auto_scratch = scratchpad.unwrap_or(true);
                            let status = state::ScratchpadStatus::prepare(&mut live, false);
                            live.resume_initial()?;
                            (live.execution_state(), status, session.replace(Some(Target::Live(live))))
                        };
                        Ok(serde_json::to_value(AttachStatus {pid, state: current, attached: true, released, scratchpad})?)
                    }
                    Command::Core(_) => unreachable!(),
                    Command::SnapshotSymbols(id) => state.borrow_mut().target.as_mut().ok_or_else(no_target)?.snapshot_symbols(&id).and_then(snapshot_output),
                    Command::Snapshot(request) => {
                        let mut state = state.borrow_mut();
                        if request.danger_resolve_symbols_while_paused && matches!(state.target,Some(Target::Live(_))) {
                            state.log(0,serde_json::json!({"kind":"action","action":"symbols","tid":request.tid,
                                "text":"Requested symbol resolution while paused. Slow lookups can trigger a watchdog. Use await dbg.snapshot() to release temporary stops first."}));
                        }
                        state.target.as_mut().ok_or_else(no_target)?.snapshot(request.into()).and_then(snapshot_output)
                    }
                    Command::Input(handler, result) => {
                        let wait = state.borrow_mut().waiting.remove(&handler).ok_or_else(||error("input handler is not waiting"))?;
                        crate::audit::record(||crate::audit::Event::Input{handler:handler.trim_start_matches("input-").parse().unwrap_or_default(),script:wait.script_id,tid:wait.tid,state:if result.is_ok(){"answered"}else{"rejected"}});
                        if let Some(mut timing) = wait.timing {timing.finish(if result.is_ok() {"input"} else {"interrupted"});}
                        state.borrow_mut().resume_budget(&handler);
                        deliver(&input, &handler, result)?;
                        Ok(serde_json::to_value(InputId{handler}).expect("serializable InputId"))
                    }
                    Command::Script(..) => {
                        let checked = checked.expect("script check completed");
                        let check::Submission {id, src, generation, lookup_generation, globals, namespace, warnings, prepared, type_revision, ..} = checked.script;
                        if generation != current_generation || lookup_generation != state.borrow().lookup_generation {
                            return Err(error("target changed while checking script"));
                        }
                        if type_revision!=state.borrow().type_revision {
                            return Err(error("debug information changed during type checking; retry with the current target"));
                        }
                        if globals != exports.declarations() {
                            return Err(error("script exports changed while checking script; retry with current declarations"));
                        }
                        let (diagnostics, compiled) = checked.compiled?;
                        let mut response = serde_json::json!({"script_id": id});
                        let Some((js,declarations,map)) = compiled else {
                            state.borrow_mut().record_script_outcome(id, "check_failed");
                            response["status"] = serde_json::Value::from("check_failed");
                            let diagnostics = diagnostics.into_iter().map(|row| {
                                let source_line = row.range.as_ref()
                                    .filter(|_| row.file.as_deref() == Some("/aidbg/script.ts"))
                                    .and_then(|range| source_map::source_line(&src, u64::from(range.line)));
                                let mut diagnostic = serde_json::to_value(&row).expect("serializable report");
                                if let Some(line) = source_line {
                                    diagnostic["source_line"] = serde_json::Value::from(&line[..line.floor_char_boundary(512)]);
                                }
                                diagnostic
                            }).collect::<Vec<_>>();
                            response["diagnostics"] = serde_json::to_value(&diagnostics).expect("serializable report");
                            return Ok(response);
                        };
                        let mut current = state.borrow_mut();
                        if current.source_maps.len()>=512 {current.source_maps.pop_first();}
                        current.source_maps.insert(id,source_map::SourceMap::parse(&map,src,_timing.as_ref().and_then(|t|t.request_id()))?);
                        drop(current);
                        let prepare:Function=api.get("prepareTypes")?;
                        prepare.call::<_,()>((id,serde_qjs::Js(prepared))).catch(&ctx).map_err(|e|error(e.to_string()))?;
                        {
                            let mut current = state.borrow_mut();
                            current.publish_types(namespace);
                            for text in warnings {
                                current.log(id,serde_json::json!({"kind":"diagnostic","code":"CDEF_MISMATCH","text":text}));
                            }
                        }
                        let js = format!("const [console, fmt, m] = globalThis.__aidbgOutput({id}, {generation});\n{js}");
                        response["status"] = serde_json::Value::from("accepted");
                        let core = {
                            let mut state = state.borrow_mut();
                            state.active_scripts.insert(id);
                            state.running.lock().unwrap().insert(id);
                            matches!(state.target, Some(Target::Core(_)))
                        };
                        if let Some(submitted) = submitted.take() {
                            let _ = submitted.send(response.clone());
                        }
                        execution.begin(core, "top_level");
                        let evaluated = async_context::with_origin(&ctx, id, || {
                            crate::snapshot_timing::measure("script_execute", || Module::declare(ctx.clone(), format!("script-{id}.js"), js)
                                .and_then(|module| module.eval()).catch(&ctx))
                        });
                        if let Some(failure) = execution.failure() {
                            clear_exception(&ctx);
                            let mut state = state.borrow_mut();
                            state.active_scripts.remove(&id);
                            state.report_script_error(
                                Some(id), "script_error", "interrupted".into(), None,
                                Some(failure.diagnostic()),
                            );
                        } else {
                            match evaluated {
                                Ok((module, promise)) => {
                                    pending.push(Pending { id, call: call.clone(), generation, module, promise, declarations });
                                }
                                Err(err) => {
                                    let stack = exception_stack(&err);
                                    let message = exception_text(&ctx, err);
                                    let failure = heap::failure(&ctx, &message);
                                    let mut state = state.borrow_mut();
                                    state.active_scripts.remove(&id);
                                    state.report_script_error(Some(id), "script_error", message, stack, failure);
                                }
                            }
                        }
                        Ok(response)
                    }
                    Command::ScriptWait(id, _) => {
                        let state = state.borrow();
                        if state.script_waiting.contains(&id) {
                            return Err(error("script already has a completion waiter"));
                        }
                        let status = if let Some(status) = state.script_outcomes.get(&id) {
                            *status
                        } else if pending.iter().any(|script| script.id == id) {
                            if result_wait_ms == 0 { "wait_timeout" } else { "accepted" }
                        } else {
                            return Err(error("unknown or expired script ID"));
                        };
                        Ok(serde_json::to_value(ScriptStatus{script_id:id,status}).expect("serializable ScriptStatus"))
                    }
                    Command::Shell(result) | Command::Result(result) => result,
                }
            })();
            drop(submitted);
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            dispatch_and_wake(&mut exports, &mut pending)?;
            pump(&ctx, &state, &expire, &publish, &mut exports, &mut pending, &progress_steps)?;
            resolve_events(&state,&event_result)?;
            pump(&ctx, &state, &expire, &publish, &mut exports, &mut pending, &progress_steps)?;
            sync_generation(&state, &input, &reset, &mut exports, &mut current_generation)?;
            match result {
                Ok(response) if !reply.is_closed() && result_wait_ms > 0 && response["status"] == "accepted" => {
                    let id = response["script_id"].as_u64().unwrap();
                    state.borrow_mut().script_waiting.insert(id);
                    script_waits.insert(id, ScriptWait {
                        until: Instant::now() + Duration::from_millis(u64::from(result_wait_ms)),
                        response,
                        reply,
                    });
                }
                result => state.borrow_mut().send_reply(reply, result, &pending),
            }
        }
        state.borrow_mut().replace(None);
        Ok(())
    })
}

#[derive(serde::Serialize)]
struct AttachStatus<'a> {
    pid: i32,
    state: &'a str,
    attached: bool,
    released: Vec<i32>,
    #[serde(flatten)]
    scratchpad: state::ScratchpadStatus,
}

#[derive(serde::Serialize)]
struct InputId {
    handler: String,
}

#[derive(serde::Serialize)]
struct ScriptStatus<'a> {
    script_id: u64,
    status: &'a str,
}
