use super::*;
use aidbg_model::{VAddr, session::StopEvent};
pub(super) fn tick(
    state: &RefCell<State>,
    dispatch: &Function<'_>,
    input: &Function<'_>,
    forget_points: &Function<'_>,
    call_result: &Function<'_>,
    ctx: &Ctx<'_>,
) -> Result<()> {
    let now = Instant::now();
    let expired: Vec<_> = state
        .borrow()
        .waiting
        .iter()
        .filter(|(_, wait)| now >= wait.deadline)
        .map(|(handler, _)| handler.clone())
        .collect();
    for handler in expired {
        if let Some(mut timing) = state
            .borrow_mut()
            .waiting
            .remove(&handler)
            .and_then(|w| {
                crate::audit::record(||crate::audit::Event::Input{handler:handler.trim_start_matches("input-").parse().unwrap_or_default(),script:w.script_id,tid:w.tid,state:"timeout"});
                w.timing
            })
        {
            timing.finish("timeout");
        }
        state.borrow_mut().resume_budget(&handler);
        deliver(input, &handler, Err("input timed out".into()))?;
    }
    let events = {
        let mut state = state.borrow_mut();
        let State {
            target, signals, ..
        } = &mut *state;
        if let Some(Target::Live(live)) = target {
            live.drain_io().and_then(|()| {
                let events = live.tick(signals)?;
                if events
                    .iter()
                    .any(|event| matches!(event, Event::Exit { process: true, .. }))
                {
                    live.drain_io()?;
                }
                Ok(events)
            })
        } else {
            Ok(Vec::new())
        }
    };
    let rows = match events {
        Ok(rows) => rows,
        Err(err) => {
            let mut state = state.borrow_mut();
            if state.suspended.is_none() { state.replace(None); }
            state.target_error = Some(err.to_string());
            return Ok(());
        }
    };
    let returned = match &mut state.borrow_mut().target {
        Some(Target::Live(live)) => live.call_result.take(),
        _ => None,
    };
    if let Some(result) = returned {
        state.borrow_mut().restore_call();
        match result {
            Ok(value) => call_result.call::<_, ()>((serde_qjs::Js(value), rquickjs::Null))?,
            Err(err) => call_result.call::<_, ()>((rquickjs::Null, err.to_string()))?,
        }
    }
    let mut exited = false;
    let mut address_changed = false;
    let mut retired = Vec::new();
    let mut by_tid = BTreeMap::<i32, Vec<StopEvent>>::new();
    {
        let mut state = state.borrow_mut();
        let active = match &state.target {
            Some(Target::Live(live)) => live.tids(),
            _ => Vec::new(),
        };
        state.events.resurrect(active);
        for event in rows {
            match event {
                Event::Fork {
                    parent,
                    old_threads,
                    tid,
                } => {
                    state.invalidate_address_space();
                    address_changed = true;
                    retired.extend_from_slice(&old_threads);
                    state.events.follow_fork(old_threads);
                    let sequence = state.events.push(
                        StopEvent {
                            kind: "fork".into(),
                            reason: Some("fork".into()),
                            tid: Some(tid),
                            paused: Some(true),
                            parent_pid: Some(parent),
                            ..Default::default()
                        },
                        true,
                    );
                    if let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                }
                Event::Exec { tid, executable } => {
                    state.invalidate_address_space();
                    address_changed = true;
                    let sequence = state.events.push(
                        StopEvent {
                            kind: "exec".into(),
                            reason: Some("exec".into()),
                            tid: Some(tid),
                            paused: Some(true),
                            executable: executable.map(|p| p.to_string_lossy().into_owned()),
                            ..Default::default()
                        },
                        true,
                    );
                    if let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                }
                Event::Breakpoint {
                    tid,
                    id,
                    address,
                    watch,
                } => {
                    let Some((id,hits)) = state
                        .target
                        .as_mut()
                        .ok_or_else(no_target)?
                        .live()?
                        .point_hit(tid, id)? else {
                            // The engine already marked this thread as in a callback.
                            // Release it unless this same stop has another live watchpoint.
                            by_tid.entry(tid).or_default();
                            continue;
                        };
                    let mut row = StopEvent {
                        kind: if watch.is_some() {
                            "watchpoint"
                        } else {
                            "breakpoint"
                        }
                        .into(),
                        reason: Some("breakpoint".into()),
                        hit_count: Some(hits),
                        tid: Some(tid),
                        breakpoint_id: Some(id),
                        address: Some(VAddr(address)),
                        paused: Some(true),
                        ..Default::default()
                    };
                    if let Some(w) = watch {
                        row.length = Some(w.length as u32);
                        row.before = w.before.map(VAddr);
                        row.after = w.after.map(VAddr);
                        row.access = w.access.map(String::from);
                    }
                    row.sequence = Some(state.events.push(row.clone(), false));
                    by_tid.entry(tid).or_default().push(row);
                }
                Event::Syscall { tid, row } => {
                    let mut row = *row;
                    row.sequence = Some(state.events.push(row.clone(), false));
                    by_tid.entry(tid).or_default().push(row);
                }
                Event::Signal {
                    tid,
                    number,
                    fault,
                    callback,
                } => {
                    let name = nix::sys::signal::Signal::try_from(number)
                        .map_or_else(|_| format!("SIG{number}"), |s| s.to_string());
                    let mut row = StopEvent {
                        kind: "signal".into(),
                        reason: Some("signal".into()),
                        tid: Some(tid),
                        signal_number: Some(number),
                        signal_name: Some(name),
                        fault_address: fault.map(VAddr),
                        paused: Some(true),
                        ..Default::default()
                    };
                    let sequence = state.events.push(row.clone(), !callback);
                    if !callback && let Some(Target::Live(live)) = &mut state.target {
                        live.track_stop(tid, sequence);
                    }
                    row.sequence = Some(sequence);
                    if !callback
                        && let Some(Target::Live(live)) = &state.target
                        && let Some(text) = live.stop_summary(tid, &row)
                    {
                        state.log(
                            0,
                            serde_json::to_value(StopSummary {
                                kind: "stop_summary",
                                text: &text,
                                sequence,
                                tid,
                            })
                            .expect("serializable StopSummary"),
                        );
                    }
                    if state.reported_signals.len() >= events::QUEUE_LIMIT {
                        state.reported_signals.pop_front();
                        state.dropped_signals += 1;
                    }
                    state.reported_signals.push_back(row.clone());
                    if callback {
                        by_tid.entry(tid).or_default().push(row);
                    }
                }
                Event::Exit {
                    tid,
                    process,
                    result,
                } => {
                    if process {
                        exited = true;
                        state.invalidate_address_space();
                    } else {
                        retired.push(tid);
                        state.shared.thread_exit(tid);
                    }
                    let mut row = StopEvent {
                        kind: "exit".into(),
                        stop_reason: Some("exit".into()),
                        tid: Some(tid),
                        scope: Some(if process { "process" } else { "thread" }.into()),
                        ..Default::default()
                    };
                    match result {
                        Some(crate::trace::LaunchExit::Code(code)) => {
                            row.reason = Some("code".into());
                            row.code = Some(code);
                        }
                        Some(crate::trace::LaunchExit::Signal(signal)) => {
                            row.reason = Some("signal".into());
                            row.signal = Some(signal);
                        }
                        None => {
                            row.reason = Some("unknown".into());
                        }
                    }
                    state.events.push(row, true);
                    state.contexts.revoke(tid);
                    if let Some(sequences) = state.dispatches.remove(&tid) {
                        for sequence in sequences {
                            state.events.complete(sequence, false);
                        }
                        state.events.trim_history();
                    }
                }
            }
        }
    }
    for (tid, _) in by_tid.extract_if(.., |_, rows| rows.is_empty()) {
        state.borrow_mut().target.as_mut().ok_or_else(no_target)?.live()?.finish_callback(tid, None)?;
    }
    let removed = std::mem::take(&mut state.borrow_mut().shared.removed_points);
    if exited || address_changed || !removed.is_empty() || !retired.is_empty() {
        forget_points.call::<_, ()>((removed, address_changed, exited, retired))?;
    }
    for (tid, rows) in by_tid {
        let sequences: Vec<_> = rows
            .iter()
            .map(|row| row.sequence.unwrap_or_default())
            .collect();
        let token = sequences[0];
        for row in &rows {crate::audit::record(||crate::audit::Event::Callback{callback:token,tid,probe:row.breakpoint_id.map(u64::from),state:"begin"});}
        {
            let mut state = state.borrow_mut();
            if state.execution.pause_deadline.get().is_none() {
                state.execution.set_pause_deadline(Some(Instant::now() + target::DEADLINE));
            }
            state.dispatches.insert(tid, sequences);
        }
        if let Err(err) = dispatch
            .call::<_, ()>((tid, token, serde_qjs::Js(rows)))
            .catch(ctx)
        {
            let mut state = state.borrow_mut();
            crate::audit::callback_error(token,tid,None,&err.to_string());
            state.log(
                0,
                serde_json::to_value(CallbackError {
                    kind: "callback_error",
                    error: &(err.to_string()),
                })
                .expect("serializable CallbackError"),
            );
            state.complete_callback(tid, token, None);
        }
    }
    Ok(())
}

pub(super) fn fire_timers(state: &RefCell<State>, fire: &Function<'_>) -> Result<()> {
    let expired = {
        let mut state = state.borrow_mut();
        let now = Instant::now();
        let mut expired = Vec::new();
        state.timers.retain(|&id, &mut deadline| {
            if deadline <= now {
                expired.push((deadline, id));
                false
            } else {
                true
            }
        });
        expired.sort_unstable();
        expired
    };
    for (_, id) in expired {
        fire.call::<_, ()>((id,))?;
    }
    Ok(())
}

pub(super) fn resolve_events(state: &RefCell<State>, function: &Function<'_>) -> Result<()> {
    let results = state.borrow_mut().events.poll(Instant::now());
    for (id, result) in results {
        function.call::<_, ()>((id, serde_qjs::Js(result)))?;
    }
    Ok(())
}

pub(super) fn pump<'js>(
    ctx: &Ctx<'js>,
    state: &RefCell<State>,
    expire: &Function<'js>,
    publish: &Function<'js>,
    exports: &mut Exports,
    pending: &mut Vec<Pending<'js>>,
    progress_steps: &impl Fn() -> Result<bool>,
) -> Result<()> {
    let execution = state.borrow().execution.clone();
    // Each promise continuation is a separate JS job. A long sequence of short
    // jobs must yield to MCP commands without consuming the next job's watchdog.
    let turn_end = Instant::now() + Duration::from_millis(20);
    let mut ran_jobs = false;
    let core = matches!(state.borrow().target, Some(Target::Core(_)));
    let mut jobs = 0;
    loop {
        // A suspended callback must not leak through a tool reply. Keep pumping
        // JS, step events and background completions until release or explicit ask.
        if let Some(end) = execution.pause_deadline.get()
            && (Instant::now() >= end || state.borrow().cancelled.load(Ordering::Relaxed))
        {
            state.borrow_mut().expire_pauses();
            execution.begin(false, "pause cleanup");
            expire.call::<_, ()>(())?;
        }
        execution.begin(core, "continuation");
        let origin = async_context::pending_origin(ctx);
        let _call = origin.map(|id| crate::audit::enter(
            pending.iter().find(|script| script.id == id).and_then(|s| s.call.clone())
        ));
        if !ctx.execute_pending_job() {
            if execution.pause_deadline.get().is_none() { break; }
            files::poll(ctx,state)?;
            if progress_steps()? { continue; }
            thread::sleep(Duration::from_millis(1));
            continue;
        }
        jobs += 1;
        ran_jobs = true;
        if let Some(failure) = execution.failure() {
            clear_exception(ctx);
            let id = failure
                .script_id
                .or(origin)
                .or_else(|| (pending.len() == 1).then(|| pending[0].id));
            let mut kind = "callback_error";
            if let Some(index) = pending.iter().position(|script| Some(script.id) == id) {
                pending.remove(index);
                kind = "script_error";
            }
            state.borrow_mut().report_script_error(
                id,
                kind,
                "interrupted".into(),
                None,
                Some(failure.diagnostic()),
            );
            if execution.pause_deadline.get().is_some() {
                state.borrow_mut().expire_pauses();
                execution.begin(false, "pause cleanup");
                expire.call::<_, ()>(())?;
            }
            break;
        }
        if execution.pause_deadline.get().is_none() && (jobs >= 256 || Instant::now() >= turn_end) {
            break;
        }
    }
    // Promise continuations can register an already-satisfied wait or leave
    // more jobs after the fairness budget. Give commands a turn before pumping again.
    if ran_jobs {
        state.borrow().wake.notify();
    }
    let generation = state.borrow().generation;
    pending.retain(|script| {
        let _call = crate::audit::enter(script.call.clone());
        let changed = script.generation != generation;
        let result = script.promise.result::<JsValue>();
        if changed && (state.borrow().target_change_script != Some(script.id) || result.is_none()) {
            let mut state = state.borrow_mut();
            state.record_script_outcome(script.id, "cancelled");
            state.log(
                script.id,
                serde_json::to_value(ScriptEvent {
                    kind: "script_cancelled",
                })
                .expect("serializable ScriptEvent"),
            );
            return false;
        }
        let Some(result) = result else {
            return true;
        };
        let result = match result.catch(ctx) {
            Ok(_) if changed => Ok(()),
            Ok(_) => (|| -> Result<()> {
                let namespace = script.module.namespace()?;
                let keys = namespace
                    .keys::<String>()
                    .collect::<rquickjs::Result<Vec<_>>>()?;
                exports.merge(script.id, keys.clone(), script.declarations.clone())?;
                publish.call::<_, ()>((namespace, serde_qjs::Js(keys)))?;
                Ok(())
            })(),
            Err(err) => {
                let stack = exception_stack(&err);
                let message = exception_text(ctx, err);
                let detail = heap::failure(ctx, &message);
                state.borrow_mut().report_script_error(
                    Some(script.id),
                    "script_error",
                    message,
                    stack,
                    detail,
                );
                return false;
            }
        };
        match result {
            Ok(()) => state.borrow_mut().log(
                script.id,
                serde_json::to_value(ScriptEvent {
                    kind: "script_complete",
                })
                .expect("serializable ScriptEvent"),
            ),
            Err(err) => state.borrow_mut().report_error(
                Some(script.id),
                "script_error",
                err.to_string(),
                None,
            ),
        }
        false
    });
    state
        .borrow_mut()
        .active_scripts
        .retain(|id| pending.iter().any(|script| script.id == *id));
    Ok(())
}

#[derive(serde::Serialize)]
struct StopSummary<'a> {
    kind: &'a str,
    text: &'a str,
    sequence: u64,
    tid: i32,
}

#[derive(serde::Serialize)]
struct CallbackError<'a> {
    kind: &'a str,
    error: &'a str,
}

#[derive(serde::Serialize)]
struct ScriptEvent<'a> {
    kind: &'a str,
}
