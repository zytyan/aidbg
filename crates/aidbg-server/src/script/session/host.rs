use super::target::api::Read;
use super::target::{api::*, elf_report::ElfReport};
use super::*;
use aidbg_model::{JsInt, VAddr};
use super::serde_qjs::Js;
use target::expression::{Import,Bindings,Export};
#[derive(serde::Serialize)]
pub(super) struct Batch {
    #[serde(skip_serializing_if="Option::is_none")]
    pub called:Option<i32>,
    pub text:String,
    pub changes:Vec<Export>,
    pub error:Option<String>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub step:Option<(&'static str,usize,Vec<VAddr>)>,
}

pub(super) fn throw<T>(ctx: &Ctx<'_>, err: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> rquickjs::Result<T> {
    let err = err.into();
    let message = err.to_string();
    if err.downcast_ref::<aidbg_model::ModelError>().is_some_and(|e| e.kind == aidbg_model::ErrorKind::NotSupport) {
        let exception = Exception::from_message(ctx.clone(), &message)?;
        exception.as_object().set("name", "NotSupport")?;
        return Err(exception.throw());
    }
    Err(Exception::throw_message(ctx, &message))
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
pub(super) enum Signal {
    Number(i32),
    Name(String),
}
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub eof: bool,
    pub truncated: bool,
    pub released: bool,
    pub ended: bool,
    #[serde(rename = "exitCode")]
    pub exit_code: Option<i32>,
    #[serde(rename = "exitSignal")]
    pub exit_signal: Option<i32>,
}
#[derive(serde::Deserialize)]
pub(super) struct GdbArgs {
    pub generation: u64,
    pub command: String,
    pub explicit: bool,
    pub locals: Vec<Import>,
    pub id: u64,
    pub tid: Option<i32>,
    pub stack: Option<String>,
}
#[derive(serde::Deserialize)]
pub(super) struct SubstitutePathArgs {
    pub from: String,
    pub to: String,
}
#[derive(serde::Deserialize)]
pub(super) struct CallbackOrigin {
    tid:i32,
    token:u64,
    probe:Option<u64>,
}
#[derive(serde::Deserialize)]
pub(super) struct ReportErrorArgs {
    pub callback:Option<CallbackOrigin>,
    pub kind: Option<String>,
    pub message: Option<String>,
    pub stack: Option<String>,
}
#[derive(serde::Deserialize)]
pub(super) struct AskArgs {
    pub pause: Option<u64>,
    pub payload: serde_json::Value,
    #[serde(rename = "timeoutMs")]
    pub timeout_ms: Option<u64>,
    pub tid: Option<i32>,
    #[serde(rename = "scriptId")]
    pub script_id: Option<u64>,
    #[serde(rename = "scriptStack")]
    pub script_stack: Option<String>,
}
#[derive(serde::Deserialize)]
pub(super) struct OwnsReleasedOutputArgs {
    pub id: Option<u64>,
    pub generation: u64,
}
#[derive(serde::Deserialize)]
pub(super) struct CallbackDoneArgs {
    pub generation: u64,
    pub tid: i32,
    pub token: u64,
    pub decision: Option<target::SignalDecision>,
}
#[derive(serde::Deserialize)]
pub(super) struct SignalDecisionArgs {
    pub generation: u64,
    pub tid: i32,
    pub sequence: Option<u64>,
    pub decision: target::SignalDecision,
}
#[derive(serde::Deserialize)]
pub(super) struct DetachArgs {
    #[serde(rename = "scriptId")]
    pub script_id: Option<u64>,
    #[serde(rename = "scriptStack")]
    pub script_stack: Option<String>,
}
#[derive(serde::Deserialize)]
pub(super) struct KillArgs {
    pub signal: Option<Signal>,
    #[serde(rename = "scriptId")]
    pub script_id: Option<u64>,
    #[serde(rename = "scriptStack")]
    pub script_stack: Option<String>,
}

pub(super) fn measured<T>(ctx: &Ctx<'_>, call: impl FnOnce() -> Result<T>) -> rquickjs::Result<Js<T>> {
    match crate::snapshot_timing::measure("debugger_api", call) {
        Ok(value) => Ok(Js(value)),
        Err(err) => throw(ctx, err),
    }
}

fn bind<'js, A: serde::de::DeserializeOwned + 'js, T: serde::Serialize + 'js>(
    api: &Object<'js>, state: &Rc<RefCell<State>>, name: &'static str,
    call: impl Fn(&mut State, A) -> Result<T> + 'js,
) -> rquickjs::Result<()> {
    let state = state.clone();
    api.set(name, Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<A>| {
        let result = measured(&ctx, || call(&mut state.borrow_mut(), args));
        crate::audit::record(||crate::audit::Event::Api{name,ok:result.is_ok()});
        result
    })?)
}

// Obtain the calling flow from QuickJS, never from a script argument.
fn bind_scoped<'js, A: serde::de::DeserializeOwned + 'js, T: serde::Serialize + 'js>(
    api:&Object<'js>, state:&Rc<RefCell<State>>, name:&'static str,
    call: impl Fn(&mut State, u64, A) -> Result<T> + 'js,
) -> rquickjs::Result<()> {
    let state = state.clone();
    api.set(name, Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<A>| {
        let result = measured(&ctx, || call(&mut state.borrow_mut(),async_context::current(&ctx),args));
        crate::audit::record(||crate::audit::Event::Api{name,ok:result.is_ok()});
        result
    })?)
}

fn bind2<'js, A: serde::de::DeserializeOwned + 'js, B: serde::de::DeserializeOwned + 'js, T: serde::Serialize + 'js>(
    api: &Object<'js>, state: &Rc<RefCell<State>>, name: &'static str,
    call: impl Fn(&mut State, A, B) -> Result<T> + 'js,
) -> rquickjs::Result<()> {
    let state = state.clone();
    api.set(name, Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(a): Js<A>, Js(b): Js<B>| {
        let result = measured(&ctx, || call(&mut state.borrow_mut(), a, b));
        crate::audit::record(||crate::audit::Event::Api{name,ok:result.is_ok()});
        result
    })?)
}

fn bind0<'js, T: serde::Serialize + 'js>(
    api: &Object<'js>, state: &Rc<RefCell<State>>, name: &'static str,
    call: fn(&mut State) -> Result<T>,
) -> rquickjs::Result<()> {
    let state = state.clone();
    api.set(name, Function::new(api.ctx().clone(), move |ctx: Ctx<'js>| {
        let result = measured(&ctx, || call(&mut state.borrow_mut()));
        crate::audit::record(||crate::audit::Event::Api{name,ok:result.is_ok()});
        result
    })?)
}

pub(super) fn bindings<'js>(
    ctx: &Ctx<'js>, state: &Rc<RefCell<State>>, meter: &Rc<execution::Execution>,
) -> rquickjs::Result<Object<'js>> {
    let api = Object::new(ctx.clone())?;
    async_context::install(&api,ctx)?;
    bind(&api,state,"openContext", State::open_context)?;
    bind(&api,state,"closeContext", |s,id| { s.contexts.close(id); Ok(()) })?;
    bind(&api,state,"action",State::action)?;
    bind0(&api, state, "pid", |s| Ok(s.target_mut()?.pid()))?;
    bind(&api, state, "identity", |s, tid| s.target_mut()?.inspect_identity(tid))?;
    bind(&api, state, "checkedIdentity", |s, tid| s.target_mut()?.inspect_checked_identity(tid))?;
    bind(&api, state, "storageLocation", |s, addr: VAddr| s.target_mut()?.storage_location(addr.0))?;
    bind(&api, state, "resolveStorage", |s, a| s.target_mut()?.inspect_resolve_storage(a))?;
    bind(&api, state, "resourcePressure", |s, tid| s.target_mut()?.inspect_resource_pressure(tid))?;
    bind(&api, state, "rttiTypeName", |s, encoded: String| s.target_mut()?.inspect_rtti_type_name(&encoded))?;
    bind0(&api, state, "resourceIpc", |s| s.target_mut()?.inspect_resource_ipc())?;
    bind(&api, state, "resourceLocks", |s, fd| s.target_mut()?.inspect_resource_locks(fd))?;
    bind0(&api, state, "resourceContext", |s| s.target_mut()?.inspect_resource_context())?;
    bind(&api, state, "resourceThread", |s, tid| s.target_mut()?.inspect_resource_thread(tid))?;
    bind2(&api, state, "resourceMapping", |s, address, pages| s.target_mut()?.inspect_resource_mapping(address, pages))?;
    bind(&api, state, "resourceFds", |s, fd| s.target_mut()?.inspect_resource_fds(fd))?;
    bind0(&api, state, "mappings", |s| s.target_mut()?.inspect_mappings())?;
    bind(&api, state, "dataAt", |s, address| s.target_mut()?.inspect_data_at(address))?;
    let owner = state.clone();
    api.set("snapshot", Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<aidbg_model::native::SessionSnapshotRequest>| {
        if !args.danger_resolve_symbols_while_paused { files::check_capacity(&ctx)?; }
        let result = measured(&ctx, || owner.borrow_mut().target_mut()?.inspect_snapshot(args));
        crate::audit::record(||crate::audit::Event::Api{name:"snapshot",ok:result.is_ok()});
        result
    })?)?;
    let record_meter = meter.clone();
    bind(&api,state,"readPlan",move |s,(VAddr(base),fields,format)| {
        let result = s.target_mut()?.inspect_plan(base,fields,format)?;
        if let Read::Bytes(bytes) = &result { record_meter.read(bytes.0.len() as u64); }
        Ok(result)
    })?;
    for (name, prefix) in [("read", false), ("readPrefix", true)] {
        let meter = meter.clone();
        bind(&api, state, name, move |s, args| {
            let result = s.target_mut()?.inspect_read(args, prefix)?;
            if let Read::Bytes(bytes) = &result {
                meter.read(bytes.0.len() as u64);
            }
            Ok(result)
        })?;
    }
    let meter = meter.clone();
    bind(&api, state, "xref", move |s, args| {
        let result = s.target_mut()?.inspect_xref(args)?;
        meter.read(result.scanned_bytes.get() as u64);
        Ok(result)
    })?;
    bind2(&api, state, "registers", |s, tid, full| s.target_mut()?.inspect_registers(tid, full))?;
    bind2(&api, state, "writeRegisters", |s, tid, values| s.changing_target()?.inspect_write_registers(tid, values))?;
    let owner = state.clone();
    api.set("locals", Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, tid: i32| {
        use rquickjs::IntoJs;
        let mut state = owner.borrow_mut();
        if matches!(&state.target, Some(Target::Live(live)) if live.thread_running(tid)) {
            files::check_capacity(&ctx)?;
        }
        let result = match state.target_mut().and_then(|t| t.running_locals(tid)) {
            Ok(Some(job)) => files::submit_lookup_job(&ctx, move || job().map(files::Output::Locals))?.into_js(&ctx),
            Ok(None) => measured(&ctx, || state.target_mut()?.inspect_locals(tid))?.into_js(&ctx),
            Err(e) => throw(&ctx, e),
        };
        crate::audit::record(||crate::audit::Event::Api{name:"locals",ok:result.is_ok()});
        result
    })?)?;
    api.set("isProxy", Function::new(ctx.clone(), |v:rquickjs::Value<'js>|v.is_proxy())?)?;
    bind(&api,state,"bindingKeys",|_,text:String|{
        let plan=aidbg_expr::batch(&text)?;
        Ok((plan.reads,plan.writes))
    })?;
    for (name,allow) in [("eval",false),("evalAllowTargetCalls",true)]{
        bind2(&api,state,name,move |s,a:EvalArgs,imports:Vec<Import>|{
            if allow { s.check_call()?; }
            let target=s.target.as_mut().ok_or_else(no_target)?;
            let vars=Bindings::imports(target,imports)?;
            let result = if let Some(p) = &mut s.pause && !allow {
                p.eval_cache.eval(p.id, target, &a, vars)
            } else {
                target.eval_bound(&a,&vars,allow)
            };
            match result {
                Ok(v)=>{ if v.called { s.suspend_call(a.tid); } Ok((Some(v),None)) },
                Err(err) if err.is::<target::expression::PausedError>()=>Ok((None,Some(err.to_string()))),
                Err(err)=>Err(err),
            }
        })?;
    }
    for (method,origin) in [("globalVar",aidbg_model::TypeOrigin::Global),("targetFunction",aidbg_model::TypeOrigin::Function)] {
    let owner = state.clone();
    api.set(method, Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, name: String| {
        let source=owner.borrow().target.as_ref().map(|t|t.type_source());
        let types = owner.borrow().c_types.clone();
        files::submit_lookup_job(&ctx,move || {
            let global=source.ok_or_else(no_target)?.resolve_symbol(&types, &name, origin)?;
            Ok(files::Output::GlobalVar(Box::new(global)))
        })
    })?)?;
    }
    let owner = state.clone();
    api.set("localVar", Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<target::api::LocalVarArgs>| {
        files::check_capacity(&ctx)?;
        let job = owner.borrow_mut().target_mut().and_then(|t| t.prepare_local_var(args));
        match job {
            Ok(job) => files::submit_lookup_job(&ctx, move || Ok(files::Output::LocalVar(Box::new(job()?)))),
            Err(e) => throw(&ctx, e),
        }
    })?)?;
    let owner = state.clone();
    api.set("typeOfVar", Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<TypeOfVarArgs>| {
        files::check_capacity(&ctx)?;
        let job = owner.borrow_mut().target_mut().and_then(|t| t.prepare_variable_type(args));
        let result = match job {
            Ok(job) => files::submit_lookup_job(&ctx, move || job().map(files::Output::VariableType)),
            Err(e) => throw(&ctx, e),
        };
        crate::audit::record(||crate::audit::Event::Api{name:"typeOfVar",ok:result.is_ok()});
        result
    })?)?;
    bind(&api, state, "variableWarning", |s, text: String| {
        s.log(0, serde_json::to_value(LookupWarning {
            kind: "diagnostic", code: "DWARF_LOOKUP_LIMIT", text: &text,
        }).expect("serializable LookupWarning"));
        Ok(())
    })?;
    bind(&api, state, "beginPause", State::begin_pause)?;
    bind(&api, state, "endPause", State::end_pause)?;
    bind0(&api, state, "requireRunning", |s| s.require_outside_pause())?;
    // An outer continuation of 'await fmt.gdb("continue")' can run after
    // dispatch but before a hit's asynchronous step settles. It may queue
    // a timer or completion, without gaining control over the paused target.
    bind(&api, state, "waitDuringHit", State::wait_during_hit)?;
    bind(&api, state, "catchSyscall", |s, a| s.target_mut()?.inspect_catch_syscall(a))?;
    bind(&api, state, "detach", State::host_detach)?;
    bind(&api, state, "syscall", |s, a:target::api::SyscallArgs| {
        let tid=a.tid;
        s.check_call()?;
        s.target_mut()?.inspect_syscall(a)?;
        s.suspend_call(tid);
        Ok(())
    })?;
    bind(&api, state, "stdio", |s, a| s.target_mut()?.inspect_stdio(a))?;
    bind0(&api, state, "prepareScratchPad", |s| s.changing_target()?.inspect_prepare_scratch_pad())?;
    bind(&api, state, "allocate", |s, a| s.changing_target()?.inspect_allocate(a))?;
    bind(&api, state, "free", |s, a| s.changing_target()?.inspect_free(a))?;
    bind(&api, state, "protect", |s, a| s.changing_target()?.inspect_protect(a))?;
    bind(&api, state, "call", |s, a:target::api::CallArgs| {
        let tid = a.tid;
        s.check_call()?;
        s.target_mut()?.inspect_call(a)?;
        s.suspend_call(tid);
        Ok(())
    })?;
    bind0(&api, state, "preloadDwarf", |s| s.target_mut()?.inspect_preload_dwarf())?;
    bind2(&api, state, "lineToAddr", |s, file: String, line| s.target_mut()?.inspect_line_to_addr(&file, line))?;
    bind(&api, state, "listSource", |s, a| s.target_mut()?.inspect_list_source(a))?;
    bind(&api, state, "address", |s, at| s.target_mut()?.inspect_address(at))?;
    bind(&api, state, "symbolPage", |s, cursor| s.target_mut()?.inspect_symbol_page(cursor))?;
    bind0(&api, state, "linkedSymbols", |s| s.target_mut()?.inspect_linked_symbols())?;
    bind(&api, state, "exactSymbols", |s, name: String| s.target_mut()?.inspect_exact_symbols(&name))?;
    bind2(&api, state, "sameNameSymbols", |s, name: String, limit| s.target_mut()?.inspect_same_name_symbols(&name, limit))?;
    bind(&api,state,"lineLocations",|s,site:String|{
        let Some((file,line))=aidbg_gdb::LocationSpec::file_line(&site)? else {return Ok(None)};
        let locations=s.target_mut()?.inspect_line_locations(file,line)?;
        if locations.is_empty() {return Err(error(format!("No compiled code for {site}")))}
        Ok(Some(locations))
    })?;
    bind2(&api,state,"addGroup",|s,args,sites|s.target_mut()?.inspect_group(args,sites))?;
    bind(&api, state, "addPoint", |s, a| s.target_mut()?.inspect_add_point(a))?;
    bind(&api, state, "point", |s, a| s.target_mut()?.inspect_point(a))?;
    bind(&api, state, "addPendingPoint", |s, a| s.target_mut()?.inspect_add_pending_point(a))?;
    bind(&api, state, "pendingPointAddress", |s, id| s.target_mut()?.inspect_pending_point_address(id))?;
    bind_scoped(&api, state, "selectedInContext", |s,key,():()| s.check_context(key,None))?;
    bind_scoped(&api, state, "discardCallbackSignal", |s,key,tid:i32| {
        s.check_context(key,Some(tid))?;
        if !s.contexts.get(key)?.signal_pending { return Err(error("Signal already consumed")); }
        s.target_mut()?.live()?.discard_callback_signal(tid)?;
        s.contexts.get(key)?.signal_pending = false;
        Ok(())
    })?;
    bind_scoped(&api, state, "step", |s, key, (id,mut a):(u64,StepArgs)| {
        s.check_context(key,Some(a.tid))?;
        if s.pause.as_ref().is_some_and(|p| p.input.is_some()) {
            return Err(error("Cannot step while waiting for input. Await dangerHoldThreadAndAsk() first."));
        }
        if s.contexts.get(key)?.frames.get(&a.tid).is_some_and(|&f| f != 0) {
            return Err(error("Select frame 0 before stepping"));
        }
        let deliver = a.mode == "deliver";
        if deliver && !s.contexts.get(key)?.signal_pending { return Err(error("Signal already consumed")); }
        a.deadline = s.execution.pause_deadline.get();
        s.changing_target()?.live()?.start_step(id, a)?;
        if deliver { s.contexts.get(key)?.signal_pending = false; }
        Ok(())
    })?;
    bind(&api, state, "preventOtherStops", |s, tid| s.target_mut()?.inspect_prevent_other_stops(tid))?;
    bind2(&api, state, "linkObjAt", |s, path: String, address| s.changing_target()?.inspect_link_obj_at(&path, address))?;
    let owner = state.clone();
    api.set("coredump", Function::new(api.ctx().clone(), move |ctx: Ctx<'js>, Js(args): Js<CoredumpArgs>| {
        files::check_capacity(&ctx)?;
        let s = &mut *owner.borrow_mut();
        let job = s.require_outside_pause().and_then(|()|s.require_idle_call())
            .and_then(|()|s.target.as_mut().ok_or_else(no_target))
            .and_then(|t| t.inspect_coredump(args, &s.state_dir, &s.cancelled));
        let result = match job {
            Ok(job) => files::submit(&ctx, "aidbg-coredump", move || {
                job().map(|()| files::Output::Unit).map_err(|e| std::io::Error::other(e.to_string()))
            }),
            Err(e) => throw(&ctx, e),
        };
        crate::audit::record(||crate::audit::Event::Api{name:"coredump",ok:result.is_ok()});
        result
    })?)?;
    bind(&api, state, "attachBtf", |s, file: String| {
        let result=s.target_mut()?.inspect_attach_btf(&file)?;
        s.debug_info_changed();
        Ok(result)
    })?;
    bind2(&api, state, "btfTypeById", |s, id, source: String| s.target_mut()?.inspect_btf_type_by_id(id, &source))?;
    let owner=state.clone();
    api.set("resolveType", Function::new(ctx.clone(),move |ctx:Ctx<'js>, name:String| {
        let s=owner.borrow();
        let c=s.c_types.clone();
        let source=s.target.as_ref().map(|t|t.type_source());
        files::submit_lookup_job(&ctx,move ||{
            let graph=c.resolve(source.as_ref(), aidbg_model::TypeOrigin::Auto, &name)?;
            Ok(files::Output::TypeGraph(Box::new(graph)))
        })
    })?)?;

    let owner=state.clone();
    api.set("fileDwarfType", Function::new(ctx.clone(),move |ctx:Ctx<'js>,file:String,name:String|{
        let s=owner.borrow();
        if s.target.is_none(){return throw(&ctx,no_target())}
        // This cache is only locked by the lookup worker. On target changes
        // the session drops its Arc without waiting for in-flight I/O.
        let cache=s.type_files.clone();
        files::submit_lookup_job(&ctx,move ||{
            let path=std::fs::canonicalize(&file)?;
            let mut files=cache.lock().unwrap_or_else(|e|e.into_inner());
            let source=match files.iter().position(|f|f.file_path()==Some(path.as_path())){
                Some(i)=>&files[i],
                None=>{
                    if files.len()>=8{return Err(error("too many DWARF type files"))}
                    files.push(target::TypeSource::load_file(&file)?);
                    files.last().unwrap()
                }
            };
            Ok(files::Output::TypeGraph(Box::new(source.resolve_dwarf_type(&name)?)))
        })
    })?)?;
    let owner=state.clone();
    api.set("attachDwarf",Function::new(ctx.clone(),move |ctx:Ctx<'js>,file:String,Js(position):Js<Option<Position>>|{
        let s=owner.borrow();
        let source=s.target.as_ref().map(|t|t.type_source());
        let generation=s.lookup_generation;
        files::submit_lookup_job(&ctx,move ||{
            let dwarf=source.ok_or_else(no_target)?.prepare_dwarf(&file,position)?;
            Ok(files::Output::Attachment(generation,Box::new(dwarf)))
        })
    })?)?;
    let owner=state.clone();
    api.set("types",Function::new(ctx.clone(),move |ctx:Ctx<'js>,Js(a):Js<TypesArgs>|{
        let source=owner.borrow().target.as_ref().map(|t|t.type_source());
        files::submit_lookup_job(&ctx,move ||source.ok_or_else(no_target)?.inspect_types(a).map(files::Output::DwarfPage))
    })?)?;
    bind_scoped(&api, state, "gdb", State::host_gdb)?;
    bind_scoped(&api, state, "resumeGdb", State::resume_gdb)?;
    bind_scoped(&api, state, "selection", |s,key,():()| s.context_selection(key))?;
    bind0(&api, state, "pointId", State::host_point_id)?;
    bind0(&api, state, "sourcePaths", State::host_source_paths)?;
    bind(&api, state, "substitutePath", State::host_substitute_path)?;
    bind(&api, state, "elfInfo", State::host_elf_info)?;
    bind0(&api, state, "clock", State::host_clock)?;
    bind0(&api, state, "monotonic", State::host_monotonic)?;
    bind(&api, state, "reportError", State::host_report_error)?;
    bind2(&api, state, "setTimer", State::host_set_timer)?;
    bind(&api, state, "clearTimer", State::host_clear_timer)?;
    bind(&api, state, "eventWait", State::host_event_wait)?;
    bind(&api, state, "waitOutput", State::host_wait_output)?;
    bind(&api, state, "ask", State::host_ask)?;
    bind2(&api, state, "signal", State::host_signal)?;
    bind(&api, state, "ownsReleasedOutput", State::host_owns_released_output)?;
    bind(&api, state, "callbackDone", State::host_callback_done)?;
    bind(&api, state, "pendingSignal", |s, tid| {
        Ok(s.target_mut()?.live()?.pending_signal_snapshot(tid))
    })?;
    bind(&api, state, "decideSignal", State::host_decide_signal)?;
    bind2(&api, state, "logFmt", |s, id, text| {
        s.enqueue(QueuedOutput::fmt(id, text));
        Ok(())
    })?;
    bind2(&api, state, "logConsole", |s, id, (text, values)| {
        s.enqueue(QueuedOutput::console(id, text, values)?);
        Ok(())
    })?;
    bind(&api, state, "setForkPolicy", |s, mode: String| s.host_set_fork_policy(&mode))?;
    bind(&api, state, "kill", State::host_kill)?;
    Ok(api)
}

impl State {
    // Invalidate before attempting an operation: even a failed write can
    // have modified registers, unwind data or the address space.
    pub(super) fn changing_target(&mut self) -> Result<&mut Target> {
        self.clear_eval_cache();
        self.target_mut()
    }

    pub(super) fn target_mut(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }

    pub(super) fn host_point_id(&mut self) -> Result<u32> {
        self.shared.point_id()
    }
    pub(super) fn host_source_paths(&mut self) -> Result<Vec<SourcePath>> {
        Ok(self.shared.paths.clone())
    }
    pub(super) fn host_substitute_path(&mut self, args: SubstitutePathArgs) -> Result<()> {
        self.shared.path(&args.from, &args.to);
        Ok(())
    }
    pub(super) fn host_elf_info(
        &mut self,
        args: aidbg_model::native::ElfInfoRequest,
    ) -> Result<ElfReport> {
        Target::elf_info(self.target.as_ref(), &args, &self.cancelled)
    }
    pub(super) fn host_clock(&mut self) -> Result<JsInt> {
        Ok(JsInt::try_from(i64::try_from(
            self.started.elapsed().as_millis(),
        )?)?)
    }
    pub(super) fn host_monotonic(&mut self) -> Result<f64> {
        Ok(self.started.elapsed().as_secs_f64() * 1000.0)
    }
    pub(super) fn host_report_error(&mut self, args: ReportErrorArgs) -> Result<()> {
        let message=args.message.unwrap_or_else(|| "script callback failed".into());
        if let Some(hit)=args.callback {
            crate::audit::callback_error(hit.token,hit.tid,hit.probe,&message);
        }
        self.report_error(
            None,
            args.kind.as_deref().unwrap_or("callback_error"),
            message,
            args.stack,
        );
        Ok(())
    }
    fn wait_during_hit(&mut self, context: u64) -> Result<bool> {
        if context != 0 || self.pause.is_some() { self.require_outside_pause()?; }
        Ok(!self.dispatches.is_empty())
    }
    pub(super) fn host_set_timer(&mut self, ms: u64, context: u64) -> Result<JsInt> {
        self.wait_during_hit(context)?;
        if self.timers.len() >= 1024 {
            return Err(error("too many pending script timers"));
        }
        let ms = Some(ms)
            .filter(|&ms| ms <= 86_400_000)
            .ok_or_else(|| error("timer duration must be in 0..=86400000 milliseconds"))?;
        self.next_timer += 1;
        self.timers
            .insert(self.next_timer, Instant::now() + Duration::from_millis(ms));
        Ok(JsInt::try_from(i64::try_from(self.next_timer)?)?)
    }
    pub(super) fn host_clear_timer(&mut self, id: Option<u64>) -> Result<()> {
        if let Some(id) = id {
            self.timers.remove(&id);
        }
        Ok(())
    }
    pub(super) fn host_event_wait(&mut self, args: events::Request) -> Result<JsInt> {
        self.require_outside_pause()?;
        let mut args = args;
        if let Some(stack) = &args.script_stack {
            args.script_id = source_map::origin(stack, |id| self.active_scripts.contains(&id));
        }
        self.register_event(args)
    }
    pub(super) fn host_wait_output(&mut self, requested_pid: i32) -> Result<Output> {
        let (stdio, exit, released, ended) = match self.target.as_mut() {
            Some(Target::Live(live))
                if live.pid == requested_pid =>
            {
                (
                    live.trace
                        .stdio
                        .as_mut()
                        .ok_or_else(|| error("target has no captured output"))?,
                    live.trace.exit,
                    false,
                    live.trace.threads.is_empty(),
                )
            }
            _ => self
                .released_output
                .iter_mut()
                .find(|(pid, _, _)| *pid == requested_pid)
                .map(|(_, stdio, exit)| (stdio, *exit, true, exit.is_some()))
                .ok_or_else(|| error("target has no captured output"))?,
        };
        stdio.drain()?;
        let (streams, drained, eof) = stdio.wait_output();
        let (exit_code, exit_signal) = match exit.filter(|_| drained) {
            Some(crate::trace::LaunchExit::Code(c)) => (Some(c), None),
            Some(crate::trace::LaunchExit::Signal(s)) => (None, Some(s)),
            None => (None, None),
        };
        Ok(Output {
            stdout: streams.stdout,
            stderr: streams.stderr,
            truncated: streams.truncated,
            eof,
            released,
            ended: ended && drained,
            exit_code,
            exit_signal,
        })
    }
    pub(super) fn host_ask(&mut self, args: AskArgs) -> Result<String> {
        let mut args = args;
        if let Some(stack) = &args.script_stack {
            args.script_id = source_map::origin(stack, |id| self.active_scripts.contains(&id));
        }
        {
            if self.waiting.len() >= MAX_PENDING {
                return Err(error("too many waiting input handlers"));
            }
            let payload = &args.payload;
            if !payload.is_object() && !payload.is_array() {
                return Err(error("ask requires a JSON object or array"));
            }
            if payload.to_string().len() > 16 * 1024 {
                return Err(error("ask payload exceeds 16 KiB"));
            }
            let timeout = args.timeout_ms.unwrap_or(events::DEFAULT_TIMEOUT_MS);
            if timeout > 86_400_000 {
                return Err(error("timeoutMs must be in 0..=86400000"));
            }
            let tid = args.tid;
            if self.in_pause() {
                if matches!(&self.target, Some(Target::Live(live)) if live.has_steps()) {
                    return Err(error("Cannot ask during a pending step. Await the step before asking."));
                }
                let allowed = self.pause.as_ref().is_some_and(|p|
                    Some(p.id) == args.pause && p.single && p.threads.tids.first().copied() == tid
                    && p.input.is_none() && self.dispatches.is_empty());
                if !allowed {
                    return Err(error("ask while paused requires the withPauseThis callback thread and its explicit warning"));
                }
            } else if args.pause.is_some() {
                return Err(error("pause scope has expired"));
            }
            self.next_handler += 1;
            crate::audit::record(||crate::audit::Event::Input{handler:self.next_handler,script:args.script_id,tid:args.tid,state:"waiting"});
            let handler = format!("input-{}", self.next_handler);
            if let Some(p) = &mut self.pause {
                p.input = Some((handler.clone(), Instant::now()));
                self.execution.set_pause_deadline(None);
            }
            self.waiting.insert(
                handler.clone(),
                Waiting {
                    timing: self.wait_timing(args.script_id, "input"),
                    script_id: args.script_id,
                    tid,
                    payload: if args.pause.is_some() {
                        serde_json::json!({"warning": "This thread remains paused while you think. It may hold locks or block service progress.", "request": payload})
                    } else { payload.clone() },
                    deadline: Instant::now() + Duration::from_millis(timeout),
                },
            );
            Ok(handler)
        }
    }
    pub(super) fn host_signal(&mut self, signal: Signal, remove: bool) -> Result<i32> {
        self.target
            .as_mut()
            .ok_or_else(no_target)?
            .live()?
            .verify()?;
        let signal = signal_number(&signal)?;
        if remove {
            self.signals.remove(&signal);
        } else {
            self.signals.insert(signal);
        }
        Ok(signal)
    }
    pub(super) fn host_owns_released_output(
        &mut self,
        args: OwnsReleasedOutputArgs,
    ) -> Result<bool> {
        Ok(self.target.is_none()
            && self.target_change_script.is_some()
            && args.id == self.target_change_script
            && args.generation.checked_add(1) == Some(self.generation))
    }
    pub(super) fn host_callback_done(&mut self, args: CallbackDoneArgs) -> Result<()> {
        if args.generation == self.generation {
            self.complete_callback(args.tid, args.token, args.decision)
        }
        Ok(())
    }
    pub(super) fn host_decide_signal(&mut self, args: SignalDecisionArgs) -> Result<()> {
        self.require_outside_pause()?;
        if args.generation != self.generation {
            return Err(error("this signal stop is no longer pending"));
        }
        self.target
            .as_mut()
            .ok_or_else(no_target)?
            .live()?
            .decide_signal(args.tid, args.sequence, args.decision)
    }
    pub(super) fn host_set_fork_policy(&mut self, mode: &str) -> Result<()> {
        self.require_idle_call()?;
        self.follow_fork = match Some(mode) {
            Some("parent") => false,
            Some("child") => true,
            Some("both") => {
                return Err(crate::unsupported(
                    "following both processes requires multi-instance debugging",
                ));
            }
            _ => return Err(error("expected parent or child")),
        };
        if let Some(Target::Live(live)) = &mut self.target {
            live.trace.follow_fork = self.follow_fork;
        }
        Ok(())
    }
    pub(super) fn host_detach(&mut self, args: DetachArgs) -> Result<()> {
        self.require_outside_pause()?;
        let mut args = args;
        if let Some(stack) = &args.script_stack {
            args.script_id = source_map::origin(stack, |id| self.active_scripts.contains(&id));
        }
        {
            let script_id = args.script_id;
            self.target
                .as_mut()
                .ok_or_else(no_target)?
                .live()?
                .close()?;
            let released = self.replace(None);
            if let Some(pid) = released.first() {
                self.target_change_script = script_id;
                self.log(
                    script_id.unwrap_or_default(),
                    serde_json::to_value(TextLog {
                        kind: "operation_result",
                        text: &(format!("Detached from PID {pid}.")),
                    })
                    .expect("serializable TextLog"),
                );
            }
            Ok(())
        }
    }
    pub(super) fn host_kill(&mut self, args: KillArgs) -> Result<()> {
        self.require_outside_pause()?;
        let mut args = args;
        if let Some(stack) = &args.script_stack {
            args.script_id = source_map::origin(stack, |id| self.active_scripts.contains(&id));
        }
        {
            let signal = if let Some(signal) = &args.signal {
                signal_number(signal)?
            } else {
                nix::libc::SIGKILL
            };
            let live = self.target.as_mut().ok_or_else(no_target)?.live()?;
            let pid = live.pid;
            let result = live.kill_and_detach(signal);
            if live.trace.threads.is_empty() {
                self.replace(None);
                self.target_change_script = args.script_id;
            }
            let exited = result?;
            let text = if exited && signal == nix::libc::SIGKILL {
                format!("Killed process {pid}.")
            } else if exited {
                format!("Sent signal {signal} to PID {pid}. The process exited.")
            } else {
                format!(
                    "Sent signal {signal} to PID {pid} and detached. Exit has not been confirmed."
                )
            };
            self.log(
                args.script_id.unwrap_or_default(),
                serde_json::to_value(TextLog {
                    kind: "operation_result",
                    text: &text,
                })
                .expect("serializable TextLog"),
            );
            Ok(())
        }
    }
}

#[derive(serde::Serialize)]
struct LookupWarning<'a> {
    kind: &'a str,
    code: &'a str,
    text: &'a str,
}

#[derive(serde::Serialize)]
struct TextLog<'a> {
    kind: &'a str,
    text: &'a str,
}
