use super::target::api::Read;
use super::target::{api::*, elf_report::ElfReport};
use super::*;
use aidbg_model::{Bytes, JsInt, VAddr};
use gdb::Selection;

pub(super) fn throw<T>(ctx: &Ctx<'_>, err: impl std::fmt::Display) -> rquickjs::Result<T> {
    let message = err.to_string();
    if let Some(reason) = message.strip_prefix("NotSupport: ") {
        let exception = Exception::from_message(ctx.clone(), reason)?;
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
    pub id: Option<u64>,
    pub tid: Option<i32>,
}
#[derive(serde::Deserialize)]
pub(super) struct SelectionArgs {}
#[derive(serde::Deserialize)]
pub(super) struct PointIdArgs {}
#[derive(serde::Deserialize)]
pub(super) struct SourcePathsArgs {}
#[derive(serde::Deserialize)]
pub(super) struct SubstitutePathArgs {
    pub from: String,
    pub to: String,
}
#[derive(serde::Deserialize)]
pub(super) struct ClockArgs {}
#[derive(serde::Deserialize)]
pub(super) struct MonotonicArgs {}
#[derive(serde::Deserialize)]
pub(super) struct ReportErrorArgs {
    pub kind: Option<String>,
    pub message: Option<String>,
    pub stack: Option<String>,
}
#[derive(serde::Deserialize)]
pub(super) struct SetTimerArgs {
    pub ms: u64,
}
#[derive(serde::Deserialize)]
pub(super) struct ClearTimerArgs {
    pub id: Option<u64>,
}
#[derive(serde::Deserialize)]
pub(super) struct WaitOutputArgs {
    pub tid: i32,
}
#[derive(serde::Deserialize)]
pub(super) struct AskArgs {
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
pub(super) struct SignalArgs {
    pub signal: Signal,
    #[serde(default)]
    pub remove: bool,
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
    pub pause: Option<bool>,
    pub pass: Option<bool>,
}
#[derive(serde::Deserialize)]
pub(super) struct PassSignalArgs {
    pub generation: u64,
    pub tid: i32,
    pub sequence: Option<u64>,
    pub pass: bool,
}
#[derive(serde::Deserialize)]
pub(super) struct LogArgs {
    pub id: u64,
    pub value: serde_json::Value,
}
#[derive(serde::Deserialize)]
pub(super) struct SetForkPolicyArgs {
    pub mode: String,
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
#[derive(serde::Deserialize)]
#[serde(tag = "method", content = "args", rename_all = "camelCase")]
pub(super) enum Request {
    Pid(PidArgs),
    Identity(IdentityArgs),
    StorageLocation(StorageLocationArgs),
    ResolveStorage(ResolveStorageArgs),
    ResourcePressure(ResourcePressureArgs),
    RttiTypeName(RttiTypeNameArgs),
    ResourceIpc(ResourceIpcArgs),
    ResourceLocks(ResourceLocksArgs),
    ResourceContext(ResourceContextArgs),
    ResourceThread(ResourceThreadArgs),
    ResourceMapping(ResourceMappingArgs),
    ResourceFds(ResourceFdsArgs),
    Mappings(MappingsArgs),
    DataAt(DataAtArgs),
    Snapshot(aidbg_model::native::SessionSnapshotRequest),
    SnapshotSymbols(SnapshotSymbolsArgs),
    Read(ReadArgs),
    ReadPrefix(ReadArgs),
    Xref(XrefArgs),
    Write(WriteArgs),
    Registers(RegistersArgs),
    WriteRegisters(WriteRegistersArgs),
    Locals(LocalsArgs),
    Eval(EvalArgs),
    TypeOfVar(TypeOfVarArgs),
    Pause(PauseArgs),
    Continue(ContinueArgs),
    CatchSyscall(CatchSyscallArgs),
    Detach(DetachArgs),
    Syscall(SyscallArgs),
    Stdio(StdioArgs),
    PrepareScratchPad(PrepareScratchPadArgs),
    Allocate(AllocateArgs),
    Free(FreeArgs),
    Protect(ProtectArgs),
    Call(CallArgs),
    Prepare(PrepareArgs),
    LineToAddr(LineToAddrArgs),
    ListSource(ListSourceArgs),
    Address(AddressArgs),
    SymbolPage(SymbolPageArgs),
    LinkedSymbols(LinkedSymbolsArgs),
    ExactSymbols(ExactSymbolsArgs),
    SameNameSymbols(SameNameSymbolsArgs),
    AddPoint(AddPointArgs),
    Point(PointArgs),
    AddPendingPoint(AddPendingPointArgs),
    PendingPointAddress(PendingPointAddressArgs),
    StepPc(StepPcArgs),
    Step(StepArgs),
    RecordBranch(RecordBranchArgs),
    PreventOtherStops(PreventOtherStopsArgs),
    LinkObjAt(LinkObjAtArgs),
    Coredump(CoredumpArgs),
    AttachBtf(AttachBtfArgs),
    BtfTypeById(BtfTypeByIdArgs),
    FromBtf(FromBtfArgs),
    AttachDwarf(AttachDwarfArgs),
    FromDwarf(FromDwarfArgs),
    Types(TypesArgs),
    Gdb(GdbArgs),
    Selection(SelectionArgs),
    PointId(PointIdArgs),
    SourcePaths(SourcePathsArgs),
    SubstitutePath(SubstitutePathArgs),
    ElfInfo(aidbg_model::native::ElfInfoRequest),
    Clock(ClockArgs),
    Monotonic(MonotonicArgs),
    ReportError(ReportErrorArgs),
    SetTimer(SetTimerArgs),
    ClearTimer(ClearTimerArgs),
    EventWait(events::Request),
    WaitOutput(WaitOutputArgs),
    Ask(AskArgs),
    Signal(SignalArgs),
    OwnsReleasedOutput(OwnsReleasedOutputArgs),
    CallbackDone(CallbackDoneArgs),
    PassSignal(PassSignalArgs),
    Log(LogArgs),
    SetForkPolicy(SetForkPolicyArgs),
    Kill(KillArgs),
}
#[derive(serde::Serialize)]
#[serde(untagged)]
pub(super) enum Reply {
    ThreadId(i32),
    Text(String),
    StorageLocation(Option<Location>),
    Address(VAddr),
    ResourcePressure(Pressure),
    OptionalText(Option<String>),
    ResourceIpc(Ipc),
    ResourceLocks(Locks),
    ResourceContext(ContextReport),
    ResourceThread(ThreadReport),
    ResourceMapping(Option<ResourceMap>),
    ResourceFds(Descriptors),
    Mappings(Vec<Mapping>),
    DataAt(Option<Data>),
    Snapshot(Snapshot),
    Read(Read),
    Xref(Xref),
    Unit(()),
    Registers(Registers),
    Locals(Vec<aidbg_model::Variable>),
    Eval(Evaluation),
    OptionalGraph(Option<Graph>),
    ThreadIds(Vec<i32>),
    Syscall(Vec<i64>),
    Stdio(Stdio),
    Bytes(Bytes),
    OptionalAddress(Option<VAddr>),
    ListSource(Option<Listing>),
    SymbolPage(SymbolPage),
    LinkedSymbols(Vec<SymbolInfo>),
    Step(StepResult),
    AttachBtf(BtfInfo),
    Graph(Graph),
    Types(Types),
    Selection(Selection),
    Id(u32),
    SourcePaths(Vec<SourcePath>),
    ElfInfo(ElfReport),
    Clock(JsInt),
    Monotonic(f64),
    WaitOutput(Output),
    Flag(bool),
}
impl Reply {
    pub(super) fn bytes_read(&self) -> u64 {
        match self {
            Self::Read(Read::Bytes(v)) => v.0.len() as u64,
            Self::Xref(x) => x.scanned_bytes.get() as u64,
            _ => 0,
        }
    }
}
impl State {
    fn target_mut(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }
    pub(super) fn dispatch_host(&mut self, request: Request) -> Result<Reply> {
        match request {
            Request::Pid(args) => self.target_mut()?.inspect_pid(args).map(Reply::ThreadId),
            Request::Identity(args) => self.target_mut()?.inspect_identity(args).map(Reply::Text),
            Request::StorageLocation(args) => self
                .target_mut()?
                .inspect_storage_location(args)
                .map(Reply::StorageLocation),
            Request::ResolveStorage(args) => self
                .target_mut()?
                .inspect_resolve_storage(args)
                .map(Reply::Address),
            Request::ResourcePressure(args) => self
                .target_mut()?
                .inspect_resource_pressure(args)
                .map(Reply::ResourcePressure),
            Request::RttiTypeName(args) => self
                .target_mut()?
                .inspect_rtti_type_name(args)
                .map(Reply::OptionalText),
            Request::ResourceIpc(args) => self
                .target_mut()?
                .inspect_resource_ipc(args)
                .map(Reply::ResourceIpc),
            Request::ResourceLocks(args) => self
                .target_mut()?
                .inspect_resource_locks(args)
                .map(Reply::ResourceLocks),
            Request::ResourceContext(args) => self
                .target_mut()?
                .inspect_resource_context(args)
                .map(Reply::ResourceContext),
            Request::ResourceThread(args) => self
                .target_mut()?
                .inspect_resource_thread(args)
                .map(Reply::ResourceThread),
            Request::ResourceMapping(args) => self
                .target_mut()?
                .inspect_resource_mapping(args)
                .map(Reply::ResourceMapping),
            Request::ResourceFds(args) => self
                .target_mut()?
                .inspect_resource_fds(args)
                .map(Reply::ResourceFds),
            Request::Mappings(args) => self
                .target_mut()?
                .inspect_mappings(args)
                .map(Reply::Mappings),
            Request::DataAt(args) => self.target_mut()?.inspect_data_at(args).map(Reply::DataAt),
            Request::Snapshot(args) => self
                .target_mut()?
                .inspect_snapshot(args)
                .map(Reply::Snapshot),
            Request::SnapshotSymbols(args) => self
                .target_mut()?
                .inspect_snapshot_symbols(args)
                .map(Reply::Snapshot),
            Request::Read(args) => self
                .target_mut()?
                .inspect_read(args, false)
                .map(Reply::Read),
            Request::ReadPrefix(args) => {
                self.target_mut()?.inspect_read(args, true).map(Reply::Read)
            }
            Request::Xref(args) => self.target_mut()?.inspect_xref(args).map(Reply::Xref),
            Request::Write(args) => self.target_mut()?.inspect_write(args).map(Reply::Unit),
            Request::Registers(args) => self
                .target_mut()?
                .inspect_registers(args)
                .map(Reply::Registers),
            Request::WriteRegisters(args) => self
                .target_mut()?
                .inspect_write_registers(args)
                .map(Reply::Unit),
            Request::Locals(args) => self.target_mut()?.inspect_locals(args).map(Reply::Locals),
            Request::Eval(args) => self.target_mut()?.inspect_eval(args).map(Reply::Eval),
            Request::TypeOfVar(args) => {
                let result = self.target_mut()?.inspect_type_of_var(args)?;
                if let Some(text) = result.diagnostic {
                    self.log(
                        0,
                        serde_json::to_value(LookupWarning {
                            kind: "diagnostic",
                            code: "DWARF_LOOKUP_LIMIT",
                            text: &text,
                        })
                        .expect("serializable LookupWarning"),
                    );
                }
                Ok(result.graph)
            }
            .map(Reply::OptionalGraph),
            Request::Pause(args) => self.target_mut()?.inspect_pause(args).map(Reply::ThreadIds),
            Request::Continue(args) => {
                self.shared.locked = false;
                self.target_mut()?.inspect_continue(args)
            }
            .map(Reply::Unit),
            Request::CatchSyscall(args) => self
                .target_mut()?
                .inspect_catch_syscall(args)
                .map(Reply::Unit),
            Request::Detach(args) => self.host_detach(args).map(Reply::Unit),
            Request::Syscall(args) => self.target_mut()?.inspect_syscall(args).map(Reply::Syscall),
            Request::Stdio(args) => self.target_mut()?.inspect_stdio(args).map(Reply::Stdio),
            Request::PrepareScratchPad(args) => self
                .target_mut()?
                .inspect_prepare_scratch_pad(args)
                .map(Reply::Unit),
            Request::Allocate(args) => self
                .target_mut()?
                .inspect_allocate(args)
                .map(Reply::Address),
            Request::Free(args) => self.target_mut()?.inspect_free(args).map(Reply::Unit),
            Request::Protect(args) => self.target_mut()?.inspect_protect(args).map(Reply::Unit),
            Request::Call(args) => self.target_mut()?.inspect_call(args).map(Reply::Bytes),
            Request::Prepare(args) => self.target_mut()?.inspect_prepare(args).map(Reply::Unit),
            Request::LineToAddr(args) => self
                .target_mut()?
                .inspect_line_to_addr(args)
                .map(Reply::OptionalAddress),
            Request::ListSource(args) => self
                .target_mut()?
                .inspect_list_source(args)
                .map(Reply::ListSource),
            Request::Address(args) => self.target_mut()?.inspect_address(args).map(Reply::Address),
            Request::SymbolPage(args) => self
                .target_mut()?
                .inspect_symbol_page(args)
                .map(Reply::SymbolPage),
            Request::LinkedSymbols(args) => self
                .target_mut()?
                .inspect_linked_symbols(args)
                .map(Reply::LinkedSymbols),
            Request::ExactSymbols(args) => self
                .target_mut()?
                .inspect_exact_symbols(args)
                .map(Reply::LinkedSymbols),
            Request::SameNameSymbols(args) => self
                .target_mut()?
                .inspect_same_name_symbols(args)
                .map(Reply::LinkedSymbols),
            Request::AddPoint(args) => self
                .target_mut()?
                .inspect_add_point(args)
                .map(Reply::Address),
            Request::Point(args) => self.target_mut()?.inspect_point(args).map(Reply::Unit),
            Request::AddPendingPoint(args) => self
                .target_mut()?
                .inspect_add_pending_point(args)
                .map(Reply::Unit),
            Request::PendingPointAddress(args) => self
                .target_mut()?
                .inspect_pending_point_address(args)
                .map(Reply::OptionalAddress),
            Request::StepPc(args) => self.target_mut()?.inspect_step_pc(args).map(Reply::Address),
            Request::Step(args) => self.target_mut()?.inspect_step(args).map(Reply::Step),
            Request::RecordBranch(args) => self
                .target_mut()?
                .inspect_record_branch(args)
                .map(Reply::Unit),
            Request::PreventOtherStops(args) => self
                .target_mut()?
                .inspect_prevent_other_stops(args)
                .map(Reply::Unit),
            Request::LinkObjAt(args) => self
                .target_mut()?
                .inspect_link_obj_at(args)
                .map(Reply::Unit),
            Request::Coredump(args) => self
                .target
                .as_mut()
                .ok_or_else(no_target)?
                .inspect_coredump(args, &self.state_dir, &self.cancelled)
                .map(Reply::Unit),
            Request::AttachBtf(args) => self
                .target_mut()?
                .inspect_attach_btf(args)
                .map(Reply::AttachBtf),
            Request::BtfTypeById(args) => self
                .target_mut()?
                .inspect_btf_type_by_id(args)
                .map(Reply::Graph),
            Request::FromBtf(args) => self.target_mut()?.inspect_from_btf(args).map(Reply::Graph),
            Request::AttachDwarf(args) => self
                .target_mut()?
                .inspect_attach_dwarf(args)
                .map(Reply::Unit),
            Request::FromDwarf(args) => self
                .target_mut()?
                .inspect_from_dwarf(args)
                .map(Reply::Graph),
            Request::Types(args) => self.target_mut()?.inspect_types(args).map(Reply::Types),
            Request::Gdb(args) => self.host_gdb(args).map(Reply::Unit),
            Request::Selection(args) => self.host_selection(args).map(Reply::Selection),
            Request::PointId(args) => self.host_point_id(args).map(Reply::Id),
            Request::SourcePaths(args) => self.host_source_paths(args).map(Reply::SourcePaths),
            Request::SubstitutePath(args) => self.host_substitute_path(args).map(Reply::Unit),
            Request::ElfInfo(args) => self.host_elf_info(args).map(Reply::ElfInfo),
            Request::Clock(args) => self.host_clock(args).map(Reply::Clock),
            Request::Monotonic(args) => self.host_monotonic(args).map(Reply::Monotonic),
            Request::ReportError(args) => self.host_report_error(args).map(Reply::Unit),
            Request::SetTimer(args) => self.host_set_timer(args).map(Reply::Clock),
            Request::ClearTimer(args) => self.host_clear_timer(args).map(Reply::Unit),
            Request::EventWait(args) => self.host_event_wait(args).map(Reply::Clock),
            Request::WaitOutput(args) => self.host_wait_output(args).map(Reply::WaitOutput),
            Request::Ask(args) => self.host_ask(args).map(Reply::Text),
            Request::Signal(args) => self.host_signal(args).map(Reply::ThreadId),
            Request::OwnsReleasedOutput(args) => {
                self.host_owns_released_output(args).map(Reply::Flag)
            }
            Request::CallbackDone(args) => self.host_callback_done(args).map(Reply::Unit),
            Request::PassSignal(args) => self.host_pass_signal(args).map(Reply::Unit),
            Request::Log(args) => self.host_log(args).map(Reply::Unit),
            Request::SetForkPolicy(args) => self.host_set_fork_policy(args).map(Reply::Unit),
            Request::Kill(args) => self.host_kill(args).map(Reply::Unit),
        }
    }
    pub(super) fn host_gdb(&mut self, args: GdbArgs) -> Result<()> {
        if args.generation != self.generation {
            return Err(error("debugger target changed"));
        }
        self.execute_gdb(&args.command, args.id.unwrap_or_default(), args.tid)?;
        Ok(())
    }
    pub(super) fn host_selection(&mut self, _args: SelectionArgs) -> Result<Selection> {
        Ok(self.shared.selection())
    }
    pub(super) fn host_point_id(&mut self, _args: PointIdArgs) -> Result<u32> {
        self.shared.point_id()
    }
    pub(super) fn host_source_paths(&mut self, _args: SourcePathsArgs) -> Result<Vec<SourcePath>> {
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
    pub(super) fn host_clock(&mut self, _args: ClockArgs) -> Result<JsInt> {
        Ok(JsInt::try_from(i64::try_from(
            self.started.elapsed().as_millis(),
        )?)?)
    }
    pub(super) fn host_monotonic(&mut self, _args: MonotonicArgs) -> Result<f64> {
        Ok(self.started.elapsed().as_secs_f64() * 1000.0)
    }
    pub(super) fn host_report_error(&mut self, args: ReportErrorArgs) -> Result<()> {
        self.report_error(
            None,
            args.kind.as_deref().unwrap_or("callback_error"),
            args.message
                .unwrap_or_else(|| "script callback failed".into()),
            args.stack,
        );
        Ok(())
    }
    pub(super) fn host_set_timer(&mut self, args: SetTimerArgs) -> Result<JsInt> {
        if self.timers.len() >= 1024 {
            return Err(error("too many pending script timers"));
        }
        let ms = Some(args.ms)
            .filter(|&ms| ms <= 86_400_000)
            .ok_or_else(|| error("timer duration must be in 0..=86400000 milliseconds"))?;
        self.next_timer += 1;
        self.timers
            .insert(self.next_timer, Instant::now() + Duration::from_millis(ms));
        Ok(JsInt::try_from(i64::try_from(self.next_timer)?)?)
    }
    pub(super) fn host_clear_timer(&mut self, args: ClearTimerArgs) -> Result<()> {
        if let Some(id) = args.id {
            self.timers.remove(&id);
        }
        Ok(())
    }
    pub(super) fn host_event_wait(&mut self, args: events::Request) -> Result<JsInt> {
        let mut args = args;
        if let Some(stack) = &args.script_stack {
            args.script_id = source_map::origin(stack, |id| self.active_scripts.contains(&id));
        }
        self.register_event(args)
    }
    pub(super) fn host_wait_output(&mut self, args: WaitOutputArgs) -> Result<Output> {
        let tid = args.tid;
        let (stdio, exit, released, ended) = match self.target.as_mut() {
            Some(Target::Live(live))
                if live.pid == tid || live.trace.threads.contains_key(&tid) =>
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
                .find(|(pid, _, _)| *pid == tid)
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
            self.next_handler += 1;
            let handler = format!("input-{}", self.next_handler);
            self.waiting.insert(
                handler.clone(),
                Waiting {
                    timing: self.wait_timing(args.script_id, "input"),
                    script_id: args.script_id,
                    tid,
                    payload: payload.clone(),
                    deadline: Instant::now() + Duration::from_millis(timeout),
                },
            );
            Ok(handler)
        }
    }
    pub(super) fn host_signal(&mut self, args: SignalArgs) -> Result<i32> {
        self.target
            .as_mut()
            .ok_or_else(no_target)?
            .live()?
            .verify()?;
        let signal = signal_number(&args.signal)?;
        if args.remove {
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
            self.complete_callback(args.tid, args.token, args.pause, args.pass)
        }
        Ok(())
    }
    pub(super) fn host_pass_signal(&mut self, args: PassSignalArgs) -> Result<()> {
        if args.generation != self.generation {
            return Err(error("this signal stop is no longer pending"));
        }
        self.target
            .as_mut()
            .ok_or_else(no_target)?
            .live()?
            .pass_signal(args.tid, args.sequence, args.pass)
    }
    pub(super) fn host_log(&mut self, args: LogArgs) -> Result<()> {
        self.log(args.id, args.value);
        Ok(())
    }
    pub(super) fn host_set_fork_policy(&mut self, args: SetForkPolicyArgs) -> Result<()> {
        self.follow_fork = match Some(args.mode.as_str()) {
            Some("parent") => false,
            Some("child") => true,
            Some("both") => {
                return Err(error(
                    "NotSupport: following both processes requires multi-instance debugging",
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
