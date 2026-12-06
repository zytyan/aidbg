use super::api::Read;
use super::api::*;
use super::*;
use aidbg_model::{Bytes, VAddr};
impl Target {
    pub fn inspect_pid(&mut self, _args: PidArgs) -> Result<i32> {
        Ok(self.pid())
    }
    pub fn inspect_identity(&mut self, args: IdentityArgs) -> Result<String> {
        match self {
            Self::Live(live) => Ok(live.identity(args.tid)?.to_string()),
            Self::Core(core) => {
                let tid = args.tid;
                if core.has_thread(tid) {
                    Ok("core".into())
                } else {
                    Err(error("thread no longer exists"))
                }
            }
        }
    }
    pub fn inspect_storage_location(
        &mut self,
        args: StorageLocationArgs,
    ) -> Result<Option<Location>> {
        self.storage_location(args.address.0)
    }
    pub fn inspect_resolve_storage(&mut self, args: ResolveStorageArgs) -> Result<VAddr> {
        let id = Some(args.build_id.as_str())
            .filter(|id| id.len() <= 128 && symbols::may_be_build_id(id))
            .ok_or_else(|| error("expected ELF build ID"))?;
        let name = args.symbol.as_deref();
        if name == Some("") {
            return Err(error("empty symbol name"));
        }
        let offset = args.offset.0;
        let instance = args.instance.map(|a| a.0);
        let address = match self {
            Self::Live(live) => {
                live.verify()?;
                let (base, offset) = if let Some(name) = name {
                    let (base, offset) =
                        symbols::symbol_module_offset(live.pid, id, name, instance, offset)?;
                    (Some(base), offset)
                } else {
                    (instance, offset)
                };
                symbols::resolve_module_offset(&live.root, id, offset, false, base)?
            }
            Self::Core(core) => core.resolve_storage(id, name, offset, instance)?,
        };
        // Module paths and build IDs share the underlying symbol filter. Verify the build explicitly.
        let verified = self.storage_location(address)?;
        if !verified
            .as_ref()
            .map(|v| v.build_id.as_str())
            .is_some_and(|actual| actual.eq_ignore_ascii_case(id))
        {
            return Err(error(
                "storage rule build ID mismatch; verify or migrate the rule",
            ));
        }
        Ok(VAddr(address))
    }
    pub fn inspect_resource_pressure(&mut self, args: ResourcePressureArgs) -> Result<Pressure> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::pressure(
            &live.root, args.tid,
        ))
    }
    pub fn inspect_rtti_type_name(&mut self, args: RttiTypeNameArgs) -> Result<Option<String>> {
        let name = args.encoded.as_str();
        if name.is_empty()
            || name.len() > 1024
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$'))
        {
            return Ok(None);
        }
        let decoded = crate::cpp_names::names(&format!("_ZTI{name}")).demangled_name;
        Ok(decoded
            .as_deref()
            .and_then(|s| s.strip_prefix("typeinfo for "))
            .map(String::from))
    }
    pub fn inspect_resource_ipc(&mut self, _args: ResourceIpcArgs) -> Result<Ipc> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::ipc(&live.root))
    }
    pub fn inspect_resource_locks(&mut self, args: ResourceLocksArgs) -> Result<Locks> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::locks(
            &live.root, args.fd,
        ))
    }
    pub fn inspect_resource_context(
        &mut self,
        _args: ResourceContextArgs,
    ) -> Result<ContextReport> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::context(&live.root))
    }
    pub fn inspect_resource_thread(&mut self, args: ResourceThreadArgs) -> Result<ThreadReport> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::thread(&live.root, args.tid)
    }
    pub fn inspect_resource_mapping(
        &mut self,
        args: ResourceMappingArgs,
    ) -> Result<Option<ResourceMap>> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::mapping(&live.root, args.address.0, args.pages)
    }
    pub fn inspect_resource_fds(&mut self, args: ResourceFdsArgs) -> Result<Descriptors> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::descriptors(&live.root, args.fd)
    }
    pub fn inspect_mappings(&mut self, _args: MappingsArgs) -> Result<Vec<Mapping>> {
        match self {
            Self::Live(live) => live.mappings(),
            Self::Core(core) => Ok(core.session_mappings()),
        }
    }
    pub fn inspect_data_at(&mut self, args: DataAtArgs) -> Result<Option<Data>> {
        let address = args.address.0;
        let deadline = Instant::now() + Duration::from_millis(200);
        match self {
            Self::Core(c) => Ok(c.data_at(address, deadline)),
            Self::Live(l) => {
                l.verify()?;
                Ok(symbols::symbol_at(l.pid, address)?.and_then(|hit| {
                    let AddressMatch::Symbol(hit) = hit else {
                        return None;
                    };
                    symbols::inspect::live_data_at(&l.root, &l.trace, address, &hit, deadline)
                }))
            }
        }
    }
    pub fn inspect_snapshot(
        &mut self,
        args: aidbg_model::native::SessionSnapshotRequest,
    ) -> Result<Snapshot> {
        self.snapshot(args)
    }
    pub fn inspect_snapshot_symbols(&mut self, args: SnapshotSymbolsArgs) -> Result<Snapshot> {
        self.snapshot_symbols(args.snapshot_id.as_str())
    }
    pub fn inspect_read(&mut self, args: ReadArgs, prefix: bool) -> Result<Read> {
        let length = usize::try_from(args.length)?;
        let address = args.address.0;
        if length > MAX_MEMORY || address.checked_add(length as u64).is_none() {
            return Err(error("memory read exceeds the maximum range"));
        }
        let result = if prefix {
            self.read_prefix(address, length)
        } else {
            self.read(address, length)
        };
        match result {
            Ok(bytes) => Ok(Read::Bytes(Bytes(bytes))),
            Err(err) if args.format => {
                if let Self::Live(live) = self {
                    live.verify()?;
                }
                let local = err.is::<crate::unwind::MissingMemory>()
                    || err.downcast_ref::<nix::errno::Errno>().is_some_and(|code| {
                        matches!(*code, nix::errno::Errno::EFAULT | nix::errno::Errno::EIO)
                    })
                    || err
                        .downcast_ref::<crate::Diagnostic>()
                        .is_some_and(|diagnostic| diagnostic.code == "CORE_MEMORY_MISSING");
                let message = err.to_string();
                if local || message.starts_with("short remote read:") {
                    Ok(Read::Unreadable {
                        unreadable: message,
                    })
                } else {
                    Err(err)
                }
            }
            Err(err) => Err(err),
        }
    }
    pub fn inspect_xref(&mut self, args: XrefArgs) -> Result<Xref> {
        let request = SearchMemoryRequest {
            pointer_value: Some(args.address.0),
            start: args.start.map(|v| v.0),
            end: args.end.map(|v| v.0),
            resume_from: args.resume_from.map(|v| v.0),
            instruction_references: args.instruction_references,
            alignment: args.alignment,
            limit: args.limit,
            max_scan_bytes: args.max_scan_bytes,
            ..Default::default()
        };
        match self {
            Self::Live(live) => {
                live.verify()?;
                core::memory::search_live(live.pid, &request)
            }
            Self::Core(core) => core.search_memory(&request),
        }
    }
    pub fn inspect_write(&mut self, args: WriteArgs) -> Result<()> {
        let bytes = args.bytes.0;
        if bytes.len() > MAX_MEMORY {
            return Err(error("memory write exceeds the maximum range"));
        }
        self.write(args.address.0, &bytes)?;
        Ok(())
    }
    pub fn inspect_registers(&mut self, args: RegistersArgs) -> Result<Registers> {
        match self {
            Self::Live(live) => {
                live.with_stopped(args.tid, |_| regs::api_read(args.tid, args.full))
            }
            Self::Core(core) => core.session_registers(args.tid, args.full),
        }
    }
    pub fn inspect_write_registers(&mut self, args: WriteRegistersArgs) -> Result<()> {
        self.live()?
            .with_stopped(args.tid, |_| regs::api_write(args.tid, &args.values))?;
        Ok(())
    }
    pub fn inspect_locals(&mut self, args: LocalsArgs) -> Result<Vec<aidbg_model::Variable>> {
        match self {
            Self::Live(live) => {
                let tid = args.tid;
                live.with_stopped(tid, |live| {
                    let values =
                        live.frame_values(regs::read(tid)?.stack, Instant::now() + DEADLINE)?;
                    Ok(values.visible())
                })
            }
            Self::Core(core) => Ok(core
                .session_top_values(args.tid, Instant::now() + DEADLINE)?
                .visible()),
        }
    }
    pub fn inspect_eval(&mut self, args: EvalArgs) -> Result<Evaluation> {
        let text = args.expr.as_str();
        let tid = args.tid;
        let frame = args.frame as usize;
        if let Some((name, arguments)) = inferior_expression(text) {
            if frame != 0 {
                return Err(error(
                    "Inferior function calls require frame 0. Select frame 0 to call a function.",
                ));
            }
            return self.evaluate_call(tid, name, &arguments);
        }
        match self {
            Self::Live(live) => {
                live.with_stopped(tid, |live| live.evaluate(tid, text.into(), frame))
            }
            Self::Core(core) => core.inspect(
                text,
                &format!("session-core:{tid}:{frame}"),
                Instant::now() + DEADLINE,
                None,
            ),
        }
    }
    pub fn inspect_type_of_var(&mut self, args: TypeOfVarArgs) -> Result<VariableType> {
        let name = Some(args.name.as_str())
            .filter(|name| !name.is_empty() && name.len() <= 1024)
            .ok_or_else(|| error("expected a variable name"))?;
        let tid = args.tid.unwrap_or_else(|| self.pid());
        let index = args.frame.unwrap_or_default() as usize;
        let local_only = args.local_only;
        let deadline = Instant::now() + DEADLINE;
        let graph = match self {
            Self::Live(live) => live.with_stopped(tid, |live| {
                let Some(registers) = live.frame_registers(tid, index, deadline)? else {
                    return Ok(None);
                };
                let pc = registers.get(regs::PC)?;
                for attached in live.dwarf.iter().rev() {
                    if let Some(link) = attached.link_address(pc)
                        && let Some(graph) = attached.image.scoped_variable_type_graph(
                            name,
                            Some(link),
                            local_only,
                            deadline,
                        )?
                    {
                        return Ok(Some(graph));
                    }
                }
                symbols::inspect::variable_type_at_pc(&live.root, pc, name, local_only, deadline)
            }),
            Self::Core(core) => core.session_variable_type(tid, index, name, local_only, deadline),
        };
        match graph {
            Ok(graph) => Ok(VariableType {
                graph,
                diagnostic: None,
            }),
            Err(err) if symbols::inspect::variable_query_limited(err.as_ref()) => {
                Ok(VariableType {
                    graph: None,
                    diagnostic: Some(format!("typeOfVar({name}): {err}")),
                })
            }
            Err(err) => Err(err),
        }
    }
    pub fn inspect_pause(&mut self, args: PauseArgs) -> Result<Vec<i32>> {
        self.live()?.pause(args.tid.id())
    }
    pub fn inspect_continue(&mut self, args: ContinueArgs) -> Result<()> {
        self.live()?.continue_threads(args.tid.id())?;
        Ok(())
    }
    pub fn inspect_catch_syscall(&mut self, args: CatchSyscallArgs) -> Result<()> {
        let scope = args.tid.id();
        let live = self.live()?;
        let update = |live: &mut Live| {
            if args.phase.is_none() {
                live.syscall_catches.remove(&scope);
                if let Some(tid) = scope {
                    live.trace.syscall_threads.remove(&tid);
                    if !live.trace.syscall_all {
                        live.syscall_entries.remove(&tid);
                    }
                } else {
                    live.trace.syscall_all = false;
                    live.syscall_entries
                        .retain(|tid, _| live.trace.syscall_threads.contains(tid));
                }
            } else {
                let catch = crate::script::session::syscalls::Catch::parse(&args)?;
                if live.syscall_catches.is_empty() {
                    crate::script::session::syscalls::verify_supported(scope.unwrap_or(live.pid))?;
                }
                live.syscall_catches.insert(scope, catch);
                if let Some(tid) = scope {
                    live.trace.syscall_threads.insert(tid);
                } else {
                    live.trace.syscall_all = true;
                }
            }
            Ok(())
        };
        match scope {
            Some(tid) => live.with_stopped(tid, update),
            None => live.with_frozen(update),
        }
    }
    pub fn inspect_syscall(&mut self, args: SyscallArgs) -> Result<Vec<i64>> {
        Ok(vec![self.live()?.syscall(
            args.tid,
            args.number.0,
            &args.args.iter().map(|v| v.0).collect::<Vec<_>>(),
        )? as i64])
    }
    pub fn inspect_stdio(&mut self, args: StdioArgs) -> Result<Stdio> {
        let live = self.live()?;
        let io = live.trace.stdio.as_mut().ok_or_else(|| {
            error("NotSupport: process I/O is only available for launched targets")
        })?;
        Ok(match Some(args.operation.as_str()) {
            Some("stdout") => io.read(0),
            Some("stderr") => io.read(1),
            Some("combined") => io.read(2),
            Some("write") => Stdio::Written(
                io.write(
                    args.data
                        .as_deref()
                        .ok_or_else(|| error("stdin accepts a string"))?,
                )?
                .try_into()?,
            ),
            Some("close") => {
                io.close_input();
                Stdio::Closed
            }
            _ => return Err(error("unknown process I/O operation")),
        })
    }
    pub fn inspect_prepare_scratch_pad(&mut self, _args: PrepareScratchPadArgs) -> Result<()> {
        self.live()?.prepare_scratch(None)?;
        Ok(())
    }
    pub fn inspect_allocate(&mut self, args: AllocateArgs) -> Result<VAddr> {
        Ok(VAddr(self.live()?.memory_operation(
            args.tid,
            MemoryAction::Allocate(args),
        )?))
    }
    pub fn inspect_free(&mut self, args: FreeArgs) -> Result<()> {
        self.live()?
            .memory_operation(args.tid, MemoryAction::Free(args))?;
        Ok(())
    }
    pub fn inspect_protect(&mut self, args: ProtectArgs) -> Result<()> {
        self.live()?
            .memory_operation(args.tid, MemoryAction::Protect(args))?;
        Ok(())
    }
    pub fn inspect_call(&mut self, args: CallArgs) -> Result<Bytes> {
        self.live()?.call(args.tid, &args)
    }
    pub fn inspect_prepare(&mut self, _args: PrepareArgs) -> Result<()> {
        if let Self::Live(live) = self {
            live.verify()?;
            symbols::inspect::warm_dwarf(live.pid);
            live.prepare_scratch(None)?;
        }
        Ok(())
    }
    pub fn inspect_line_to_addr(&mut self, args: LineToAddrArgs) -> Result<Option<VAddr>> {
        let file = Path::new(args.file.as_str());
        let line = args.line;
        if file.as_os_str().is_empty() || file.as_os_str().len() > 4096 || line == 0 {
            return Err(error("expected a source path and a positive line number"));
        }
        let address = match self {
            Self::Live(live) => {
                live.verify()?;
                let mut attached_addresses = BTreeSet::new();
                for attached in &live.dwarf {
                    for link in attached.image.line_addresses(file, line)? {
                        attached_addresses.extend(attached.runtime_address(link));
                    }
                }
                if !attached_addresses.is_empty() {
                    return Ok((attached_addresses.len() == 1)
                        .then(|| VAddr(*attached_addresses.first().unwrap())));
                }
                match symbols::breakpoint_line(&live.root, file, line, None, None) {
                    Ok(site) => Some(site.address),
                    Err(err)
                        if err
                            .downcast_ref::<crate::Diagnostic>()
                            .is_some_and(|diagnostic| diagnostic.code == "LINE_UNAVAILABLE") =>
                    {
                        None
                    }
                    Err(err) => return Err(err),
                }
            }
            Self::Core(core) => core.script_line_address(file, line)?,
        };
        Ok(address.map(VAddr))
    }
    pub fn inspect_list_source(&mut self, args: ListSourceArgs) -> Result<Option<Listing>> {
        let radius = u64::from(args.radius.unwrap_or(5));
        if radius > 50 {
            return Err(error("source context must be between 0 and 50 lines"));
        }
        list_source(
            self.source_location(args.address.0)?,
            radius,
            &args.source_paths,
        )
    }
    pub fn inspect_address(&mut self, args: AddressArgs) -> Result<VAddr> {
        Ok(VAddr(self.resolve_at(&args.at)?))
    }
    pub fn inspect_symbol_page(&mut self, args: SymbolPageArgs) -> Result<SymbolPage> {
        let cursor = args.cursor.unwrap_or_default();
        let (items, next) = match self {
            Self::Live(l) => {
                l.verify()?;
                symbols::script_page::live(l.pid, cursor)?
            }
            Self::Core(c) => c.script_symbols(cursor)?,
        };
        Ok(SymbolPage { items, next })
    }
    pub fn inspect_linked_symbols(&mut self, _: LinkedSymbolsArgs) -> Result<Vec<SymbolInfo>> {
        match self {
            Self::Live(l) => {
                l.verify()?;
                Ok(l.linked
                    .iter()
                    .flat_map(|(_, s)| s.iter().cloned())
                    .collect())
            }
            Self::Core(_) => Ok(vec![]),
        }
    }
    pub fn inspect_exact_symbols(&mut self, args: ExactSymbolsArgs) -> Result<Vec<SymbolInfo>> {
        self.symbols(&args.name, SymbolMatch::Exact, 2)
    }
    pub fn inspect_same_name_symbols(
        &mut self,
        args: SameNameSymbolsArgs,
    ) -> Result<Vec<SymbolInfo>> {
        self.with_symbol_lookup(|l| l.all_named(&args.name, args.limit))
    }
    pub fn inspect_add_point(&mut self, args: AddPointArgs) -> Result<VAddr> {
        let address = self.resolve_at(&args.at)?;
        self.live()?
            .add_point(args.id, args.kind.as_str(), address, &args)?;
        Ok(VAddr(address))
    }
    pub fn inspect_point(&mut self, args: PointArgs) -> Result<()> {
        let live = self.live()?;
        let id = args.id;
        let remove = args.remove;
        let enable = args.enable;
        if live.pending_points.contains_key(&id) {
            if !enable && live.points.contains_key(&id) {
                live.update_point(id, None)?;
            }
            if remove {
                live.pending_points.remove(&id);
            } else {
                let pending = live.pending_points.get_mut(&id).unwrap();
                pending.enabled = enable;
                if !enable {
                    pending.site = None;
                } else {
                    live.refresh_pending_points()?;
                }
            }
            return Ok(());
        }
        let existing = live
            .points
            .get(&id)
            .copied()
            .ok_or_else(|| error("breakpoint no longer exists"))?;
        if enable
            && !existing.active
            && existing.kind == Kind::Software
            && live.points.values().any(|point| {
                point.active && point.address == existing.address && point.kind == Kind::Software
            })
        {
            return Err(error(
                "a software breakpoint is already installed at this address",
            ));
        }
        live.update_point(
            id,
            (!remove).then_some(Point {
                active: enable,
                ..existing
            }),
        )?;
        Ok(())
    }
    pub fn inspect_add_pending_point(&mut self, args: AddPendingPointArgs) -> Result<()> {
        let live = self.live()?;
        let id = args.id;
        let name = Some(args.name.as_str())
            .filter(|name| !name.is_empty() && name.len() <= 1024)
            .ok_or_else(|| error("expected a symbol name of up to 1024 bytes"))?;
        let module = args.module;
        live.register_pending_point(id, name, module)?;
        Ok(())
    }
    pub fn inspect_pending_point_address(
        &mut self,
        args: PendingPointAddressArgs,
    ) -> Result<Option<VAddr>> {
        Ok(self
            .live()?
            .pending_points
            .get(&args.id)
            .and_then(|p| p.site.as_ref())
            .map(|s| VAddr(s.address)))
    }
    pub fn inspect_step_pc(&mut self, args: StepPcArgs) -> Result<VAddr> {
        self.live()?
            .with_stopped(args.tid, |l| Ok(VAddr(l.step_position(args.tid)?.0)))
    }
    pub fn inspect_step(&mut self, args: StepArgs) -> Result<StepResult> {
        let live = self.live()?;
        let tid = args.tid;
        live.stop_sequences.remove(&tid);
        live.step(tid, &args)
    }
    pub fn inspect_record_branch(&mut self, args: RecordBranchArgs) -> Result<()> {
        let tid = args.tid;
        let live = self.live()?;
        let identity = live.identity(tid)?;
        live.branch_record.insert(tid, (identity, args.all_reg));
        Ok(())
    }
    pub fn inspect_prevent_other_stops(&mut self, args: PreventOtherStopsArgs) -> Result<()> {
        let tid = args.tid;
        let live = self.live()?;
        if live.callbacks.contains(&tid) {
            live.suppress.insert(tid);
        }
        Ok(())
    }
    pub fn inspect_link_obj_at(&mut self, args: LinkObjAtArgs) -> Result<()> {
        if let Self::Core(_) = self {
            return Err(error("NotSupport: linking requires a live target"));
        }
        let path = Path::new(args.path.as_str());
        let base = args.address.0;
        let (image, symbols) = crate::script::session::link::relocate(path, base, |name| {
            let rows = self.symbols(name, SymbolMatch::Exact, 2)?;
            match rows.as_slice() {
                [] => Ok(None),
                [symbol] => Ok(Some(symbol.address.0)),
                _ => Err(error(format!("ambiguous external object symbol {name}"))),
            }
        })?;
        let live = self.live()?;
        let end = base + image.len() as u64;
        live.with_frozen(|live| {
            if !modules::mapping_at(&live.root, base)?
                .is_some_and(|map| map.perms.as_bytes().get(1) == Some(&b'w') && end <= map.end)
            {
                return Err(error(
                    "linked object must fit in one writable target mapping",
                ));
            }
            live.trace.write_memory(base, &image)?;
            live.linked
                .retain(|(range, _)| range.end <= base || range.start >= end);
            live.linked.push((base..end, symbols.into()));
            Ok(())
        })?;
        Ok(())
    }
    pub fn inspect_coredump(
        &mut self,
        args: CoredumpArgs,
        state_dir: &Path,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        let path = Path::new(args.path.as_str());
        self.live()?
            .coredump(path, args.kind.as_str(), state_dir, cancelled)?;
        Ok(())
    }
    pub fn inspect_attach_btf(&mut self, args: AttachBtfArgs) -> Result<BtfInfo> {
        let file = args.file.as_str();
        match self {
            Self::Core(core) => core.attach_btf(Path::new(file)),
            Self::Live(_) => Err(error("NotSupport: BTF requires a core target")),
        }
    }
    pub fn inspect_btf_type_by_id(&mut self, args: BtfTypeByIdArgs) -> Result<Graph> {
        let id = args.id;
        let source = args.source.as_str();
        match self {
            Self::Core(core) => core.btf_type_by_id(id, source),
            Self::Live(_) => Err(error("NotSupport: BTF requires a core target")),
        }
    }
    pub fn inspect_from_btf(&mut self, args: FromBtfArgs) -> Result<Graph> {
        self.type_source().resolve_btf_type(&args.name)
    }
    pub fn inspect_attach_dwarf(&mut self, args: AttachDwarfArgs) -> Result<()> {
        let file = Some(args.file.as_str())
            .filter(|file| !file.is_empty())
            .ok_or_else(|| error("expected DWARF file path"))?;
        let path = fs::canonicalize(file)?;
        let dwarf = match self {
            Self::Live(live) => {
                live.verify()?;

                crate::script::session::dwarf::AttachedDwarf::load(
                    path.clone(),
                    args.position.as_ref(),
                    |object, path| {
                        crate::script::session::dwarf::infer_bias(
                            &live.root,
                            object,
                            path,
                            Instant::now() + DEADLINE,
                        )
                    },
                )?
            }
            Self::Core(core) => crate::script::session::dwarf::AttachedDwarf::load(
                path.clone(),
                args.position.as_ref(),
                |object, path| core.infer_dwarf_bias(object, path),
            )?,
        };
        let mut core_guard;
        let files = match self {
            Self::Live(live) => &mut live.dwarf,
            Self::Core(core) => {
                core_guard = core
                    .attached_dwarf
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                &mut *core_guard
            }
        };
        if files.len() >= 8 && !files.iter().any(|d| d.image.path == path) {
            return Err(error("too many attached DWARF files"));
        }
        files.retain(|dwarf| dwarf.image.path != path);
        files.push(dwarf);
        Ok(())
    }
    pub fn inspect_from_dwarf(&mut self, args: FromDwarfArgs) -> Result<Graph> {
        self.type_source().resolve_dwarf_type(&args.name)
    }
    pub fn inspect_types(&mut self, args: TypesArgs) -> Result<Types> {
        let offset = args.offset.unwrap_or(0) as usize;
        let rows = self.type_source().type_graphs(
            args.pattern.as_deref().unwrap_or("*"),
            symbols::inspect::type_graph::TypeNameMatch::from_exact(args.exact),
            !args.types_only,
            offset,
            33,
            args.module.as_deref(),
        )?;
        let next_offset = (rows.len() > 32).then_some((offset + 32) as u32);
        let items = rows
            .into_iter()
            .take(32)
            .map(|(name, graph)| {
                Ok(TypeItem {
                    name,
                    module: graph.module.clone(),
                    size: graph
                        .size()
                        .map(|s| aidbg_model::JsInt::try_from(s as i64))
                        .transpose()?,
                    graph,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Types { items, next_offset })
    }
    fn resolve_at(&self, at: &At) -> Result<u64> {
        match at {
            At::Address(v) => Ok(v.0),
            At::Name(s) => self.address_text(s),
        }
    }
}
