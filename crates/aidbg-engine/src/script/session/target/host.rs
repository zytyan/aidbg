use super::api::Read;
use super::api::*;
use super::*;
use aidbg_model::{Bytes, VAddr};
impl Target {
    pub fn inspect_identity(&self, tid: i32) -> Result<u64> {
        match self {
            Self::Live(live) => live.identity(tid),
            Self::Core(core) => {
                if core.has_thread(tid) {
                    // Core threads are immutable within a target generation.
                    Ok(tid as u64)
                } else {
                    Err(error("thread no longer exists"))
                }
            }
        }
    }
    // A ptrace-stopped callback owns this particular thread instance. Ordinary
    // running handles still check /proc for exits not yet observed by waitpid.
    pub fn inspect_checked_identity(&mut self,tid:i32)->Result<u64> {
        let id=self.inspect_identity(tid)?;
        if let Self::Live(live)=self && live.thread_running(tid)
            && self.thread_status(tid)=="Unexists" {return Err(error("thread no longer exists"))}
        Ok(id)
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
    pub fn inspect_resource_pressure(&mut self, tid: i32) -> Result<Pressure> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::pressure(
            &live.root, tid,
        ))
    }
    pub fn inspect_rtti_type_name(&mut self, encoded: &str) -> Result<Option<String>> {
        let name = encoded;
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
    pub fn inspect_resource_ipc(&mut self) -> Result<Ipc> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::ipc(&live.root))
    }
    pub fn inspect_resource_locks(&mut self, fd: u32) -> Result<Locks> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::locks(
            &live.root, fd,
        ))
    }
    pub fn inspect_resource_context(
        &mut self) -> Result<ContextReport> {
        let live = self.live()?;
        live.verify()?;
        Ok(crate::script::session::resources::context(&live.root))
    }
    pub fn inspect_resource_thread(&mut self, tid: i32) -> Result<ThreadReport> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::thread(&live.root, tid)
    }
    pub fn inspect_resource_mapping(
        &mut self,
        address: VAddr, pages: bool,
    ) -> Result<Option<ResourceMap>> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::mapping(&live.root, address.0, pages)
    }
    pub fn inspect_resource_fds(&mut self, fd: Option<u32>) -> Result<Descriptors> {
        let live = self.live()?;
        live.verify()?;
        crate::script::session::resources::descriptors(&live.root, fd)
    }
    pub fn inspect_mappings(&mut self) -> Result<Vec<Mapping>> {
        match self {
            Self::Live(live) => live.mappings(),
            Self::Core(core) => Ok(core.session_mappings()),
        }
    }
    pub fn inspect_data_at(&mut self, address: VAddr) -> Result<Option<Data>> {
        let address = address.0;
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
        self.inspected_bytes(result,args.format)
    }

    pub fn inspect_plan(&self, base:u64, fields:Vec<(u32,u32)>, format:bool) -> Result<Read> {
        if fields.len() > 256 { return Err(error("too many record fields")); }
        let mut plan = ReadPlan::default();
        for (offset,len) in fields {
            let at = base.checked_add(offset.into()).ok_or("record address overflow")?;
            plan.push(at,len as usize)?;
        }
        self.inspected_bytes(plan.read(self),format)
    }

    fn inspected_bytes(&self, result:Result<Vec<u8>>, format:bool) -> Result<Read> {
        match result {
            Ok(bytes) => Ok(Read::Bytes(Bytes(bytes))),
            Err(err) if format => {
                if let Self::Live(live) = self {
                    live.verify()?;
                }
                let local = err.is::<crate::unwind::MissingMemory>()
                    || err.downcast_ref::<nix::errno::Errno>().is_some_and(|code| {
                        matches!(*code, nix::errno::Errno::EFAULT | nix::errno::Errno::EIO)
                    })
                    || err
                        .downcast_ref::<aidbg_model::ModelError>()
                        .is_some_and(|diagnostic| diagnostic.code.as_deref() == Some("CORE_MEMORY_MISSING"));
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
    pub fn inspect_registers(&mut self, tid: i32, full: bool) -> Result<Registers> {
        match self {
            Self::Live(live) => {
                live.with_stopped(tid, |_| regs::api_read(tid, full))
            }
            Self::Core(core) => core.session_registers(tid, full),
        }
    }
    pub fn inspect_write_registers(&mut self, tid: i32, values: Registers) -> Result<()> {
        let live = self.live()?;
        live.require_idle_call()?;
        if live.thread_running(tid) || !(live.held(tid)) {
            return Err(error("writeRegisters requires a controlled stop on this thread"));
        }
        regs::api_write(tid, &values)
    }
    pub fn inspect_locals(&mut self, tid: i32) -> Result<Vec<aidbg_model::Variable>> {
        if let Some(resolve)=self.running_locals(tid)? {return resolve()}
        match self {
            Self::Live(live) => {
                live.with_stopped(tid, |live| {
                    let values =
                        live.frame_values(regs::read(tid)?.stack, Instant::now() + DEADLINE)?;
                    Ok(values.visible())
                })
            }
            Self::Core(core) => Ok(core
                .session_top_values(tid, Instant::now() + DEADLINE)?
                .visible()),
        }
    }
    pub fn inspect_eval(&mut self, args: EvalArgs) -> Result<Evaluation> {
        self.eval_bound(&args,&Default::default(),false)?.result.ok_or_else(||error("missing read-only result"))
    }
    pub fn inspect_type_of_var(&mut self, args: TypeOfVarArgs) -> Result<VariableType> {
        self.prepare_variable_type(args)?()
    }

    pub fn prepare_variable_type(&mut self, args: TypeOfVarArgs) -> Result<Query<VariableType>> {
        let name = args.name;
        if name.is_empty() || name.len() > 1024 { return Err(error("expected a variable name")); }
        let tid = args.tid.unwrap_or_else(|| self.pid());
        let index = args.frame.unwrap_or_default() as usize;
        let types = self.c_types();
        let declared = if args.local_only { None } else {
            types.declared(aidbg_model::TypeOrigin::Global, &name)
        };
        let local_only = args.local_only || declared.is_some();
        match self {
            Self::Live(live) => {
                let pc = live.with_stopped(tid, |live| {
                    live.frame_registers(tid, index, Instant::now() + DEADLINE)?
                        .map(|r| r.get(regs::PC)).transpose()
                })?;
                Ok(live.symbol_query(move |symbols| {
                    let graph = match pc {
                        Some(pc) => symbols.variable_type(pc, &name, local_only),
                        None => Ok(None),
                    };
                    Self::variable_result(&name, graph.map(|local|local.map(|g|types.prefer(g)).or(declared)))
                }))
            }
            Self::Core(core) => {
                let core = Arc::clone(core);
                Ok(Box::new(move || Self::variable_result(&name, core.session_variable_type(
                    tid, index, &name, local_only, Instant::now() + DEADLINE, false,
                ).map(|local|local.map(|g|types.prefer(g)).or(declared)))))
            }
        }
    }

    fn variable_result(name: &str, graph: Result<Option<Graph>>) -> Result<VariableType> {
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
    pub fn inspect_syscall(&mut self, args: SyscallArgs) -> Result<()> {
        self.live()?.start_syscall(
            args.tid,
            args.number.0,
            &args.args.iter().map(|v| v.0).collect::<Vec<_>>(),
        )
    }
    pub fn inspect_stdio(&mut self, args: StdioArgs) -> Result<Stdio> {
        let live = self.live()?;
        let io = live.trace.stdio.as_mut().ok_or_else(|| {
            crate::unsupported("process I/O is only available for launched targets")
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
    pub fn inspect_prepare_scratch_pad(&mut self) -> Result<()> {
        let live = self.live()?;
        live.auto_scratch = true;
        live.prepare_scratch(None)?;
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
    pub fn inspect_call(&mut self, args: CallArgs) -> Result<()> {
        self.live()?.start_call(args.tid, &args, None)
    }
    pub fn inspect_preload_dwarf(&mut self) -> Result<()> {
        if let Self::Live(live) = self {
            live.verify()?;
            symbols::inspect::warm_dwarf(live.pid);
        }
        Ok(())
    }
    pub fn inspect_line_to_addr(&mut self, file: &str, line: u64) -> Result<Option<VAddr>> {
        let file = Path::new(file);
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
                            .downcast_ref::<aidbg_model::ModelError>()
                            .is_some_and(|diagnostic| diagnostic.code.as_deref() == Some("LINE_UNAVAILABLE")) =>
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
            radius,
            &args.source_paths,
        )
    }
    pub fn inspect_address(&mut self, at: At) -> Result<VAddr> {
        Ok(VAddr(self.resolve_at(&at)?))
    }
    pub fn inspect_symbol_page(&mut self, cursor: Option<Cursor>) -> Result<SymbolPage> {
        let cursor = cursor.unwrap_or_default();
        let (items, next) = match self {
            Self::Live(l) => {
                l.verify()?;
                symbols::script_page::live(l.pid, cursor)?
            }
            Self::Core(c) => c.script_symbols(cursor)?,
        };
        Ok(SymbolPage { items, next })
    }
    pub fn inspect_linked_symbols(&mut self) -> Result<Vec<SymbolInfo>> {
        match self {
            Self::Live(l) => {
                l.verify()?;
                Ok(l.extra_symbols()
                    .iter()
                    .flat_map(|s| s.iter().cloned())
                    .collect())
            }
            Self::Core(_) => Ok(vec![]),
        }
    }
    pub fn inspect_exact_symbols(&mut self, name: &str) -> Result<Vec<SymbolInfo>> {
        self.symbols(name, SymbolMatch::Exact, 2)
    }
    pub fn inspect_same_name_symbols(
        &mut self,
        name: &str, limit: u32,
    ) -> Result<Vec<SymbolInfo>> {
        self.with_symbol_lookup(|l| l.all_named(name, limit))
    }
    pub fn inspect_add_point(&mut self, args: AddPointArgs) -> Result<VAddr> {
        let address = self.resolve_at(&args.at)?;
        self.live()?
            .add_point(args.id, args.kind.as_str(), address, &args)?;
        Ok(VAddr(address))
    }
    pub fn inspect_group(&mut self,args:AddPointArgs,sites:Vec<VAddr>)->Result<()> {
        let live=self.live()?;
        if sites.is_empty() || sites.len()>256 || args.id==0 || live.has_point(args.id) {
            return Err(error("expected 1..256 distinct breakpoint locations and a fresh ID"));
        }
        if !matches!(args.kind.as_str(),"software_breakpoint"|"hardware_breakpoint") {
            return Err(error("expected a code breakpoint"));
        }
        live.with_frozen(|live| {
            let mut installed=Vec::new();
            let mut private=u32::MAX;
            for site in sites {
                // Internal site IDs never escape in status, events or management commands.
                while live.has_point(private) { private-=1; }
                let id=if installed.is_empty(){args.id}else{private};
                if let Err(issue)=live.add_point(id,&args.kind,site.0,&args) {
                    let mut cleanup=Ok(());
                    for id in installed.into_iter().rev() {
                        cleanup=cleanup.and(live.update_point(id,None));
                    }
                    cleanup?;
                    return Err(issue)
                }
                installed.push(id);
            }
            Ok(())
        })
    }
    pub fn inspect_point(&mut self, args: PointArgs) -> Result<()> {
        let live = self.live()?;
        let id = args.id;
        let remove = args.remove;
        let enable = args.enable;
        if live.pending_points.contains_key(&id) {
            if remove {
                return live.remove_pending_point(id);
            }
            if !enable && live.points.contains_key(&id) {
                live.update_point(id, None)?;
            }
            let pending = live.pending_points.get_mut(&id).unwrap();
            pending.enabled = enable;
            if !enable {
                pending.site = None;
            } else {
                live.refresh_pending_points()?;
            }
            return Ok(());
        }
        live.change_group(id,remove,enable)
    }
    pub fn inspect_add_pending_point(&mut self, args: AddPendingPointArgs) -> Result<()> {
        let live = self.live()?;
        let id = args.id;
        let name = Some(args.name.as_str())
            .filter(|name| !name.is_empty() && name.len() <= 1024)
            .ok_or_else(|| error("expected a symbol name of up to 1024 bytes"))?;
        let module = args.module;
        live.register_pending_point(id, name, module, args.temporary)?;
        Ok(())
    }
    pub fn inspect_pending_point_address(
        &mut self,
        id: u32,
    ) -> Result<Option<VAddr>> {
        Ok(self
            .live()?
            .pending_points
            .get(&id)
            .and_then(|p| p.site.as_ref())
            .map(|s| VAddr(s.address)))
    }
    pub fn inspect_step_pc(&mut self, tid: i32) -> Result<VAddr> {
        self.live()?
            .with_stopped(tid, |l| Ok(VAddr(l.step_position(tid)?.0)))
    }
    pub fn inspect_step(&mut self, args: StepArgs) -> Result<StepResult> {
        let live = self.live()?;
        let tid = args.tid;
        if let Some(t) = live.trace.threads.get_mut(&tid) { t.control.sequences.clear(); }
        live.step(tid, &args)
    }
    pub fn inspect_prevent_other_stops(&mut self, tid: i32) -> Result<()> {
        let live = self.live()?;
        if live.in_callback(tid) {
            live.trace.threads.get_mut(&tid).unwrap().control.suppress();
        }
        Ok(())
    }
    pub fn inspect_link_obj_at(&mut self, path: &str, address: VAddr) -> Result<()> {
        if let Self::Core(_) = self {
            return Err(crate::unsupported("linking requires a live target"));
        }
        let path = Path::new(path);
        let base = address.0;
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
    ) -> Result<Query<()>> {
        self.live()?.coredump(Path::new(&args.path), &args.kind, state_dir, cancelled)
    }
    pub fn inspect_attach_btf(&mut self, file: &str) -> Result<BtfInfo> {
        match self {
            Self::Core(core) => core.attach_btf(Path::new(file)),
            Self::Live(_) => Err(crate::unsupported("BTF requires a core target")),
        }
    }
    pub fn inspect_btf_type_by_id(&mut self, id: u32, source: &str) -> Result<Graph> {
        match self {
            Self::Core(core) => core.btf_type_by_id(id, source),
            Self::Live(_) => Err(crate::unsupported("BTF requires a core target")),
        }
    }
    pub fn install_dwarf(&mut self, dwarf:crate::script::session::dwarf::AttachedDwarf)->Result<()> {
        let path = dwarf.image.path.clone();
        if let Self::Live(live)=self {live.verify()?;}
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
    pub fn resolve_at(&self, at: &At) -> Result<u64> {
        match at {
            At::Address(v) => Ok(*v),
            At::Name(s) => Ok(self.named_symbol(s)?.address.0),
        }
    }
}

impl LiveSymbols<'_> {
    fn variable_type(&self, pc: u64, name: &str, local_only: bool) -> Result<Option<Graph>> {
        let deadline = Instant::now() + DEADLINE;
        for attached in self.dwarf.iter().rev() {
            if let Some(link) = attached.link_address(pc)
                && let Some(graph) = attached.image.scoped_variable_type_graph(
                    name, Some(link), local_only, deadline, false,
                )?
            {
                return Ok(Some(graph));
            }
        }
        let graph = symbols::inspect::variable_type_at_pc(self.root, pc, name, local_only, deadline)?;
        if graph.is_some() || local_only { return Ok(graph); }
        for attached in self.dwarf.iter().rev() {
            if attached.statics.iter().any(|s|s.name==name)
                && let Some(graph) = attached.image.scoped_variable_type_graph(name,None,false,deadline,false)? {
                return Ok(Some(graph));
            }
        }
        Ok(None)
    }
}

impl TypeSource {
    pub fn prepare_dwarf(&self, file:&str, position:Option<Position>) -> Result<crate::script::session::dwarf::AttachedDwarf> {
        let file = Some(file)
            .filter(|file| !file.is_empty())
            .ok_or_else(|| error("expected DWARF file path"))?;
        let path = fs::canonicalize(file)?;
        let dwarf = match self {
            Self::Live{root,start,..} => {
                if procfs::start_ticks(root).ok()!=Some(*start) {return Err(error("target process no longer exists"))}

                let mut statics = Vec::new();
                let mut file = crate::script::session::dwarf::AttachedDwarf::load(
                    path.clone(),
                    position.as_ref(),
                    |object, path| {
                        let (bias, symbols) = crate::script::session::dwarf::infer_bias(
                            root,
                            object,
                            path,
                            Instant::now() + DEADLINE,
                        )?;
                        statics = symbols;
                        Ok(bias)
                    },
                )?;
                file.statics = statics.into();
                file
            }
            Self::File(_) => return Err(error("cannot attach a debug file to another file")),
            Self::Core(core) => crate::script::session::dwarf::AttachedDwarf::load(
                path.clone(),
                position.as_ref(),
                |object, path| core.infer_dwarf_bias(object, path),
            )?,
        };
        Ok(dwarf)
    }
    pub fn inspect_types(&self, args: TypesArgs) -> Result<Types> {
        let offset = args.offset.unwrap_or(0) as usize;
        let rows = self.type_graphs(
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
                    graph: (!args.types_only).then_some(graph),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Types { items, next_offset })
    }
}
