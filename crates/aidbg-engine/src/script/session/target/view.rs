use super::{Target, api::*, regs};
use crate::into_model_error as backend;
use aidbg_model::{self as m, VAddr};
impl m::MemoryView for Target {
    fn mappings(&mut self) -> m::Result<Vec<m::Mapping>> {
        self.inspect_mappings().map_err(backend)
    }

    fn read_into(&mut self, at: VAddr, dst: &mut [u8]) -> m::Result<()> {
        Target::read_into(self, at.0, dst).map_err(backend)
    }
    fn read_prefix(&mut self, at: VAddr, max: usize) -> m::Result<Vec<u8>> {
        Target::read_prefix(self, at.0, max).map_err(backend)
    }
}
impl Target {
    fn code_dwarf(&self, at: VAddr) -> crate::Result<Option<(crate::symbols::inspect::offline::DwarfImage, u64)>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                for attached in live.dwarf.iter().rev() {
                    if let Some(link) = attached.link_address(at.0) {
                        return Ok(Some((attached.image.clone(), link)));
                    }
                }
                crate::symbols::inspect::code_dwarf(&live.root, at.0)
            }
            Self::Core(core) => core.code_dwarf(at.0),
        }
    }
}

impl m::ModuleView for Target {
    fn compilation_unit(&mut self, at: VAddr) -> m::Result<Option<m::CompilationUnit>> {
        let Some((image, link)) = self.code_dwarf(at).map_err(backend)? else { return Ok(None) };
        image.compilation_unit(link).map_err(backend)
    }
    fn lexical_scope(&mut self, at: VAddr) -> m::Result<Option<Vec<String>>> {
        let Some((image, link)) = self.code_dwarf(at).map_err(backend)? else { return Ok(None) };
        image.lexical_scope(link).map_err(backend)
    }
    fn debug_names(&mut self, sources: bool, pattern: &str) -> m::Result<Vec<String>> {
        let re = regex::Regex::new(pattern).map_err(|err| m::ModelError::new(m::ErrorKind::InvalidInput, err.to_string()))?;
        if !sources {
            use crate::symbols::inspect::type_graph::TypeNameMatch;
            return Ok(self.type_source().type_graphs(pattern, TypeNameMatch::Regex, false, 0, 513, None)
                .map_err(backend)?.into_iter().map(|(name, graph)| format!("{name} ({})", graph.module.display())).collect());
        }
        let mut files = std::collections::BTreeSet::new();
        match self {
            Self::Live(live) => {
                live.verify().map_err(backend)?;
                for attached in &live.dwarf {
                    attached.image.source_files(&re, &mut files).map_err(backend)?;
                }
                crate::symbols::inspect::live_source_files(&live.root, &re, &mut files).map_err(backend)?;
            }
            Self::Core(core) => {
                for image in core.debug_images(None).map_err(backend)? {
                    image.source_files(&re, &mut files).map_err(backend)?;
                    if files.len() >= 513 { break; }
                }
            }
        }
        Ok(files.into_iter().collect())
    }
    fn source_range(&mut self, at:VAddr) -> m::Result<Option<m::SourceRange>> {
        let Some((image,link))=self.code_dwarf(at).map_err(backend)? else {return Ok(None)};
        super::source::relocated(&image,link,at.0,std::time::Instant::now()+super::DEADLINE).map_err(backend)
    }
    fn line_locations(&mut self,file:&str,line:u64) -> m::Result<Vec<VAddr>> {
        self.inspect_line_locations(file,line).map_err(backend)
    }
    fn line_to_addr(&mut self, file: &str, line: u64) -> m::Result<Option<VAddr>> {
        self.inspect_line_to_addr(file, line).map_err(backend)
    }
    fn data_type(&mut self, at: VAddr) -> m::Result<Option<String>> {
        Ok(self
            .inspect_data_at(at)
            .map_err(backend)?
            .and_then(|d| d.r#type))
    }
    fn label(&self, at: VAddr) -> m::Result<Option<m::disassembly::Label>> {
        super::window::label(self, at).map_err(backend)
    }
    fn source_lines(&mut self, addresses: &[VAddr]) -> m::Result<Vec<Option<m::SourceLine>>> {
        let work = self
            .lookup_in_background(super::Lookup::SourceLines(
                addresses.iter().map(|a| a.0).collect(),
            ))
            .map_err(backend)?;
        match work().map_err(backend)? {
            LookupReply::Sources(rows) => Ok(rows),
            _ => Err(m::ModelError::new(
                m::ErrorKind::Backend,
                "invalid source rows",
            )),
        }
    }
    fn list_source(
        &mut self,
        location: m::SourceLine,
        before: u64,
        after: u64,
        paths: &[(String, String)],
    ) -> m::Result<Option<m::SourceListing>> {
        let source_paths = paths
            .iter()
            .map(|(from, to)| SourcePath {
                from: from.clone(),
                to: to.clone(),
            })
            .collect::<Vec<_>>();
        Ok(super::list_source(Some(location), before, after, &source_paths)
            .map_err(backend)?
            .map(|l| aidbg_model::SourceListing {
                file: l.file,
                lines: l
                    .lines
                    .into_iter()
                    .map(|r| aidbg_model::SourceText {
                        line: r.line.get() as u64,
                        text: r.text,
                    })
                    .collect(),
            }))
    }

    fn source_at(&mut self, at: VAddr) -> m::Result<Option<m::SourceLine>> {
        self.source_location(at.0).map_err(backend)
    }
    fn lookup_symbol(&mut self, at: VAddr) -> m::Result<Option<m::SymbolRow>> {
        Ok(match self.symbol_at(at.0).map_err(backend)? {
            Some(super::api::AddressMatch::Symbol(s)) => Some(m::SymbolRow {
                address: s.address,
                name: s.name,
                demangled_name: s.demangled_name,
                kind: s.kind,
            }),
            _ => None,
        })
    }
    fn search_symbols(
        &mut self,
        pattern: &str,
        data: bool,
        limit: usize,
    ) -> m::Result<Vec<m::SymbolRow>> {
        use m::requests::SymbolMatch;
        let mode = if data {
            SymbolMatch::RegexData
        } else {
            SymbolMatch::RegexText
        };
        let rows = self
            .symbols(pattern, mode, limit.min(512) as u32)
            .map_err(backend)?;
        Ok(rows
            .into_iter()
            .map(|r| m::SymbolRow {
                address: r.address,
                name: r.name,
                kind: r.kind,
                demangled_name: r.demangled_name,
            })
            .collect())
    }
    fn resolve_symbol(&mut self, name: &str) -> m::Result<VAddr> {
        self.named_symbol(name).map(|v| v.address).map_err(backend)
    }
}
impl m::ThreadView for Target {
    fn thread_name(&self, tid: i32) -> Option<String> {
        match self {
            Self::Live(live) => {
                let bytes = std::fs::read(crate::procfs::task_path(&live.root, tid).join("comm")).ok()?;
                Some(String::from_utf8_lossy(bytes.strip_suffix(b"\n").unwrap_or(&bytes)).into_owned())
            }
            Self::Core(core) => core.thread_name(tid).map(str::to_owned),
        }
    }
    fn registers(&mut self, tid: i32) -> m::Result<std::collections::BTreeMap<String, String>> {
        let regs = self.inspect_registers(tid, false).map_err(backend)?;
        Ok(regs.into_iter().map(|(k, v)| (k, v.to_string())).collect())
    }
    fn eval(&mut self, tid: i32, frame: u32, expr: &str) -> m::Result<m::EvalValue> {
        let row = self
            .inspect_eval(EvalArgs {
                tid,
                frame,
                expr: expr.into(),
            })
            .map_err(backend)?;
        let n = row.value.to_string();
        let int_value = if let Some(n) = n.strip_prefix('-') {
            VAddr::parse_hex_or_dec(n)
                .ok()
                .filter(|v| v.0 <= 1 << 63)
                .map(|v| v.0.wrapping_neg())
        } else {
            VAddr::parse_hex_or_dec(&n).ok().map(|v| v.0)
        };
        Ok(m::EvalValue {
            text: row.text,
            int_value,
        })
    }
    fn step_pc(&mut self, tid: i32) -> m::Result<VAddr> {
        match self {
            Self::Live(_) => self.inspect_step_pc(tid),
            Self::Core(core) => core.thread_pc(tid).map(VAddr),
        }.map_err(backend)
    }
    fn disassemble(
        &mut self,
        r: m::disassembly::DisasRequest,
    ) -> m::Result<m::disassembly::DisasWindow> {
        super::window::read_window(
            self,
            &At::Address(r.start.0),
            r.count,
            r.end.map(|a| a.0),
            r.mode,
        )
        .map_err(backend)
    }

    fn target_info(&self) -> m::TargetInfo {
        let (kind, arch, executable) = match self {
            Self::Live(l) => (
                m::TargetKind::Live,
                regs::ARCH,
                std::fs::read_link(l.root.join("exe"))
                    .ok()
                    .map(|p| p.to_string_lossy().into_owned()),
            ),
            Self::Core(c) => (m::TargetKind::Core, c.arch_name(), c.executable_path()),
        };
        m::TargetInfo {
            kind,
            pid: self.pid(),
            arch: if arch == "aarch64" {
                m::Arch::Aarch64
            } else {
                m::Arch::X86_64
            },
            executable,
        }
    }
    fn threads(&mut self) -> m::Result<Vec<i32>> {
        self.thread_ids().map_err(backend)
    }
    fn frames(&mut self, tid: i32, limit: usize) -> m::Result<Vec<m::Frame>> {
        self.backtrace(tid, limit).map_err(backend)
    }
}
impl m::InspectView for Target {}
impl m::DebugTarget for Target {
    fn control(&mut self) -> Option<&mut dyn m::ExecControl> {
        match self {
            Self::Live(_) => Some(self),
            Self::Core(_) => None,
        }
    }
}
impl m::ExecControl for Target {
    fn breakpoint_sites(&mut self) -> m::Result<Vec<(u32, VAddr)>> {
        let live = self.live().map_err(backend)?;
        Ok(live.points.iter().filter(|(_, p)| !p.software_watch &&
            matches!(p.kind, crate::breakpoint::Kind::Hardware | crate::breakpoint::Kind::Software))
            .map(|(_, p)| (p.owner, VAddr(p.address))).collect())
    }
    fn continue_threads(&mut self, locked: Option<i32>) -> m::Result<()> {
        let live = self.live().map_err(backend)?;
        if locked.is_some() {
            live.pause(None).map_err(backend)?;
        }
        live.continue_threads(locked).map_err(backend)?;
        Ok(())
    }
    fn detach(&mut self) -> m::Result<i32> {
        let pid = self.pid();
        self.live().map_err(backend)?.close().map_err(backend)?;
        Ok(pid)
    }
    fn breakpoint_status(&mut self) -> m::Result<String> {
        Ok(self.live().map_err(backend)?.describe_status())
    }
    fn add_breakpoint(&mut self, r: m::BreakpointAdd) -> m::Result<u32> {
        self.inspect_group(AddPointArgs {
            native_gdb: true,
            id: r.id,
            at: At::Address(r.at.0),
            tid: r.tid,
            kind: if matches!(r.kind, m::PointKind::Hardware) {
                "hardware_breakpoint"
            } else {
                "software_breakpoint"
            }
            .into(),
            temporary: matches!(r.kind, m::PointKind::Temporary),
            ..Default::default()
        },std::iter::once(r.at).chain(r.extra).collect())
        .map_err(backend)?;
        Ok(r.id)
    }
    fn manage_breakpoints(&mut self, ids: &[u32], action: m::PointAction) -> m::Result<()> {
        let live = self.live().map_err(backend)?;
        for &id in ids {
            if !live.has_point(id) {
                return Err(m::ModelError::new(
                    m::ErrorKind::NotFound,
                    format!("Breakpoint #{id} is unavailable"),
                ));
            }
        }
        for &id in ids {
            self.inspect_point(PointArgs {
                id,
                remove: matches!(action, m::PointAction::Delete),
                enable: matches!(action, m::PointAction::Enable),
            })
            .map_err(backend)?;
        }
        Ok(())
    }
    fn step(&mut self, r: &m::StepRequest) -> m::Result<m::StepOutcome> {
        use aidbg_model::{StepKind, StepOutcome};
        let mode = match r.kind {
            StepKind::Step if r.source => "stepLine",
            StepKind::Next if r.source => "nextLine",
            StepKind::Step => "step",
            StepKind::Next => "next",
            StepKind::Until => "untilLine",
            StepKind::Finish => "untilFrame",
        };
        let args = StepArgs {
            locations:r.locations.clone(),
            deadline: None,
            tid: r.tid,
            mode: mode.into(),
            count: Some(r.count as u64),
            all_stop: true,
            return_pc: r.source,
            locked: r.locked,
            scratchpad: r.scratchpad,
            at: r.at,
            sp: r.sp,
            follow: None,
        };
        match self.inspect_step(args).map_err(backend)? {
            StepResult::Advanced(pc) => Ok(StepOutcome::Advanced(pc)),
            StepResult::Complete => Ok(StepOutcome::Complete),
            StepResult::Interrupted { interrupted: peer } => {
                let live = self.live().map_err(backend)?;
                let kind = match live.trace.threads.get(&peer).and_then(|t| t.stop) {
                    Some(
                        crate::trace::Stop::Software { .. } | crate::trace::Stop::Breakpoint { .. },
                    ) => m::StopReason::Breakpoint,
                    Some(crate::trace::Stop::Syscall) => m::StopReason::Syscall,
                    _ => m::StopReason::Signal,
                };
                Ok(StepOutcome::Interrupted(peer, kind))
            }
        }
    }

    fn pause_all(&mut self) -> m::Result<()> {
        self.live()
            .map_err(backend)?
            .pause(None)
            .map(|_| ())
            .map_err(backend)
    }
    fn write_memory(&mut self, at: VAddr, bytes: &[u8]) -> m::Result<()> {
        let live = self.live().map_err(backend)?;
        live.verify().map_err(backend)?;
        if bytes.len() > super::MAX_MEMORY || at.checked_add(bytes.len() as u64).is_none() {
            return Err(m::ModelError::new(
                m::ErrorKind::InvalidInput,
                "invalid memory write range",
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        live.trace.write_memory(at.0, bytes).map_err(backend)
    }
}
