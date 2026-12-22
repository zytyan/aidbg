use super::*;
impl Target {
    pub fn search_pattern(&self,pattern:&[u8],start:u64,end:u64,mut check:impl FnMut(usize)->Result<()>)->Result<Vec<aidbg_model::VAddr>>{
        match self {
            Self::Core(core)=>core.search_pattern(pattern,start,end,|at,out|{
                check(out.len())?;
                core.read_at(at,out)
            }),
            Self::Live(live)=>{
                live.verify()?;
                core::memory::live_pattern(&live.root,pattern,start,end,|at,out|{
                    check(out.len())?;
                    live.trace.read_memory(at,out)?;
                    crate::audit::memory(false,at,out);
                    Ok(())
                })
            }
        }
    }

    pub fn read(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        Self::check_read_range(address, length)?;
        let mut bytes = vec![0; length];
        self.read_into(address, &mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn check_read_range(address: u64, length: usize) -> Result<()> {
        if length > MAX_MEMORY || address.checked_add(length as u64).is_none() {
            return Err(error("memory access exceeds the maximum range"));
        }
        Ok(())
    }

    pub fn read_into(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        Self::check_read_range(address, bytes.len())?;
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Live(live) => {
                live.verify()?;
                live.trace.read_memory(address, bytes)
            }
            Self::Core(core) => core.read_at(address, bytes),
        }?;
        crate::audit::memory(false,address,bytes);
        Ok(())
    }

    pub fn read_prefix(&self, address: u64, length: usize) -> Result<Vec<u8>> {
        Self::check_read_range(address, length)?;
        let mut bytes = vec![0; length];
        let count = match self {
            Self::Live(live) => {
                live.verify()?;
                read_process_prefix(live.pid, address, &mut bytes, || true)?
            }
            Self::Core(core) => core.read_prefix(address, &mut bytes)?,
        };
        bytes.truncate(count);
        crate::audit::memory(false,address,&bytes);
        Ok(bytes)
    }

    pub fn write(&mut self, address: u64, bytes: &[u8]) -> Result<()> {
        Self::check_read_range(address, bytes.len())?;
        let live = self.live()?;
        live.verify()?;
        if bytes.is_empty() {
            return Ok(());
        }
        live.trace.write_memory(address, bytes)?;
        crate::audit::memory(true,address,bytes);
        Ok(())
    }

    pub(super) fn with_symbol_lookup<T>(
        &self,
        query: impl FnOnce(SymbolLookup<'_>) -> Result<T>,
    ) -> Result<T> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                let result = query(SymbolLookup::Live(live.pid, &live.extra_symbols()));
                live.verify()?;
                result
            }
            Self::Core(core) => query(SymbolLookup::Core(core)),
        }
    }

    pub fn symbols(
        &self,
        pattern: &str,
        mode: SymbolMatch,
        limit: u32,
    ) -> Result<Vec<api::SymbolInfo>> {
        self.with_symbol_lookup(|l| l.rows(pattern, mode, None, limit))
    }
    pub fn named_symbol(&self, name: &str) -> Result<api::SymbolInfo> {
        self.with_symbol_lookup(|lookup| lookup.unique(name))?.ok_or_else(|| {
            error(format!("symbol {name:?} was not found in loaded modules. Use fmt.modules(), then try a full C++ signature or module!symbol. For a library that has yet to load, use dbg.pendingBreakpoint(name, callback, {{module}})."))
        })
    }

    pub fn symbol_at(&self, address: u64) -> Result<Option<api::AddressMatch>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                symbols::symbol_at(live.pid, address)
            }
            Self::Core(core) => Ok(core.symbol_at(address)),
        }
    }

    pub fn storage_location(&self, address: u64) -> Result<Option<api::Location>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                Ok(symbols::resolve(live.pid, address, &[])?.storage_location())
            }
            Self::Core(core) => core.storage_location(address),
        }
    }

    pub fn source_location(&self, address: u64) -> Result<Option<aidbg_model::SourceLine>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                live_source_location(live.pid, &live.root, &live.dwarf, live.start, address)
            }
            Self::Core(core) => Ok(source_row(core.source_line(address)?)),
        }
    }

    pub fn disassemble(
        &self,
        address: u64,
        count: usize,
        end: Option<u64>,
        annotate: bool,
    ) -> Result<Vec<disassembly::SessionInstruction>> {
        if end.is_some_and(|end| end <= address) {
            return Err(error("disassembly end must exceed its start"));
        }
        let limit = if end.is_some_and(|end| end - address <= disassembly::MAX_FUNCTION_BYTES) {
            disassembly::MAX_FUNCTION_INSTRUCTIONS
        } else {
            disassembly::MAX_INSTRUCTIONS
        };
        if !(1..=limit).contains(&count) {
            return Err(error(format!("instruction count must be in 1..={limit}")));
        }
        let instructions = match self {
            Self::Core(core) => core.disassemble(address, count, end)?,
            Self::Live(live) => {
                live.verify()?;
                let mut instructions =
                    disassembly::session_instructions(regs::ARCH, address, count, end, |bytes| {
                        Ok((live.trace.read_code_prefix(address, bytes)?, "live"))
                    })?;
                if annotate
                    && instructions.iter().any(|row| {
                        row.references.iter().any(|reference| {
                            matches!(
                                reference.kind,
                                "branch_target" | "indirect_slot" | "pc_relative" | "read"
                            )
                        })
                    })
                    && let Some(imports) = symbols::runtime_imports(live.pid, address)
                {
                    live.annotate_imports(&mut instructions, &imports);
                }
                instructions
            }
        };
        Ok(instructions)
    }

    pub fn thread_ids(&self) -> Result<Vec<i32>> {
        match self {
            Self::Live(live) => {
                live.verify()?;
                Ok(live.tids())
            }
            Self::Core(core) => Ok(core.tids().collect()),
        }
    }

    pub fn thread_status(&self, tid: i32) -> &'static str {
        match self {
            Self::Core(_) => "S",
            Self::Live(live) => match procfs::Status::read(&procfs::task_path(&live.root, tid))
                .ok()
                .and_then(|s| s.state())
                .as_deref()
            {
                Some("R") => "R",
                Some("D") => "D",
                Some("t") => "t",
                Some("T") => "T",
                Some("Z" | "X") | None => "Unexists",
                _ => "S",
            },
        }
    }

    pub fn backtrace(&mut self, tid: i32, limit: usize) -> Result<Vec<aidbg_model::Frame>> {
        if let Some(resolve)=self.running_backtrace(tid,limit)? {return resolve()}
        match self {
            Self::Live(live) => live.with_stopped(tid, |live| {
                let mut frames=live.frames(tid, limit)?;
                if let Some(top)=frames.first_mut()
                    && let Some((identity,pc,depth,line))=live.inline_stops.get(&tid)
                    && live.identity(tid)?==*identity && top.pc.0==*pc {
                    top.file=Some(line.file.clone());
                    top.line=Some(aidbg_model::JsInt::try_from(i64::try_from(line.line)?)?);
                    let skip=top.inline_frames.len().saturating_sub(*depth);
                    top.inline_frames.drain(..skip);
                }
                Ok(frames)
            }),
            Self::Core(core) => core.session_frames(tid, limit),
        }
    }

    pub(super) fn start_expression_call(
        &mut self,
        tid: i32,
        name: &str,
        expressions: &[api::Evaluation],
    ) -> Result<()> {
        if matches!(self, Self::Core(_)) {
            return Err(crate::unsupported("inferior calls require a live target"));
        }
        let rows = self.symbols(name, SymbolMatch::Exact, 2)?;
        let [symbol] = rows.as_slice() else {
            return Err(error("inferior call requires a unique function symbol"));
        };
        // Only the defining module can verify this symbol's ABI. An
        // explicitly attached debug image may have a different filename.
        let module = match self {
            Self::Live(live) if live.dwarf.is_empty() => symbol.module.as_deref(),
            _ => None,
        };
        let mut graphs = self.type_source().type_graphs(
            name,
            symbols::inspect::type_graph::TypeNameMatch::Exact,
            true,
            0,
            2,
            module,
        )?;
        if graphs.len() != 1 {
            return Err(error(
                "inferior call requires a unique DWARF function declaration",
            ));
        }
        let graph = graphs.pop().unwrap().1;
        let (signature, returns, variadic) = graph.signature().ok_or_else(|| {
            crate::unsupported("inferior call requires scalar or pointer arguments")
        })?;
        if expressions.len() < signature.len()
            || (!variadic && expressions.len() != signature.len())
        {
            return Err(error("incorrect C argument count"));
        }
        let live = self.live()?;
        let mut arguments = Vec::new();
        for (index, expression) in expressions.iter().enumerate() {
            let text=expression.value.to_string();
            let float=matches!(expression.r#type.as_deref(),Some("float"|"double"|"f32"|"f64"));
            let kind = signature
                .get(index)
                .copied()
                .unwrap_or(if float { "f64" } else { "i32" });
            let bytes = encode_scalar(kind, &text)?;
            arguments.push(api::Argument {
                kind: kind.into(),
                bytes: aidbg_model::Bytes(bytes),
            });
        }
        live.start_call(
            tid,
            &api::CallArgs {
                tid,
                address: symbol.address,
                args: arguments,
                returns: returns.into(),
                fixed: Some(signature.len() as u32),
                variadic,
            },
            Some(name),
        )
    }

    pub fn type_source(&self) -> TypeSource {
        match self {
            Self::Core(core) => TypeSource::Core(core.clone()),
            Self::Live(live) => TypeSource::Live {
                root: live.root.clone(),
                start: live.start,
                dwarf: live.dwarf.clone(),
            },
        }
    }
}

impl Live {
    pub(super) fn extra_symbols(&self) -> Vec<Arc<[api::SymbolInfo]>> {
        self.linked.iter().map(|(_,rows)| rows.clone())
            .chain(self.dwarf.iter().filter(|file|!file.statics.is_empty()).map(|file|file.statics.clone()))
            .collect()
    }
}
