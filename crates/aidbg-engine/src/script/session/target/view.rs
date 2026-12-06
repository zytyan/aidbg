use super::{Live, Target, regs};
use aidbg_model::{self as m, VAddr};
fn backend(err: Box<dyn std::error::Error + Send + Sync>) -> m::ModelError {
    if let Some(err) = err.downcast_ref::<m::ModelError>() {
        return err.clone();
    }
    let mut e = m::ModelError::new(m::ErrorKind::Backend, err.to_string());
    if let Some(d) = err.downcast_ref::<crate::Diagnostic>() {
        e.code = Some(d.code.into());
        e.hint = d.hint.map(String::from)
    }
    e
}
impl m::MemoryView for Target {
    fn read_into(&mut self, at: VAddr, dst: &mut [u8]) -> m::Result<()> {
        Target::read_into(self, at.0, dst).map_err(backend)
    }
    fn read_prefix(&mut self, at: VAddr, max: usize) -> m::Result<Vec<u8>> {
        Target::read_prefix(self, at.0, max).map_err(backend)
    }
}
impl m::ModuleView for Target {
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
            Self::Live(l) => Some(l),
            Self::Core(_) => None,
        }
    }
}
impl m::ExecControl for Live {
    fn pause_all(&mut self) -> m::Result<()> {
        self.pause(None).map(|_| ()).map_err(backend)
    }
    fn write_memory(&mut self, at: VAddr, bytes: &[u8]) -> m::Result<()> {
        self.verify().map_err(backend)?;
        if bytes.len() > super::MAX_MEMORY || at.checked_add(bytes.len() as u64).is_none() {
            return Err(m::ModelError::new(
                m::ErrorKind::InvalidInput,
                "invalid memory write range",
            ));
        }
        if bytes.is_empty() {
            return Ok(());
        }
        self.trace.write_memory(at.0, bytes).map_err(backend)
    }
}
