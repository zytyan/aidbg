use super::*;
impl Target {
    pub(crate) fn code_dwarf(&self, pc: u64) -> Result<Option<(DwarfImage, u64)>> {
        if let Some((attached, link)) = self.attached_frame(pc) {
            return Ok(Some((attached.image, link)));
        }
        let Some(image) = self.image_at(pc) else { return Ok(None) };
        Ok(image.dwarf(self)?.zip(image.link(pc)))
    }

    pub(super) fn missing_memory(&self, address: u64) -> aidbg_model::ModelError {
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
            "CORE_MEMORY_MISSING",
            format!("Core has no bytes at {}", hex(address)),
            None,
        )
    }

    pub(super) fn reference_site(
        &self,
        address: u64,
    ) -> Option<(Option<String>, Option<crate::symbols::Line>)> {
        let image = self.image_at(address)?;
        let link = image.link(address)?;
        let source = self.source_in_image(&image, address, link).ok().flatten();
        let function = match self.symbol_at(address) {
            Some(crate::script::session::target::api::AddressMatch::Symbol(sym))
                if sym.kind.as_deref() == Some("text")
                    && sym.r#match.as_deref() != Some("nearest") =>
            {
                Some(sym.name)
            }
            _ => None,
        };
        Some((function, source))
    }
    pub(super) fn source_in_image(
        &self,
        image: &images::Image<'_>,
        address: u64,
        link: u64,
    ) -> Result<Option<crate::symbols::Line>> {
        if let Some((dwarf, link)) = self.attached_frame(address)
            && let Some(line) = dwarf.image.line(link)?
        {
            return Ok(Some(line));
        }
        image.line(self, link)
    }

    pub(crate) fn source_line(&self, address: u64) -> Result<Option<crate::symbols::Line>> {
        let Some(image) = self.image_at(address) else {
            return Ok(None);
        };
        let link = image
            .link(address)
            .ok_or_else(|| error("ELF address overflows"))?;
        self.source_in_image(&image, address, link)
    }

    pub fn disassemble(
        &self,
        address: u64,
        count: usize,
        end: Option<u64>,
    ) -> Result<Vec<crate::disassembly::SessionInstruction>> {
        crate::disassembly::session_instructions(self.architecture, address, count, end, |buffer| {
            if let Some(segment) = self.segments.iter().find(|segment| {
                segment.executable
                    && address >= segment.start
                    && address - segment.start < segment.size
            }) {
                let length = (segment.size - (address - segment.start)).min(buffer.len() as u64);
                self.read_at(address, &mut buffer[..length as usize])?;
                return Ok((length as usize, "core"));
            }
            if let Some(image) = self.image_at(address)
                && let Some(link) = image.link(address)
            {
                let object = image.parse()?;
                if let Some((segment, offset)) = object.segments().find_map(|segment| {
                    let offset = link.checked_sub(segment.address())?;
                    (matches!(segment.flags(), object::SegmentFlags::Elf { p_flags, .. } if (p_flags & elf::PF_X).0 != 0)
                        && offset < segment.file_range().1)
                        .then_some((segment, offset))
                }) {
                    let (file_start, file_size) = segment.file_range();
                    let length = (file_size - offset).min(buffer.len() as u64) as usize;
                    let file_offset = file_start.checked_add(offset).ok_or_else(|| error("executable offset overflow"))?;
                    image.file().read_at(file_offset, &mut buffer[..length])?;
                    return Ok((length, "executable"));
                }
            }
            Err(self.missing_memory(address).into())
        })
    }

    pub fn data_at(
        &self,
        address: u64,
        deadline: Instant,
    ) -> Option<crate::script::session::target::api::Data> {
        let crate::script::session::target::api::AddressMatch::Symbol(hit) =
            self.symbol_at(address)?
        else {
            return None;
        };
        let dwarf = self.image_at(address)?.dwarf(self).ok()??;
        crate::symbols::inspect::symbol_data_type(&dwarf, self, &hit, deadline)
    }

    pub fn symbol_at(
        &self,
        address: u64,
    ) -> Option<crate::script::session::target::api::AddressMatch> {
        use crate::script::session::target::api::{AddressMatch, ModuleOnly};
        let mapped = self.mapped_file(address);
        let mut module = mapped.map(|(module, _)| aidbg_model::ModulePath {
            path: module.identity(None).path,
        });
        let mut offset = None;
        if let Some(image) = self.image_at(address)
            && let Some(link) = image.link(address)
            && let Ok(primary) = image.parse()
        {
            if module.is_none() {
                module = self.executable.as_ref().map(|exe| aidbg_model::ModulePath {
                    path: exe.path.to_string_lossy().into_owned(),
                });
            }
            let debug_file = image.debug(self);
            let debug = debug_file.and_then(DebugImage::parse);
            let index = crate::symbols::index::get(
                &image.file().symbols,
                debug_file.map(|file| &file.file.symbols),
                &primary,
                debug.as_ref(),
            );
            if let Some(row) = crate::symbols::image_symbol_match(
                &primary,
                debug.as_ref(),
                index.as_deref(),
                link,
                address,
                module.as_ref(),
                false,
            ) {
                return Some(AddressMatch::Symbol(row));
            }
            let base = crate::modules::load_segments(&primary)
                .map(|segment| segment.address & !(self.file_page - 1))
                .min();
            offset = base
                .and_then(|base| link.checked_sub(base))
                .map(aidbg_model::VAddr);
        }
        Some(AddressMatch::Module {
            address: aidbg_model::VAddr(address),
            module: module?,
            offset,
            r#match: ModuleOnly::Module,
        })
    }
    pub(super) fn default_tid(&self) -> Option<i32> {
        if self.threads.len() == 1 {
            return self.threads.keys().next().copied();
        }
        let mut signaled = self
            .threads
            .iter()
            .filter(|(_, thread)| thread.stop_signal != 0);
        let tid = *signaled.next()?.0;
        signaled.next().is_none().then_some(tid)
    }

    pub fn inspect(
        &self,
        text: &str,
        handle: &str,
        deadline: Instant,
        expand: Option<crate::rpc::InspectExpansion>,
    ) -> Result<crate::script::session::target::api::Evaluation> {
        if Instant::now() >= deadline {
            return Err(crate::error("Core inspection deadline reached"));
        }
        let Some(frame) = self.frame(handle) else {
            return Err(crate::error("frame is absent from this core target"));
        };
        let images = self.frame_views(frame, deadline)?;
        let views: Vec<_> = images.iter().map(|(image, pc)| (image, *pc)).collect();
        DwarfImage::inspect_images(text, self, frame.regs, frame.cfa, deadline, expand, &views)
            .evaluation()
    }

    fn frame_views(&self, frame: &OfflineFrame, deadline: Instant) -> Result<Vec<(DwarfImage, Option<u64>)>> {
        let mut images = Vec::new();
        if let Some((attached, link)) = self.attached_frame(frame.lookup_pc)
            && attached.uniform_bias().is_some()
        {
            images.push((attached.image.clone(), Some(link)));
        } else if let Ok(image) = self.frame_dwarf(frame) {
            images.push((image, frame.link));
        }
        let current = self.mapped_file(frame.lookup_pc).map(|(module, _)| module);
        let main = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        if !matches!(self.image_at(frame.lookup_pc), Some(images::Image::Main(_)))
            && let Ok(Some(image)) = self.main_dwarf()
        {
            images.push((image.clone(), None));
        }
        for module in &self.file_modules {
            if [current, main]
                .into_iter()
                .flatten()
                .any(|m| std::ptr::eq(module, m))
            {
                continue;
            }
            if Instant::now() >= deadline {
                return Err(crate::error(
                    "Core module search exceeded its capture budget",
                ));
            }
            if let Some(image) = self.shared_image(module) {
                for &instance in &image.layout.instances {
                    if let Ok(Some(dwarf)) =
                        images::Image::Shared(image.clone(), instance).dwarf(self)
                    {
                        images.push((dwarf, None));
                    }
                }
            }
        }
        if images.is_empty() {
            return Err(crate::error(
                "No DWARF. Supply matching executable and debug symbols.",
            ));
        }
        Ok(images)
    }

    pub(crate) fn expression_variable(&self, tid: i32, index: usize, name: &str, deadline: Instant,
                                     lazy: bool) -> Result<Option<VariableBinding>> {
        let frame = self.frames_for(tid).and_then(|v| v.get(index)).ok_or("frame unavailable")?;
        let key = frame.lookup_pc;
        let cached = self.expression_views.lock().unwrap_or_else(|e| e.into_inner())
            .iter().find(|(pc, _)| *pc == key).map(|(_, v)| v.clone());
        let images = match cached {
            Some(images) => images,
            None => {
                let images = Arc::new(self.frame_views(frame, deadline)?);
                let mut views = self.expression_views.lock().unwrap_or_else(|e| e.into_inner());
                if views.len() == 32 { views.pop_front(); }
                views.push_back((key, images.clone()));
                images
            }
        };
        let mut global = None;
        for (image, pc) in images.iter() {
            if let Some(binding) = image.bind_variable(name, *pc, image.bias.into(), deadline, lazy)? {
                if binding.local() { return Ok(Some(binding)) }
                if global.replace(binding).is_some() {
                    return Err(error(format!("multiple modules define {name}")));
                }
            }
        }
        Ok(global)
    }

    pub(crate) fn expression_place(&self, tid: i32, index: usize, binding: &VariableBinding)
        -> Result<crate::symbols::inspect::Place>
    {
        let frame = self.frames_for(tid).and_then(|v| v.get(index)).ok_or("frame unavailable")?;
        binding.place(self, frame.regs, || frame.cfa)
    }
}

// The module mappings and unwound frames belong to this core alone. Targets
// with extra attached DWARF use the registry-aware lookup instead.
use crate::symbols::inspect::VariableBinding;
pub(super) type FrameImages = std::collections::VecDeque<(u64, Arc<Vec<(DwarfImage, Option<u64>)>>)>;
