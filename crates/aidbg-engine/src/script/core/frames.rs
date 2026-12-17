use super::*;
impl Target {
    pub(crate) fn thread_name(&self, tid: i32) -> Option<&str> {
        self.process_name.as_deref().filter(|_| self.pid == Some(tid))
    }

    pub(crate) fn thread_pc(&self, tid: i32) -> Result<u64> {
        self.threads.get(&tid).ok_or_else(|| self.missing_thread())?.regs.get(regs::PC)
    }

    pub(super) fn missing_thread(&self) -> Box<dyn std::error::Error + Send + Sync> {
        if self.threads.is_empty() {
            crate::unsupported("core has no captured thread registers")
        } else {
            error("thread no longer exists")
        }
    }

    pub fn raw_snapshot_frames(&self, tid: i32, limit: usize) -> Result<Vec<aidbg_model::Frame>> {
        let thread = self
            .threads
            .get(&tid)
            .ok_or_else(|| self.missing_thread())?;
        let mut pc = thread.regs.get(regs::PC)?;
        let mut sp = thread.regs.get(regs::SP)?;
        let mut fp = thread.regs.get(regs::FP).ok();
        let mut frames = Vec::new();
        for index in 0..limit {
            if pc == 0 {
                break;
            }
            frames.push(crate::script::session::target::api::raw_frame(
                pc, sp, fp, index,
            ));
            let Some(record) = fp.filter(|at| *at >= sp && *at % 8 == 0) else {
                break;
            };
            let Some(after) = record.checked_add(16) else {
                break;
            };
            let (Ok(previous), Ok(ret)) = (self.read_word(record, 8), self.read_word(after - 8, 8))
            else {
                break;
            };
            if previous != 0 && previous < after {
                break;
            }
            pc = ret & !thread.regs.instruction_pac_mask();
            sp = after;
            fp = Some(previous);
        }
        Ok(frames)
    }

    pub fn session_registers(
        &self,
        tid: i32,
        full: bool,
    ) -> Result<crate::script::session::target::api::Registers> {
        let thread = self
            .threads
            .get(&tid)
            .ok_or_else(|| self.missing_thread())?;
        let mut registers = regs::words(&thread.general)?;
        if full {
            regs::add_vectors(
                &mut registers,
                thread.fp.as_deref().ok_or_else(|| {
                    crate::unsupported("core has no floating-point registers for this thread")
                })?,
            )?;
        }
        Ok(registers)
    }

    pub fn session_frames(&self, tid: i32, limit: usize) -> Result<Vec<aidbg_model::Frame>> {
        let frames = self.frames_for(tid).ok_or_else(|| self.missing_thread())?;
        let metadata = self.frame_metadata(tid)?;
        let deadline = Instant::now() + std::time::Duration::from_millis(750);
        frames
            .iter()
            .zip(metadata)
            .take(limit)
            .map(|(frame, site)| {
                let values = self.session_frame_values(frame, deadline).ok();
                let source = self
                    .attached_frame(frame.lookup_pc)
                    .and_then(|(dwarf, link)| dwarf.image.line(link).ok().flatten());
                let inline_frames = if Instant::now() < deadline {
                    self.attached_frame(frame.lookup_pc)
                        .and_then(|(dwarf, link)| dwarf.image.inline_frames(link, deadline).ok())
                        .or_else(|| {
                            self.frame_dwarf(frame)
                                .ok()?
                                .inline_frames(frame.link?, deadline)
                                .ok()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let mut row = crate::script::frame::from_site(
                    aidbg_model::VAddr(frame.pc),
                    site.clone(),
                    frame.regs,
                    frame.lookup_pc,
                    frame.method,
                    source,
                    inline_frames,
                )?;
                if let Some(values) = values {
                    values.apply(&mut row)
                }
                Ok(row)
            })
            .collect::<Result<_>>()
    }

    pub(super) fn session_frame_values(
        &self,
        frame: &OfflineFrame,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        if Instant::now() >= deadline {
            return Err(error("frame inspection deadline"));
        }
        if let Some((dwarf, link)) = self.attached_frame(frame.lookup_pc)
            && dwarf.uniform_bias().is_some()
        {
            let relocated = OfflineFrame {
                link: Some(link),
                ..*frame
            };
            return dwarf.image.frame_values(self, &relocated, 64, deadline);
        }
        self.frame_dwarf(frame)?
            .frame_values(self, frame, 64, deadline)
    }

    pub fn session_variable_type(
        &self,
        tid: i32,
        index: usize,
        name: &str,
        local_only: bool,
        deadline: Instant,
        lazy: bool,
    ) -> Result<Option<crate::symbols::inspect::type_graph::Graph>> {
        let Some(frame) = self.frames_for(tid).and_then(|frames| frames.get(index)) else {
            return Ok(None);
        };
        if let Some((dwarf, link)) = self.attached_frame(frame.lookup_pc)
            && let Some(graph) =
                dwarf
                    .image
                    .scoped_variable_type_graph(name, Some(link), local_only, deadline, lazy)?
        {
            return Ok(Some(graph));
        }
        if let Ok(dwarf) = self.frame_dwarf(frame)
            && let Some(local) =
                dwarf.scoped_variable_type_graph(name, frame.link, true, deadline, lazy)?
        {
            return Ok(Some(local));
        }
        if local_only {
            return Ok(None);
        }
        let mut found = None;
        if let Some(main) = self.main_dwarf()? {
            crate::symbols::inspect::collect_global_type(&mut found, main, name, deadline, lazy)?;
        }
        for module in &self.file_modules {
            let Some(image) = module.maps.first().and_then(|map| self.image_at(map.start)) else {
                continue;
            };
            if matches!(image, images::Image::Main(_)) {
                continue;
            }
            if let Some(dwarf) = image.dwarf(self)? {
                crate::symbols::inspect::collect_global_type(&mut found, &dwarf, name, deadline, lazy)?;
            }
        }
        Ok(found)
    }

    pub fn session_top_values(
        &self,
        tid: i32,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        let frame = self
            .frames_for(tid)
            .and_then(|frames| frames.first())
            .ok_or_else(|| error("thread has no captured frame"))?;
        self.session_frame_values(frame, deadline)
    }

    pub fn session_mappings(&self) -> Vec<aidbg_model::Mapping> {
        self.segments
            .iter()
            .map(|segment| {
                let named = self.mapped_file(segment.start);
                let mut prot = String::new();
                for (flag, character) in [(4, 'r'), (2, 'w'), (1, 'x')] {
                    prot.push(if segment.flags & flag != 0 {
                        character
                    } else {
                        '-'
                    });
                }
                prot.push('p');
                aidbg_model::Mapping {
                    start: aidbg_model::VAddr(segment.start),
                    end: aidbg_model::VAddr(segment.end),
                    offset: aidbg_model::VAddr(
                        named
                            .and_then(|(_, map)| map.file_offset(segment.start))
                            .unwrap_or(0),
                    ),
                    prot,
                    name: Some(
                        named
                            .map(|(m, _)| m.path().to_string_lossy().into_owned())
                            .unwrap_or_default(),
                    ),
                }
            })
            .collect::<Vec<_>>()
    }

    pub fn tids(&self) -> impl ExactSizeIterator<Item = i32> + '_ {
        self.threads.keys().copied()
    }

    pub fn has_thread(&self, tid: i32) -> bool {
        self.threads.contains_key(&tid)
    }

    pub(super) fn frame_metadata(&self, tid: i32) -> Result<&[crate::script::frame::FrameSymbols]> {
        let frames = self
            .frames_for(tid)
            .ok_or_else(|| error("TID is absent from the core"))?;
        let metadata = self
            .threads
            .get(&tid)
            .ok_or_else(|| error("TID is absent from the core"))?
            .frame_metadata
            .get_or_init(|| {
                frames
                    .iter()
                    .map(|frame| {
                        let lookup = frame.lookup_pc;
                        let image = self.image_at(lookup);
                        let source = image
                            .as_ref()
                            .and_then(|image| image.line(self, image.link(lookup)?).ok().flatten());
                        let symbol_match = (|| {
                            let image = image.as_ref()?;
                            let link = image.link(lookup)?;
                            let primary = image.parse().ok()?;
                            let debug = image.debug(self).and_then(DebugImage::parse);
                            crate::symbols::image_symbol_match(
                                &primary,
                                debug.as_ref(),
                                None,
                                link,
                                lookup,
                                None,
                                true,
                            )
                        })();
                        let names = symbol_match
                            .as_ref()
                            .filter(|row| row.r#match.as_deref() != Some("nearest"));
                        let missing_debug_sections = image.as_ref().and_then(|image| {
                            let primary = image.parse().ok()?;
                            let debug = image.debug(self).and_then(|debug| debug.parse());
                            Some(crate::symbols::missing_debug_sections(
                                &primary,
                                debug.as_ref(),
                            ))
                        });
                        crate::script::frame::FrameSymbols {
                            function: names.map(|s| s.name.clone()),
                            demangled_name: names.and_then(|s| s.demangled_name.clone()),
                            symbol_match,
                            file: source
                                .as_ref()
                                .map(|l| l.file.to_string_lossy().into_owned()),
                            line: source.and_then(|l| l.line),
                            missing_debug_sections,
                        }
                    })
                    .collect()
            });
        Ok(metadata)
    }

    pub(super) fn frame_dwarf(&self, frame: &OfflineFrame) -> Result<DwarfImage> {
        if let Some(image) = self.image_at(frame.lookup_pc)
            && let Some(dwarf) = image.dwarf(self)?
        {
            return Ok(dwarf);
        }
        Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
            "NO_DWARF",
            "No verified DWARF image for this core frame",
            Some("Supply matching debug information for the frame's module."),
        )
        .into())
    }
}
