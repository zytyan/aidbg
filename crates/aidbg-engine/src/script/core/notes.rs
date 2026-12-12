use super::*;
impl Target {
    pub(super) fn note_warning(&mut self, issue: impl std::fmt::Display) {
        if self.warnings.len() < 16 {
            self.warnings.push(aidbg_model::DiagnosticInfo::new(
                "CORE_NOTE_UNAVAILABLE",
                issue.to_string(),
                None,
            ));
        }
    }

    pub(super) fn read_notes(
        &mut self,
        index: usize,
        remaining: &mut u64,
        entry: &mut Option<u64>,
        metadata: &mut Option<CoreMetadata>,
        note_tid: &mut Option<i32>,
    ) -> Result<()> {
        let program = &self.elf.programs[index];
        let mut scan = self.elf.note_scan(program.offset, program.file_size, 4)?;
        while let Some(mut note) = scan.next(&self.file)? {
            self.elf.account_note()?;
            *remaining = remaining
                .checked_sub(12)
                .ok_or_else(|| error("ELF core notes exceed the parsing budget"))?;
            if self.elf.has_note(note.offset) {
                continue;
            }
            let decoded = self.decode_note(&note, remaining, entry, metadata, note_tid);
            note.state = match decoded {
                Ok(state) => state,
                Err(issue) => {
                    self.note_warning(issue);
                    "unavailable"
                }
            };
            self.elf.record_note(note);
        }
        Ok(())
    }

    pub(super) fn decode_note(
        &mut self,
        note: &Note,
        remaining: &mut u64,
        entry: &mut Option<u64>,
        metadata: &mut Option<CoreMetadata>,
        note_tid: &mut Option<i32>,
    ) -> Result<&'static str> {
        let kind = note.kind;
        let desc_len = note.desc_size;
        let aidbg = note.owner == b"AIDBG\0" && kind.0 == 1 && metadata.is_none();
        let pac = self.architecture == "aarch64"
            && note.owner == b"LINUX\0"
            && kind.0 == regs::NT_ARM_PAC_MASK
            && desc_len == 16;
        let read_len = if note.owner == b"CORE\0" {
            match kind {
                elf::NT_FILE | elf::NT_AUXV => desc_len,
                elf::NT_PRPSINFO => desc_len.min(56),
                elf::NT_PRSTATUS => {
                    *note_tid = None;
                    desc_len.min(1024)
                }
                elf::NT_FPREGSET if note_tid.is_some() && desc_len <= 4096 => desc_len,
                _ => return Ok("not_decoded"),
            }
        } else if aidbg || pac {
            desc_len
        } else {
            return Ok("not_decoded");
        };
        *remaining = remaining
            .checked_sub(read_len)
            .ok_or_else(|| error("ELF core note exceeds the remaining parsing budget"))?;
        let mut desc = vec![0; read_len as usize];
        self.file.read_exact_at(&mut desc, note.desc_offset)?;
        if aidbg {
            *metadata = Some(serde_json::from_slice(&desc)?);
        } else if pac {
            if let Some(thread) = note_tid.and_then(|tid| self.threads.get_mut(&tid)) {
                thread.regs.set_instruction_pac_mask(uint(&desc, 8, 8));
            } else {
                return Ok("not_decoded");
            }
        } else {
            self.read_core_note(kind, desc, entry, note_tid)?;
        }
        Ok("decoded")
    }

    pub(super) fn read_core_note(
        &mut self,
        kind: elf::NoteType,
        desc: Vec<u8>,
        entry: &mut Option<u64>,
        note_tid: &mut Option<i32>,
    ) -> Result<()> {
        match kind {
            elf::NT_FILE => self.read_file_note(&desc)?,
            elf::NT_PRPSINFO if desc.len() >= 28 => {
                self.process_name = desc.get(40..56).and_then(|field| {
                    let name = field.split(|&b| b == 0).next()?;
                    (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned())
                });
                self.pid = i32::try_from(uint(&desc, 24, 4))
                    .ok()
                    .filter(|&pid| pid > 0);
            }
            elf::NT_FPREGSET => {
                if let Some(thread) = note_tid.and_then(|tid| self.threads.get_mut(&tid)) {
                    thread.fp = Some(desc);
                }
            }
            elf::NT_PRSTATUS => {
                let tid = uint(
                    desc.get(..36)
                        .ok_or_else(|| error("truncated NT_PRSTATUS note"))?,
                    32,
                    4,
                ) as i32;
                if tid <= 0 || self.threads.len() >= 4096 || self.threads.contains_key(&tid) {
                    return Err(error("invalid, duplicate or excessive core thread ID"));
                }
                let regs = core_registers(&desc)?;
                self.threads.insert(
                    tid,
                    Thread {
                        stop_signal: uint(&desc, 12, 2) as u16,
                        regs,
                        general: regs::general_from_bytes(&desc[112..])?,
                        fp: None,
                        frames: OnceLock::new(),
                        frame_metadata: OnceLock::new(),
                    },
                );
                *note_tid = Some(tid);
            }
            elf::NT_AUXV => {
                for pair in desc.as_chunks::<16>().0 {
                    match uint(pair, 0, 8) {
                        0 => break,
                        9 => {
                            *entry = Some(uint(pair, 8, 8));
                            break;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn read_file_note(&mut self, note: &[u8]) -> Result<()> {
        if note.len() < 16 {
            return Err(error("truncated NT_FILE metadata"));
        }
        let count = usize::try_from(uint(note, 0, 8))?;
        let page = uint(note, 8, 8);
        let (records, paths) = note[16..]
            .split_at_checked(
                count
                    .checked_mul(24)
                    .ok_or_else(|| error("invalid NT_FILE count"))?,
            )
            .ok_or_else(|| error("truncated NT_FILE table"))?;
        if !page.is_power_of_two() || page > 2 * 1024 * 1024 {
            return Err(error("invalid NT_FILE page size"));
        }
        self.file_page = page;
        let mut names: BTreeMap<&[u8], Vec<Mapping>> = BTreeMap::new();
        for (record, path) in records
            .as_chunks::<24>()
            .0
            .iter()
            .zip(paths.split(|byte| *byte == 0))
        {
            let start = uint(record, 0, 8);
            let end = uint(record, 8, 8);
            let offset = uint(record, 16, 8).checked_mul(page);
            if let Some(offset) = offset.filter(|_| start < end && !path.is_empty()) {
                names.entry(path).or_default().push(Mapping {
                    start,
                    end,
                    offset,
                    perms: "r--".into(),
                });
            }
        }
        for (path, maps) in names {
            self.modules.push(
                serde_json::to_value(CoreModule {
                    path: &(String::from_utf8_lossy(path)),
                    mappings: maps
                        .iter()
                        .map(|map| NoteRange {
                            start: hex(map.start),
                            end: hex(map.end),
                            offset: hex(map.offset),
                        })
                        .collect::<Vec<_>>(),
                })
                .expect("serializable CoreModule"),
            );
            self.file_modules.push(Module {
                backing: Backing {
                    major: 0,
                    minor: 0,
                    inode: 0,
                    path: path.to_vec(),
                },
                maps,
            });
        }
        Ok(())
    }
}

#[derive(serde::Serialize)]
struct NoteRange {
    start: String,
    end: String,
    offset: String,
}

#[derive(serde::Serialize)]
struct CoreModule<'a> {
    path: &'a str,
    mappings: Vec<NoteRange>,
}
