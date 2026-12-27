use super::*;
impl Target {
    pub fn open(
        id: String,
        path: &Path,
        file: File,
        symbols: CoreSymbols,
        use_recorded_symbols: bool,
        check: &impl Fn() -> Result<()>,
    ) -> Result<(Self, CoreInfo)> {
        let file_len = file.metadata()?.len();
        let reader = ElfFile::from_file(file.try_clone()?, Arc::default())?;
        let elf = Inspection::read(&reader, is_kernel_core(&file))?;
        drop(reader);
        if !elf.is_supported_core() {
            return Err(error("expected a little-endian 64-bit ELF core"));
        }
        let architecture = elf
            .architecture()
            .ok_or_else(|| error("unsupported ELF core architecture"))?;
        let object_arch = match architecture {
            "x86_64" => object::Architecture::X86_64,
            "aarch64" => object::Architecture::Aarch64,
            _ => return Err(error("unsupported ELF core architecture")),
        };
        if architecture != regs::ARCH {
            return Err(error(format!(
                "open this {architecture} core with the {architecture} debugger"
            )));
        }
        elf.validate_core_programs()?;
        let mut target = Self {
            last_snapshot: Mutex::default(),
            id: id.clone(),
            pid: None,
            process_name: None,
            file,
            segments: Vec::new(),
            threads: BTreeMap::new(),
            image: None,
            dwarf: None,
            btf: Default::default(),
            c_types: Default::default(),
            attached_dwarf: Default::default(),
            expression_views: Default::default(),
            expression_images: OnceLock::new(),
            architecture,
            executable: None,
            debug_image: None,
            elf_budget: Arc::default(),
            modules: Vec::new(),
            file_modules: Vec::new(),
            file_page: 4096,
            entry: None,
            use_recorded_symbols,
            shared_images: Mutex::default(),
            warnings: Vec::new(),
            elf,
            elf_summary: Default::default(),
        };
        let mut entry = None;
        let mut metadata = None;
        let mut notes_remaining = MAX_NOTES;
        let mut note_tid = None;
        for index in 0..target.elf.programs.len() {
            check()?;
            let program = &target.elf.programs[index];
            let kind = program.kind;
            let offset = program.offset;
            let size = program.file_size;
            match kind {
                elf::PT_LOAD => {
                    if size != 0 && offset.checked_add(size).is_none_or(|end| end > file_len) {
                        return Err(error("truncated ELF core load segment"));
                    }
                    let start = program.address;
                    let mapped = program.memory_size;
                    let end = start
                        .checked_add(mapped)
                        .ok_or_else(|| error("ELF core mapping overflows"))?;
                    if size > mapped {
                        return Err(error("ELF core segment exceeds its virtual mapping"));
                    }
                    if mapped != 0 {
                        target.segments.push(Segment {
                            start,
                            end,
                            offset,
                            size,
                            executable: program.flags.contains(elf::PF_X),
                            flags: program.flags.0,
                        });
                    }
                }
                elf::PT_NOTE if size != 0 => {
                    if let Err(issue) = target.read_notes(
                        index,
                        &mut notes_remaining,
                        &mut entry,
                        &mut metadata,
                        &mut note_tid,
                    ) {
                        note_tid = None;
                        target.note_warning(&issue);
                        target.elf.note_issue(issue);
                    }
                }
                _ => {}
            }
        }
        target.elf.scan_notes(&target.file, true);
        target.elf.set_core_threads(target.threads.len());
        target.segments.sort_unstable_by_key(|s| s.start);
        if target
            .segments
            .windows(2)
            .any(|pair| pair[0].end > pair[1].start)
        {
            return Err(error("ELF core contains overlapping memory mappings"));
        }
        target.entry = entry;
        for module in &mut target.file_modules {
            check()?;
            for mapping in &mut module.maps {
                let first = target
                    .segments
                    .partition_point(|segment| segment.end <= mapping.start);
                if target.segments[first..]
                    .iter()
                    .take_while(|segment| segment.start < mapping.end)
                    .any(|segment| segment.executable)
                {
                    mapping.perms = "r-x".into();
                }
            }
        }
        let metadata = metadata.unwrap_or_default();
        let coverage = metadata.coverage.unwrap_or_else(|| {
            let mut coverage = Coverage::default();
            for segment in &target.segments {
                if segment.start + segment.size < segment.end {
                    coverage.missing(segment.start + segment.size, segment.end, "not_stored");
                }
            }
            coverage
        });
        let mut executable = metadata.executable;
        if !metadata.modules.is_empty() {
            for mut item in metadata.modules {
                if let Some(original) = target
                    .modules
                    .iter_mut()
                    .find(|original| original["path"] == item["path"])
                {
                    item["mappings"] = original["mappings"].take();
                    *original = item;
                } else {
                    target.modules.push(item);
                }
            }
        }
        if use_recorded_symbols
            && executable.is_none()
            && let Some((module, _)) = entry.and_then(|entry| target.mapped_file(entry))
            && let Some(path) = module
                .path()
                .to_str()
                .filter(|path| Path::new(path).is_absolute())
        {
            let build_id = target
                .modules
                .iter()
                .find(|info| info["path"].as_str() == Some(path))
                .and_then(|info| info["build_id"].as_str())
                .map(str::to_owned);
            executable = Some(ExecutableMetadata {
                path: path.into(),
                build_id,
                debug_symbols: None,
            });
        }
        let mut warnings = coverage.warnings();
        warnings.append(&mut target.warnings);
        if target.threads.is_empty() {
            warnings.push(aidbg_model::DiagnosticInfo::new(
                "NO_THREAD_REGISTERS",
                "No captured thread registers are available in this core",
                None,
            ));
        }
        let mut symbol_match = "not_provided";
        if let Some(path) = symbols.executable {
            match target.load_symbols(
                path,
                symbols.debug_symbols,
                entry,
                object_arch,
                None,
                &mut warnings,
            ) {
                Ok(()) => symbol_match = "matched",
                Err(issue)
                    if issue
                        .downcast_ref::<aidbg_model::ModelError>()
                        .is_some_and(|d| d.code.as_deref() == Some("EXECUTABLE_UNVERIFIED")) =>
                {
                    symbol_match = "unavailable";
                    let d = crate::into_model_error(issue);
                    warnings.push(aidbg_model::DiagnosticInfo::new("EXECUTABLE_UNVERIFIED", d.message, d.hint.as_deref()));
                }
                Err(issue) => return Err(issue),
            }
        } else if use_recorded_symbols && let Some(executable) = &executable {
            match target.load_symbols(
                executable.path.clone(),
                symbols.debug_symbols.clone(),
                entry,
                object_arch,
                Some(executable),
                &mut warnings,
            ) {
                Ok(()) => symbol_match = "matched",
                Err(error) if symbols.debug_symbols.is_none() => {
                    symbol_match = "unavailable";
                    warnings.push(aidbg_model::DiagnosticInfo::new(
                        "EXECUTABLE_UNAVAILABLE",
                        error.to_string(),
                        Some("Supply a matching executable to core_open."),
                    ));
                }
                Err(error) => return Err(error),
            }
        } else if symbols.debug_symbols.is_some() {
            return Err(error(
                "a verified executable is required for separate debug symbols",
            ));
        }
        if target.dwarf.is_none() {
            warnings.push(aidbg_model::DiagnosticInfo::new(
                "NO_DWARF",
                "No verified DWARF image is available",
                Some("Supply matching debug symbols, or define a struct in c_run. See docs({section: 'core_dump'})."),
            ));
        }
        target.warnings = warnings.clone();
        target.elf_summary = target.elf.summary();
        target.elf_summary.path = Some(path.to_string_lossy().into_owned());
        target.elf_summary.core_diagnostics = Some(warnings.clone());
        let info = CoreInfo {
            target_id: id,
            architecture,
            threads: target.threads.len(),
            captured_bytes: target
                .segments
                .iter()
                .map(|s| u128::from(s.size))
                .sum::<u128>()
                .to_string(),
            mapped_bytes: target
                .segments
                .iter()
                .map(|s| u128::from(s.end - s.start))
                .sum::<u128>()
                .to_string(),
            symbol_match,
            dwarf_available: target.dwarf.is_some(),
            executable: target.executable.clone().or(executable),
            missing_range_details: coverage.missing,
            warnings,
            elf: serde_json::to_value(&target.elf_summary)?,
        };
        Ok((target, info))
    }

    pub(super) fn load_symbols(
        &mut self,
        path: std::path::PathBuf,
        debug_symbols: Option<std::path::PathBuf>,
        entry: Option<u64>,
        object_arch: object::Architecture,
        recorded: Option<&ExecutableMetadata>,
        warnings: &mut Vec<aidbg_model::DiagnosticInfo>,
    ) -> Result<()> {
        let file = ElfFile::open(&path, self.elf_budget.clone())?;
        let obj = file.parse()?;
        if obj.architecture() != object_arch
            || !obj.is_little_endian()
            || !crate::modules::is_executable_module(&obj)
        {
            return Err(error("executable ELF is incompatible with the core"));
        }
        let bias = if let Some(at_entry) = entry {
            at_entry
                .checked_sub(obj.entry())
                .ok_or_else(|| error("executable entry does not match the core"))?
        } else if obj.kind() == object::ObjectKind::Executable {
            0
        } else {
            let mapped_path = recorded.map_or(path.as_path(), |image| &image.path);
            let bias = self
                .file_modules
                .iter()
                .find(|module| module.path() == mapped_path)
                .and_then(|module| {
                    crate::modules::Layout::from_segments(
                        crate::modules::load_segments(&obj).collect(),
                        module,
                        self.file_page,
                    )
                    .ok()
                })
                .and_then(|layout| {
                    let [instance] = layout.instances.as_slice() else {
                        return None;
                    };
                    u64::try_from(instance.bias).ok()
                });
            bias.ok_or_else(|| {
                aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
                    "EXECUTABLE_UNVERIFIED",
                    "Core has no AT_ENTRY or unique file mapping for the executable",
                    None,
                )
            })?
        };
        let note = obj
            .section_by_name(".note.gnu.build-id")
            .filter(|note| note.address() != 0)
            .ok_or_else(|| error("executable has no mapped GNU build ID note"))?;
        let build_id = obj
            .build_id()?
            .ok_or_else(|| error("executable has no GNU build ID"))?;
        let build_id_hex = crate::modules::id_hex(build_id);
        let recorded_id = recorded.and_then(|image| image.build_id.as_deref());
        if recorded_id.is_some_and(|recorded| recorded != build_id_hex) {
            return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
                "SYMBOL_ID_MISMATCH",
                "Executable GNU build ID does not match the saved core",
                None,
            )
            .into());
        }
        let note_address = bias
            .checked_add(note.address())
            .ok_or_else(|| error("build ID address overflow"))?;
        if !(1..=4096).contains(&note.size()) {
            return Err(error("invalid GNU build ID note length"));
        }
        let expected = note.data()?;
        let mut observed = vec![0; expected.len()];
        match self.read_at(note_address, &mut observed) {
            Ok(()) if observed == expected => {}
            Ok(()) => {
                return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
                    "SYMBOL_ID_MISMATCH",
                    "Executable GNU build ID does not match the core",
                    None,
                )
                .into());
            }
            Err(error)
                if error.is::<MissingMemory>() && recorded_id == Some(build_id_hex.as_str()) =>
            {
                warnings.push(aidbg_model::DiagnosticInfo::new("BUILD_ID_FROM_CAPTURE", "Executable identity matched the capture metadata. The core does not contain the in-memory build ID note.", None));
            }
            Err(issue) if issue.is::<MissingMemory>() => {
                return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
                    "EXECUTABLE_UNVERIFIED",
                    "Core does not contain the executable GNU build ID note",
                    None,
                )
                .into());
            }
            Err(issue) => return Err(issue),
        }

        let load_debug = |path, crc| {
            DebugImage::load(
                path,
                DebugIdentity::BuildId(build_id),
                object_arch,
                crc,
                self.elf_budget.clone(),
            )
        };
        let has_dwarf = |obj: &ElfObject<'_>| obj.section_by_name(".debug_info").is_some();
        let debug = if let Some(path) = debug_symbols {
            Some(load_debug(path, None)?)
        } else if !has_dwarf(&obj) {
            crate::symbols::debug_candidates(None, &path, &obj)
                .into_iter()
                .find_map(|(path, crc)| load_debug(path, crc).ok())
        } else {
            None
        };
        let dwarf_available = match &debug {
            Some(debug) => debug.parse().as_ref().is_some_and(has_dwarf),
            None => has_dwarf(&obj),
        };
        self.image = Some(OfflineImage::new(file, bias));
        self.executable = Some(ExecutableMetadata {
            path,
            build_id: Some(build_id_hex),
            debug_symbols: debug.as_ref().map(|file| file.path.clone()),
        });
        self.dwarf = dwarf_available.then(OnceLock::new);
        self.debug_image = debug;
        Ok(())
    }

    pub(crate) fn main_dwarf(&self) -> Result<Option<&DwarfImage>> {
        let Some(cache) = &self.dwarf else {
            return Ok(None);
        };
        let cached = cache.get_or_init(|| {
            let load = || {
                let image = self.image.as_ref().unwrap();
                let (object, path) = match &self.debug_image {
                    Some(debug) => (debug.file.parse()?, &debug.path),
                    None => (image.parse()?, &self.executable.as_ref().unwrap().path),
                };
                DwarfImage::load(
                    &object,
                    image.bias(),
                    path.clone(),
                    crate::symbols::DEBUG_LIMIT,
                )
            };
            load().map_err(|issue| issue.to_string())
        });
        cached
            .as_ref()
            .map(Option::as_ref)
            .map_err(|issue| error(issue.clone()))
    }
}
