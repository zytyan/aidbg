use super::*;
impl Target {
    pub fn attach_btf(&self, path: &Path) -> Result<crate::script::session::target::api::BtfInfo> {
        let btf = Btf::open(path, self.architecture, self.elf_budget.clone())?;
        let info = btf.info()?;
        *self.btf.write().unwrap_or_else(|e| e.into_inner()) = Some(btf);
        Ok(info)
    }

    pub(crate) fn lookup_btf(&self, name: &str) -> Result<Option<Graph>> {
        match self.btf.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
            Some(btf) => btf.lookup_graph(name),
            None => Ok(None),
        }
    }

    pub(crate) fn has_btf(&self)->bool {
        self.btf.read().unwrap_or_else(|e|e.into_inner()).is_some()
    }

    pub(crate) fn btf_names(&self,pattern:&regex::Regex,limit:usize)->Result<Vec<String>>{
        match self.btf.read().unwrap_or_else(|e|e.into_inner()).as_ref(){
            Some(btf)=>btf.names(pattern,limit),
            None=>Ok(Vec::new()),
        }
    }

    pub fn btf_type(&self, name: &str) -> Result<Graph> {
        self.btf
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .ok_or_else(|| {
                error("no BTF file is loaded. Use core_open with btf.")
            })?
            .graph(name)
    }

    pub fn btf_type_by_id(&self, id: u32, source: &str) -> Result<Graph> {
        self.btf
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .ok_or_else(|| error("no BTF file is loaded"))?
            .graph_by_id(id, source)
    }

    pub fn read_at(&self, mut address: u64, mut output: &mut [u8]) -> Result<()> {
        while !output.is_empty() {
            let index = self
                .segments
                .partition_point(|segment| segment.start <= address);
            let mapping = index
                .checked_sub(1)
                .and_then(|index| self.segments.get(index));
            let Some(segment) = mapping.filter(|m| address - m.start < m.size) else {
                return Err(Box::new(MissingMemory(address)));
            };
            let delta = address - segment.start;
            let count = (segment.size - delta).min(output.len() as u64) as usize;
            self.file
                .read_exact_at(&mut output[..count], segment.offset + delta)?;
            address += count as u64;
            output = &mut output[count..];
        }
        Ok(())
    }

    pub(super) fn frames_for(&self, tid: i32) -> Option<&[OfflineFrame]> {
        let thread = self.threads.get(&tid)?;
        Some(thread.frames.get_or_init(|| {
            let maps = self
                .segments
                .iter()
                .filter(|s| s.executable)
                .map(|s| Mapping {
                    start: s.start,
                    end: s.end,
                    offset: 0,
                    perms: "r-x".into(),
                })
                .collect();
            let module = Module {
                backing: Backing {
                    major: 0,
                    minor: 0,
                    inode: 0,
                    path: Vec::new(),
                },
                maps,
            };
            offline_frames(
                self,
                |lookup| {
                    let image = self.image_at(lookup)?;
                    let link = image.link(lookup)?;
                    Some((image, link))
                },
                thread.regs,
                &[module],
            )
        }))
    }

    pub(super) fn frame(&self, handle: &str) -> Option<&OfflineFrame> {
        let (id, location) = handle.split_once(':')?;
        if id != self.id {
            return None;
        }
        let (tid, index) = location.split_once(':')?;
        self.frames_for(tid.parse().ok()?)?
            .get(index.parse::<usize>().ok()?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "keep borrowed inspection inputs explicit"
    )]
    pub(crate) fn session_types(
        &self,
        pattern: &str,
        name_match: crate::symbols::inspect::type_graph::TypeNameMatch,
        include_functions: bool,
        offset: usize,
        limit: usize,
        deadline: Instant,
        module_filter: Option<&str>,
    ) -> Result<Vec<(String, crate::symbols::inspect::type_graph::Graph)>> {
        let mut result = Vec::new();
        let mut skip = offset;
        let fresh;
        let images = if module_filter.is_none()
            && matches!(name_match, crate::symbols::inspect::type_graph::TypeNameMatch::Expression)
            && self.attached_dwarf.read().unwrap_or_else(|e| e.into_inner()).is_empty()
        {
            if self.expression_images.get().is_none() {
                let _ = self.expression_images.set(self.debug_images(None)?);
            }
            self.expression_images.get().unwrap()
        } else {
            fresh = self.debug_images(module_filter)?;
            &fresh
        };
        for dwarf in images {
            if module_filter
                .is_some_and(|filter| !crate::symbols::matches_module_path(&dwarf.path, filter))
            {
                continue;
            }
            let (rows, matched) = dwarf.type_graphs(
                pattern,
                name_match,
                include_functions,
                skip,
                limit.saturating_sub(result.len()),
                deadline,
            )?;
            skip = skip.saturating_sub(matched);
            for row in rows {
                if !result.contains(&row) {
                    result.push(row);
                }
            }
            if result.len() >= limit {
                break;
            }
        }
        Ok(result)
    }

    pub(crate) fn debug_images(&self, module_filter: Option<&str>) -> Result<Vec<crate::symbols::inspect::offline::DwarfImage>> {
        let mut images = self
            .attached_dwarf
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .map(|dwarf| dwarf.image.clone())
            .collect::<Vec<_>>();
        images.extend(self.mapped_debug_images(module_filter)?);
        Ok(images)
    }

    pub(crate) fn mapped_debug_images(&self, module_filter: Option<&str>) -> Result<Vec<crate::symbols::inspect::offline::DwarfImage>> {
        let main = self.entry.and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        let mut images = Vec::new();
        images.extend(self.main_dwarf()?.cloned());
        for module in &self.file_modules {
            if module_filter.is_some_and(|filter| !crate::symbols::path_matches(module, filter)) {
                continue;
            }
            if self.dwarf.is_some() && main.is_some_and(|main| std::ptr::eq(main, module)) {
                continue;
            }
            if let Some(address) = module.maps.first().map(|map| map.start)
                && let Some(image) = self.image_at(address)
                && let Some(dwarf) = image.dwarf(self)?
            {
                images.push(dwarf);
            }
        }
        Ok(images)
    }

    pub fn session_pid(&self) -> i32 {
        self.pid.or_else(|| self.default_tid()).unwrap_or_default()
    }

    pub(crate) fn infer_dwarf_bias(&self, debug: &ElfObject<'_>, path: &Path) -> Result<u64> {
        let build_id = debug.build_id()?;
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_default();
        let basename = name.strip_suffix(".debug").unwrap_or(name);
        let mut matches = std::collections::BTreeSet::new();
        for module in &self.file_modules {
            let module_path = module.path();
            if build_id.is_none() && module_path.file_name().is_none_or(|name| name != basename) {
                continue;
            }
            for mapping in module.maps.iter().filter(|mapping| mapping.executable()) {
                let Some(image) = self.image_at(mapping.start) else {
                    continue;
                };
                let Ok(object) = image.parse() else {
                    continue;
                };
                if build_id.is_some() && object.build_id()? != build_id {
                    continue;
                }
                matches.insert((module_path.clone(), image.bias()));
            }
        }
        unique_bias(&matches.into_iter().collect::<Vec<_>>())
    }

    pub(super) fn attached_frame(&self, address: u64) -> Option<(AttachedDwarf, u64)> {
        self.attached_dwarf
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .rev()
            .find_map(|dwarf| Some((dwarf.clone(), dwarf.link_address(address)?)))
    }
}
