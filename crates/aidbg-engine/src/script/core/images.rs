use super::*;
use crate::modules::{self, Instance, Layout};
use crate::symbols::{self, Line, Search};
use std::{path::PathBuf, sync::Arc};

const MAX_SHARED_IMAGES: usize = 32;

impl Target {
    pub(crate) fn c_relative(&self,filter:&str,rva:u64,size:usize)->Result<u64>{
        let mut result=None;
        for module in self.file_modules.iter().filter(|m|symbols::matches_module_path(&m.path(),filter)) {
            let image=module.maps.first().and_then(|m|self.image_at(m.start))
                .ok_or("core lacks the ELF image needed for @module+0xRVA")?;
            let file=image.parse()?;
            let layout=Layout::new(&file,module)?;
            if result.is_some() || layout.instances.len()!=1 {
                return Err(error(format!("expected one loaded instance of {filter:?}")));
            }
            let link=layout.elf_base.checked_add(rva).ok_or("C module RVA overflow")?;
            let last=link.checked_add(size.saturating_sub(1) as u64).ok_or("C object end overflow")?;
            if !modules::load_segments(&file).any(|s|s.contains(link) && s.contains(last)) {
                return Err(error("C object is outside its load segment"));
            }
            result=Some(layout.instances[0].base.checked_add(rva).ok_or("C runtime address overflow")?);
        }
        result.ok_or_else(||error(format!("module {filter:?} is absent from the core")))
    }
}

#[derive(Default)]
pub(super) struct SharedImages {
    images: BTreeMap<PathBuf, Arc<SharedImage>>,
    missing: std::collections::VecDeque<PathBuf>,
}

pub(super) struct SharedImage {
    unwind: OfflineImage,
    debug: Option<DebugImage>,
    pub(super) layout: Layout,
    path: PathBuf,
    dwarf: OnceLock<std::result::Result<Option<DwarfImage>, String>>,
}

pub(super) enum Image<'a> {
    Main(&'a OfflineImage),
    Shared(Arc<SharedImage>, Instance),
}

impl Image<'_> {
    pub fn file(&self) -> &ElfFile {
        match self {
            Self::Main(image) => image.file(),
            Self::Shared(image, _) => image.unwind.file(),
        }
    }

    pub fn parse(&self) -> object::Result<ElfObject<'_>> {
        self.file().parse()
    }

    pub fn bias(&self) -> i128 {
        match self {
            Self::Main(image) => i128::from(image.bias()),
            Self::Shared(_, instance) => instance.bias,
        }
    }

    pub fn link(&self, address: u64) -> Option<u64> {
        u64::try_from(i128::from(address) - self.bias()).ok()
    }

    pub fn runtime(&self, link: u64) -> Option<u64> {
        u64::try_from(i128::from(link) + self.bias()).ok()
    }

    pub fn debug<'a>(&'a self, target: &'a Target) -> Option<&'a DebugImage> {
        match self {
            Self::Main(_) => target.debug_image.as_ref(),
            Self::Shared(image, _) => image.debug.as_ref(),
        }
    }

    pub fn dwarf(&self, target: &Target) -> Result<Option<DwarfImage>> {
        let (image, instance) = match self {
            Self::Main(_) => return Ok(target.main_dwarf()?.cloned()),
            Self::Shared(image, instance) => (image, instance),
        };
        let bias = u64::try_from(instance.bias)?;
        let cached = image.dwarf.get_or_init(|| {
            let load = || -> Result<Option<DwarfImage>> {
                let object = image.unwind.parse()?;
                let separate = image.debug.as_ref().and_then(DebugImage::parse);
                let dwarf = separate
                    .as_ref()
                    .filter(|obj| obj.section_by_name(".debug_info").is_some())
                    .unwrap_or(&object);
                DwarfImage::load(dwarf, 0, image.path.clone(), 32 * 1024 * 1024)
            };
            load().map_err(|error| error.to_string())
        });
        match cached {
            Ok(dwarf) => Ok(dwarf.clone().map(|dwarf| dwarf.relocated(bias))),
            Err(issue) => Err(error(issue.clone())),
        }
    }

    pub fn line(&self, target: &Target, link: u64) -> Result<Option<Line>> {
        if let Some(dwarf) = self.dwarf(target)?
            && let Some(line) = dwarf.line(link)?
        {
            return Ok(Some(line));
        }
        if let Self::Shared(image, _) = self
            && let Some(debug) = image.debug.as_ref().and_then(DebugImage::parse)
            && let Some(line) = symbols::dwarf_line(&debug, link)?
        {
            return Ok(Some(line));
        }
        symbols::dwarf_line(&self.parse()?, link)
    }
}

impl AsRef<OfflineImage> for Image<'_> {
    fn as_ref(&self) -> &OfflineImage {
        match self {
            Self::Main(image) => image,
            Self::Shared(image, _) => &image.unwind,
        }
    }
}

impl Target {
    pub(super) fn mapped_file(&self, address: u64) -> Option<(&Module, &Mapping)> {
        self.file_modules
            .iter()
            .find_map(|module| module.mapping_at(address).map(|mapping| (module, mapping)))
    }

    pub(super) fn shared_image(&self, module: &Module) -> Option<Arc<SharedImage>> {
        if !self.use_recorded_symbols {
            return None;
        }
        let path = module.path();
        if !path.is_absolute() {
            return None;
        }
        {
            let cache = self.shared_images.lock().ok()?;
            if let Some(image) = cache.images.get(&path) {
                return Some(image.clone());
            }
            if cache.images.len() >= MAX_SHARED_IMAGES || cache.missing.contains(&path) {
                return None;
            }
        }
        let loaded = self.load_shared_image(module, &path).ok().map(Arc::new);
        let mut cache = self.shared_images.lock().ok()?;
        if let Some(image) = cache.images.get(&path) {
            return Some(image.clone());
        }
        if let Some(image) = &loaded {
            if cache.images.len() < MAX_SHARED_IMAGES {
                cache.images.insert(path, image.clone());
            }
        } else if !cache.missing.contains(&path) {
            if cache.missing.len() == MAX_SHARED_IMAGES {
                cache.missing.pop_front();
            }
            cache.missing.push_back(path);
        }
        loaded
    }

    fn load_shared_image(&self, module: &Module, path: &Path) -> Result<SharedImage> {
        let file = ElfFile::open(path, self.elf_budget.clone())?;
        let object = file.parse()?;
        let architecture = match self.architecture {
            "x86_64" => object::Architecture::X86_64,
            _ => object::Architecture::Aarch64,
        };
        if object.architecture() != architecture
            || !object.is_little_endian()
            || !modules::is_executable_module(&object)
        {
            return Err(error("incompatible ELF module"));
        }
        let mut layout = Layout::from_segments(
            modules::load_segments(&object).collect(),
            module,
            self.file_page,
        )?;
        let note = object
            .section_by_name(".note.gnu.build-id")
            .filter(|note| note.address() != 0)
            .ok_or_else(|| error("module has no mapped GNU build ID"))?;
        if !(1..=4096).contains(&note.size()) {
            return Err(error("invalid module GNU build ID note length"));
        }
        let expected = note.data()?;
        let mut observed = vec![0; expected.len()];
        layout.instances.retain(|instance| {
            instance.relocate(note.address()).is_some_and(|address| {
                self.read_at(address, &mut observed).is_ok() && observed == expected
            })
        });
        if layout.instances.is_empty() {
            return Err(error("no module mapping has a matching captured build ID"));
        }
        let debug = if !object.has_debug_symbols() {
            let build_id = object.build_id()?;
            symbols::debug_candidates(None, path, &object)
                .into_iter()
                .find_map(|(path, crc)| {
                    DebugImage::load(
                        path,
                        DebugIdentity::SharedModule(build_id),
                        architecture,
                        crc,
                        self.elf_budget.clone(),
                    )
                    .ok()
                })
        } else {
            None
        };
        Ok(SharedImage {
            unwind: OfflineImage::new(file, 0),
            debug,
            layout,
            path: path.to_owned(),
            dwarf: OnceLock::new(),
        })
    }

    pub(super) fn image_at(&self, address: u64) -> Option<Image<'_>> {
        if let Some(image) = &self.image
            && let Some(link) = address.checked_sub(image.bias())
            && let Ok(object) = image.parse()
            && object.segments().any(|segment| {
                link.checked_sub(segment.address())
                    .is_some_and(|offset| offset < segment.size())
            })
        {
            return Some(Image::Main(image));
        }
        let (module, map) = self.mapped_file(address)?;
        let image = self.shared_image(module)?;
        let (instance, _) = image.layout.for_address(map, address)?;
        Some(Image::Shared(image, instance))
    }

    pub(crate) fn storage_location(&self, address: u64) -> Result<Option<api::Location>> {
        let Some(image) = self.image_at(address) else {
            return Ok(None);
        };
        let object = image.parse()?;
        let Some(id) = object.build_id()? else {
            return Ok(None);
        };
        let base = modules::load_segments(&object)
            .map(|s| s.address & !(self.file_page - 1))
            .min();
        let Some(base) = base else { return Ok(None) };
        let Some(offset) = image
            .link(address)
            .and_then(|address| address.checked_sub(base))
        else {
            return Ok(None);
        };
        Ok(Some(api::Location {
            build_id: modules::id_hex(id),
            offset: Some(aidbg_model::VAddr(offset)),
            instance: image.runtime(base).map(aidbg_model::VAddr),
            symbol: None,
        }))
    }

    pub(crate) fn resolve_storage(
        &self,
        build_id: &str,
        symbol: Option<&str>,
        offset: u64,
        instance: Option<u64>,
    ) -> Result<u64> {
        use object::ObjectSymbol;
        use std::collections::BTreeSet;
        let mut addresses = BTreeSet::new();
        let mut load = |image: Image<'_>| -> Result<()> {
            let obj = image.parse()?;
            if !obj
                .build_id()?
                .is_some_and(|id| modules::id_hex(id).eq_ignore_ascii_case(build_id))
            {
                return Ok(());
            }
            let Some(base) = modules::load_segments(&obj)
                .map(|s| s.address & !(self.file_page - 1))
                .min()
            else {
                return Ok(());
            };
            if instance.is_some() && instance != image.runtime(base) {
                return Ok(());
            }
            let mut locations = BTreeSet::new();
            if let Some(symbol) = symbol {
                let debug = image.debug(self).and_then(DebugImage::parse);
                for item in obj
                    .symbols()
                    .chain(obj.dynamic_symbols())
                    .chain(debug.iter().flat_map(|d| d.symbols()))
                {
                    if item.is_definition() && item.name().ok() == Some(symbol) {
                        locations.insert(item.address());
                    }
                }
            } else {
                locations.insert(base);
            }
            for link in locations {
                if let Some(at) = link.checked_add(offset)
                    && modules::load_segments(&obj)
                        .any(|s| at.checked_sub(s.address).is_some_and(|x| x < s.memory_size))
                    && let Some(address) = image.runtime(at)
                {
                    addresses.insert(address);
                }
            }
            Ok(())
        };
        if let Some(main) = &self.image {
            load(Image::Main(main))?;
        }
        let main = self
            .entry
            .and_then(|at| self.mapped_file(at).map(|(m, _)| m));
        for module in &self.file_modules {
            if self.image.is_some() && main.is_some_and(|m| std::ptr::eq(m, module)) {
                continue;
            }
            if let Some(shared) = self.shared_image(module) {
                for &instance in &shared.layout.instances {
                    load(Image::Shared(shared.clone(), instance))?;
                }
            }
        }
        if addresses.len() != 1 {
            return Err(error(
                "storage rule requires one matching build, symbol and load instance",
            ));
        }
        Ok(*addresses.first().unwrap())
    }

    pub(crate) fn executable_lines(&self,file:&Path,line:u64,deadline:std::time::Instant)->Result<Vec<(u64,u64)>> {
        let mut rows=Vec::new();
        for attached in self.attached_dwarf.read().map_err(|_|crate::error("DWARF registry poisoned"))?.iter() {
            for (n,link) in attached.image.executable_lines(file,line,deadline)? {
                if let Some(pc)=attached.runtime_address(link) {rows.push((n,pc))}
            }
        }
        if !rows.is_empty() {return Ok(rows)}
        let mut collect=|image:Image<'_>|->Result<()>{
            if let Some(dwarf)=image.dwarf(self)? {
                for (n,link) in dwarf.executable_lines(file,line,deadline)? {
                    if let Some(pc)=image.runtime(link){rows.push((n,pc))}
                }
            }
            Ok(())
        };
        if let Some(main)=&self.image {collect(Image::Main(main))?}
        let main=self.entry.and_then(|at|self.mapped_file(at).map(|(m,_)|m));
        for module in &self.file_modules {
            if self.image.is_some() && main.is_some_and(|m|std::ptr::eq(m,module)){continue}
            if let Some(image)=self.shared_image(module) {
                for &instance in &image.layout.instances {collect(Image::Shared(image.clone(),instance))?}
            }
        }
        Ok(rows)
    }

    pub(crate) fn script_line_address(&self, file: &Path, line: u64) -> Result<Option<u64>> {
        use std::collections::BTreeSet;
        let mut attached_addresses = BTreeSet::new();
        for attached in self
            .attached_dwarf
            .read()
            .map_err(|_| crate::error("DWARF registry poisoned"))?
            .iter()
        {
            for link in attached.image.line_addresses(file, line)? {
                attached_addresses.extend(attached.runtime_address(link));
            }
        }
        if !attached_addresses.is_empty() {
            return Ok(
                (attached_addresses.len() == 1).then(|| *attached_addresses.first().unwrap())
            );
        }
        let mut statements = BTreeSet::new();
        let mut declarations = BTreeSet::new();
        let mut collect = |image: Image<'_>| -> Result<()> {
            let primary = image.parse()?;
            let debug = image.debug(self).and_then(DebugImage::parse);
            let (rows, functions) =
                symbols::source_addresses(debug.as_ref().unwrap_or(&primary), file, line)?;
            statements.extend(rows.into_iter().filter_map(|link| image.runtime(link)));
            declarations.extend(functions.into_iter().filter_map(|link| image.runtime(link)));
            Ok(())
        };
        if let Some(image) = &self.image {
            collect(Image::Main(image))?;
        }
        let main = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        for module in &self.file_modules {
            if self.image.is_some() && main.is_some_and(|main| std::ptr::eq(main, module)) {
                continue;
            }
            if let Some(image) = self.shared_image(module) {
                for &instance in &image.layout.instances {
                    collect(Image::Shared(image.clone(), instance))?;
                }
            }
        }
        let matched = if statements.is_empty() {
            declarations
        } else {
            statements
        };
        Ok((matched.len() == 1).then(|| *matched.first().unwrap()))
    }

    pub(crate) fn script_symbols(
        &self,
        mut cursor: symbols::script_page::Cursor,
    ) -> Result<(Vec<api::SymbolInfo>, Option<symbols::script_page::Cursor>)> {
        if cursor.module == 0 {
            if cursor.instance == 0
                && let (Some(image), Some(executable)) = (&self.image, &self.executable)
            {
                let object = image.parse()?;
                if let Some(rows) = symbols::script_page::read(
                    &object,
                    self.debug_image
                        .as_ref()
                        .and_then(DebugImage::parsed)
                        .as_ref(),
                    &executable.path,
                    &mut cursor,
                    |address| image.bias().checked_add(address),
                ) {
                    return Ok((rows, Some(cursor)));
                }
            }
            cursor.next_module();
        }
        let main = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        while let Some(module) = self.file_modules.get(cursor.module - 1) {
            if self.image.is_some() && main.is_some_and(|main| std::ptr::eq(main, module)) {
                cursor.next_module();
                continue;
            }
            let Some(image) = self.shared_image(module) else {
                cursor.next_module();
                continue;
            };
            let Some(instance) = image.layout.instances.get(cursor.instance) else {
                cursor.next_module();
                continue;
            };
            let object = image.unwind.parse()?;
            if let Some(rows) = symbols::script_page::read(
                &object,
                image.debug.as_ref().and_then(DebugImage::parsed).as_ref(),
                &image.path,
                &mut cursor,
                |address| u64::try_from(instance.bias + i128::from(address)).ok(),
            ) {
                return Ok((rows, Some(cursor)));
            }
        }
        Ok((Vec::new(), None))
    }

    pub fn symbols(
        &self,
        request: &crate::rpc::SearchSymbolsRequest,
    ) -> Result<Vec<api::SymbolInfo>> {
        use std::os::unix::ffi::OsStrExt;
        let limit = request.limit.unwrap_or(256);
        symbols::validate_search(request)?;
        let main_module = self
            .entry
            .and_then(|entry| self.mapped_file(entry).map(|(module, _)| module));
        let mut search = Search::default();
        if let Some(image) = &self.image {
            let backing = Module {
                backing: Backing {
                    major: 0,
                    minor: 0,
                    inode: 0,
                    path: self
                        .executable
                        .as_ref()
                        .unwrap()
                        .path
                        .as_os_str()
                        .as_bytes()
                        .to_vec(),
                },
                maps: Vec::new(),
            };
            let object = image.parse()?;
            search.merge(
                symbols::search_core(
                    &object,
                    self.debug_image
                        .as_ref()
                        .and_then(DebugImage::parsed)
                        .as_ref(),
                    (
                        &image.file().symbols,
                        self.debug_image.as_ref().map(|debug| &debug.file.symbols),
                    ),
                    i128::from(image.bias()),
                    main_module.unwrap_or(&backing),
                    request,
                )?,
                limit as usize,
            );
        }

        for module in &self.file_modules {
            if main_module.is_some_and(|main| std::ptr::eq(main, module)) && self.image.is_some() {
                continue;
            }
            if request.module.as_deref().is_some_and(|filter| {
                !symbols::path_matches(module, filter) && !symbols::may_be_build_id(filter)
            }) {
                continue;
            }
            let Some(image) = self.shared_image(module) else {
                continue;
            };
            let object = image.unwind.parse()?;
            for instance in &image.layout.instances {
                search.merge(
                    symbols::search_core(
                        &object,
                        image.debug.as_ref().and_then(DebugImage::parsed).as_ref(),
                        (
                            &image.unwind.file().symbols,
                            image.debug.as_ref().map(|debug| &debug.file.symbols),
                        ),
                        instance.bias,
                        module,
                        request,
                    )?,
                    limit as usize,
                );
            }
        }
        search.into_rows()
    }
}

use crate::script::session::target::api;
