use super::*;
type AddressSymbol<'data, 'file, R> = (
    object::Symbol<'data, 'file, R>,
    &'data str,
    &'static str,
    bool,
    bool,
    u64,
);

pub(crate) fn resolve_module_offset(
    root: &Path,
    filter: &str,
    offset: u64,
    execution: bool,
    base: Option<u64>,
) -> Result<u64> {
    let exe = fs::metadata(root.join("exe")).ok();
    let space = modules::address_space(root)?;
    let mut addresses = BTreeSet::new();
    for module in &space.modules {
        if !path_matches(module, filter) && !may_be_build_id(filter) {
            continue;
        }
        let Ok(bytes) = image::Image::open(root, module, exe.as_ref()) else {
            continue;
        };
        let Ok(image) = bytes.parse() else {
            continue;
        };
        if !modules::is_executable_module(&image)
            || !module_matches(module, filter, image.build_id()?)
        {
            continue;
        }
        let layout = Layout::new(&image, module)?;
        let Some(link) = layout.elf_base.checked_add(offset) else {
            continue;
        };
        for instance in layout
            .instances
            .iter()
            .copied()
            .filter(|instance| base.is_none_or(|base| instance.base == base))
        {
            if let Some(address) = layout.runtime(instance, link, module, &space.anonymous)
                && (!execution || module.executable_at(address).is_some())
            {
                addresses.insert(address);
            }
        }
    }
    if addresses.len() == 1 {
        return Ok(addresses.into_iter().next().unwrap());
    }
    Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
        "MODULE_OFFSET_UNAVAILABLE",
        if addresses.is_empty() {
            "Module offset is not mapped"
        } else {
            "Module offset matches multiple load instances"
        },
        Some("Use a target with one matching module instance."),
    )
    .into())
}

pub(crate) fn symbol_module_offset(
    pid: i32,
    module: &str,
    symbol: &str,
    base: Option<u64>,
    offset: u64,
) -> Result<(u64, u64)> {
    let found = search(
        pid,
        symbol,
        SymbolMatch::Exact,
        Some(module),
        MAX_RESULTS,
        &[],
    )?;
    let parse = |hex: &str| u64::from_str_radix(hex.trim_start_matches("0x"), 16);
    let sites = found
        .matches
        .iter()
        .filter_map(|item| {
            let instance = parse(&item.instance).ok()?;
            let address = parse(&item.module_offset).ok()?.checked_add(offset)?;
            base.is_none_or(|base| instance == base)
                .then_some((instance, address))
        })
        .collect::<BTreeSet<_>>();
    if found.truncated || sites.len() != 1 {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
            "SYMBOL_OFFSET_UNAVAILABLE",
            "Symbol and offset must identify one loaded address",
            Some("Use an exact module path or build ID and a load instance."),
        )
        .into());
    }
    Ok(sites.into_iter().next().unwrap())
}

pub fn resolve(pid: i32, address: u64, overrides: &[OverrideRule]) -> Result<ResolvedAddress> {
    resolve_address(pid, address, overrides, false)
}

pub(super) fn address_section<'data, 'file, R: object::ReadRef<'data>>(
    image: &'file object::File<'data, R>,
    address: u64,
) -> Option<object::Section<'data, 'file, R>> {
    image.sections().find(|section| {
        section.kind() != object::SectionKind::Metadata
            && section.address() != 0
            && address
                .checked_sub(section.address())
                .is_some_and(|delta| delta < section.size())
    })
}

pub(super) fn address_symbol<'data: 'file, 'file, R: object::ReadRef<'data> + 'file>(
    image: &'file object::File<'data, R>,
    debug: Option<&'file object::File<'data, R>>,
    link: u64,
    text_only: bool,
    section_start: Option<u64>,
) -> Option<AddressSymbol<'data, 'file, R>> {
    symbol_entries(image, debug)
        .filter_map(|(symbol, table, external)| {
            let name = symbol.name().ok()?;
            let kind = symbol.kind();
            if name.is_empty()
                || !has_elf_address(&symbol)
                || (text_only && kind != SymbolKind::Text)
            {
                return None;
            }
            let offset = link.checked_sub(symbol.address())?;
            let nearest = offset >= symbol.size().max(1);
            if nearest
                && !(matches!(kind, SymbolKind::Text | SymbolKind::Data | SymbolKind::Tls)
                    && section_start.is_some_and(|start| symbol.address() >= start))
            {
                return None;
            }
            Some((symbol, name, table, external, nearest, offset))
        })
        .min_by_key(|&(_, _, _, _, nearest, offset)| (nearest, offset))
}

pub(crate) fn image_symbol_match<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&object::File<'data, R>>,
    index: Option<&index::Index>,
    link: u64,
    address: u64,
    module: Option<&aidbg_model::ModulePath>,
    text_only: bool,
) -> Option<aidbg_model::SymbolMatch> {
    let section = address_section(image, link);
    let text_only = text_only
        || section
            .as_ref()
            .is_some_and(|section| section.kind() == object::SectionKind::Text);
    let section_start = section.as_ref().map(ObjectSection::address);
    let (name, kind, size, nearest, offset) = match index {
        Some(index) => index.address_details(link, text_only, section_start)?,
        None => {
            let (symbol, name, _, _, nearest, offset) =
                address_symbol(image, debug, link, text_only, section_start)?;
            (name, symbol.kind(), symbol.size(), nearest, offset)
        }
    };
    Some(aidbg_model::SymbolMatch {
        name: name.to_owned(),
        address: aidbg_model::VAddr(address.checked_sub(offset)?),
        offset: Some(aidbg_model::VAddr(offset)),
        demangled_name: crate::cpp_names::names(name).demangled_name,
        module: module.cloned(),
        kind: Some(format!("{kind:?}").to_lowercase()),
        size: i64::try_from(size).ok()?.try_into().ok(),
        section: section.and_then(|s| s.name().ok().map(str::to_owned)),
        r#match: Some(
            if nearest {
                "nearest"
            } else if offset == 0 {
                "exact"
            } else {
                "within"
            }
            .into(),
        ),
    })
}
pub(crate) fn symbol_at(
    pid: i32,
    address: u64,
) -> Result<Option<crate::script::session::target::api::AddressMatch>> {
    Ok(resolve_address(pid, address, &[], true)?.symbol_at())
}

pub(super) fn resolve_address(
    pid: i32,
    address: u64,
    overrides: &[OverrideRule],
    lookup_only: bool,
) -> Result<ResolvedAddress> {
    let process = Process::open(pid)?;
    resolve_in_process(&process, pid, address, overrides, lookup_only)
}

pub(super) fn resolve_in_process(
    process: &Process,
    pid: i32,
    address: u64,
    overrides: &[OverrideRule],
    lookup_only: bool,
) -> Result<ResolvedAddress> {
    let mut result = ResolvedAddress {
        runtime_address: hex(address),
        module: None,
        instance: None,
        elf_address: None,
        module_offset: None,
        file_offset: None,
        display: None,
        symbol: None,
        symbol_override: None,
        original_symbol: None,
        preceding_symbol: None,
        section: None,
        source_line: None,
        issues: Vec::new(),
    };
    let file_mapping = process
        .modules
        .iter()
        .find_map(|module| module.mapping_at(address).map(|map| (module, map)));
    let anonymous_mapping = || {
        let map = process.anonymous.iter().find(|map| map.contains(address))?;
        let module = process
            .modules
            .iter()
            .find(|module| module.maps.iter().any(|file_map| file_map.end == map.start))?;
        Some((module, map))
    };
    let Some((module, map)) = file_mapping.or_else(anonymous_mapping) else {
        return Ok(result);
    };
    let name = module
        .path()
        .file_name()
        .map(OsStr::to_string_lossy)
        .unwrap_or_default()
        .into_owned();
    if file_mapping.is_some() {
        result.module = Some(module.identity(None));
        if let Some(offset) = map.file_offset(address) {
            result.display = Some(format!("{name}+{} (file offset)", hex(offset)));
            result.file_offset = Some(hex(offset));
        }
    }
    let files = match image::Image::open(&process.root, module, process.exe.as_ref()) {
        Ok(files) => files,
        Err(e) => {
            result.issues.push(e.to_string());
            return Ok(result);
        }
    };
    let image = match files.parse() {
        Ok(image) if modules::is_executable_module(&image) => image,
        Ok(_) => return Ok(result),
        Err(e) => {
            result.issues.push(e.to_string());
            return Ok(result);
        }
    };
    let layout = Layout::new(&image, module)?;
    let relocated = if file_mapping.is_some() {
        layout.for_address(map, address)
    } else {
        layout.zerofill_address(map, address, module)
    };
    let Some((instance, link)) = relocated else {
        if file_mapping.is_some() {
            result
                .issues
                .push("address does not match a loaded ELF segment".into());
        }
        return Ok(result);
    };
    result.module = Some(module.identity(image.build_id().ok().flatten()));
    result.instance = Some(hex(instance.base));
    result.elf_address = Some(hex(link));
    result.module_offset = Some(hex(link - layout.elf_base));
    result.display = Some(format!("{name}+{}", hex(link - layout.elf_base)));
    let debug = files.debug(&process.root, module, &image);
    let debug_image = debug.as_deref().and_then(DebugFile::parse);
    result.issues.extend(
        missing_debug_sections(&image, debug_image.as_ref())
            .into_iter()
            .map(stripped_issue),
    );
    let section = lookup_only.then(|| address_section(&image, link)).flatten();
    let is_exec = map.executable();
    result.section = section
        .as_ref()
        .and_then(|section| section.name().ok())
        .map(str::to_owned);
    let section_start = section.as_ref().map(ObjectSection::address);
    let indexed = lookup_only
        .then(|| {
            index::get(
                &files.symbols,
                debug.as_ref().map(|file| &file.symbols),
                &image,
                debug_image.as_ref(),
            )
        })
        .flatten();
    let hit = match indexed {
        Some(index) => {
            let path = debug.as_ref().map(|file| file.path.to_string_lossy());
            index.address(link, is_exec, section_start, path.as_deref())
        }
        None => address_symbol(&image, debug_image.as_ref(), link, is_exec, section_start).map(
            |(sym, name, table, external, nearest, offset)| {
                let row = symbol_record(
                    name,
                    sym.address(),
                    sym.size(),
                    sym.kind(),
                    sym.flags(),
                    Source {
                        table,
                        debug_file: external
                            .then(|| debug.as_ref().expect("parsed debug image").display_path()),
                    },
                );
                (row, nearest, offset)
            },
        ),
    };
    if let Some((row, nearest, offset)) = hit {
        if nearest {
            result.preceding_symbol = Some(row);
        } else {
            result.display = Some(if offset == 0 {
                row.name.clone()
            } else {
                format!("{}+{}", row.name, hex(offset))
            });
            result.symbol = Some(row);
        }
    }
    if lookup_only {
        return Ok(result);
    }
    if let (Some(file), Some(obj)) = (debug.as_ref(), debug_image.as_ref()) {
        match dwarf_line(obj, link) {
            Ok(line) => {
                result.source_line = line.map(|mut line| {
                    line.source = Some(file.display_path());
                    line
                })
            }
            Err(e) => result.issues.push(e.to_string()),
        }
    }
    if result.source_line.is_none() {
        match dwarf_line(&image, link) {
            Ok(line) => result.source_line = line,
            Err(e) => result.issues.push(e.to_string()),
        }
    }
    if !overrides.is_empty() {
        let offset = link - layout.elf_base;
        let identity = result.module.as_ref().expect("resolved module identity");
        let start_ticks = crate::procfs::start_ticks(&process.root).ok();
        if let Some(rule) = overrides.iter().find(|rule| {
            rule.covers(offset) && rule.matches(pid, start_ticks, identity, instance.base)
        }) {
            let delta = offset - rule.offset();
            result.original_symbol = result.symbol.take();
            result.symbol = Some(rule.symbol(link - delta, is_exec));
            result.symbol_override = Some(rule.clone());
            result.display = Some(if delta == 0 {
                rule.name().into()
            } else {
                format!("{}+{}", rule.name(), hex(delta))
            });
        }
    }
    Ok(result)
}
