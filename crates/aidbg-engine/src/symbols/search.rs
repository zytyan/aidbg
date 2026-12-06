use super::*;
pub(super) fn symbol_record(
    name: &str,
    address: u64,
    size: u64,
    kind: SymbolKind,
    flags: SymbolFlags<object::SectionIndex, object::SymbolIndex>,
    source: Source,
) -> Symbol {
    let (elf_type, binding, visibility) = match flags {
        SymbolFlags::Elf { st_info, st_other } => {
            let binding = match st_info.0 >> 4 {
                0 => "local",
                1 => "global",
                2 => "weak",
                10 => "gnu_unique",
                _ => "other",
            };
            let visibility = match st_other.0 & 3 {
                0 => "default",
                1 => "internal",
                2 => "hidden",
                _ => "protected",
            };
            (st_info.0 & 15, binding, visibility)
        }
        _ => (0, "other", "other"),
    };
    Symbol {
        names: crate::cpp_names::names(name),
        name: name.to_owned(),
        elf_address: hex(address),
        size,
        kind: format!("{kind:?}").to_ascii_lowercase(),
        binding,
        visibility,
        elf_type,
        sources: vec![source],
    }
}

pub(super) fn has_elf_address<'a>(symbol: &impl ObjectSymbol<'a>) -> bool {
    symbol.is_definition()
        || (symbol.section_index().is_some()
            && matches!(symbol.flags(), SymbolFlags::Elf { st_info, .. }
                if st_info.0 & 15 == object::elf::STT_GNU_IFUNC.0))
}

pub(super) fn symbol_entries<'data: 'file, 'file, R: object::ReadRef<'data> + 'file>(
    image: &'file object::File<'data, R>,
    debug: Option<&'file object::File<'data, R>>,
) -> impl Iterator<Item = (object::Symbol<'data, 'file, R>, &'static str, bool)> + 'file {
    image
        .symbols()
        .map(|s| (s, ".symtab", false))
        .chain(image.dynamic_symbols().map(|s| (s, ".dynsym", false)))
        .chain(
            debug
                .into_iter()
                .flat_map(|obj| obj.symbols().map(|s| (s, ".symtab", true))),
        )
}

pub(super) fn find_symbols<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    matcher: &Matcher<'_>,
    limit: usize,
) -> (BTreeMap<(u64, String, u8), Symbol>, bool) {
    let mut results: BTreeMap<_, Symbol> = BTreeMap::new();
    let debug_path = debug.map(|(path, _)| path.to_string_lossy().into_owned());
    let mut truncated = false;
    for (sym, table, external) in symbol_entries(image, debug.map(|(_, object)| object)) {
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || !matcher.matches(name) || !has_elf_address(&sym) {
            continue;
        }
        let address = sym.address();
        let row = symbol_record(
            name,
            address,
            sym.size(),
            sym.kind(),
            sym.flags(),
            Source {
                table,
                debug_file: if external { debug_path.clone() } else { None },
            },
        );
        if matcher.accepts_kind(&row.kind) {
            truncated |= insert_symbol(&mut results, address, row, limit);
        }
    }
    (results, truncated)
}

pub(super) fn insert_symbol(
    results: &mut BTreeMap<(u64, String, u8), Symbol>,
    address: u64,
    row: Symbol,
    limit: usize,
) -> bool {
    let key = (address, row.name.clone(), row.elf_type);
    if let Some(existing) = results.get_mut(&key) {
        for source in row.sources {
            if !existing.sources.contains(&source) {
                existing.sources.push(source);
            }
        }
    } else if results.len() < limit {
        results.insert(key, row);
    } else {
        return true;
    }
    false
}

pub(super) fn search_image<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    index: Option<&index::Index>,
    matcher: &Matcher<'_>,
    limit: usize,
) -> (BTreeMap<(u64, String, u8), Symbol>, bool) {
    match index {
        Some(index) => {
            let path = debug.map(|(path, _)| path.to_string_lossy());
            index.search(matcher, path.as_deref(), limit)
        }
        None => find_symbols(image, debug, matcher, limit),
    }
}

pub(crate) fn validate_search(request: &crate::rpc::SearchSymbolsRequest) -> Result<()> {
    if !(1..=MAX_RESULTS).contains(&request.limit.unwrap_or(256)) {
        return Err(error("symbol result limit must be in 1..=4096"));
    }
    Matcher::new(SymbolMatch::try_from(request.match_mode)?, &request.pattern)?;
    Ok(())
}

pub(crate) fn search_core<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&ParsedDebug<'data, R>>,
    identities: (&index::Identity, Option<&index::Identity>),
    bias: i128,
    module: &Module,
    request: &crate::rpc::SearchSymbolsRequest,
) -> Result<Search> {
    let limit = request.limit.unwrap_or(256);
    let mode = SymbolMatch::try_from(request.match_mode)?;
    let matcher = Matcher::new(mode, &request.pattern)?;
    let mut result = Search {
        matches: Vec::new(),
        truncated: false,
        issues: Vec::new(),
    };
    let build_id = image.build_id()?;
    if request
        .module
        .as_deref()
        .is_some_and(|filter| !module_matches(module, filter, build_id))
    {
        return Ok(result);
    }
    let index = matcher
        .indexed()
        .then(|| {
            index::get(
                identities.0,
                identities.1,
                image,
                debug.map(|(_, object)| object),
            )
        })
        .flatten();
    let (symbols, truncated) =
        search_image(image, debug, index.as_deref(), &matcher, limit as usize);
    let base = image
        .segments()
        .map(|segment| segment.address())
        .min()
        .unwrap_or(0);
    let identity = module.identity(build_id);
    result.truncated = truncated;
    result
        .matches
        .extend(symbols.into_iter().filter_map(|((link, _, _), symbol)| {
            let runtime = u64::try_from(bias + i128::from(link)).ok()?;
            Some(Match {
                module: identity.clone(),
                instance: hex(u64::try_from(bias + i128::from(base)).ok()?),
                load_bias: signed_hex(bias),
                runtime_address: hex(runtime),
                module_offset: hex(link.checked_sub(base)?),
                symbol,
                symbol_override: None,
            })
        }));
    Ok(result)
}

pub fn search(
    pid: i32,
    pattern: &str,
    mode: SymbolMatch,
    filter: Option<&str>,
    limit: u32,
    overrides: &[OverrideRule],
) -> Result<Search> {
    let matcher = Matcher::new(mode, pattern)?;
    let [result] = search_loaded(pid, [matcher], filter, limit, overrides)?;
    Ok(result)
}

pub(crate) fn search_name(
    pid: i32,
    name: &str,
    filter: Option<&str>,
    limit: u32,
) -> Result<[Search; 3]> {
    search_loaded(
        pid,
        [
            Matcher::new(SymbolMatch::Exact, name)?,
            Matcher::CppSignature(name),
            Matcher::CppName(name),
        ],
        filter,
        limit,
        &[],
    )
}

pub(super) fn search_loaded<const N: usize>(
    pid: i32,
    matchers: [Matcher<'_>; N],
    filter: Option<&str>,
    limit: u32,
    overrides: &[OverrideRule],
) -> Result<[Search; N]> {
    if !(1..=MAX_RESULTS).contains(&limit) {
        return Err(error("symbol result limit must be in 1..=4096"));
    }
    let process = Process::open(pid)?;
    let start_ticks = crate::procfs::start_ticks(&process.root).ok();
    let mut results = std::array::from_fn::<_, N, _>(|_| Search::default());
    for module in &process.modules {
        if filter.is_some_and(|f| !path_matches(module, f) && !may_be_build_id(f)) {
            continue;
        }
        let files = match image::Image::open(&process.root, module, process.exe.as_ref()) {
            Ok(files) => files,
            Err(e) => {
                if filter.is_none_or(|f| path_matches(module, f)) {
                    results[0].issues.push(SearchIssue {
                        module: module.identity(None),
                        error: e.to_string(),
                    });
                }
                continue;
            }
        };
        let Ok(image) = files.parse() else {
            continue;
        };
        if !modules::is_executable_module(&image) {
            continue;
        }
        let build_id = image.build_id().ok().flatten();
        if filter.is_some_and(|f| !module_matches(module, f, build_id)) {
            continue;
        }
        let layout = Layout::new(&image, module)?;
        if layout.instances.is_empty() {
            results[0].issues.push(SearchIssue {
                module: module.identity(build_id),
                error: "could not match ELF load segments to executable mappings".into(),
            });
            continue;
        }
        let identity = module.identity(build_id);
        let debug_file = files.debug(&process.root, module, &image);
        let debug = debug_file.as_deref().and_then(DebugFile::parsed);
        let index = matchers
            .iter()
            .any(Matcher::indexed)
            .then(|| {
                index::get(
                    &files.symbols,
                    debug_file.as_ref().map(|file| &file.symbols),
                    &image,
                    debug.as_ref().map(|(_, object)| object),
                )
            })
            .flatten();
        for (rank, (matcher, result)) in matchers.iter().zip(&mut results).enumerate() {
            if rank > 0 && result.matches.len() == limit as usize {
                break;
            }
            let (symbols, truncated) = search_image(
                &image,
                debug.as_ref(),
                index.as_deref(),
                matcher,
                limit as usize + 1,
            );
            result.truncated |= truncated;
            'instances: for instance in &layout.instances {
                for rule in overrides.iter().filter(|rule| {
                    matcher.matches(rule.name())
                        && rule.matches(pid, start_ticks, &identity, instance.base)
                }) {
                    let Some(link) = layout.elf_base.checked_add(rule.offset()) else {
                        continue;
                    };
                    let Some(runtime) = layout.runtime(*instance, link, module, &process.anonymous)
                    else {
                        continue;
                    };
                    if result.matches.len() == limit as usize {
                        result.truncated = true;
                        if rank == 0 {
                            return Ok(results);
                        }
                        break 'instances;
                    }
                    result.matches.push(Match {
                        module: identity.clone(),
                        instance: hex(instance.base),
                        load_bias: signed_hex(instance.bias),
                        runtime_address: hex(runtime),
                        module_offset: hex(rule.offset()),
                        symbol: rule.symbol(link, module.executable_at(runtime).is_some()),
                        symbol_override: Some(rule.clone()),
                    });
                }
                for ((elf_address, _, _), symbol) in &symbols {
                    let Some(runtime) =
                        layout.runtime(*instance, *elf_address, module, &process.anonymous)
                    else {
                        continue;
                    };
                    if result.matches.len() == limit as usize {
                        result.truncated = true;
                        if rank == 0 {
                            return Ok(results);
                        }
                        break 'instances;
                    }
                    result.matches.push(Match {
                        module: identity.clone(),
                        instance: hex(instance.base),
                        load_bias: signed_hex(instance.bias),
                        runtime_address: hex(runtime),
                        module_offset: hex(elf_address - layout.elf_base),
                        symbol: symbol.clone(),
                        symbol_override: None,
                    });
                }
            }
            // A lower-priority spelling can only win if this rank has no match.
            if !result.matches.is_empty() {
                break;
            }
        }
    }
    Ok(results)
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep borrowed inspection inputs explicit"
)]
pub(crate) fn unique_breakpoint_location(
    pid: i32,
    root: &Path,
    module: Option<&str>,
    symbol: &str,
    instance: Option<u64>,
    offset: u64,
    execution: bool,
    overrides: &[OverrideRule],
) -> Result<(u64, Option<BreakpointSite>)> {
    let report = search(
        pid,
        symbol,
        SymbolMatch::Exact,
        module,
        MAX_RESULTS,
        overrides,
    )?;
    let parse = |value: &str| u64::from_str_radix(value.trim_start_matches("0x"), 16);
    let mut matches = report.matches.iter().filter(|item| {
        instance.is_none_or(|base| parse(&item.instance).ok() == Some(base))
            && (!execution || item.symbol.kind == "text")
    });
    let first = matches.next();
    if report.truncated || matches.next().is_some() {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Ambiguous,
            "AMBIGUOUS_SYMBOL",
            format!("symbol {symbol} is ambiguous across loaded locations"),
            Some("Specify module or instance."),
        )
        .into());
    }
    let found = first.ok_or_else(|| {
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::NotFound,
            "SYMBOL_NOT_FOUND",
            format!("symbol {symbol} is unavailable"),
            None,
        )
    })?;
    let invalid = || {
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "symbol address plus offset overflows",
            None,
        )
    };
    let address = if offset == 0 {
        parse(&found.runtime_address)?
    } else {
        let offset = parse(&found.module_offset)?
            .checked_add(offset)
            .ok_or_else(invalid)?;
        resolve_module_offset(
            root,
            &found.module.path,
            offset,
            execution,
            Some(parse(&found.instance)?),
        )?
    };
    if !execution {
        return Ok((address, None));
    }
    let (backing, mapping) = modules::map_entries(root)?
        .into_iter()
        .find(|(_, mapping)| mapping.contains(address) && mapping.executable())
        .ok_or_else(|| error("symbol is outside executable mappings"))?;
    let file_offset = mapping
        .file_offset(address)
        .ok_or_else(|| error("invalid symbol mapping offset"))?;
    Ok((
        address,
        Some(BreakpointSite {
            address,
            backing,
            file_offset,
        }),
    ))
}

pub(crate) fn missing_debug_sections<'data, R: object::ReadRef<'data>>(
    image: &object::File<'data, R>,
    debug: Option<&object::File<'data, R>>,
) -> Vec<&'static str> {
    [".symtab", ".debug_info", ".debug_line"]
        .into_iter()
        .filter(|name| {
            let present = |object: &object::File<'data, R>| {
                object
                    .section_by_name(name)
                    .is_some_and(|section| section.size() > 0)
            };
            !present(image) && debug.is_none_or(|object| !present(object))
        })
        .collect()
}

pub(crate) fn stripped_issue(section: &str) -> String {
    let kind = if section == ".symtab" {
        "symtab"
    } else {
        "dwarf"
    };
    format!("stripped {kind}: missing {section}")
}
