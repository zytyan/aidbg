use super::*;
pub(super) fn line_sections<'a, R: object::ReadRef<'a>>(
    obj: &object::File<'a, R>,
) -> Result<DwarfSections<Cow<'a, [u8]>>> {
    let mut total = 0;
    DwarfSections::load(|id: gimli::SectionId| -> Result<_> {
        let Some(section) = obj.section_by_name(id.name()) else {
            return Ok(std::borrow::Cow::Borrowed(&[][..]));
        };
        let length = section.compressed_data()?.uncompressed_size;
        if length > DEBUG_LIMIT - total {
            return Err(error("DWARF decompression exceeds byte limit"));
        }
        total += length;
        Ok(section.uncompressed_data()?)
    })
}

pub(crate) fn dwarf_line<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    pc: u64,
) -> Result<Option<Line>> {
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    line_for_pc(&dwarf, pc)
}

pub(crate) fn dwarf_inline_frames<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    pc: u64,
    deadline: std::time::Instant,
) -> Result<Vec<inspect::InlineFrame>> {
    if obj.section_by_name(".debug_info").is_none() {
        return Ok(Vec::new());
    }
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    inspect::inline_frames(&dwarf, pc, deadline)
}

pub(super) fn source_path(
    dwarf: &gimli::Dwarf<LineReader<'_>>,
    unit: &gimli::Unit<LineReader<'_>>,
    header: &gimli::LineProgramHeader<LineReader<'_>>,
    file: &gimli::FileEntry<LineReader<'_>>,
) -> Result<PathBuf> {
    let mut path = PathBuf::new();
    if let Some(dir) = &unit.comp_dir {
        path.push(dir.to_string_lossy().as_ref());
    }
    if let Some(dir) = file.directory(header) {
        path.push(dwarf.attr_string(unit, dir)?.to_string_lossy().as_ref());
    }
    path.push(
        dwarf
            .attr_string(unit, file.path_name())?
            .to_string_lossy()
            .as_ref(),
    );
    Ok(path)
}

pub(crate) fn source_addresses<'data, R: object::ReadRef<'data>>(
    obj: &object::File<'data, R>,
    wanted: &Path,
    line: u64,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let sections = line_sections(obj)?;
    let dwarf = sections.borrow(|s| EndianSlice::new(s, LittleEndian));
    dwarf_source_addresses(&dwarf, wanted, line)
}

pub(crate) fn dwarf_source_addresses(
    dwarf: &gimli::Dwarf<LineReader<'_>>,
    wanted: &Path,
    line: u64,
) -> Result<(BTreeSet<u64>, BTreeSet<u64>)> {
    let mut units = dwarf.units();
    let mut statements = BTreeSet::new();
    let mut declarations = BTreeSet::new();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let Some(program) = unit.line_program.clone() else {
            continue;
        };
        let header = program.header();
        let files = header
            .file_names()
            .iter()
            .enumerate()
            .filter_map(|(i, _)| {
                let index = i as u64 + u64::from(header.version() < 5);
                header.file(index).map(|file| (index, file))
            })
            .map(|(index, file)| Ok((index, source_path(dwarf, &unit, header, file)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        let matches = |index: u64| files.get(&index).is_some_and(|path| path.ends_with(wanted));
        if !files.values().any(|path| path.ends_with(wanted)) {
            continue;
        }
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            if entry.tag() == gimli::DW_TAG_subprogram
                && matches!(entry.attr_value(gimli::DW_AT_decl_file), Some(gimli::AttributeValue::FileIndex(index)) if matches(index))
                && entry
                    .attr_value(gimli::DW_AT_decl_line)
                    .and_then(|value| value.udata_value())
                    == Some(line)
                && let Some(gimli::AttributeValue::Addr(address)) =
                    entry.attr_value(gimli::DW_AT_low_pc)
            {
                declarations.insert(address);
            }
        }
        let mut rows = program.rows();
        while let Some((_, row)) = rows.next_row()? {
            if !row.end_sequence()
                && row.is_stmt()
                && row.line().map(|n| n.get()) == Some(line)
                && matches(row.file_index())
            {
                statements.insert(row.address());
            }
        }
    }
    Ok((statements, declarations))
}

pub(crate) fn breakpoint_line(
    root: &Path,
    file: &Path,
    line: u64,
    filter: Option<&str>,
    base: Option<u64>,
) -> Result<BreakpointSite> {
    let unavailable = |message| -> Box<dyn std::error::Error + Send + Sync> {
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::SourceUnavailable,
            "LINE_UNAVAILABLE",
            message,
            Some("Use an executable source line, a fuller path, or select a module instance."),
        )
        .into()
    };
    if file.as_os_str().len() > 4096 || filter.is_some_and(|filter| filter.len() > 4096) {
        return Err(unavailable("source path or module exceeds length limit"));
    }
    let exe = fs::metadata(root.join("exe")).ok();
    let mut statements = BTreeMap::new();
    let mut declarations = BTreeMap::new();
    for module in modules::read(root)? {
        if filter.is_some_and(|f| !path_matches(&module, f) && !may_be_build_id(f)) {
            continue;
        }
        let Ok(bytes) = image::Image::open(root, &module, exe.as_ref()) else {
            continue;
        };
        let Ok(image) = bytes.parse() else {
            continue;
        };
        let build_id = image.build_id()?;
        if !modules::is_executable_module(&image)
            || filter.is_some_and(|f| !module_matches(&module, f, build_id))
        {
            continue;
        }
        let layout = Layout::new(&image, &module)?;
        let debug = bytes.debug(root, &module, &image);
        let parsed = debug.as_deref().and_then(DebugFile::parse);
        let Ok((lines, functions)) =
            source_addresses(parsed.as_ref().unwrap_or(&image), file, line)
        else {
            continue;
        };
        for &instance in layout
            .instances
            .iter()
            .filter(|i| base.is_none_or(|base| i.base == base))
        {
            for (offsets, candidates) in
                [(&lines, &mut statements), (&functions, &mut declarations)]
            {
                for &offset in offsets {
                    let Some(address) = layout.runtime(instance, offset, &module, &[]) else {
                        continue;
                    };
                    let Some(file_offset) = module
                        .executable_at(address)
                        .and_then(|map| map.file_offset(address))
                    else {
                        continue;
                    };
                    candidates.insert(
                        address,
                        BreakpointSite {
                            address,
                            backing: module.backing.clone(),
                            file_offset,
                        },
                    );
                }
            }
        }
    }
    let candidates = if statements.is_empty() {
        declarations
    } else {
        statements
    };
    match candidates.len() {
        1 => Ok(candidates.into_values().next().unwrap()),
        0 => Err(unavailable("source line has no executable address")),
        _ => Err(unavailable(
            "source line resolves to multiple executable addresses",
        )),
    }
}

pub(crate) fn line_for_pc(
    dwarf: &gimli::Dwarf<gimli::EndianSlice<'_, LittleEndian>>,
    pc: u64,
) -> Result<Option<Line>> {
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        let unit = dwarf.unit(header)?;
        let Some(program) = unit.line_program.clone() else {
            continue;
        };
        let mut ranges = dwarf.unit_ranges(&unit)?;
        let mut contains = false;
        let mut had_ranges = false;
        while let Some(range) = ranges.next()? {
            had_ranges = true;
            if (range.begin..range.end).contains(&pc) {
                contains = true;
                break;
            }
        }
        if had_ranges && !contains {
            continue;
        }
        let (program, sequences) = program.sequences()?;
        for sequence in sequences.iter().filter(|s| (s.start..s.end).contains(&pc)) {
            let mut rows = program.resume_from(sequence);
            let mut line = None;
            while let Some((header, row)) = rows.next_row()? {
                if row.end_sequence() || row.address() > pc {
                    break;
                }
                let Some(file) = row.file(header) else {
                    continue;
                };
                line = Some(Line {
                    file: source_path(dwarf, &unit, header, file)?,
                    line: row.line().map(|n| n.get()),
                    column: match row.column() {
                        ColumnType::LeftEdge => None,
                        ColumnType::Column(n) => Some(n.get()),
                    },
                    source: None,
                });
            }
            if line.is_some() {
                return Ok(line);
            }
        }
    }
    Ok(None)
}
