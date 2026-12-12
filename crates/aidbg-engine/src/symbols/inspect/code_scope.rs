use super::*;

// Use the CU's address ranges first. Some producers provide only line sequences.
fn unit_at<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    pc: u64,
    budget: &mut ScanBudget,
) -> Result<Option<Unit<Reader<'a>>>> {
    let mut units = dwarf.units();
    while let Some(header) = units.next()? {
        budget.entry()?;
        let unit = dwarf.unit(header)?;
        let mut ranges = dwarf.unit_ranges(&unit)?;
        let mut had_ranges = false;
        while let Some(range) = ranges.next()? {
            budget.entry()?;
            had_ranges = true;
            if (range.begin..range.end).contains(&pc) {
                return Ok(Some(unit));
            }
        }
        if !had_ranges && let Some(program) = unit.line_program.clone() {
            let mut rows = program.rows();
            let mut start = None;
            while let Some((_, row)) = rows.next_row()? {
                budget.entry()?;
                if row.end_sequence() {
                    if start
                        .take()
                        .is_some_and(|lo| (lo..row.address()).contains(&pc))
                    {
                        return Ok(Some(unit));
                    }
                } else {
                    start.get_or_insert(row.address());
                }
            }
        }
    }
    Ok(None)
}

impl offline::DwarfImage {
    pub(crate) fn compilation_unit(&self, pc: u64) -> Result<Option<aidbg_model::CompilationUnit>> {
        let dwarf = self.data.borrow();
        let mut budget =
            ScanBudget::foreground(Instant::now() + crate::script::session::target::DEADLINE);
        let Some(unit) = unit_at(&dwarf, pc, &mut budget)? else {
            return Ok(None);
        };
        let mut entries = unit.entries();
        let Some(root) = entries.next_dfs()? else {
            return Ok(None);
        };
        let language = match root.attr_value(gimli::DW_AT_language) {
            Some(AttributeValue::Language(lang)) => {
                Some(lang.to_string().trim_start_matches("DW_LANG_").to_owned())
            }
            _ => None,
        };
        let producer = root
            .attr_value(gimli::DW_AT_producer)
            .map(|v| {
                dwarf
                    .attr_string(&unit, v)
                    .map(|s| s.to_string_lossy().into_owned())
            })
            .transpose()?;
        Ok(Some(aidbg_model::CompilationUnit {
            name: unit.name.map(|s| s.to_string_lossy().into_owned()),
            directory: unit.comp_dir.map(|s| s.to_string_lossy().into_owned()),
            version: unit.header.version(),
            language,
            producer,
        }))
    }

    pub(crate) fn lexical_scope(&self, pc: u64) -> Result<Option<Vec<String>>> {
        let dwarf = self.data.borrow();
        let mut budget =
            ScanBudget::foreground(Instant::now() + crate::script::session::target::DEADLINE);
        let Some(unit) = unit_at(&dwarf, pc, &mut budget)? else {
            return Ok(None);
        };
        let mut vars = Vec::new();
        find_variable(
            &dwarf,
            &unit,
            "",
            Some(pc),
            &mut budget,
            None,
            Some(&mut |name, local, tag, candidate| {
                if local && candidate.active {
                    vars.push((name.to_owned(), tag, candidate.offset, candidate.priority));
                }
                vars.len() <= 512
            }),
            false,
            None,
        )?;
        vars.sort_by(|a, b| a.0.cmp(&b.0).then(b.3.cmp(&a.3)));
        let truncated = vars.len() > 512;
        let mut lines = Vec::new();
        let mut previous = None;
        for (var, tag, offset, _) in vars.into_iter().take(512) {
            let entry = unit.entry(offset)?;
            let role = if tag == gimli::DW_TAG_formal_parameter {
                "argument"
            } else {
                "local"
            };
            let ty = typedef_target(&unit, &entry)
                .ok()
                .and_then(|off| declared_type(&dwarf, &unit, off, 0).ok())
                .unwrap_or_else(|| "?".into());
            let storage = storage_at(&dwarf, &unit, &entry, pc, &mut budget)?;
            let shadow = if previous.as_ref() == Some(&var) {
                " (shadowed)"
            } else {
                ""
            };
            lines.push(format!("{role} {var}: {ty}, {storage}{shadow}"));
            previous = Some(var);
        }
        if truncated {
            lines.push("Scope output limited to 512 declarations.".into());
        }
        Ok(Some(lines))
    }
}

fn declared_type<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    offset: Offset,
    depth: usize,
) -> Result<String> {
    if depth >= 16 {
        return Ok("…".into());
    }
    let entry = unit.entry(offset)?;
    if let Some(name) = name(dwarf, unit, &entry)? {
        return Ok(name);
    }
    let element = || -> Result<String> {
        match reference(unit, resolved_attr(unit, &entry, gimli::DW_AT_type, 0)?) {
            Some(child) => declared_type(dwarf, unit, child, depth + 1),
            None => Ok("void".into()),
        }
    };
    Ok(match entry.tag() {
        gimli::DW_TAG_pointer_type => format!("{} *", element()?),
        gimli::DW_TAG_reference_type => format!("{} &", element()?),
        gimli::DW_TAG_rvalue_reference_type => format!("{} &&", element()?),
        gimli::DW_TAG_const_type => format!("{} const", element()?),
        gimli::DW_TAG_volatile_type => format!("{} volatile", element()?),
        gimli::DW_TAG_array_type => format!("{}[]", element()?),
        tag => tag.to_string().trim_start_matches("DW_TAG_").to_owned(),
    })
}

fn storage_at<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
    pc: u64,
    budget: &mut ScanBudget,
) -> Result<String> {
    let Some(attr) = resolved_attr(unit, entry, gimli::DW_AT_location, 0)? else {
        return Ok(
            if resolved_attr(unit, entry, gimli::DW_AT_const_value, 0)?.is_some() {
                "constant"
            } else {
                "location unavailable"
            }
            .into(),
        );
    };
    let expr = if let AttributeValue::Exprloc(expr) = attr {
        Some(expr)
    } else {
        let mut expr = None;
        if let Some(mut locations) = dwarf.attr_locations(unit, attr)? {
            while let Some(loc) = locations.next()? {
                budget.entry()?;
                if (loc.range.begin..loc.range.end).contains(&pc) {
                    expr = Some(loc.data);
                    break;
                }
            }
        }
        expr
    };
    let Some(expr) = expr else {
        return Ok("location unavailable at this PC".into());
    };
    let mut ops = expr.operations(unit.encoding());
    let op = ops.next()?;
    if ops.next()?.is_some() {
        return Ok("DWARF location expression".into());
    }
    Ok(match op {
        Some(gimli::Operation::FrameOffset { offset }) => format!("frame base {offset:+}"),
        Some(gimli::Operation::Register { register }) => format!("DWARF register {}", register.0),
        Some(gimli::Operation::RegisterOffset {
            register, offset, ..
        }) => format!("DWARF register {} {offset:+}", register.0),
        Some(gimli::Operation::Address { address }) => format!("link address {address:#x}"),
        Some(_) => "DWARF location expression".into(),
        None => "location unavailable".into(),
    })
}
