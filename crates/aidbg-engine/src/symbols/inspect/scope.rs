use super::*;
pub(super) fn reference(unit: &Unit<Reader<'_>>, attr: Option<Attr<'_>>) -> Option<Offset> {
    match attr? {
        AttributeValue::UnitRef(offset) => Some(offset),
        AttributeValue::DebugInfoRef(offset) => offset.to_unit_offset(&unit.header),
        _ => None,
    }
}

pub(super) fn resolved_attr<'a>(
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
    name: gimli::DwAt,
    depth: usize,
) -> Result<Option<Attr<'a>>> {
    if depth > 8 {
        return Err(error("DWARF attribute reference chain too deep"));
    }
    if let Some(attr) = entry.attr_value(name) {
        return Ok(Some(attr));
    }
    for key in [gimli::DW_AT_abstract_origin, gimli::DW_AT_specification] {
        if let Some(offset) = reference(unit, entry.attr_value(key))
            && let Some(value) = resolved_attr(unit, &unit.entry(offset)?, name, depth + 1)?
        {
            return Ok(Some(value));
        }
    }
    Ok(None)
}

pub(super) fn name<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
) -> Result<Option<String>> {
    resolved_attr(unit, entry, gimli::DW_AT_name, 0)?
        .map(|attr| {
            Ok(dwarf
                .attr_string(unit, attr)?
                .to_string_lossy()
                .into_owned())
        })
        .transpose()
}

pub(super) fn inline_frame<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
) -> Result<InlineFrame> {
    let symbol = name(dwarf, unit, entry)?.unwrap_or_else(|| "<inline>".to_owned());
    let call_file = match (
        unit.line_program.as_ref(),
        entry.attr_value(gimli::DW_AT_call_file),
    ) {
        (Some(program), Some(AttributeValue::FileIndex(index))) => program
            .header()
            .file(index)
            .map(|file| super::super::source_path(dwarf, unit, program.header(), file))
            .transpose()?,
        _ => None,
    };
    let call_line = entry
        .attr_value(gimli::DW_AT_call_line)
        .and_then(|value| value.udata_value());
    Ok(InlineFrame {
        symbol,
        call_file,
        call_line,
    })
}

pub(crate) fn inline_frames(
    dwarf: &Dwarf<Reader<'_>>,
    pc: u64,
    deadline: Instant,
) -> Result<Vec<InlineFrame>> {
    let mut units = dwarf.units();
    let mut budget = ScanBudget::foreground(deadline);
    while let Some(header) = units.next()? {
        budget.entry()?;
        let unit = dwarf.unit(header)?;
        let mut ranges = dwarf.unit_ranges(&unit)?;
        let mut covered = None;
        while let Some(range) = ranges.next()? {
            covered = Some((range.begin..range.end).contains(&pc));
            if covered == Some(true) {
                break;
            }
        }
        if covered == Some(false) {
            continue;
        }
        let mut best = Vec::new();
        let mut active = Vec::new();
        let mut entries = unit.entries();
        while let Some(entry) = entries.next_dfs()? {
            budget.entry()?;
            active.retain(|(depth, _)| *depth < entry.depth());
            if entry.tag() != gimli::DW_TAG_inlined_subroutine {
                continue;
            }
            let mut ranges = dwarf.die_ranges(&unit, entry)?;
            while let Some(range) = ranges.next()? {
                if !(range.begin..range.end).contains(&pc) {
                    continue;
                }
                active.push((entry.depth(), inline_frame(dwarf, &unit, entry)?));
                if active.len() > best.len() {
                    best = active
                        .iter()
                        .rev()
                        .map(|(_, frame)| frame.clone())
                        .collect();
                }
                break;
            }
        }
        if !best.is_empty() {
            return Ok(best);
        }
    }
    Ok(Vec::new())
}

pub(super) fn typedef_target<'a>(unit: &Unit<Reader<'a>>, entry: &Die<'a>) -> Result<Offset> {
    reference(unit, resolved_attr(unit, entry, gimli::DW_AT_type, 0)?).ok_or_else(|| {
        failure(
            "unsupported",
            "type reference missing or outside compilation unit",
        )
    })
}

pub(super) fn underlying<'a>(unit: &Unit<Reader<'a>>, mut offset: Offset) -> Result<Die<'a>> {
    for _ in 0..16 {
        let entry = unit.entry(offset)?;
        match entry.tag() {
            gimli::DW_TAG_const_type
            | gimli::DW_TAG_volatile_type
            | gimli::DW_TAG_restrict_type
            | gimli::DW_TAG_atomic_type
            | gimli::DW_TAG_typedef => offset = typedef_target(unit, &entry)?,
            _ => return Ok(entry),
        }
    }
    Err(error("DWARF type alias chain too deep"))
}

pub(super) fn array_dimensions(unit: &Unit<Reader<'_>>, array: &Die<'_>) -> Result<Vec<u64>> {
    let mut cursor = unit.entries_at_offset(array.offset())?;
    let root_depth = cursor.next_dfs()?.map_or(0, |root| root.depth());
    let mut dimensions = Vec::new();
    while let Some(child) = cursor.next_dfs()? {
        if child.depth() <= root_depth {
            break;
        }
        if child.depth() == root_depth + 1 && child.tag() == gimli::DW_TAG_subrange_type {
            let lower = child
                .attr_value(gimli::DW_AT_lower_bound)
                .and_then(|v| v.udata_value())
                .unwrap_or(0);
            if lower != 0 {
                return Err(failure("unsupported", "nonzero array lower bound"));
            }
            let count = child
                .attr_value(gimli::DW_AT_count)
                .and_then(|v| v.udata_value())
                .or_else(|| {
                    child
                        .attr_value(gimli::DW_AT_upper_bound)?
                        .udata_value()?
                        .checked_add(1)
                })
                .ok_or_else(|| failure("unsupported", "array bound is not constant"))?;
            if dimensions.len() >= 16 {
                return Err(failure(
                    "limit_reached",
                    "array has more than 16 dimensions",
                ));
            }
            dimensions.push(count);
        }
    }
    if dimensions.is_empty() {
        return Err(failure("unsupported", "array bound missing"));
    }
    Ok(dimensions)
}

pub(super) fn array_length(unit: &Unit<Reader<'_>>, array: &Die<'_>) -> Result<u64> {
    let dimensions = array_dimensions(unit, array)?;
    match dimensions.as_slice() {
        [count] => Ok(*count),
        _ => Err(failure(
            "unsupported",
            "multidimensional array indexing is unsupported",
        )),
    }
}

pub(super) fn type_size<'a>(
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
    depth: usize,
) -> Result<usize> {
    if depth > 16 {
        return Err(error("DWARF type nesting exceeds limit"));
    }
    if let Some(size) = entry
        .attr_value(gimli::DW_AT_byte_size)
        .and_then(|v| v.udata_value())
    {
        return Ok(usize::try_from(size)?);
    }
    match entry.tag() {
        gimli::DW_TAG_pointer_type
        | gimli::DW_TAG_reference_type
        | gimli::DW_TAG_rvalue_reference_type => Ok(unit.encoding().address_size as usize),
        gimli::DW_TAG_array_type => {
            let element = underlying(unit, typedef_target(unit, entry)?)?;
            let size = type_size(unit, &element, depth + 1)?;
            array_dimensions(unit, entry)?
                .into_iter()
                .try_fold(size, |size, count| {
                    size.checked_mul(usize::try_from(count)?)
                        .ok_or_else(|| error("array size overflow"))
                })
        }
        _ => Err(failure("unsupported", "type size missing")),
    }
}
