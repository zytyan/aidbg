use super::*;
pub(super) fn member_offset(entry: &Die<'_>, aggregate: &Die<'_>) -> Result<u64> {
    if entry.attr_value(gimli::DW_AT_bit_size).is_some() {
        return Err(failure("unsupported", "bit-field layout is unsupported"));
    }
    match entry.attr_value(gimli::DW_AT_data_member_location) {
        Some(value) => value
            .udata_value()
            .ok_or_else(|| failure("unsupported", "nonconstant member layout")),
        None if aggregate.tag() == gimli::DW_TAG_union_type => Ok(0),
        None => Err(failure("unsupported", "member offset missing")),
    }
}

pub(super) fn fields<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    entry: &Die<'a>,
) -> Result<Vec<Field>> {
    let mut cursor = unit.entries_at_offset(entry.offset())?;
    let root_depth = cursor.next_dfs()?.map_or(0, |root| root.depth());
    let mut fields = Vec::new();
    while let Some(child) = cursor.next_dfs()? {
        if child.depth() <= root_depth {
            break;
        }
        if child.depth() != root_depth + 1
            || !matches!(
                child.tag(),
                gimli::DW_TAG_member | gimli::DW_TAG_inheritance
            )
        {
            continue;
        }
        if fields.len() >= 128 {
            return Err(failure(
                "limit_reached",
                "type layout has more than 128 fields",
            ));
        }
        let ty = typedef_target(unit, child)
            .ok()
            .and_then(|ty| underlying(unit, ty).ok());
        let array = ty
            .as_ref()
            .filter(|ty| ty.tag() == gimli::DW_TAG_array_type);
        let element_type = array
            .and_then(|ty| typedef_target(unit, ty).ok())
            .and_then(|element| unit.entry(element).ok())
            .and_then(|element| name(dwarf, unit, &element).ok().flatten());
        fields.push(Field {
            name: name(dwarf, unit, child)?,
            type_name: ty
                .as_ref()
                .and_then(|ty| name(dwarf, unit, ty).ok().flatten()),
            offset: member_offset(child, entry).ok(),
            byte_size: ty.as_ref().and_then(|ty| type_size(unit, ty, 0).ok()),
            base_class: child.tag() == gimli::DW_TAG_inheritance,
            element_type,
            element_count: array.and_then(|ty| array_length(unit, ty).ok()),
            dimensions: array.and_then(|ty| array_dimensions(unit, ty).ok()),
        });
    }
    Ok(fields)
}

pub(super) fn unknown_member<'a>(eval: &Eval<'a, '_>, aggregate: &Die<'a>, field: &str) -> String {
    let mut candidates: Vec<_> = fields(eval.dwarf, eval.unit, aggregate)
        .unwrap_or_default()
        .into_iter()
        .filter(|member| !member.base_class)
        .filter_map(|member| member.name)
        .collect();
    candidates.sort_by_key(|name| {
        let common = name
            .bytes()
            .zip(field.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        (std::cmp::Reverse(common), name.len().abs_diff(field.len()))
    });
    candidates.dedup();
    candidates.truncate(5);
    let mut message = format!("member {field} not found");
    if !candidates.is_empty() {
        message.push_str(&format!(". Did you mean {}?", candidates.join(", ")));
    }
    message
}

pub(super) fn find_member<'a>(
    eval: &Eval<'a, '_>,
    aggregate: &Die<'a>,
    field: &str,
    depth: usize,
    with_offset: bool,
) -> Result<Option<(Offset, u64)>> {
    if depth > 12 {
        return Err(failure(
            "unsupported",
            "inheritance hierarchy exceeds limit",
        ));
    }
    if matches!(
        aggregate.attr_value(gimli::DW_AT_declaration),
        Some(AttributeValue::Flag(true))
    ) {
        return Err(failure(
            "unsupported",
            "member lookup has an incomplete DWARF type",
        ));
    }
    let mut cursor = eval.unit.entries_at_offset(aggregate.offset())?;
    cursor.next_dfs()?;
    let mut bases = Vec::new();
    while let Some(entry) = cursor.next_dfs()? {
        if entry.depth() <= aggregate.depth() {
            break;
        }
        if entry.depth() != aggregate.depth() + 1 {
            continue;
        }
        if entry.tag() == gimli::DW_TAG_member
            && name(eval.dwarf, eval.unit, entry)?.as_deref() == Some(field)
        {
            return Ok(Some((
                typedef_target(eval.unit, entry)?,
                if with_offset {
                    member_offset(entry, aggregate)?
                } else {
                    0
                },
            )));
        }
        if entry.tag() == gimli::DW_TAG_inheritance {
            bases.push(entry.offset());
        }
    }
    let mut found = None;
    for offset in bases {
        let inheritance = eval.unit.entry(offset)?;
        let base = underlying(eval.unit, typedef_target(eval.unit, &inheritance)?)?;
        if let Some((ty, delta)) = find_member(eval, &base, field, depth + 1, with_offset)? {
            if found.is_some() {
                return Err(failure("ambiguous", "inherited member is ambiguous"));
            }
            let offset = if with_offset {
                member_offset(&inheritance, aggregate)?
                    .checked_add(delta)
                    .ok_or_else(|| error("member offset overflow"))?
            } else {
                0
            };
            found = Some((ty, offset));
        }
    }
    Ok(found)
}

pub(super) fn word(bytes: &[u8]) -> Result<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return Err(failure("unsupported", "scalar size is unsupported"));
    }
    let mut data = [0; 8];
    data[..bytes.len()].copy_from_slice(bytes);
    Ok(u64::from_le_bytes(data))
}

pub(super) fn pointer<'a>(eval: &Eval<'a, '_>, place: &Place, entry: &Die<'a>) -> Result<u64> {
    let address = word(&eval.bytes(place, type_size(eval.unit, entry, 0)?)?)?;
    if address == 0 {
        return Err(failure("null_pointer", "null pointer dereference"));
    }
    Ok(address)
}

pub(super) fn array_storage<'a>(
    eval: &Eval<'a, '_>,
    entry: &Die<'a>,
    with_offset: bool,
) -> Result<Option<ArrayStorage<'a>>> {
    if entry.tag() == gimli::DW_TAG_array_type {
        return Ok(Some(ArrayStorage::Elements(
            eval.unit.entry(entry.offset())?,
            0,
        )));
    }
    if !matches!(
        entry.tag(),
        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type
    ) {
        return Ok(None);
    }
    let Some(name) = name(eval.dwarf, eval.unit, entry)? else {
        return Ok(None);
    };
    let name = name.strip_prefix("std::").unwrap_or(&name);
    if !name.starts_with("array<") {
        return Ok(None);
    }
    let storage = match find_member(eval, entry, "_M_elems", 0, with_offset)? {
        Some(storage) => Some(storage),
        None => find_member(eval, entry, "__elems_", 0, with_offset)?,
    };
    if let Some((storage, offset)) = storage {
        let storage = underlying(eval.unit, storage)?;
        if storage.tag() == gimli::DW_TAG_array_type {
            return Ok(Some(ArrayStorage::Elements(storage, offset)));
        }
    }
    Ok(name
        .trim_end_matches('>')
        .rsplit_once(',')
        .is_some_and(|(_, count)| count.trim() == "0")
        .then_some(ArrayStorage::Empty))
}

pub(super) fn index_type<'a>(
    eval: &Eval<'a, '_>,
    entry: &Die<'a>,
    index: u64,
    with_offset: bool,
) -> Result<Option<(Offset, u64)>> {
    if entry.tag() == gimli::DW_TAG_pointer_type {
        return Ok(Some((typedef_target(eval.unit, entry)?, 0)));
    }
    match array_storage(eval, entry, with_offset)? {
        Some(ArrayStorage::Elements(array, offset)) if index < array_length(eval.unit, &array)? => {
            Ok(Some((typedef_target(eval.unit, &array)?, offset)))
        }
        Some(_) => Err(failure("out_of_bounds", "array index out of bounds")),
        None => Ok(None),
    }
}

pub(super) fn access(
    eval: &Eval<'_, '_>,
    mut ty: Offset,
    mut place: Place,
    operations: &[Access],
) -> Result<(Offset, Place)> {
    for op in operations {
        let entry = underlying(eval.unit, ty)?;
        match op {
            Access::Deref if entry.tag() == gimli::DW_TAG_pointer_type => {
                place = Place::Address(pointer(eval, &place, &entry)?);
                ty = typedef_target(eval.unit, &entry)?;
            }
            Access::Index(index) => {
                let (element, offset) =
                    index_type(eval, &entry, *index, true)?.ok_or_else(|| {
                        failure(
                            "unsupported",
                            "expression operation does not match the DWARF type",
                        )
                    })?;
                if entry.tag() == gimli::DW_TAG_pointer_type {
                    place = Place::Address(pointer(eval, &place, &entry)?);
                }
                ty = element;
                let element = underlying(eval.unit, ty)?;
                let size = type_size(eval.unit, &element, 0)? as u64;
                place = place.advance(offset)?.advance(
                    index
                        .checked_mul(size)
                        .ok_or_else(|| error("array offset overflow"))?,
                )?;
            }
            Access::Member(field)
                if matches!(
                    entry.tag(),
                    gimli::DW_TAG_structure_type
                        | gimli::DW_TAG_class_type
                        | gimli::DW_TAG_union_type
                ) =>
            {
                let (member, offset) = find_member(eval, &entry, field, 0, true)?
                    .ok_or_else(|| failure("not_found", unknown_member(eval, &entry, field)))?;
                place = place.advance(offset)?;
                ty = member;
            }
            _ => {
                return Err(failure(
                    "unsupported",
                    "expression operation does not match the DWARF type",
                ));
            }
        }
        let entry = underlying(eval.unit, ty)?;
        if matches!(
            entry.tag(),
            gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
        ) {
            place = Place::Address(pointer(eval, &place, &entry)?);
            ty = typedef_target(eval.unit, &entry)?;
        }
    }
    Ok((ty, place))
}

pub(super) fn char_pointer<'a>(eval: &Eval<'a, '_>, ty: &Die<'a>) -> Option<()> {
    if ty.tag() != gimli::DW_TAG_pointer_type {
        return None;
    }
    let target = underlying(eval.unit, typedef_target(eval.unit, ty).ok()?).ok()?;
    (target.tag() == gimli::DW_TAG_base_type
        && name(eval.dwarf, eval.unit, &target)
            .ok()
            .flatten()
            .as_deref()
            == Some("char"))
    .then_some(())
}

pub(super) fn string_preview<'a>(
    eval: &Eval<'a, '_>,
    entry: &Die<'a>,
    place: &Place,
    bytes: &[u8],
) -> Option<serde_json::Value> {
    let deadline = eval.preview_deadline?;
    let (address, length) = if char_pointer(eval, entry).is_some() {
        (word(bytes).ok()?, None)
    } else if matches!(
        entry.tag(),
        gimli::DW_TAG_structure_type | gimli::DW_TAG_class_type
    ) {
        let name = name(eval.dwarf, eval.unit, entry).ok()??;
        let name = name.strip_prefix("std::").unwrap_or(&name);
        let name = name.strip_prefix("__cxx11::").unwrap_or(name);
        let read_member = |ty, place, field| {
            let (ty, place) = access(eval, ty, place, &[Access::Member(field)]).ok()?;
            Some((underlying(eval.unit, ty).ok()?, place))
        };
        let (pointer, pointer_place, length_member) = if name.starts_with("basic_string_view<char,")
        {
            let (pointer, place) = read_member(entry.offset(), place.clone(), "_M_str".into())?;
            (pointer, place, "_M_len")
        } else if name.starts_with("basic_string<char,") {
            let (storage, place) =
                read_member(entry.offset(), place.clone(), "_M_dataplus".into())?;
            let (pointer, place) = read_member(storage.offset(), place, "_M_p".into())?;
            (pointer, place, "_M_string_length")
        } else {
            return None;
        };
        char_pointer(eval, &pointer)?;
        let (length_ty, length_place) =
            read_member(entry.offset(), place.clone(), length_member.into())?;
        if length_ty.tag() != gimli::DW_TAG_base_type
            || !matches!(
                length_ty.attr_value(gimli::DW_AT_encoding),
                Some(AttributeValue::Encoding(gimli::DW_ATE_unsigned))
            )
        {
            return None;
        }
        let length = word(
            &eval
                .bytes(&length_place, type_size(eval.unit, &length_ty, 0).ok()?)
                .ok()?,
        )
        .ok()?;
        let address = word(
            &eval
                .bytes(&pointer_place, type_size(eval.unit, &pointer, 0).ok()?)
                .ok()?,
        )
        .ok()?;
        (address, Some(length))
    } else {
        return None;
    };
    let mut preview = Vec::new();
    let mut status = "complete";
    let limit = length.unwrap_or(MAX_VALUE as u64).min(MAX_VALUE as u64);
    if address == 0 && length != Some(0) {
        status = "null_pointer";
    } else {
        while (preview.len() as u64) < limit {
            if Instant::now() >= deadline {
                status = "limit_reached";
                break;
            }
            let Some(next) = address.checked_add(preview.len() as u64) else {
                status = "read_failed";
                break;
            };
            match eval.memory.read_word(next, 1) {
                Ok(0) if length.is_none() => break,
                Ok(byte) => preview.push(byte as u8),
                Err(error) => {
                    status = if error.is::<crate::unwind::MissingMemory>() {
                        "missing_page"
                    } else {
                        "read_failed"
                    };
                    break;
                }
            }
        }
        if status == "complete"
            && length.unwrap_or(limit + 1) > preview.len() as u64
            && preview.len() as u64 == limit
        {
            status = "truncated";
        }
    }
    Some(
        serde_json::to_value(Preview {
            address: hex(address),
            length,
            text: &(String::from_utf8_lossy(&preview)),
            bytes: id_hex(&preview),
            status,
        })
        .expect("serializable Preview"),
    )
}

pub(super) fn frame_relative_location<'a>(eval: &Eval<'a, '_>, entry: &Die<'a>) -> bool {
    let Ok(Some(attribute)) = resolved_attr(eval.unit, entry, gimli::DW_AT_location, 0) else {
        return false;
    };
    let Ok(expression) = eval.location(attribute) else {
        return false;
    };
    let mut operations = expression.operations(eval.unit.encoding());
    while let Ok(Some(op)) = operations.next() {
        match op {
            gimli::Operation::FrameOffset { .. } | gimli::Operation::CallFrameCFA => return true,
            gimli::Operation::RegisterOffset { register, .. }
                if register == regs::SP || register == regs::FP =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

pub(super) fn evaluate_candidate<'a>(
    eval: &Eval<'a, '_>,
    candidate: &Candidate<'a>,
    operations: &[Access],
    module: PathBuf,
) -> Result<Datum> {
    let entry = eval.unit.entry(candidate.offset)?;
    if candidate.prologue && frame_relative_location(eval, &entry) {
        return Err(failure(
            "unavailable_at_pc",
            "Frame-relative storage may be uninitialized at function entry",
        ));
    }
    evaluate_variable(eval, &entry, candidate.frame_base, operations, module)
}

#[derive(serde::Serialize)]
struct Preview<'a> {
    address: String,
    length: Option<u64>,
    text: &'a str,
    bytes: String,
    status: &'a str,
}
