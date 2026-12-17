use super::*;
pub(super) fn evaluate_variable<'a>(
    eval: &Eval<'a, '_>,
    entry: &Die<'a>,
    frame_base: Option<Attr<'a>>,
    operations: &[Access],
    module: PathBuf,
) -> Result<Datum> {
    let (ty, place) = variable_place(eval, entry, frame_base)?;
    let address_of = matches!(operations.last(), Some(Access::Address));
    let operations = if address_of {
        &operations[..operations.len() - 1]
    } else {
        operations
    };
    let (ty, place) = access(eval, ty, place, operations)?;
    let entry = underlying(eval.unit, ty)?;
    if address_of {
        let Place::Address(address) = place else {
            return Err(failure(
                "address_unavailable",
                "the lvalue has no memory address at this PC",
            ));
        };
        let mut result = Number::Pointer(address).datum();
        if let Some(name) = name(eval.dwarf, eval.unit, &entry)? {
            result.ty.name = Some(format!("{name} *"));
        }
        result.module = Some(module);
        return Ok(result);
    }
    let size = type_size(eval.unit, &entry, 0)?;
    let composite = matches!(
        entry.tag(),
        gimli::DW_TAG_array_type
            | gimli::DW_TAG_structure_type
            | gimli::DW_TAG_class_type
            | gimli::DW_TAG_union_type
    );
    let bytes = eval.bytes(&place, if composite { size.min(MAX_VALUE) } else { size })?;
    let kind = match entry.tag() {
        gimli::DW_TAG_pointer_type => "pointer",
        gimli::DW_TAG_base_type => "scalar",
        gimli::DW_TAG_enumeration_type => "enum",
        gimli::DW_TAG_array_type => "array",
        gimli::DW_TAG_class_type => "class",
        gimli::DW_TAG_structure_type => "struct",
        gimli::DW_TAG_union_type => "union",
        _ => "other",
    };
    let encoding = entry.attr_value(gimli::DW_AT_encoding);
    let number = if kind == "pointer" {
        Some(Number::Pointer(word(&bytes)?))
    } else {
        Number::dwarf(
            &bytes,
            match encoding.as_ref() {
                Some(AttributeValue::Encoding(encoding)) => Some(*encoding),
                _ => None,
            },
        )
    };
    let value = match (kind, encoding, bytes.len()) {
        ("pointer", _, _) => serde_json::Value::from(hex(word(&bytes)?)),
        (
            "scalar" | "enum",
            Some(AttributeValue::Encoding(gimli::DW_ATE_signed | gimli::DW_ATE_signed_char)),
            1..=8,
        ) => {
            let shift = (8 - bytes.len()) * 8;
            serde_json::Value::from(((word(&bytes)? << shift) as i64) >> shift)
        }
        ("scalar", Some(AttributeValue::Encoding(gimli::DW_ATE_boolean)), 1..=8) => {
            serde_json::Value::from(word(&bytes)? != 0)
        }
        ("scalar", Some(AttributeValue::Encoding(gimli::DW_ATE_float)), 4) => {
            serde_json::Value::from(f32::from_bits(word(&bytes)? as u32))
        }
        ("scalar", Some(AttributeValue::Encoding(gimli::DW_ATE_float)), 8) => {
            serde_json::Value::from(f64::from_bits(word(&bytes)?))
        }
        ("scalar" | "enum", _, 1..=8) => serde_json::Value::from(word(&bytes)?),
        _ => serde_json::Value::Null,
    };
    let dimensions = match array_storage(eval, &entry, false)? {
        Some(ArrayStorage::Elements(array, _)) => Some(array_dimensions(eval.unit, &array)?),
        Some(ArrayStorage::Empty) => Some(vec![0]),
        None => None,
    };
    Ok(Datum {
        ty: Type {
            name: name(eval.dwarf, eval.unit, &eval.unit.entry(ty)?)?
                .or(name(eval.dwarf, eval.unit, &entry)?),
            kind,
            byte_size: size,
            fields: if matches!(kind, "struct" | "class" | "union") {
                fields(eval.dwarf, eval.unit, &entry)?
            } else {
                Vec::new()
            },
            element_count: dimensions.as_deref().and_then(|dims| match dims {
                [count] => Some(*count),
                _ => None,
            }),
            dimensions,
        },
        address: match place {
            Place::Address(address) => Some(hex(address)),
            _ => None,
        },
        preview: string_preview(eval, &entry, &place, &bytes),
        symbol: None,
        bytes: id_hex(&bytes),
        value,
        module: Some(module),
        number,
    })
}

pub(super) fn prefer<'a>(
    best: &mut Option<Candidate<'a>>,
    ambiguous: &mut bool,
    candidate: Candidate<'a>,
) {
    let rank = |entry: &Candidate<'_>| (entry.priority, entry.concrete);
    match best.as_ref() {
        Some(old) if rank(old) > rank(&candidate) => {}
        Some(old) if rank(old) == rank(&candidate) => *ambiguous = true,
        _ => {
            *best = Some(candidate);
            *ambiguous = false;
        }
    }
}

pub(super) fn inline_origin_variable<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    scope: &Die<'a>,
    target: &str,
) -> Result<Option<Offset>> {
    let Some(origin) = reference(unit, scope.attr_value(gimli::DW_AT_abstract_origin)) else {
        return Ok(None);
    };
    let mut entries = unit.entries_at_offset(origin)?;
    entries.next_dfs()?;
    for _ in 0..1024 {
        let Some(entry) = entries.next_dfs()? else {
            break;
        };
        if entry.depth() <= 0 {
            break;
        }
        if entry.depth() == 1
            && matches!(
                entry.tag(),
                gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter
            )
            && name(dwarf, unit, entry)?.as_deref() == Some(target)
        {
            return Ok(Some(entry.offset()));
        }
    }
    Ok(None)
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep borrowed inspection inputs explicit"
)]
pub(super) fn find_variable<'a>(
    dwarf: &Dwarf<Reader<'a>>,
    unit: &Unit<Reader<'a>>,
    target: &str,
    link_pc: Option<u64>,
    budget: &mut ScanBudget,
    mut shadow: Option<&mut bool>,
    mut visit: Option<&mut VariableVisitor<'a, '_>>,
    all_locals: bool,
    function: Option<Offset>,
) -> Result<Option<Candidate<'a>>> {
    let mut entries = match function {
        Some(offset) => unit.entries_at_offset(offset)?,
        None => unit.entries(),
    };
    let mut scopes: Vec<Scope<'a>> = Vec::new();
    let mut declarations = BTreeMap::new();
    let mut best: Option<Candidate<'a>> = None;
    let mut ambiguous = false;
    let prune =
        shadow.is_none() && !all_locals && link_pc.is_some() && !crate::snapshot_timing::baseline();
    let mut at_sibling = false;
    loop {
        let entry = if std::mem::take(&mut at_sibling) {
            entries.current()
        } else {
            entries.next_dfs()?
        };
        let Some(entry) = entry else {
            break;
        };
        budget.entry()?;
        if function.is_some_and(|offset| entry.depth() <= 0 && entry.offset() != offset) {
            break;
        }
        let depth = usize::try_from(entry.depth())?;
        if depth > 96 {
            return Err(failure(
                "unsupported",
                "DWARF lexical nesting exceeds limit",
            ));
        }
        scopes.truncate(depth);
        let mut scope = scopes.last().cloned().unwrap_or_else(|| Scope {
            active: true,
            ..Scope::default()
        });
        let tag = entry.tag();
        if matches!(
            tag,
            gimli::DW_TAG_subprogram
                | gimli::DW_TAG_inlined_subroutine
                | gimli::DW_TAG_lexical_block
        ) {
            let mut ranges = dwarf.die_ranges(unit, entry)?;

            let mut contains = false;
            let mut has_ranges = false;
            let mut at_entry = false;
            while let Some(range) = ranges.next()? {
                has_ranges = true;
                contains |= link_pc.is_some_and(|pc| (range.begin..range.end).contains(&pc));
                at_entry |= link_pc == Some(range.begin);
            }
            if tag == gimli::DW_TAG_subprogram {
                // A nested concrete subprogram has its own code range and frame base.
                scope = Scope {
                    active: true,
                    ..Scope::default()
                };
                scope.frame_contains_pc = contains;
                scope.prologue = at_entry;
            }
            if has_ranges || tag != gimli::DW_TAG_lexical_block {
                scope.active &= contains;
            }

            scope.local = true;
            if let Some(frame_base) = entry.attr_value(gimli::DW_AT_frame_base) {
                scope.frame_base = Some(frame_base);
                scope.frame_base_owner = Some(entry.offset());
            }
            if scope.active
                && tag == gimli::DW_TAG_inlined_subroutine
                && let Some(offset) = inline_origin_variable(dwarf, unit, entry, target)?
            {
                // Some optimizers omit a concrete DIE for an eliminated inlined variable.
                prefer(
                    &mut best,
                    &mut ambiguous,
                    Candidate {
                        offset,
                        priority: depth + 2,
                        concrete: false,
                        active: true,
                        prologue: scope.prologue,
                        frame_base: scope.frame_base,
                        frame_base_owner: scope.frame_base_owner,
                    },
                );
            }
        }
        if prune
            && scope.local
            && !scope.active
            && entry.has_children()
            && matches!(entry.attr_value(gimli::DW_AT_sibling),
                Some(AttributeValue::UnitRef(offset)) if offset.0 > entry.offset().0)
        {
            crate::snapshot_timing::count("variable_sibling_jumps");
            at_sibling = entries.next_sibling()?.is_some();
            continue;
        }
        if !scope.local
            && matches!(
                tag,
                gimli::DW_TAG_namespace | gimli::DW_TAG_class_type | gimli::DW_TAG_structure_type
            )
            && let Some(namespace) = name(dwarf, unit, entry)?
        {
            scope.namespace.push_str(&namespace);
            scope.namespace.push_str("::");
        }
        if let Some(shadow) = shadow.as_deref_mut()
            && scope.local
            && matches!(tag, gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter)
            && name(dwarf, unit, entry)?.as_deref() == Some(target)
        {
            *shadow = true;
        }
        if (scope.active || (all_locals && scope.frame_contains_pc))
            && matches!(tag, gimli::DW_TAG_variable | gimli::DW_TAG_formal_parameter)
            && let Some(name) = name(dwarf, unit, entry)?
        {
            let specification = reference(unit, entry.attr_value(gimli::DW_AT_specification));
            let qualified = specification
                .and_then(|offset| declarations.get(&offset.0).cloned())
                .unwrap_or_else(|| format!("{}{name}", scope.namespace));
            if matches!(
                entry.attr_value(gimli::DW_AT_declaration),
                Some(AttributeValue::Flag(true))
            ) {
                declarations.insert(entry.offset().0, qualified);
            } else {
                let priority = if scope.local { depth + 1 } else { 0 };
                let candidate = Candidate {
                    offset: entry.offset(),
                    priority,
                    concrete: true,
                    active: scope.active,
                    prologue: scope.prologue,
                    frame_base: scope.frame_base,
                    frame_base_owner: scope.frame_base_owner,
                };
                if let Some(visit) = visit.as_mut() {
                    if !visit(
                        if scope.local { &name } else { &qualified },
                        scope.local,
                        tag,
                        &candidate,
                    ) {
                        break;
                    }
                } else if (scope.local && name == target)
                    || (!scope.local && qualified == target.strip_prefix("::").unwrap_or(target))
                {
                    prefer(&mut best, &mut ambiguous, candidate);
                }
            }
        }
        scopes.push(scope);
    }
    if ambiguous {
        return Err(failure(
            "ambiguous",
            "multiple matching DWARF variables in the same scope",
        ));
    }
    Ok(best)
}

pub(super) fn load_sections<'a, T, R: object::ReadRef<'a>>(
    obj: &object::File<'a, R>,
    limit: u64,
    convert: impl Fn(std::borrow::Cow<'a, [u8]>) -> T,
) -> Result<DwarfSections<T>> {
    let mut total = 0;
    DwarfSections::load(|id| -> Result<_> {
        let Some(section) = obj.section_by_name(id.name()) else {
            return Ok(convert(std::borrow::Cow::Borrowed(&[][..])));
        };
        let size = section.compressed_data()?.uncompressed_size;
        if size > limit - total {
            return Err(failure(
                "limit_reached",
                "variable DWARF section budget exceeded",
            ));
        }
        total += size;
        Ok(convert(section.uncompressed_data()?))
    })
}

// Shared by expression bindings and the more general inspection output.
pub(super) fn variable_place<'a>(
    eval: &Eval<'a, '_>, entry: &Die<'a>, frame_base: Option<Attr<'a>>,
) -> Result<(Offset, Place)> {
    let location = crate::snapshot_timing::phase("variable_location");
    let ty = typedef_target(eval.unit, entry)?;
    let place = if let Some(attr) = resolved_attr(eval.unit, entry, gimli::DW_AT_location, 0)? {
        let frame_base = frame_base.and_then(|attr| {
            match eval.locate(eval.location(attr).ok()?, None).ok()? {
                Place::Address(address) => Some(address),
                Place::Bytes(bytes) => word(&bytes).ok(),
            }
        });
        eval.locate(eval.location(attr)?, frame_base)?
    } else if let Some(attr) = resolved_attr(eval.unit, entry, gimli::DW_AT_const_value, 0)? {
        match attr {
            AttributeValue::Block(value) => Place::Bytes(value.to_vec()),
            value => {
                let word = value
                    .udata_value()
                    .or_else(|| value.sdata_value().map(|v| v as u64))
                    .ok_or_else(|| failure("unsupported", "unsupported DWARF constant value"))?;
                Place::Bytes(word.to_le_bytes().to_vec())
            }
        }
    } else {
        return Err(failure(
            "optimized_out",
            "DWARF variable has no materialized location or constant",
        ));
    };
    drop(location);
    let ty_entry = underlying(eval.unit, ty)?;
    let (ty, place) = if matches!(
        ty_entry.tag(),
        gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
    ) {
        (
            typedef_target(eval.unit, &ty_entry)?,
            Place::Address(pointer(eval, &place, &ty_entry)?),
        )
    } else {
        (ty, place)
    };
    Ok((ty, place))
}
