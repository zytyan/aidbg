use super::*;
use crate::unwind::UnwindMemory;
use serde_json::{Value as Json, json};
use std::ops::Range;

const MAX_VISIBLE_PLANS: usize = 256;
const MAX_VISIBLE_VARIABLES: usize = 128;

// Cache immutable DWARF offsets only. All evaluation state belongs to the frame.
#[derive(Default)]
pub(super) struct VisibleVariables(Vec<(gimli::DebugInfoOffset, Vec<VariableRecipe>)>);

struct VariableRecipe {
    name: String,
    tag: gimli::DwTag,
    offset: Offset,
    priority: usize,
    prologue: bool,
    frame_base_owner: Option<Offset>,
}

struct TimedVariableMemory<'a>(&'a dyn UnwindMemory);

impl UnwindMemory for TimedVariableMemory<'_> {
    fn read_word(&self, address: u64, size: usize) -> Result<u64> {
        crate::snapshot_timing::count("variable_memory_reads");
        crate::snapshot_timing::measure("variable_memory", || self.0.read_word(address, size))
    }
}

pub(crate) struct Validation {
    pub status: &'static str,
    pub code: &'static str,
    pub message: String,
    pub span: Option<Range<usize>>,
}

impl Validation {
    pub fn unchecked(code: &'static str) -> Self {
        Self {
            status: "unchecked",
            code,
            message: String::new(),
            span: None,
        }
    }

    fn invalid(code: &'static str, message: impl Into<String>, span: Range<usize>) -> Self {
        Self {
            status: "error",
            code,
            message: message.into(),
            span: Some(span),
        }
    }
}

#[derive(Clone)]
pub(crate) struct DwarfImage {
    pub(super) data: std::sync::Arc<cache::Data>,
    pub bias: u64,
    pub path: PathBuf,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VariableMode {
    Declarations,
    Parameters,
    Values,
}

impl DwarfImage {
    pub fn load(obj: &object::File<'_>, bias: u64, path: PathBuf) -> Result<Option<Self>> {
        if obj.section_by_name(".debug_info").is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            data: cache::Data::load(obj)?,
            bias,
            path,
        }))
    }

    pub fn relocated(mut self, bias: u64) -> Self {
        self.bias = bias;
        self
    }

    pub fn line(&self, pc: u64) -> Result<Option<super::super::Line>> {
        self.data.line(pc)
    }

    pub(crate) fn inline_frames(&self, pc: u64, deadline: Instant) -> Result<Vec<InlineFrame>> {
        self.data.inline_frames(pc, deadline)
    }

    pub(crate) fn line_addresses(&self, file: &std::path::Path, line: u64) -> Result<Vec<u64>> {
        let dwarf = self.data.borrow();
        let (statements, declarations) = super::super::dwarf_source_addresses(&dwarf, file, line)?;
        Ok(if statements.is_empty() {
            declarations
        } else {
            statements
        }
        .into_iter()
        .collect())
    }

    fn lookup<'a, T>(
        &'a self,
        target: &str,
        pc: Option<u64>,
        shadow: Option<&mut bool>,
        deadline: Instant,
        evaluate: impl FnMut(&Dwarf<Reader<'a>>, &Unit<Reader<'a>>, Candidate<'a>) -> Result<T>,
    ) -> Result<Option<T>> {
        self.data.schedule();
        let dwarf = self.data.borrow();
        self.data
            .lookup(&dwarf, target, pc, shadow, deadline, evaluate)?
            .map(|(_, value)| value)
            .transpose()
    }

    pub fn parameters(
        &self,
        memory: &dyn UnwindMemory,
        frame: &crate::unwind::OfflineFrame,
        limit: usize,
        deadline: Instant,
    ) -> Result<Json> {
        self.variable_page(
            memory,
            Some(frame),
            "*",
            0,
            limit,
            deadline,
            VariableMode::Parameters,
        )
    }

    pub fn variables(
        &self,
        memory: &dyn UnwindMemory,
        frame: Option<&crate::unwind::OfflineFrame>,
        pattern: &str,
        offset: usize,
        limit: usize,
        deadline: Instant,
    ) -> Result<Json> {
        self.variable_page(
            memory,
            frame,
            pattern,
            offset,
            limit,
            deadline,
            VariableMode::Declarations,
        )
    }

    pub(crate) fn frame_values(
        &self,
        memory: &dyn UnwindMemory,
        frame: &crate::unwind::OfflineFrame,
        limit: usize,
        deadline: Instant,
    ) -> Result<Json> {
        let page = self.variable_page(
            memory,
            Some(frame),
            "*",
            0,
            limit,
            deadline,
            VariableMode::Values,
        )?;
        let mut visible = std::collections::BTreeMap::new();
        for item in page["items"].as_array().into_iter().flatten() {
            let name = item["name"].as_str().unwrap();
            let depth = item["scope_depth"].as_u64().unwrap();
            let current = visible.entry(name).or_insert((depth, item));
            if depth > current.0 {
                *current = (depth, item);
            }
        }
        let mut locals = serde_json::Map::new();
        let mut parameters = serde_json::Map::new();
        let mut unavailable_locals = serde_json::Map::new();
        let mut unavailable_parameters = serde_json::Map::new();
        for (name, (_, item)) in visible {
            let value = &item["value"]["result"];
            let rows = match (item["kind"] == "parameter", value.is_null()) {
                (true, true) => &mut unavailable_parameters,
                (true, false) => &mut parameters,
                (false, true) => &mut unavailable_locals,
                (false, false) => &mut locals,
            };
            rows.insert(name.to_owned(),json!({
                "name":name, "type":value["type"]["name"], "address":value["address"], "value":value["value"],
                "availability": item["availability"].as_str().unwrap_or("available"),
            }));
        }
        Ok(json!({"locals":locals,"parameters":parameters,
            "unavailableLocals":unavailable_locals,"unavailableParameters":unavailable_parameters}))
    }

    fn variable_page(
        &self,
        memory: &dyn UnwindMemory,
        frame: Option<&crate::unwind::OfflineFrame>,
        pattern: &str,
        offset: usize,
        limit: usize,
        deadline: Instant,
        mode: VariableMode,
    ) -> Result<Json> {
        if pattern.len() > 1024 {
            return Err(crate::Diagnostic::new(
                "INVALID_ARGUMENT",
                "Glob exceeds 1024 bytes",
                None,
            )
            .into());
        }
        let pattern = glob::Pattern::new(pattern)?;
        let dwarf = self.data.borrow();
        let mut items = Vec::new();
        let mut budget = ScanBudget::foreground(deadline);
        let mut matched = 0;
        let mut truncated = false;
        let mut prologue = false;
        let pc = frame.and_then(|frame| frame.link);
        let timed_memory = TimedVariableMemory(memory);
        let accelerated = mode == VariableMode::Values && !crate::snapshot_timing::scope_baseline();
        let key = pc
            .filter(|_| accelerated && limit <= MAX_VISIBLE_VARIABLES)
            .map(|pc| (pc, limit));
        if let Some(key) = key {
            let plan = self
                .data
                .visible
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .get(&key)
                .cloned();
            if let (Some(plan), Some(frame)) = (plan, frame) {
                crate::snapshot_timing::count("variable_scope_cache_hits");
                let _replay = crate::snapshot_timing::phase("variable_scope_replay");
                for (id, recipes) in &plan.0 {
                    let unit = dwarf.unit(dwarf.unit_header(*id)?)?;
                    let eval = Eval {
                        dwarf: &dwarf,
                        unit: &unit,
                        memory: &timed_memory,
                        regs: frame.regs,
                        link_pc: pc,
                        cfa: frame.cfa,
                        bias: i128::from(self.bias),
                        preview_deadline: None,
                    };
                    for recipe in recipes {
                        if Instant::now() >= deadline {
                            return Err(failure(
                                "limit_reached",
                                "DWARF variable scan exceeded its budget",
                            ));
                        }
                        let frame_base = match recipe.frame_base_owner {
                            Some(owner) => unit.entry(owner)?.attr_value(gimli::DW_AT_frame_base),
                            None => None,
                        };
                        let candidate = Candidate {
                            offset: recipe.offset,
                            priority: recipe.priority,
                            concrete: true,
                            active: true,
                            ranges: Default::default(),
                            prologue: recipe.prologue,
                            frame_base,
                            frame_base_owner: recipe.frame_base_owner,
                        };
                        items.push(self.render_variable(
                            &eval,
                            &candidate,
                            &recipe.name,
                            recipe.tag,
                            mode,
                        ));
                    }
                }
                return Ok(Self::variable_result(
                    items, true, offset, limit, false, false,
                ));
            }
        }
        let mut plan = VisibleVariables::default();
        let mut cacheable = key.is_some();
        let indexed = crate::snapshot_timing::measure("variable_index", || {
            pc.and_then(|pc| self.data.functions(pc))
        });
        crate::snapshot_timing::count(if indexed.is_some() {
            "variable_indexed_frames"
        } else {
            "variable_scan_frames"
        });
        let direct = match pc {
            Some(pc) if accelerated && indexed.is_none() => {
                crate::snapshot_timing::measure("variable_unit_index", || {
                    self.data
                        .sources
                        .variable_units(&dwarf, pc, deadline)
                        .ok()
                        .flatten()
                })
            }
            _ => None,
        };
        let mut direct = direct.as_ref().map(|units| units.iter());
        let mut indexed = indexed.as_ref().map(|functions| functions.iter());
        let mut units = dwarf.units();
        let scope = crate::snapshot_timing::phase(if indexed.is_some() {
            "variable_indexed_scope"
        } else {
            "variable_scan_scope"
        });
        let prune_units = mode == VariableMode::Values && !crate::snapshot_timing::baseline();
        loop {
            let (header, function) = if let Some(functions) = &mut indexed {
                let Some((unit, function)) = functions.next() else {
                    break;
                };
                (dwarf.unit_header(*unit)?, Some(*function))
            } else if let Some(units) = &mut direct {
                let Some(id) = units.next() else { break };
                crate::snapshot_timing::count("variable_direct_units");
                (dwarf.unit_header(*id)?, None)
            } else {
                let Some(header) = units.next()? else { break };
                if prune_units && pc.is_some_and(|pc| self.data.sources.excludes(&header, pc)) {
                    crate::snapshot_timing::count("variable_units_skipped");
                    continue;
                }
                (header, None)
            };
            let id = gimli::UnitOffset(0).to_debug_info_offset(&header);
            cacheable &= id.is_some();
            let mut recipes = cacheable.then(Vec::new);
            let unit = dwarf.unit(header)?;
            let eval = Eval {
                dwarf: &dwarf,
                unit: &unit,
                memory: &timed_memory,
                regs: frame.map_or_else(Registers::empty, |frame| frame.regs),
                link_pc: pc,
                cfa: frame.and_then(|frame| frame.cfa),
                bias: i128::from(self.bias),
                preview_deadline: None,
            };
            let before = budget.scanned;
            let scan = find_variable(
                &dwarf,
                &unit,
                "",
                pc,
                &mut budget,
                None,
                Some(&mut |qualified, local, tag, candidate| {
                    if local != frame.is_some()
                        || !pattern.matches(qualified)
                        || (mode == VariableMode::Parameters
                            && tag != gimli::DW_TAG_formal_parameter)
                        || (mode == VariableMode::Values && !candidate.active)
                    {
                        return true;
                    }
                    matched += 1;
                    if matched <= offset {
                        return true;
                    }
                    if items.len() == limit {
                        truncated = true;
                        return false;
                    }
                    if mode != VariableMode::Declarations {
                        items.push(self.render_variable(&eval, candidate, qualified, tag, mode));
                        if let Some(recipes) = recipes.as_mut() {
                            if qualified.len() <= 512 {
                                recipes.push(VariableRecipe {
                                    name: qualified.to_owned(),
                                    tag,
                                    offset: candidate.offset,
                                    priority: candidate.priority,
                                    prologue: candidate.prologue,
                                    frame_base_owner: candidate.frame_base_owner,
                                });
                            } else {
                                recipes.clear();
                                cacheable = false;
                            }
                        }
                        return true;
                    }
                    prologue |= candidate.prologue;
                    let entry = unit.entry(candidate.offset);
                    let file = entry.as_ref().ok().and_then(|entry| {
                        let AttributeValue::FileIndex(index) =
                            resolved_attr(&unit, entry, gimli::DW_AT_decl_file, 0).ok()??
                        else {
                            return None;
                        };
                        let header = unit.line_program.as_ref()?.header();
                        super::super::source_path(&dwarf, &unit, header, header.file(index)?).ok()
                    });
                    let line = entry
                        .as_ref()
                        .ok()
                        .and_then(|entry| {
                            resolved_attr(&unit, entry, gimli::DW_AT_decl_line, 0)
                                .ok()
                                .flatten()
                        })
                        .and_then(|attribute| attribute.udata_value());
                    let availability = if !candidate.active {
                        "out_of_scope"
                    } else {
                        entry
                            .as_ref()
                            .ok()
                            .map(|entry| {
                                if matches!(
                                    resolved_attr(&unit, entry, gimli::DW_AT_location, 0),
                                    Ok(None)
                                ) && matches!(
                                    resolved_attr(&unit, entry, gimli::DW_AT_const_value, 0),
                                    Ok(None)
                                ) {
                                    return "optimized_out";
                                }
                                match evaluate_candidate(&eval, candidate, &[], self.path.clone()) {
                                    Ok(_) => "readable",
                                    Err(error) => error
                                        .downcast_ref::<Failure>()
                                        .map_or("unavailable", |issue| issue.0),
                                }
                            })
                            .unwrap_or("unavailable")
                    };
                    let ranges: Vec<_> = candidate.ranges.iter().filter_map(|range| {
                        Some(json!({"start": hex(range.begin.checked_add(self.bias)?), "end": hex(range.end.checked_add(self.bias)?)}))
                    }).collect();
                    items.push(json!({
                    "name": qualified, "kind": if tag == gimli::DW_TAG_formal_parameter { "parameter" } else { "variable" },
                    "scope": if local { "local" } else { "global" }, "scope_depth": candidate.priority,
                    "module": self.path, "unit_offset": gimli::UnitOffset(0).to_debug_info_offset(&unit.header).map(|offset| offset.0),
                    "availability": availability, "readable": availability == "readable",
                    "file": file, "line": line, "in_scope": candidate.active, "scope_ranges": ranges,
                }));
                    true
                }),
                frame.is_some() && mode == VariableMode::Declarations,
                function,
            );
            crate::snapshot_timing::count_by("variable_dies_visited", budget.scanned - before);
            scan?;
            if let (Some(id), Some(recipes)) = (id, recipes) {
                if !recipes.is_empty() {
                    plan.0.push((id, recipes));
                }
            }
            if truncated || (mode == VariableMode::Parameters && !items.is_empty()) {
                break;
            }
        }
        drop(scope);
        if let Some(key) = key.filter(|_| cacheable && !truncated && Instant::now() < deadline) {
            let mut cache = self
                .data
                .visible
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            if cache.len() == MAX_VISIBLE_PLANS && !cache.contains_key(&key) {
                cache.pop_first();
            }
            cache
                .entry(key)
                .or_insert_with(|| std::sync::Arc::new(plan));
        }
        Ok(Self::variable_result(
            items,
            frame.is_some(),
            offset,
            limit,
            truncated,
            prologue,
        ))
    }

    fn render_variable<'a>(
        &self,
        eval: &Eval<'a, '_>,
        candidate: &Candidate<'a>,
        qualified: &str,
        tag: gimli::DwTag,
        mode: VariableMode,
    ) -> Json {
        let unit = eval.unit;
        let _evaluation = crate::snapshot_timing::phase("variable_evaluate");
        let outcome =
            Outcome::from_result(evaluate_candidate(eval, candidate, &[], self.path.clone()));
        if mode == VariableMode::Values {
            let optimized = outcome.result.is_none()
                && unit.entry(candidate.offset).ok().is_some_and(|entry| {
                    matches!(
                        resolved_attr(unit, &entry, gimli::DW_AT_location, 0),
                        Ok(None)
                    ) && matches!(
                        resolved_attr(unit, &entry, gimli::DW_AT_const_value, 0),
                        Ok(None)
                    )
                });
            let availability = if optimized {
                "optimized_out"
            } else if outcome.result.is_some() {
                "available"
            } else {
                outcome.status
            };
            json!({"name": qualified, "value":outcome, "scope_depth":candidate.priority,
                                "availability":availability,
                                "kind":if tag == gimli::DW_TAG_formal_parameter {"parameter"} else {"variable"}})
        } else {
            json!({"name": qualified, "value": outcome})
        }
    }

    fn variable_result(
        items: Vec<Json>,
        has_frame: bool,
        offset: usize,
        limit: usize,
        truncated: bool,
        prologue: bool,
    ) -> Json {
        let issue = if prologue {
            Some(crate::Diagnostic::new(
                "PROLOGUE",
                "Stopped at the function entry. Local storage may be uninitialized until the prologue has executed.",
                None,
            ))
        } else if has_frame && items.is_empty() && offset == 0 {
            Some(crate::Diagnostic::new(
                "NO_LOCALS",
                "No local variable declarations were found for this frame and filter.",
                None,
            ))
        } else {
            None
        };
        json!({"items": items, "next_offset": truncated.then_some(offset + limit), "warnings": [], "issue": issue})
    }

    pub fn types(
        &self,
        pattern: &str,
        offset: usize,
        limit: usize,
        deadline: Instant,
    ) -> Result<Json> {
        if pattern.len() > 1024 {
            return Err(crate::Diagnostic::new(
                "INVALID_ARGUMENT",
                "Glob exceeds 1024 bytes",
                None,
            )
            .into());
        }
        let pattern = glob::Pattern::new(pattern)?;
        let dwarf = self.data.borrow();
        let mut units = dwarf.units();
        let mut items = Vec::new();
        let mut matched = 0;
        let mut scanned = 0;
        while let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            let mut entries = unit.entries();
            while let Some(entry) = entries.next_dfs()? {
                scanned += 1;
                if scanned > MAX_DIES || (scanned % 128 == 0 && Instant::now() >= deadline) {
                    return Err(failure(
                        "limit_reached",
                        "DWARF type discovery exceeded its budget",
                    ));
                }
                let kind = match entry.tag() {
                    gimli::DW_TAG_structure_type => "struct",
                    gimli::DW_TAG_class_type => "class",
                    gimli::DW_TAG_union_type => "union",
                    gimli::DW_TAG_enumeration_type => "enum",
                    gimli::DW_TAG_typedef => "typedef",
                    gimli::DW_TAG_base_type => "scalar",
                    _ => continue,
                };
                let Some(name) = name(&dwarf, &unit, entry)?.filter(|name| pattern.matches(name))
                else {
                    continue;
                };
                matched += 1;
                if matched <= offset {
                    continue;
                }
                if items.len() == limit {
                    return Ok(
                        json!({"items": items, "next_offset": offset + limit, "warnings": []}),
                    );
                }
                let layout = match entry.tag() {
                    gimli::DW_TAG_structure_type
                    | gimli::DW_TAG_class_type
                    | gimli::DW_TAG_union_type => fields(&dwarf, &unit, entry).map(Some),
                    _ => Ok(None),
                };
                let (layout, issue) = match layout {
                    Ok(fields) => (fields, None),
                    Err(error) => (None, Some(error.to_string())),
                };
                items.push(json!({
                    "name": name, "kind": kind, "module": self.path,
                    "fields": layout, "layout_issue": issue,
                    "byte_size": type_size(&unit, entry, 0).ok(),
                    "unit_offset": gimli::UnitOffset(0).to_debug_info_offset(&unit.header).map(|offset| offset.0),
                }));
            }
        }
        Ok(json!({"items": items, "next_offset": null, "warnings": []}))
    }

    pub fn inspect(
        &self,
        text: &str,
        memory: &dyn UnwindMemory,
        regs: Registers,
        pc: Option<u64>,
        cfa: Option<u64>,
        deadline: Instant,
        expand: Option<crate::rpc::InspectExpansion>,
    ) -> Json {
        Self::inspect_images(text, memory, regs, cfa, deadline, expand, &[(self, pc)])
    }

    pub(crate) fn inspect_images(
        text: &str,
        memory: &dyn UnwindMemory,
        regs: Registers,
        cfa: Option<u64>,
        deadline: Instant,
        expand: Option<crate::rpc::InspectExpansion>,
        images: &[(&Self, Option<u64>)],
    ) -> Json {
        let outcome = inspect_projection(text, expand, deadline, |text| {
            if text.is_empty() || text.len() > 512 {
                return Err(failure(
                    "invalid_expression",
                    "expected an expression of 1–512 bytes",
                ));
            }
            let parsed = expression::Expression::parse(text)
                .map_err(|e| failure("invalid_expression", e))?;
            let mut lookups = 0;
            parsed.evaluate(&mut |target, operations| {
                lookups += 1;
                if lookups > 16 {
                    return Err(failure(
                        "limit_reached",
                        "expression exceeds 16 variable lookups",
                    ));
                }
                let mut global = None;
                for &(image, pc) in images {
                    image.data.schedule();
                    let dwarf = image.data.borrow();
                    let found = image.data.lookup(
                        &dwarf,
                        target,
                        pc,
                        None,
                        deadline,
                        |dwarf, unit, candidate| {
                            let eval = Eval {
                                dwarf,
                                unit,
                                memory,
                                regs,
                                link_pc: pc,
                                cfa: pc.and(cfa),
                                bias: i128::from(image.bias),
                                preview_deadline: Some(deadline),
                            };
                            evaluate_candidate(&eval, &candidate, operations, image.path.clone())
                        },
                    )?;
                    if let Some((priority, value)) = found {
                        if priority > 0 {
                            return value;
                        }
                        if global.replace(value).is_some() {
                            return Err(failure(
                                "ambiguous",
                                format!("multiple modules define {target}"),
                            ));
                        }
                    }
                }
                global.unwrap_or_else(|| {
                    Err(failure(
                        "not_found",
                        "variable not found in the selected scope",
                    ))
                })
            })
        });
        json!(outcome)
    }

    pub fn preflight(&self, text: &str, memory: &dyn UnwindMemory, pc: Option<u64>) -> Validation {
        if text.is_empty() || text.len() > 512 {
            return Validation::invalid(
                "INVALID_EXPRESSION",
                "expected an expression of 1–512 bytes",
                0..text.len(),
            );
        }
        let mut parser = Parser::new(text);
        let target = match parser.expression(0) {
            Ok(target) if parser.rest.trim().is_empty() => target,
            _ => return Validation::unchecked("UNSUPPORTED_EXPRESSION"),
        };
        let mut shadowed = false;
        let shadow = (pc.is_none() && !target.starts_with("::")).then_some(&mut shadowed);
        let result = self.lookup(
            &target,
            pc,
            shadow,
            Instant::now() + Duration::from_millis(100),
            |dwarf, unit, candidate| {
                let entry = unit.entry(candidate.offset)?;
                let mut ty = typedef_target(unit, &entry)?;
                let eval = Eval {
                    dwarf,
                    unit,
                    memory,
                    regs: Registers::empty(),
                    link_pc: pc,
                    cfa: None,
                    bias: 0,
                    preview_deadline: None,
                };
                let mut pointer_index = false;
                for (operation, span) in parser.operations.iter().zip(parser.spans.iter()) {
                    let entry = underlying(unit, ty)?;
                    ty = match operation {
                        Access::Deref if entry.tag() == gimli::DW_TAG_pointer_type => {
                            typedef_target(unit, &entry)?
                        }
                        Access::Index(index) => match index_type(&eval, &entry, *index, false) {
                            Ok(Some((element, _))) => {
                                pointer_index |= entry.tag() == gimli::DW_TAG_pointer_type;
                                element
                            }
                            Err(e)
                                if e.downcast_ref::<Failure>()
                                    .is_some_and(|f| f.0 == "out_of_bounds") =>
                            {
                                return Ok(Validation::invalid(
                                    "OUT_OF_BOUNDS",
                                    "array index exceeds the DWARF bound",
                                    span.clone(),
                                ));
                            }
                            Err(e) => return Err(e),
                            Ok(None) => {
                                return Ok(Validation::invalid(
                                    "TYPE_MISMATCH",
                                    "expression operation does not match the DWARF type",
                                    span.clone(),
                                ));
                            }
                        },
                        Access::Member(field)
                            if matches!(
                                entry.tag(),
                                gimli::DW_TAG_structure_type
                                    | gimli::DW_TAG_class_type
                                    | gimli::DW_TAG_union_type
                            ) =>
                        {
                            if matches!(
                                entry.attr_value(gimli::DW_AT_declaration),
                                Some(AttributeValue::Flag(true))
                            ) {
                                return Ok(Validation::unchecked("INCOMPLETE_TYPE"));
                            }
                            let Some((member, _)) = find_member(&eval, &entry, field, 0, false)?
                            else {
                                return Ok(Validation::invalid(
                                    "UNKNOWN_MEMBER",
                                    unknown_member(&eval, &entry, field),
                                    span.clone(),
                                ));
                            };
                            member
                        }
                        _ => {
                            return Ok(Validation::invalid(
                                "TYPE_MISMATCH",
                                "expression operation does not match the DWARF type",
                                span.clone(),
                            ));
                        }
                    };
                    let entry = underlying(unit, ty)?;
                    if matches!(
                        entry.tag(),
                        gimli::DW_TAG_reference_type | gimli::DW_TAG_rvalue_reference_type
                    ) {
                        ty = typedef_target(unit, &entry)?;
                    }
                }
                let entry = underlying(unit, ty)?;
                if matches!(
                    entry.attr_value(gimli::DW_AT_declaration),
                    Some(AttributeValue::Flag(true))
                ) {
                    return Ok(Validation::unchecked("INCOMPLETE_TYPE"));
                }
                Ok(Validation {
                    status: "verified",
                    code: if pointer_index {
                        "POINTER_BOUNDS_DEFERRED"
                    } else {
                        "OK"
                    },
                    message: String::new(),
                    span: None,
                })
            },
        );
        if shadowed {
            return Validation::unchecked("NO_FRAME_CONTEXT");
        }
        match result {
            Ok(Some(result)) => result,
            Ok(None) if pc.is_some() || target.starts_with("::") => Validation::invalid(
                "UNKNOWN_GLOBAL",
                "variable not found in the selected DWARF scope",
                parser.root_span,
            ),
            Ok(None) => Validation::unchecked("NO_FRAME_CONTEXT"),
            Err(_) => Validation::unchecked("INCOMPLETE_TYPE"),
        }
    }
}
