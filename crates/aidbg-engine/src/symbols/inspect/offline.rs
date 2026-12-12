use super::*;
use crate::unwind::UnwindMemory;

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

#[derive(Clone)]
pub(crate) struct DwarfImage {
    pub(super) data: std::sync::Arc<cache::Data>,
    pub bias: u64,
    pub path: PathBuf,
}

struct Local {
    name: String,
    value: Outcome,
    scope_depth: usize,
    availability: &'static str,
    parameter: bool,
}

impl DwarfImage {
    pub fn load<'data, R: object::ReadRef<'data>>(
        obj: &object::File<'data, R>,
        bias: u64,
        path: PathBuf,
        limit: u64,
    ) -> Result<Option<Self>> {
        if obj.section_by_name(".debug_info").is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            data: cache::Data::load(obj, limit, true)?,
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

    pub(crate) fn source_files(&self, re: &regex::Regex, files: &mut BTreeSet<String>) -> Result<()> {
        let dwarf = self.data.borrow();
        let mut units = dwarf.units();
        while files.len() < 513 && let Some(header) = units.next()? {
            let unit = dwarf.unit(header)?;
            if let Some(program) = &unit.line_program {
                let header = program.header();
                for file in header.file_names() {
                    let path = super::super::line::source_path(&dwarf, &unit, header, file)?;
                    let path = path.to_string_lossy();
                    if re.is_match(&path) {
                        files.insert(path.into_owned());
                        if files.len() >= 513 { break; }
                    }
                }
            }
        }
        Ok(())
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

    pub(crate) fn frame_values(
        &self,
        memory: &dyn UnwindMemory,
        frame: &crate::unwind::OfflineFrame,
        limit: usize,
        deadline: Instant,
    ) -> Result<crate::script::frame::FrameValues> {
        let page = self.variable_page(memory, Some(frame), "*", 0, limit, deadline)?;
        let mut visible = std::collections::BTreeMap::<String, Local>::new();
        for item in page {
            if visible
                .get(&item.name)
                .is_none_or(|prev| item.scope_depth > prev.scope_depth)
            {
                visible.insert(item.name.clone(), item);
            }
        }
        let mut result = crate::script::frame::FrameValues::default();
        for (name, item) in visible {
            let datum = item.value.result;
            let rows = match (item.parameter, datum.is_none()) {
                (true, true) => &mut result.unavailable_parameters,
                (false, true) => &mut result.unavailable_locals,
                (true, false) => &mut result.parameters,
                (false, false) => &mut result.locals,
            };
            let value = datum
                .as_ref()
                .map_or(aidbg_model::VarValue::Unavailable, |d| d.scalar());
            let address = datum
                .as_ref()
                .and_then(|d| d.address.as_deref())
                .map(aidbg_model::VAddr::parse_hex_or_dec)
                .transpose()?;
            rows.insert(
                name,
                aidbg_model::Variable {
                    name: item.name,
                    r#type: datum.and_then(|d| d.ty.name),
                    value,
                    address,
                    availability: Some(item.availability.into()),
                },
            );
        }
        Ok(result)
    }
    fn variable_page(
        &self,
        memory: &dyn UnwindMemory,
        frame: Option<&crate::unwind::OfflineFrame>,
        pattern: &str,
        offset: usize,
        limit: usize,
        deadline: Instant,
    ) -> Result<Vec<Local>> {
        if pattern.len() > 1024 {
            return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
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

        let pc = frame.and_then(|frame| frame.link);
        let timed_memory = TimedVariableMemory(memory);
        let accelerated = !crate::snapshot_timing::scope_baseline();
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
                            prologue: recipe.prologue,
                            frame_base,
                            frame_base_owner: recipe.frame_base_owner,
                        };
                        items.push(self.render_variable(
                            &eval,
                            &candidate,
                            &recipe.name,
                            recipe.tag,
                        ));
                    }
                }
                return Ok(items);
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
        let prune_units = !crate::snapshot_timing::baseline();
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
                        || (!candidate.active)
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

                    items.push(self.render_variable(&eval, candidate, qualified, tag));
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
                    true
                }),
                false,
                function,
            );
            crate::snapshot_timing::count_by("variable_dies_visited", budget.scanned - before);
            scan?;
            if let (Some(id), Some(recipes)) = (id, recipes)
                && !recipes.is_empty()
            {
                plan.0.push((id, recipes));
            }
            if truncated {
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
            cache.put(key, std::sync::Arc::new(plan), MAX_VISIBLE_PLANS);
        }
        Ok(items)
    }

    fn render_variable<'a>(
        &self,
        eval: &Eval<'a, '_>,
        candidate: &Candidate<'a>,
        qualified: &str,
        tag: gimli::DwTag,
    ) -> Local {
        let unit = eval.unit;
        let _evaluation = crate::snapshot_timing::phase("variable_evaluate");
        let outcome =
            Outcome::from_result(evaluate_candidate(eval, candidate, &[], self.path.clone()));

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
        Local {
            name: qualified.into(),
            value: outcome,
            scope_depth: candidate.priority,
            availability,
            parameter: tag == gimli::DW_TAG_formal_parameter,
        }
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "keep borrowed inspection inputs explicit"
    )]
    pub(crate) fn inspect(
        &self,
        text: &str,
        memory: &dyn UnwindMemory,
        regs: Registers,
        pc: Option<u64>,
        cfa: Option<u64>,
        deadline: Instant,
        expand: Option<crate::rpc::InspectExpansion>,
    ) -> Outcome {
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
    ) -> Outcome {
        inspect_projection(text, expand, deadline, |text| {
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
        })
    }
}
