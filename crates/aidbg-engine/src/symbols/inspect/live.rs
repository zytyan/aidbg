use super::*;
pub(crate) fn live_source_images(
    root: &Path,
    module: &modules::Module,
    executable: Option<&fs::Metadata>,
) -> Result<Vec<offline::DwarfImage>> {
    let image = cache::live_image(root, module, executable)?;
    Ok(image
        .separate
        .iter()
        .chain(&image.primary)
        .map(|data| offline::DwarfImage {
            data: data.clone(),
            bias: 0,
            path: module.path(),
        })
        .collect())
}

pub(crate) fn live_data_at(
    root: &Path,
    memory: &dyn crate::unwind::UnwindMemory,
    address: u64,
    hit: &aidbg_model::SymbolMatch,
    deadline: Instant,
) -> Option<crate::script::session::target::api::Data> {
    if hit.kind.as_deref() != Some("data") || hit.r#match.as_deref() == Some("nearest") {
        return None;
    }
    let path = std::path::Path::new(&hit.module.as_ref()?.path);
    let space = modules::address_space(root).ok()?;
    let exe = fs::metadata(root.join("exe")).ok();
    let module = space.modules.iter().find(|module| module.path() == path)?;
    let cached = cache::live_image(root, module, exe.as_ref()).ok()?;
    let image = object::File::parse(cached.bytes.as_slice()).ok()?;
    let layout = Layout::new(&image, module).ok()?;
    let relocated = module
        .mapping_at(address)
        .and_then(|map| layout.for_address(map, address))
        .or_else(|| {
            space
                .anonymous
                .iter()
                .find(|map| map.contains(address))
                .and_then(|map| layout.zerofill_address(map, address, module))
        })?;
    let dwarf = offline::DwarfImage {
        bias: u64::try_from(relocated.0.bias).ok()?,
        path: path.to_path_buf(),
        data: cached
            .separate
            .as_ref()
            .or(cached.primary.as_ref())?
            .clone(),
    };
    symbol_data_type(&dwarf, memory, hit, deadline)
}

pub(crate) fn symbol_data_type(
    dwarf: &offline::DwarfImage,
    memory: &dyn crate::unwind::UnwindMemory,
    hit: &aidbg_model::SymbolMatch,
    deadline: Instant,
) -> Option<crate::script::session::target::api::Data> {
    if hit.kind.as_deref() != Some("data") || hit.r#match.as_deref() == Some("nearest") {
        return None;
    }
    let name = hit.name.as_str();
    let value = dwarf.inspect(name, memory, Registers::empty(), None, None, deadline, None);
    let value = value.result?;
    if value.address.as_deref() != Some(crate::hex(hit.address.0).as_str()) {
        return None;
    }
    let graph = dwarf.variable_type_graph(name, None, deadline).ok()??;
    Some(crate::script::session::target::api::Data {
        r#type: value.ty.name,
        graph,
    })
}

pub(crate) fn live_variable_image(
    root: &Path,
    module: &modules::Module,
    executable: Option<&fs::Metadata>,
) -> Result<Option<offline::DwarfImage>> {
    let image = cache::live_image(root, module, executable)?;
    Ok(image
        .separate
        .as_ref()
        .or(image.primary.as_ref())
        .map(|data| offline::DwarfImage {
            data: data.clone(),
            bias: 0,
            path: module.path(),
        }))
}

pub(super) fn mapped_dwarf(root: &Path, pc: u64) -> Result<Option<MappedDwarf>> {
    let _context = crate::snapshot_timing::phase("variable_context");
    let exe = fs::metadata(root.join("exe")).ok();
    let Some(module) = modules::read(root)?
        .into_iter()
        .find(|module| module.executable_at(pc).is_some())
    else {
        return Ok(None);
    };
    let cached = cache::load_live_image(root, &module, exe.as_ref(), true)?;
    let Some(data) = cached.separate.as_ref().or(cached.primary.as_ref()) else {
        return Ok(None);
    };
    let image = object::File::parse(cached.bytes.as_slice())?;
    let layout = Layout::new(&image, &module)?;
    let Some((instance, link)) = module
        .executable_at(pc)
        .and_then(|mapping| layout.for_address(mapping, pc))
    else {
        return Ok(None);
    };
    let dwarf = offline::DwarfImage {
        bias: u64::try_from(instance.bias)?,
        path: module.path(),
        data: data.clone(),
    };
    Ok(Some(MappedDwarf {
        dwarf,
        cached,
        module,
        link,
    }))
}

pub(crate) fn live_source_line(root: &Path, pc: u64) -> Result<Option<super::super::Line>> {
    SourceBatch::new(root)?.line(pc)
}

pub(crate) fn variable_type_at_pc(
    root: &Path,
    pc: u64,
    name: &str,
    local_only: bool,
    deadline: Instant,
) -> Result<Option<type_graph::Graph>> {
    let frame = mapped_dwarf(root, pc)?;
    if let Some(frame) = &frame
        && let Some(local) =
            frame
                .dwarf
                .scoped_variable_type_graph(name, Some(frame.link), true, deadline, false)?
    {
        return Ok(Some(local));
    }
    if local_only {
        return Ok(None);
    }
    let exe = fs::metadata(root.join("exe")).ok();
    let mut found = None;
    for module in modules::read(root)? {
        if Instant::now() >= deadline {
            return Err(failure(
                "limit_reached",
                "DWARF module search exceeded its capture budget",
            ));
        }
        let Ok(cached) = cache::live_image(root, &module, exe.as_ref()) else {
            continue;
        };
        let Some(data) = cached.separate.as_ref().or(cached.primary.as_ref()) else {
            continue;
        };
        if module.executable_at(pc).is_none()
            && !data.may_define_global(name)
            && !global_candidate(cached.bytes.as_slice(), name)
        {
            continue;
        }
        let dwarf = offline::DwarfImage {
            data: data.clone(),
            bias: 0,
            path: module.path(),
        };
        collect_global_type(&mut found, &dwarf, name, deadline, false)?;
    }
    Ok(found)
}

pub(crate) fn global_candidate(bytes: &[u8], name: &str) -> bool {
    let Ok(image) = object::File::parse(bytes) else {
        return false;
    };
    let name = name.strip_prefix("::").unwrap_or(name);
    image.symbol_table().is_none()
        || name.contains("::")
        || image
            .symbols()
            .chain(image.dynamic_symbols())
            .any(|symbol| {
                !symbol.is_undefined()
                    && symbol.kind() == SymbolKind::Data
                    && symbol.name().ok() == Some(name)
            })
}

pub(crate) fn collect_global_type(
    found: &mut Option<type_graph::Graph>,
    dwarf: &offline::DwarfImage,
    name: &str,
    deadline: Instant,
    lazy: bool,
) -> Result<()> {
    if let Some(graph) = dwarf.scoped_variable_type_graph(name, None, false, deadline, lazy)? {
        if let Some(previous) = found {
            return Err(failure(
                "ambiguous",
                format!(
                    "global {name} has definitions in {} and {}",
                    previous.module.display(),
                    graph.module.display()
                ),
            ));
        }
        *found = Some(graph);
    }
    Ok(())
}

pub(crate) fn variable_query_limited(err: &(dyn std::error::Error + 'static)) -> bool {
    err.downcast_ref::<Failure>()
        .is_some_and(|err| err.0 == "limit_reached")
}

pub(crate) fn stopped_dwarf(
    root: &Path,
    memory: &dyn crate::unwind::UnwindMemory,
    registers: Registers,
) -> Result<(offline::DwarfImage, crate::unwind::OfflineFrame)> {
    let pc = registers.get(PC)?;
    let MappedDwarf {
        dwarf,
        cached,
        module,
        link,
    } = mapped_dwarf(root, pc)?.ok_or_else(|| {
        aidbg_model::ModelError::coded(aidbg_model::ErrorKind::Unavailable,
            "NO_DWARF",
            "No verified DWARF image for the current frame",
            Some("Stop in a module with matching debug information."),
        )
    })?;
    let cfa = crate::snapshot_timing::measure("variable_cfa", || {
        crate::unwind::canonical_frame_address(
            cached.bytes.clone(),
            &module,
            link,
            dwarf.bias,
            memory,
            registers,
        )
    })
    .ok();
    Ok((
        dwarf,
        crate::unwind::OfflineFrame {
            method: "registers",
            pc,
            regs: registers,
            link: Some(link),
            lookup_pc: pc,
            cfa,
        },
    ))
}

pub fn inspect(
    pid: i32,
    tid: Option<i32>,
    expression: String,
    module: Option<&str>,
    instance: Option<u64>,
    timeout_ms: Option<u32>,
    expand: Option<crate::rpc::InspectExpansion>,
) -> Result<Report> {
    let process = Process::open(pid)?;
    let mut trace = Trace::new(pid, &process.root, start_ticks(&process.root)?)?;
    let mut report = inspect_with_trace(
        pid,
        tid,
        expression,
        module,
        instance,
        timeout_ms,
        expand,
        &process.root,
        &mut trace,
    )?;
    report.cleanup = trace.close();
    if !report.cleanup.ok() {
        report.outcome.status = "cleanup_failed";
    }
    Ok(report)
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep borrowed inspection inputs explicit"
)]
pub(crate) fn inspect_with_trace(
    pid: i32,
    tid: Option<i32>,
    expression: String,
    module: Option<&str>,
    instance: Option<u64>,
    timeout_ms: Option<u32>,
    expand: Option<crate::rpc::InspectExpansion>,
    root: &Path,
    trace: &mut Trace,
) -> Result<Report> {
    let tid = tid.unwrap_or(pid);
    let timeout = timeout_ms.unwrap_or(750);
    if !(1..=5000).contains(&timeout) {
        return Err(aidbg_model::ModelError::coded(aidbg_model::ErrorKind::InvalidInput,
            "INVALID_ARGUMENT",
            "inspect timeout_ms must be in 1..=5000",
            None,
        )
        .into());
    }
    let deadline = Instant::now() + Duration::from_millis(u64::from(timeout));
    let result = (|| -> Result<Outcome> {
        trace
            .freeze(deadline)
            .map_err(|e| failure("read_failed", e))?;
        if crate::machine(root)? != regs::ARCH {
            return Err(failure(
                "unsupported",
                "target ABI does not match inspection server",
            ));
        }
        if !trace
            .threads
            .get(&tid)
            .is_some_and(|thread| thread.stop.is_some())
        {
            return Err(failure(
                "read_failed",
                "selected TID is not stopped in the target",
            ));
        }
        let registers = regs::read(tid)
            .map_err(|e| failure("read_failed", e))?
            .stack;
        let mut outcome = inspect_projection(&expression, expand, deadline, |text| {
            evaluate_live(
                parse_live(text, module)?,
                root,
                LiveModules::Filter { module, instance },
                trace,
                registers,
                deadline,
            )
        });
        outcome.symbolize_pointer(pid, deadline);
        Ok(outcome)
    })();
    let outcome = result.unwrap_or_else(|error| Outcome::from_result(Err(error)));
    Ok(live_report(pid, tid, expression, outcome))
}

#[expect(
    clippy::too_many_arguments,
    reason = "keep borrowed inspection inputs explicit"
)]
pub(crate) fn inspect_stopped(
    pid: i32,
    tid: i32,
    expression: String,
    root: &Path,
    memory: &dyn crate::unwind::UnwindMemory,
    registers: Registers,
    deadline: Instant,
    expand: Option<crate::rpc::InspectExpansion>,
) -> Report {
    let mut outcome = inspect_projection(&expression, expand, deadline, |text| {
        evaluate_live(
            parse_live(text, None)?,
            root,
            LiveModules::FrameFirst,
            memory,
            registers,
            deadline,
        )
    });
    outcome.symbolize_pointer(pid, deadline);
    live_report(pid, tid, expression, outcome)
}

pub(super) fn inspect_projection(
    expression: &str,
    expand: Option<crate::rpc::InspectExpansion>,
    deadline: Instant,
    mut evaluate: impl FnMut(&str) -> Result<Datum>,
) -> Outcome {
    let mut outcome = Outcome::from_result(evaluate(expression));
    let (Some(options), Some(value)) = (expand, outcome.result.as_ref()) else {
        return outcome;
    };
    let limit = options.limit.unwrap_or(16);
    if !(1..=64).contains(&limit) {
        return Outcome::failed(
            "invalid_argument",
            "INVALID_ARGUMENT".into(),
            "expansion limit must be in 1..=64".into(),
        );
    }
    let mut nested_budget = 64;
    outcome.children = Some(expand_value(
        value,
        expression,
        options.offset.into(),
        limit,
        deadline,
        &mut evaluate,
        Some(&mut nested_budget),
    ));
    outcome
}

pub(super) fn expand_value(
    value: &Datum,
    expression: &str,
    offset: u64,
    limit: u32,
    deadline: Instant,
    evaluate: &mut impl FnMut(&str) -> Result<Datum>,
    mut nested_budget: Option<&mut usize>,
) -> serde_json::Value {
    let fields: Vec<_> = value
        .ty
        .fields
        .iter()
        .filter(|field| !field.base_class)
        .filter_map(|field| field.name.as_deref())
        .collect();
    let count = value.ty.element_count.unwrap_or(fields.len() as u64);
    let end = count.min(offset + u64::from(limit));
    let mut items = Vec::new();
    let mut next = offset;
    for index in offset..end {
        if Instant::now() >= deadline {
            break;
        }
        let base = if expression.trim_start().starts_with('*') {
            format!("({expression})")
        } else {
            expression.to_owned()
        };
        let child = if value.ty.element_count.is_some() {
            format!("{base}[{index}]")
        } else {
            format!("{base}.{}", fields[index as usize])
        };
        let mut outcome = Outcome::from_result(evaluate(&child));
        if value.ty.element_count.is_some()
            && let Some(remaining) = nested_budget.as_deref_mut()
            && let Some(element) = outcome
                .result
                .as_ref()
                .filter(|element| !element.ty.fields.is_empty())
        {
            let limit = (*remaining).min(8);
            *remaining -= limit;
            outcome.children = Some(expand_value(
                element,
                &child,
                0,
                limit as u32,
                deadline,
                evaluate,
                None,
            ));
        }
        items.push(
            serde_json::to_value(Child {
                expression: &child,
                value: outcome,
            })
            .expect("serializable Child"),
        );
        next += 1;
    }
    serde_json::to_value(Children {
        items,
        next_offset: (next < count).then_some(next),
        warnings: if next < end {
            vec![aidbg_model::DiagnosticInfo::new(
                "LIMIT_REACHED",
                "Expansion reached the inspection deadline",
                None,
            )]
        } else {
            Vec::new()
        },
    })
    .expect("serializable Children")
}

pub(super) fn parse_live(expression: &str, module: Option<&str>) -> Result<expression::Expression> {
    if expression.is_empty()
        || expression.len() > 512
        || module.is_some_and(|name| name.len() > 4096)
    {
        return Err(failure(
            "invalid_expression",
            "expected an expression of 1–512 bytes and a module filter of at most 4096 bytes",
        ));
    }
    expression::Expression::parse(expression).map_err(|e| failure("invalid_expression", e))
}

pub(super) fn evaluate_live(
    parsed: expression::Expression,
    root: &Path,
    selection: LiveModules<'_>,
    memory: &dyn crate::unwind::UnwindMemory,
    registers: Registers,
    deadline: Instant,
) -> Result<Datum> {
    let mut lookups = 0;
    parsed.evaluate(&mut |target, operations| {
        lookups += 1;
        if lookups > 16 {
            return Err(failure(
                "limit_reached",
                "expression exceeds 16 variable lookups",
            ));
        }
        if Instant::now() >= deadline {
            return Err(failure(
                "limit_reached",
                "inspection exceeded its capture budget",
            ));
        }
        Query {
            target,
            operations,
            memory,
            registers,
            deadline,
        }
        .read_process(root, selection)
    })
}

pub(super) fn live_report(pid: i32, tid: i32, expression: String, outcome: Outcome) -> Report {
    Report {
        pid,
        tid,
        expression,
        outcome,
        cleanup: Cleanup::default(),
    }
}

#[derive(serde::Serialize)]
struct Child<'a> {
    expression: &'a str,
    value: Outcome,
}

#[derive(serde::Serialize)]
struct Children {
    items: Vec<serde_json::Value>,
    next_offset: Option<u64>,
    warnings: Vec<aidbg_model::DiagnosticInfo>,
}

// A synchronous expression can inspect many names. Verify the backing files
// once for this operation, never across script calls, waits or target calls.
pub(crate) struct ExpressionImages(Vec<ExpressionModule>, Vec<u8>);
struct ExpressionModule {
    module: Module,
    image: std::sync::Arc<cache::LiveImage>,
    dwarf: offline::DwarfImage,
    layout: Layout,
}

impl ExpressionImages {
    pub(crate) fn capture(root: &Path, deadline: Instant) -> Result<Self> {
        let _phase = crate::snapshot_timing::phase("expression_images");
        let exe = fs::metadata(root.join("exe")).ok();
        let mut images = Vec::new();
        let maps = fs::read(root.join("maps"))?;
        for module in modules::group_mappings(modules::parse_map_entries(&maps)?).modules {
            if Instant::now() >= deadline {
                return Err(failure("limit_reached", "DWARF module search exceeded its capture budget"));
            }
            let Ok(image) = cache::live_image(root, &module, exe.as_ref()) else { continue };
            let Some(data) = image.separate.as_ref().or(image.primary.as_ref()) else { continue };
            let file = object::File::parse(image.bytes.as_slice())?;
            let layout = Layout::new(&file, &module)?;
            let dwarf = offline::DwarfImage { data: data.clone(), bias: 0, path: module.path() };
            images.push(ExpressionModule { module, image, dwarf, layout });
        }
        Ok(Self(images, maps))
    }

    pub(crate) fn global_images(&self) -> impl Iterator<Item = (&offline::DwarfImage, i128)> {
        self.0.iter().flat_map(|item| item.layout.instances.iter()
            .map(|instance| (&item.dwarf, instance.bias)))
    }

    pub(crate) fn still_mapped(&self, root: &Path) -> Result<bool> {
        Ok(fs::read(root.join("maps"))? == self.1)
    }

    pub(crate) fn named(&self, name: &str, deadline: Instant) -> Result<Vec<(String, type_graph::Graph)>> {
        let mut found = Vec::new();
        for item in &self.0 {
            let (rows, _) = item.dwarf.type_graphs(name, type_graph::TypeNameMatch::Expression,
                true, 0, 5 - found.len(), deadline)?;
            for row in rows {
                if !found.contains(&row) { found.push(row); }
            }
            if found.len() >= 5 { break }
        }
        Ok(found)
    }

    pub(crate) fn variable(&self, name: &str, pc: u64, deadline: Instant, lazy: bool)
        -> Result<Option<VariableBinding>>
    {
        let _phase = crate::snapshot_timing::phase("expression_variable");
        let mut global = None;
        for active in [true, false] {
            for item in &self.0 {
                let current = item.module.executable_at(pc).and_then(|m| item.layout.for_address(m, pc));
                if current.is_some() != active { continue }
                for &instance in &item.layout.instances {
                    let link = current.and_then(|(m, link)| (m.base == instance.base).then_some(link));
                    if active && link.is_none() { continue }
                    let Some(binding) = item.dwarf.bind_variable(name, link, instance.bias, deadline, lazy)?
                        else { continue };
                    if binding.local() { return Ok(Some(binding)) }
                    if item.layout.instances.len() > 1 || global.replace(binding).is_some() {
                        return Err(failure("ambiguous", "multiple globals match; specify the module or load instance"));
                    }
                }
            }
        }
        Ok(global)
    }

    pub(crate) fn place(&self, binding: &VariableBinding, memory: &dyn crate::unwind::UnwindMemory,
                        registers: Registers) -> Result<Place> {
        let pc = registers.get(PC)?;
        binding.place(memory, registers, || {
            let item = self.0.iter().find(|item| item.module.executable_at(pc).is_some())?;
            let (_, link) = item.layout.for_address(item.module.executable_at(pc)?, pc)?;
            crate::unwind::canonical_frame_address(item.image.bytes.clone(), &item.module, link,
                pc.wrapping_sub(link), memory, registers).ok()
        })
    }
}

pub(crate) fn executable_lines(root:&Path,file:&Path,line:u64,deadline:Instant) -> Result<Vec<(u64,u64)>> {
    let exe=fs::metadata(root.join("exe")).ok();
    let mut hits=Vec::new();
    for module in modules::read(root)? {
        if Instant::now()>=deadline {return Err(error("source lookup deadline reached"))}
        let Ok(cached)=cache::load_live_image(root,&module,exe.as_ref(),false) else {continue};
        let Some(data)=cached.separate.as_ref().or(cached.primary.as_ref()) else {continue};
        let obj=object::File::parse(cached.bytes.as_slice())?;
        let layout=Layout::new(&obj,&module)?;
        let image=offline::DwarfImage {data:data.clone(),bias:0,path:module.path()};
        for (line,link) in image.executable_lines(file,line,deadline)? {
            for &instance in &layout.instances {
                if let Some(pc)=layout.runtime(instance,link,&module,&[])
                    && module.executable_at(pc).is_some() {hits.push((line,pc))}
            }
        }
    }
    Ok(hits)
}
