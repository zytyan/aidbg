use crate::*;
pub(crate) fn cmd_signals(ctx:&mut GdbContext<'_>,arg:Option<Expr<'_>>)->Result<()>{
    let report=ctx.backend.signal_info(arg.map(|a|a.0))?;
    ctx.backend.emit(report.trim_end());
    Ok(())
}
pub(crate) fn cmd_threads(ctx: &mut GdbContext<'_>) -> Result<()> {
    let threads = ctx.backend.threads()?;
    let selected = ctx.backend.selected_tid();
    let mut lines = Vec::with_capacity(threads.len());
    for tid in threads {
        let marker = if selected == Some(tid) { "*" } else { " " };
        let name = ctx.backend.view()?.thread_name(tid)
            .map(|name| format!("{name:?}")).unwrap_or_else(|| "?".into());
        let location = match ctx.backend.view()?.step_pc(tid) {
            Ok(pc) => {
                let mut location = pc.to_string();
                if let Ok(Some(symbol)) = ctx.backend.symbol_at(pc) {
                    let name = symbol.demangled_name.unwrap_or(symbol.name);
                    location.push_str(&format!(" {name}"));
                }
                if let Ok(Some(line)) = ctx.backend.source(pc) {
                    location.push_str(&format!(" at {}:{}", line.file, line.line));
                }
                location
            }
            Err(_) => "<location unavailable>".into(),
        };
        lines.push(format!("{marker} {tid} {name}  {location}"));
    }
    ctx.backend.emit(&lines.join("\n"));
    Ok(())
}
pub(crate) fn cmd_symbol(ctx: &mut GdbContext<'_>, addr: Expr<'_>) -> Result<()> {
    let resolved = ctx.backend.resolve_address(addr.0)?;
    let desc = ctx.backend.describe_symbol(resolved)?;
    ctx.backend.emit(&format!("{resolved}: {desc}"));
    Ok(())
}
pub(crate) fn cmd_info_system(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Identity)
}
pub(crate) fn cmd_info_target(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Identity)
}
pub(crate) fn cmd_info_tasks(_ctx: &mut GdbContext<'_>) -> Result<()> {
    Err(aidbg_model::ModelError::not_support("Ada runtime tasks").into())
}
pub(crate) fn cmd_info_args(ctx: &mut GdbContext<'_>, pattern: &Option<regex::Regex>) -> Result<()> {
    ctx.perform(Command::FrameVariables { arguments: true, pattern: pattern.as_ref() })
}
pub(crate) fn cmd_info_locals(ctx: &mut GdbContext<'_>, pattern: &Option<regex::Regex>) -> Result<()> {
    ctx.perform(Command::FrameVariables { arguments: false, pattern: pattern.as_ref() })
}
pub(crate) fn cmd_info_frame(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::SelectFrame(ctx.backend.selected_frame()))
}
pub(crate) fn cmd_info_files(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Modules {
        libraries: false,
        pattern: None,
    })
}
pub(crate) fn cmd_info_breakpoints(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::BreakpointStatus)
}
pub(crate) fn cmd_functions(ctx: &mut GdbContext<'_>, value: Option<Expr<'_>>) -> Result<()> {
    ctx.perform(Command::SearchSymbols {
        data: false,
        pattern: value.map_or(".*", |s| s.0),
    })
}
pub(crate) fn cmd_variables(ctx: &mut GdbContext<'_>, value: Option<Expr<'_>>) -> Result<()> {
    ctx.perform(Command::SearchSymbols {
        data: true,
        pattern: value.map_or(".*", |s| s.0),
    })
}
pub(crate) fn cmd_sharedlibrary(ctx: &mut GdbContext<'_>, value: &Option<regex::Regex>) -> Result<()> {
    ctx.perform(Command::Modules {
        libraries: true,
        pattern: value.as_ref(),
    })
}
pub(crate) fn cmd_line(ctx:&mut GdbContext<'_>,value:Option<LocationSpec<'_>>)->Result<()> {
    let spec=value.unwrap_or(LocationSpec::Current);
    let requested = match spec {
        LocationSpec::Current => linespec::selected_source(ctx.backend)?,
        _ => spec.source(ctx.backend)?,
    };
    for at in spec.resolve(ctx.backend)? {
        let text=if let Some(r)=ctx.backend.view()?.source_range(at)? {
            let source = requested.as_ref().and_then(|loc| {
                r.inlines.iter().map(|(_, call)| call).find(|call|
                    call.line == loc.line && std::path::Path::new(&call.file).ends_with(&loc.file))
            }).unwrap_or(&r.location);
            if let Some(ref loc)=requested && loc.line!=source.line {
                format!("{}:{} is at {at} but contains no code",loc.file,loc.line)
            } else {
                format!("{}:{} starts at {:#x} and ends at {:#x}",source.file,source.line,r.start,r.end)
            }
        } else {
            ctx.backend.source(at)?.map(|l|format!("{}:{}",l.file,l.line)).unwrap_or_else(||"Source unavailable".into())
        };
        ctx.backend.emit(&text);
    }
    Ok(())
}
pub(crate) fn cmd_registers(ctx: &mut GdbContext<'_>, value: Rest<Word<'_>>) -> Result<()> {
    ctx.perform(Command::Registers(
        value.0.into_iter().map(|w| w.0).collect(),
    ))
}
pub(crate) fn cmd_address(ctx: &mut GdbContext<'_>, value: Expr<'_>) -> Result<()> {
    let at = ctx.backend.resolve_address(value.0)?;
    ctx.perform(Command::Address(at))
}
pub(crate) fn cmd_mappings(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Mappings)
}

fn debug_names(ctx: &mut GdbContext<'_>, sources: bool, pattern: Option<Expr<'_>>) -> Result<()> {
    let mut rows = ctx.backend.view()?.debug_names(sources, pattern.map_or(".*", |p| p.0))?;
    if rows.len() > 512 {
        rows.truncate(512);
        rows.push("More matches; narrow the pattern.".into());
    }
    if rows.is_empty() { rows.push("No matches.".into()); }
    ctx.backend.emit(&rows.join("\n"));
    Ok(())
}
pub(crate) fn cmd_sources(ctx: &mut GdbContext<'_>, pattern: Option<Expr<'_>>) -> Result<()> {
    debug_names(ctx, true, pattern)
}
pub(crate) fn cmd_types(ctx: &mut GdbContext<'_>, pattern: Option<Expr<'_>>) -> Result<()> {
    debug_names(ctx, false, pattern)
}

pub(crate) fn cmd_scope(ctx: &mut GdbContext<'_>, arg: Location<'_>) -> Result<()> {
    let pc = ctx.backend.resolve_address(arg.0)?;
    let mut lines = vec![format!("Scope at {} ({pc}):", arg.0)];
    match ctx.backend.view()?.lexical_scope(pc)? {
        None => lines.push("No DWARF scope information.".into()),
        Some(vars) if vars.is_empty() => lines.push("No local variables or arguments.".into()),
        Some(vars) => lines.extend(vars),
    }
    ctx.backend.emit(&lines.join("\n"));
    Ok(())
}

pub(crate) fn cmd_source(ctx: &mut GdbContext<'_>) -> Result<()> {
    let pc = ctx.backend.frame(ctx.backend.selected_frame())?.lookup_pc;
    let mut rows = Vec::new();
    if let Some(line) = ctx.backend.source(pc)? {
        let path = std::path::Path::new(&line.file);
        let rules = ctx.backend.source_paths();
        let resolved = aidbg_model::substitute_source_path(
            path, rules.iter().map(|(from, to)| (from.as_str(), to.as_str())),
        )?;
        rows.push(format!("Source: {}:{}", line.file, line.line));
        rows.push(format!("Source path: {}", resolved.display()));
    } else {
        rows.push(format!("Source line unavailable at {pc}."));
    }
    if let Some(unit) = ctx.backend.view()?.compilation_unit(pc)? {
        for (field, value) in [("Compilation unit", unit.name), ("Compilation directory", unit.directory),
                               ("Language", unit.language), ("Producer", unit.producer)] {
            if let Some(value) = value { rows.push(format!("{field}: {value}")); }
        }
        rows.push(format!("Debug format: DWARF {}", unit.version));
    } else {
        rows.push("Compilation unit unavailable.".into());
    }
    ctx.backend.emit(&rows.join("\n"));
    Ok(())
}

fn process(ctx: &mut GdbContext<'_>, query: ProcQuery) -> Result<()> {
    let text = ctx.backend.proc_info(query)?;
    ctx.backend.emit(&text);
    Ok(())
}

pub(crate) fn proc_all(ctx: &mut GdbContext<'_>) -> Result<()> {
    for query in [ProcQuery::Summary, ProcQuery::Status, ProcQuery::Stat, ProcQuery::Files] {
        process(ctx,query)?;
    }
    cmd_mappings(ctx)
}
pub(crate) fn proc_summary(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Summary)
}
pub(crate) fn launch_args(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::LaunchArgs)
}
pub(crate) fn proc_cmdline(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Cmdline)
}
pub(crate) fn proc_cwd(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Cwd)
}
pub(crate) fn proc_exe(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Exe)
}
pub(crate) fn proc_status(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Status)
}
pub(crate) fn proc_stat(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Stat)
}
pub(crate) fn proc_files(ctx: &mut GdbContext<'_>) -> Result<()> {
    process(ctx,ProcQuery::Files)
}
