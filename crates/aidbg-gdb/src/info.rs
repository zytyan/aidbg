use crate::*;
pub(crate) fn cmd_threads(ctx: &mut GdbContext<'_>) -> Result<()> {
    let threads = ctx.backend.threads()?;
    let selected = ctx.backend.selected_tid();
    let mut lines = Vec::with_capacity(threads.len());
    for tid in threads {
        let marker = if selected == Some(tid) { "*" } else { " " };
        lines.push(format!("{marker} {tid}"));
    }
    ctx.backend.emit(&lines.join("\n"));
    Ok(())
}
pub(crate) fn cmd_symbol(ctx: &mut GdbContext<'_>, addr: Expr<'_>) -> Result<()> {
    let resolved = ctx.backend.resolve_address(addr.0)?;
    let desc = ctx.backend.describe_symbol(resolved)?;
    ctx.backend.emit(&format!("0x{resolved:x}: {desc}"));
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
pub(crate) fn cmd_info_args(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::FrameVariables { arguments: true })
}
pub(crate) fn cmd_info_locals(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::FrameVariables { arguments: false })
}
pub(crate) fn cmd_info_frame(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::SelectFrame(ctx.backend.selected_frame()))
}
pub(crate) fn cmd_info_files(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Modules {
        libraries: false,
        pattern: "",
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
pub(crate) fn cmd_sharedlibrary(ctx: &mut GdbContext<'_>, value: Option<Expr<'_>>) -> Result<()> {
    ctx.perform(Command::Modules {
        libraries: true,
        pattern: value.map_or("", |s| s.0),
    })
}
pub(crate) fn cmd_line(ctx: &mut GdbContext<'_>, value: Option<Expr<'_>>) -> Result<()> {
    let at = value
        .map(|v| ctx.backend.resolve_address(v.0))
        .transpose()?;
    ctx.perform(Command::Line(at))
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
