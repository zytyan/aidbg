use crate::*;
pub(crate) fn cmd_ptype(ctx: &mut GdbContext<'_>, value: Expr<'_>) -> Result<()> {
    ctx.perform(Command::Type {
        expr: value.0,
        layout: true,
    })
}
pub(crate) fn cmd_whatis(ctx: &mut GdbContext<'_>, value: Expr<'_>) -> Result<()> {
    ctx.perform(Command::Type {
        expr: value.0,
        layout: false,
    })
}
pub(crate) fn cmd_list(ctx: &mut GdbContext<'_>, value: Option<Location<'_>>) -> Result<()> {
    let at = value
        .map(|v| ctx.backend.resolve_address(v.0))
        .transpose()?;
    ctx.perform(Command::List(at))
}
pub(crate) fn cmd_trace(
    ctx: &mut GdbContext<'_>,
    full: OptKw<Full>,
    limit: Option<isize>,
) -> Result<()> {
    let tid = ctx
        .backend
        .selected_tid()
        .ok_or_else(|| Error::Backend("No target".into()))?;
    ctx.perform(Command::Frames(tid, full.0, limit))
}
pub(crate) fn cmd_frame(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::SelectFrame(
        count.unwrap_or(ctx.backend.selected_frame()),
    ))
}
pub(crate) fn cmd_up(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::SelectFrame(
        ctx.backend
            .selected_frame()
            .saturating_add(count.unwrap_or(1)),
    ))
}
pub(crate) fn cmd_down(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::SelectFrame(
        ctx.backend
            .selected_frame()
            .checked_sub(count.unwrap_or(1))
            .ok_or_else(|| syntax("frame unavailable"))?,
    ))
}
pub(crate) fn cmd_print(
    ctx: &mut GdbContext<'_>,
    fmt: Slash<PrintFmt>,
    expr: Expr<'_>,
) -> Result<()> {
    if expr.0.starts_with('$')
        && expr.0.split_once('=').is_some_and(|(left, right)| {
            !right.starts_with('=')
                && left
                    .trim_end()
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$'))
        })
    {
        return Err(syntax("Use script_run for assignments"));
    }
    let text = ctx.backend.eval_print(expr.0, fmt.0)?;
    ctx.backend.emit(&text);
    Ok(())
}

pub(crate) fn unsupported(_: &mut GdbContext<'_>, _: Expr<'_>) -> Result<()> {
    Err(aidbg_model::ModelError::not_support("use script_run").into())
}
pub(crate) fn cmd_examine(
    ctx: &mut GdbContext<'_>,
    spec: Slash<ExamineSpec>,
    addr: Option<Location<'_>>,
) -> Result<()> {
    let spec = spec.0.unwrap_or(ExamineSpec {
        count: None,
        format: None,
        unit: None,
    });
    let count = spec.count.unwrap_or(1);
    let format = spec.format.unwrap_or(ctx.examine.format);
    let unit = spec.unit.unwrap_or(ctx.examine.unit);
    if count.unsigned_abs() > 4096 || count < 0 && matches!(format, 'i' | 's') {
        return Err(syntax(
            "x supports up to 4096 items and reverse counts only for fixed-size data",
        ));
    }
    let at = match addr {
        Some(l) => ctx.backend.resolve_address(l.0)?,
        None => match ctx.examine.next_addr {
            Some(a) => a,
            None => ctx.backend.resolve_address("$pc")?,
        },
    };
    let (text, next) = ctx.backend.examine_memory(at, count, format, unit)?;
    ctx.backend.emit(&text);
    *ctx.examine = ExamineState {
        next_addr: Some(next),
        format,
        unit,
    };
    Ok(())
}
