use crate::*;
pub(crate) fn cmd_select_thread(ctx: &mut GdbContext<'_>, value: Option<i32>) -> Result<()> {
    if let Some(tid) = value { return ctx.perform(Command::SelectThread(tid)); }
    let tid = ctx.backend.tid()?;
    ctx.backend.emit(&format!("[Current thread is {tid}]"));
    Ok(())
}
pub(crate) fn cmd_step(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::StepInstruction {
        count,
        source: true,
        over: false,
    })
}
pub(crate) fn cmd_next(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::StepInstruction {
        count,
        source: true,
        over: true,
    })
}
pub(crate) fn cmd_stepi(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::StepInstruction {
        count,
        source: false,
        over: false,
    })
}
pub(crate) fn cmd_nexti(ctx: &mut GdbContext<'_>, count: Option<usize>) -> Result<()> {
    ctx.perform(Command::StepInstruction {
        count,
        source: false,
        over: true,
    })
}
pub(crate) fn cmd_continue(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Continue)
}
pub(crate) fn cmd_finish(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Finish)
}
pub(crate) fn cmd_interrupt(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Interrupt)
}
pub(crate) fn cmd_detach(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::Detach)
}
pub(crate) fn cmd_until(ctx: &mut GdbContext<'_>, value: Location<'_>) -> Result<()> {
    let at = ctx.backend.resolve_address(value.0)?;
    ctx.perform(Command::Until(at))
}
