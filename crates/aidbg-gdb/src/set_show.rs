use crate::*;
pub(crate) fn cmd_set_locking(ctx: &mut GdbContext<'_>, value: SchedulerLocking) -> Result<()> {
    ctx.perform(Command::SetSchedulerLocking(value))
}
pub(crate) fn cmd_set_fallback(ctx: &mut GdbContext<'_>, value: NextFallback) -> Result<()> {
    ctx.perform(Command::SetNextFallback(value))
}
pub(crate) fn cmd_show_locking(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::ShowSchedulerLocking)
}
pub(crate) fn cmd_show_fallback(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.perform(Command::ShowNextFallback)
}
pub(crate) fn cmd_paths(ctx: &mut GdbContext<'_>, from: Word<'_>, to: Word<'_>) -> Result<()> {
    ctx.perform(Command::Paths(from.0, to.0))
}
