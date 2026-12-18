use crate::*;
pub(crate) fn cmd_break(ctx: &mut GdbContext<'_>, location: BreakLocation<'_>) -> Result<()> {
    let addresses = location.0.resolve(ctx.backend)?;
    ctx.perform(Command::AddPoint {
        addresses,
        tid: location.1,
        kind: PointKind::Software,
    })
}
pub(crate) fn cmd_tbreak(ctx: &mut GdbContext<'_>, location: BreakLocation<'_>) -> Result<()> {
    let addresses = location.0.resolve(ctx.backend)?;
    ctx.perform(Command::AddPoint {
        addresses,
        tid: location.1,
        kind: PointKind::Temporary,
    })
}
pub(crate) fn cmd_hbreak(ctx: &mut GdbContext<'_>, location: BreakLocation<'_>) -> Result<()> {
    let addresses = location.0.resolve(ctx.backend)?;
    ctx.perform(Command::AddPoint {
        addresses,
        tid: location.1,
        kind: PointKind::Hardware,
    })
}
pub(crate) fn cmd_delete(ctx: &mut GdbContext<'_>, ids: IdRanges) -> Result<()> {
    ctx.perform(Command::ManagePoints(ids.0, PointAction::Delete))
}
pub(crate) fn cmd_enable(ctx: &mut GdbContext<'_>, ids: IdRanges) -> Result<()> {
    ctx.perform(Command::ManagePoints(ids.0, PointAction::Enable))
}
pub(crate) fn cmd_disable(ctx: &mut GdbContext<'_>, ids: IdRanges) -> Result<()> {
    ctx.perform(Command::ManagePoints(ids.0, PointAction::Disable))
}

pub(crate) fn cmd_clear(ctx: &mut GdbContext<'_>, arg: Option<LocationSpec<'_>>) -> Result<()> {
    let sites = ctx.backend.control()?.breakpoint_sites()?;
    let mut ids = Vec::new();
    if let Some(loc) = arg {
        let mut at = loc.resolve(ctx.backend)?;
        // TS symbol breakpoints are exact ELF entries, even when a GDB
        // function linespec skips the prologue.
        if let LocationSpec::Function(name)=loc {at.push(ctx.backend.resolve_address(name)?);}
        ids.extend(sites.into_iter().filter(|(_, address)| at.contains(address)).map(|(id, _)| id));
    } else {
        let pc = ctx.backend.frame(ctx.backend.selected_frame())?.lookup_pc;
        let line = ctx.backend.source(pc)?.ok_or_else(|| Error::Backend("No source line for selected frame".into()))?;
        for (id, address) in sites {
            if ctx.backend.source(address)?.as_ref() == Some(&line) { ids.push(id); }
        }
    }
    ids.sort_unstable(); ids.dedup();
    if ids.is_empty() { return Err(Error::Backend("No breakpoint at this location".into())); }
    ctx.perform(Command::ManagePoints(ids, PointAction::Delete))
}
