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
pub(crate) fn cmd_show_paths(ctx: &mut GdbContext<'_>, path: Option<Word<'_>>) -> Result<()> {
    let mut rules = ctx.backend.source_paths().into_iter();
    let render = |(from, to): (String, String)| format!("{from} -> {to}");
    let text = if let Some(Word(path)) = path {
        rules.find(|(from, _)| std::path::Path::new(path).starts_with(from))
            .map(render).unwrap_or_else(|| format!("No substitution rule matches {path}."))
    } else {
        let rows: Vec<_> = rules.map(render).collect();
        if rows.is_empty() { "No substitution rules.".into() } else { rows.join("\n") }
    };
    ctx.backend.emit(&text);
    Ok(())
}
pub(crate) fn cmd_paths(ctx: &mut GdbContext<'_>, from: Word<'_>, to: Word<'_>) -> Result<()> {
    ctx.perform(Command::Paths(from.0, to.0))
}

pub(crate) fn cmd_unset_paths(ctx: &mut GdbContext<'_>, from: Option<Word<'_>>) -> Result<()> {
    let key = from.map(|word| word.0);
    if !ctx.backend.unset_paths(key) && let Some(key) = key {
        ctx.backend.emit(&format!("No substitution rule for {key}."));
    }
    Ok(())
}
