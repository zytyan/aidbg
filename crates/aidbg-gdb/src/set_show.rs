use crate::*;
pub(crate) fn architecture(ctx: &mut GdbContext<'_>) -> Result<()> {
    let arch = ctx.backend.view()?.target_info().arch.gdb_name();
    ctx.backend.emit(&format!("The target architecture is \"{arch}\"."));
    Ok(())
}
pub(crate) fn cmd_set_locking(_: &mut GdbContext<'_>, _: UnlockedScheduler) -> Result<()> {
    Ok(())
}
pub(crate) fn cmd_set_fallback(ctx: &mut GdbContext<'_>, value: NextFallback) -> Result<()> {
    ctx.perform(Command::SetNextFallback(value))
}
pub(crate) fn cmd_show_locking(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.backend.emit(r#"Mode for locking scheduler during execution is "off"."#);
    Ok(())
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

pub(crate) fn convenience(ctx: &mut GdbContext<'_>) -> Result<()> {
    let names = ctx.backend.binding_names();
    if names.is_empty() { ctx.backend.emit("No convenience variables defined."); }
    for name in names {
        let value = ctx.backend.eval_expr(&format!("${name}"))?;
        ctx.backend.emit(&format!("${name} = {}", value.text));
    }
    Ok(())
}

pub(crate) fn values(ctx: &mut GdbContext<'_>, center: Option<usize>) -> Result<()> {
    let history = ctx.backend.history(center)?;
    if !history.is_empty() { ctx.backend.emit(&history); }
    Ok(())
}

// Noninteractive sessions never prompt or invoke the inferior implicitly.
#[derive(Clone, Copy)]
pub(super) struct Off;
impl<'a> ParseArg<'a> for Off {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        match Word::parse(cursor)?.0 {
            "off" | "0" | "no" | "disable" => Ok(Self),
            _ => Err(syntax("This setting is always off in aidbg")),
        }
    }
}
pub(crate) fn fixed_off(_: &mut GdbContext<'_>, _: Off) -> Result<()> { Ok(()) }
pub(crate) fn pagination(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.backend.emit("State of pagination is off.");
    Ok(())
}
pub(crate) fn confirm(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.backend.emit("Whether to confirm potentially dangerous operations is off.");
    Ok(())
}
pub(crate) fn calls(ctx: &mut GdbContext<'_>) -> Result<()> {
    ctx.backend.emit("Implicit target calls are off. Only standalone call function(args) explicitly executes target code.");
    Ok(())
}
