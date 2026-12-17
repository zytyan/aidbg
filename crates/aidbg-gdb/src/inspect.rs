use crate::*;
pub(crate) fn cmd_ptype(ctx: &mut GdbContext<'_>, value: Expr<'_>) -> Result<()> {
    ctx.perform(Command::Type {
        expr: value.0.strip_prefix("/o ").unwrap_or(value.0).trim(),
        layout: true,
    })
}
pub(crate) fn cmd_whatis(ctx: &mut GdbContext<'_>, value: Expr<'_>) -> Result<()> {
    ctx.perform(Command::Type {
        expr: value.0,
        layout: false,
    })
}
pub(crate) struct SourcePage {
    file: String,
    first: u64,
    last: u64,
}

pub(crate) fn cmd_list(ctx: &mut GdbContext<'_>, value: Option<Location<'_>>) -> Result<()> {
    const CONTEXT: u64 = 5;
    const PAGE_SIZE: u64 = 2 * CONTEXT + 1;
    let arg = value.map(|v| v.0);
    let (location, before, after) = match (arg, ctx.page.as_ref()) {
        (None | Some("+"), Some(page)) => (
            aidbg_model::SourceLine { file: page.file.clone(), line: page.last + 1 },
            0, PAGE_SIZE - 1,
        ),
        (Some("-"), Some(page)) => {
            if page.first == 1 {
                ctx.backend.emit("Beginning of source file.");
                return Ok(());
            }
            (aidbg_model::SourceLine { file: page.file.clone(), line: page.first - 1 }, PAGE_SIZE - 1, 0)
        }
        _ => {
            let at = match arg {
                None | Some("." | "+" | "-") => ctx.backend.frame(ctx.backend.selected_frame())?.lookup_pc,
                Some(loc) => ctx.backend.resolve_address(loc)?,
            };
            let Some(location) = ctx.backend.source(at)? else {
                ctx.backend.emit("Source unavailable");
                return Ok(());
            };
            (location, CONTEXT, CONTEXT)
        }
    };
    let file = location.file.clone();
    let paths = ctx.backend.source_paths();
    let Some(listing) = ctx.backend.view()?.list_source(location, before, after, &paths)? else {
        ctx.backend.emit("Source unavailable");
        return Ok(());
    };
    let (Some(first), Some(last)) = (listing.lines.first(), listing.lines.last()) else {
        ctx.backend.emit("End of source file.");
        return Ok(());
    };
    *ctx.page = Some(SourcePage { file, first: first.line, last: last.line });
    let mut lines = vec![listing.file];
    lines.extend(listing.lines.into_iter().map(|l| format!("{}  {}", l.line, l.text)));
    ctx.backend.emit(&lines.join("\n"));
    Ok(())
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
        Some(l) if l.0.contains('(') => {
            let value=ctx.backend.eval_expr(l.0)?;
            aidbg_model::VAddr(value.int_value.ok_or_else(||Error::Backend("expected address expression".into()))?)
        }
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

pub(crate) fn assign(ctx:&mut GdbContext<'_>,args:Expr<'_>)->Result<()>{
    let (key,rhs)=aidbg_expr::assignment(args.0).map_err(Error::Syntax)?;
    ctx.backend.assign(key,rhs)
}
pub(crate) fn printf(ctx:&mut GdbContext<'_>,args:Expr<'_>)->Result<()>{
    let plan=aidbg_expr::printf::parse(args.0).map_err(Error::Syntax)?;
    let src:Vec<_>=plan.args.iter().map(|a|&args.0[a.span.clone()]).collect();
    let values=ctx.backend.eval_list(&src)?;
    let text=plan.render(|i,kind,limit|{
        if matches!(kind,'f'|'e'){return Ok(values[i].text.clone())}
        let word=values[i].int_value.ok_or("expected integer or pointer")?;
        if kind!='s'{return Ok(word.to_string())}
        if word==0{return Ok("(null)".into())}
        if limit==0{return Ok(String::new())}
        let bytes=ctx.backend.view().map_err(|e|e.to_string())?.read_prefix(aidbg_model::VAddr(word),limit).map_err(|e|e.to_string())?;
        let end=bytes.iter().position(|b|*b==0).unwrap_or(bytes.len());
        if end==0 && bytes.is_empty(){return Err("unreadable printf string".into())}
        Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
    }).map_err(Error::Backend)?;
    ctx.backend.emit(&text);
    Ok(())
}
