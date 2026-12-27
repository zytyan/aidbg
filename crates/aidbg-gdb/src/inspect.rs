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
        (Some(loc),_) if !matches!(loc,"."|"+"|"-") => {
            let spec=LocationSpec::read(loc)?;
            let location=if let Some(mut line)=spec.source(ctx.backend)? {
                if let Ok(pcs)=spec.resolve(ctx.backend) && let Some(actual)=ctx.backend.source(pcs[0])? {
                    line.file=actual.file;
                }
                line
            } else {
                let pc=spec.resolve(ctx.backend)?[0];
                ctx.backend.source(pc)?.ok_or_else(||syntax("Source unavailable"))?
            };
            if location.file.is_empty(){return Err(syntax("Source unavailable"))}
            (location,CONTEXT,CONTEXT)
        }
        _ => {
            let Some(location) = linespec::selected_source(ctx.backend)? else {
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
pub(super) struct PrintOperand<'a>(pub(super) Prepared<'a>);
impl<'a> ParseArg<'a> for PrintOperand<'a> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let source = if c.is_empty() { "$" } else { c.take_rest() };
        Ok(Self(Prepared::read(source).map_err(Error::Syntax)?))
    }
}

pub(crate) fn cmd_print(
    ctx: &mut GdbContext<'_>,
    fmt: Slash<PrintFmt>,
    expr: &PrintOperand<'_>,
) -> Result<()> {
    let text = ctx.backend.eval_print(&expr.0, fmt.0)?;
    ctx.backend.emit(&text);
    Ok(())
}

pub(crate) fn output(ctx:&mut GdbContext<'_>,fmt:Slash<PrintFmt>,expr:&Prepared<'_>)->Result<()> {
    let text = crate::address::print(ctx.backend,expr,fmt.0,false)?;
    ctx.backend.fragment(&text);
    Ok(())
}

pub(crate) fn unsupported(_: &mut GdbContext<'_>, _: Expr<'_>) -> Result<()> {
    Err(aidbg_model::ModelError::not_support("use print EXPR or c_run").into())
}
pub(super) enum ExamineAddress<'a> {
    Location(&'a str),
    Value(Prepared<'a>),
}
impl<'a> ParseArg<'a> for ExamineAddress<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let s = Expr::parse(cursor)?.0;
        let expr = Prepared::read(s).map_err(Error::Syntax)?;
        // Plain symbols denote addresses here, unlike the lvalue read by p.
        if s.contains(['(', '[']) || s.starts_with('$') || s.contains("->") {
            Ok(Self::Value(expr))
        } else {
            Ok(Self::Location(s))
        }
    }
}
pub(crate) fn cmd_examine(
    ctx: &mut GdbContext<'_>,
    spec: Slash<ExamineSpec>,
    addr: &Option<ExamineAddress<'_>>,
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
        Some(ExamineAddress::Value(l)) => {
            let value=ctx.backend.eval_prepared(l)?;
            aidbg_model::VAddr(value.int_value.ok_or_else(||Error::Backend("expected address expression".into()))?)
        }
        Some(ExamineAddress::Location(s)) => ctx.backend.resolve_address(s)?,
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

pub(super) struct Assignment<'a> {
    pub key: &'a str,
    pub(super) value: Prepared<'a>,
}
impl<'a> ParseArg<'a> for Assignment<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let (key, rhs) = aidbg_expr::assignment(cursor.take_rest()).map_err(Error::Syntax)?;
        Ok(Self { key, value: Prepared::read(rhs).map_err(Error::Syntax)? })
    }
}
pub(crate) fn assign(ctx: &mut GdbContext<'_>, arg: &Assignment<'_>) -> Result<()> {
    ctx.backend.assign(arg.key, &arg.value, ctx.budget)
}

pub(super) type Printf<'a> = aidbg_expr::printf::Format<'a>;
impl<'a> ParseArg<'a> for Printf<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        aidbg_expr::printf::parse(cursor.take_rest()).map_err(Error::Syntax)
    }
}
pub(crate) fn printf(ctx: &mut GdbContext<'_>, args: &Printf<'_>) -> Result<()> {
    let values = ctx.backend.eval_list(&args.args)?;
    let text = args.render(|i,kind,limit|{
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
    ctx.backend.fragment(&text);
    Ok(())
}

pub(super) struct Echo(String);
impl<'a> ParseArg<'a> for Echo {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        aidbg_expr::unquote(&format!(r#""{}""#, cursor.take_rest())).map(Self).map_err(Error::Syntax)
    }
}
pub(crate) fn echo(ctx: &mut GdbContext<'_>, text: &Echo) -> Result<()> {
    if !text.0.is_empty() { ctx.backend.fragment(&text.0); }
    Ok(())
}
