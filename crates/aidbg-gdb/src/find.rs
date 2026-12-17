use crate::*;
use aidbg_model::VAddr;

#[derive(Default)]
pub(crate) struct Spec {
    width: Option<usize>,
    limit: Option<usize>,
}

impl ParseSlash for Spec {
    fn parse_slash(input: &str) -> Result<Self> {
        let mut spec = Self::default();
        let mut digits = String::new();
        for c in input.chars() {
            if c.is_ascii_digit() {
                digits.push(c);
            } else {
                let width = match c {
                    'b' => 1,
                    'h' => 2,
                    'w' => 4,
                    'g' => 8,
                    _ => return Err(syntax("expected b, h, w or g and optional count")),
                };
                if spec.width.replace(width).is_some() {
                    return Err(syntax("duplicate find width"));
                }
            }
        }
        if !digits.is_empty() {
            let n = digits.parse().map_err(|_| syntax("invalid find count"))?;
            if !(1..=512).contains(&n) {
                return Err(syntax("find count must be 1..512"));
            }
            spec.limit = Some(n);
        }
        Ok(spec)
    }
}

pub(crate) fn operands(input:&str)->Result<Vec<&str>>{
    let nodes=aidbg_expr::arguments(input).map_err(Error::Syntax)?;
    nodes.into_iter().map(|e|{
        e.check(aidbg_expr::Access::Read).map_err(Error::Syntax)?;
        Ok(&input[e.span])
    }).collect()
}

pub(crate) fn run(ctx: &mut GdbContext<'_>, spec: Slash<Spec>, args: Expr<'_>) -> Result<()> {
    let spec = spec.0.unwrap_or_default();
    let parts = operands(args.0)?;
    let [start, end, values @ ..] = parts.as_slice() else {
        return Err(syntax("expected range and values"));
    };
    if values.is_empty() || parts.contains(&"") {
        return Err(syntax("expected range and values"));
    }
    // Evaluate every non-literal operand in one read scope.
    let mut input=vec![];
    for &addr in [start,end] {
        if !addr.starts_with('+') && (addr.starts_with(['&','$','('])||addr.contains(['[','>'])) { input.push(addr) }
    }
    for &value in values{
        if !value.starts_with('"')&&integer(value).is_err(){
            if spec.width.is_none(){return Err(syntax("specify b/h/w/g to search for an integer expression"))}
            input.push(value)
        }
    }
    let mut results=if input.is_empty(){vec![]}else{ctx.backend.eval_list(&input)?}.into_iter();
    let mut next=||results.next().and_then(|r|r.int_value).ok_or_else(||Error::Backend("find expects an integer expression".into()));
    let mut address=|addr:&str|if addr.starts_with(['&','$','('])||addr.contains(['[','>']){next()}else{Ok(ctx.backend.resolve_address(addr)?.0)};
    let start=address(start)?;
    let last=if let Some(length)=end.strip_prefix('+'){
        let length=VAddr::parse_hex_or_dec(length.trim()).map_err(|_|syntax("invalid search length"))?.0;
        if length==0{ctx.backend.emit("Pattern not found.");return Ok(())}
        start.checked_add(length-1).ok_or_else(||syntax("search range overflow"))?
    }else{address(end)?};
    let mut needle = Vec::new();
    for &value in values {
        if value.starts_with('"') {
            let value: String =
                serde_json::from_str(value).map_err(|_| syntax("invalid quoted string"))?;
            needle.extend_from_slice(value.as_bytes());
            needle.push(0);
        } else {
            let n=integer(value).or_else(|_|next())?;
            let width = spec.width.unwrap_or(
                if n <= u32::MAX as u64 || (value.starts_with('-') && (n as i64) >= i32::MIN as i64)
                {
                    4
                } else {
                    8
                },
            );
            needle.extend_from_slice(&n.to_le_bytes()[..width]);
        }
    }
    let span = last
        .checked_sub(start)
        .ok_or_else(|| syntax("END precedes START"))?;
    if span >= 64 * 1024 * 1024 {
        return Err(syntax("find range exceeds 64 MiB"));
    }
    let finder = memchr::memmem::Finder::new(&needle);
    let limit = spec.limit.unwrap_or(512);
    let mut rows = Vec::new();
    let mut offset = 0;
    let length = span as usize + 1;
    // Overlap reads so a match can straddle two windows.
    while length - offset >= needle.len() {
        let count = (length - offset).min(65536 + needle.len() - 1);
        let mut bytes = vec![0; count];
        let at = start + offset as u64;
        ctx.backend.view()?.read_into(VAddr(at), &mut bytes)?;
        let mut from = 0;
        while let Some(index) = finder.find(&bytes[from..]) {
            let i = from + index;
            rows.push(format!("{:#x}", at + i as u64));
            if rows.len() == limit {
                break;
            }
            from = i + 1;
        }
        if rows.len() == limit {
            break;
        }
        offset += count - needle.len() + 1;
    }
    if rows.is_empty() {
        rows.push("Pattern not found.".into());
    } else if rows.len() == limit {
        rows.push(format!("{} matches (result limit reached).", rows.len()));
    } else {
        rows.push(format!("{} matches.", rows.len()));
    }
    ctx.backend.emit(&rows.join("\n"));
    Ok(())
}
