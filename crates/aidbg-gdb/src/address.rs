use crate::*;
fn overflow() -> Error {
    Error::Backend("address out of range".into())
}
pub fn eval(h: &mut (impl GdbHost + ?Sized), s: &str) -> Result<aidbg_model::EvalValue> {
    h.eval_expr(s)
}
pub(crate) fn resolve(h: &mut (impl GdbHost + ?Sized), s: &str) -> Result<aidbg_model::VAddr> {
    let mut s = s.trim().trim_start_matches('*').trim();
    if !s.is_empty() && (s.starts_with('$') || s.contains('[') || s.contains("->") || s.starts_with('&')) {
        match eval(h,s) {
            Ok(v)=>return Ok(aidbg_model::VAddr(v.int_value.ok_or_else(overflow)?)),
            Err(e) if !s.starts_with('&') || !aidbg_expr::identifier(&s[1..])=>return Err(e),
            _=>{}
        }
    }
    let mut offsets = vec![];
    while let Some(i) = s.rfind(['+', '-'])
        && i > 0
        && let Ok(n) = integer(s[i + 1..].trim())
    {
        offsets.push((s.as_bytes()[i], n));
        s = s[..i].trim();
    }
    let mut at = if s.is_empty() || matches!(s, "$pc" | "$sp") {
        let row = h.frame(h.selected_frame())?;
        if s == "$sp" {
            row.sp.ok_or_else(overflow)?.0
        } else {
            row.pc.0
        }
    } else if let Ok(n) = integer(s) {
        n
    } else if let Some(reg) = s.strip_prefix('$') {
        integer(
            h.registers()?
                .get(reg)
                .ok_or_else(|| Error::Backend(format!("unknown register {reg}")))?,
        )?
    } else if let Some((file, line)) = s.rsplit_once(':')
        && let Ok(line) = line.parse::<u64>()
    {
        h.source_address(file, line)?.0
    } else if let Some(name) = s.strip_prefix('&') {
        match eval(h, s).and_then(|v| v.int_value.ok_or_else(overflow)) {
            Ok(n) => n,
            Err(_) => h.view()?.resolve_symbol(name.trim())?.0,
        }
    } else {
        h.view()?.resolve_symbol(s)?.0
    };
    for (sign, n) in offsets.into_iter().rev() {
        at = if sign == b'+' {
            at.checked_add(n)
        } else {
            at.checked_sub(n)
        }
        .ok_or_else(overflow)?
    }
    Ok(aidbg_model::VAddr(at))
}
pub(crate) fn print(
    h: &mut (impl GdbHost + ?Sized),
    expr: &Prepared<'_>,
    fmt: Option<PrintFmt>,
    history: bool,
) -> Result<String> {
    let f = match fmt {
        Some(PrintFmt::Signed) => 'd',
        Some(PrintFmt::Unsigned) => 'u',
        Some(PrintFmt::Octal) => 'o',
        Some(PrintFmt::Binary) => 't',
        Some(PrintFmt::Char) => 'c',
        Some(PrintFmt::Address) => 'a',
        _ => 'x',
    };
    let s = expr.source();
    let result = if history { h.print_value(expr) } else { h.eval_prepared(expr) };
    let v = match result {
        Ok(v) => v,
        Err(_) if s.starts_with('&') && aidbg_expr::identifier(s[1..].trim()) => {
            let n = h.resolve_address(s[1..].trim())?.0;
            return crate::examine::number(h, n, f, 8);
        }
        Err(e) => return Err(e),
    };
    // Arrays carry their base address as well as the rendered elements.
    // A function's "{signature} 0x... <name>" still needs scalar formatting.
    let aggregate = v.text.starts_with('{') && v.text.ends_with('}');
    if fmt.is_some() && !aggregate {
        Ok(crate::examine::number(
            h,
            v.int_value.ok_or_else(overflow)?,
            f,
            8,
        )?)
    } else {
        Ok(v.text)
    }
}
