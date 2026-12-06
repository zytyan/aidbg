use crate::*;
fn hex(n: u64) -> String {
    format!("{n:#x}")
}
fn overflow() -> Error {
    Error::Backend("address out of range".into())
}
pub fn eval(h: &mut (impl GdbHost + ?Sized), s: &str) -> Result<aidbg_model::EvalValue> {
    let mut expr = String::new();
    let mut chars = s.chars().peekable();
    let mut quote = None;
    while let Some(ch) = chars.next() {
        if let Some(q) = quote {
            expr.push(ch);
            if ch == '\\' {
                if let Some(c) = chars.next() {
                    expr.push(c)
                }
            } else if ch == q {
                quote = None
            }
        } else if ch == '$'
            && !expr.ends_with(|c: char| c.is_alphanumeric() || c == '_' || c == '$')
            && chars
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
        {
            let mut reg = String::from("$");
            while chars
                .peek()
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == '_')
            {
                reg.push(chars.next().unwrap())
            }
            expr.push_str(&hex(h.resolve_address(&reg)?.0));
        } else {
            if matches!(ch, '"' | '\'') {
                quote = Some(ch)
            }
            expr.push(ch);
        }
    }
    h.evaluate(&expr)
}
pub(crate) fn resolve(h: &mut (impl GdbHost + ?Sized), s: &str) -> Result<aidbg_model::VAddr> {
    let mut s = s.trim().trim_start_matches('*').trim();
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
    s: &str,
    fmt: Option<PrintFmt>,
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
    if let Ok(n) = integer(s) {
        return crate::examine::number(h, n, f, 8);
    }
    if s.strip_prefix('$')
        .is_some_and(|r| r.chars().all(|c| c.is_alphanumeric() || c == '_'))
    {
        let n = h.resolve_address(s)?.0;
        return crate::examine::number(h, n, f, 8);
    }
    let v = match eval(h, s) {
        Ok(v) => v,
        Err(_) if s.starts_with('&') => {
            let n = h.resolve_address(s[1..].trim())?.0;
            return crate::examine::number(h, n, f, 8);
        }
        Err(e) => return Err(e),
    };
    if fmt.is_some() {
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
