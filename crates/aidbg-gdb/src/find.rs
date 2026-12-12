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

// Split at commas between values, preserving commas and escapes in strings.
fn operands(input: &str) -> Vec<&str> {
    let mut quoted = false;
    let mut escaped = false;
    input
        .split(|c| {
            if escaped {
                escaped = false;
                return false;
            }
            if quoted && c == '\\' {
                escaped = true;
            }
            if c == '"' {
                quoted = !quoted;
            }
            c == ',' && !quoted
        })
        .map(str::trim)
        .collect()
}

pub(crate) fn run(ctx: &mut GdbContext<'_>, spec: Slash<Spec>, args: Expr<'_>) -> Result<()> {
    let spec = spec.0.unwrap_or_default();
    let parts = operands(args.0);
    let [start, end, values @ ..] = parts.as_slice() else {
        return Err(syntax("expected range and values"));
    };
    if values.is_empty() || parts.contains(&"") {
        return Err(syntax("expected range and values"));
    }
    let mut needle = Vec::new();
    for &value in values {
        if value.starts_with('"') {
            let value: String =
                serde_json::from_str(value).map_err(|_| syntax("invalid quoted string"))?;
            needle.extend_from_slice(value.as_bytes());
            needle.push(0);
        } else {
            let n = match integer(value) {
                Ok(n) => n,
                Err(_) if spec.width.is_some() => address::eval(ctx.backend, value)?
                    .int_value
                    .ok_or_else(|| Error::Backend("find expects an integer expression".into()))?,
                Err(_) => {
                    return Err(syntax(
                        "specify b/h/w/g to search for an integer expression",
                    ));
                }
            };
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
    let start = ctx.backend.resolve_address(start)?.0;
    let last = if let Some(length) = end.strip_prefix('+') {
        let length = VAddr::parse_hex_or_dec(length.trim())
            .map_err(|_| syntax("invalid search length"))?
            .0;
        if length == 0 {
            ctx.backend.emit("Pattern not found.");
            return Ok(());
        }
        start
            .checked_add(length - 1)
            .ok_or_else(|| syntax("search range overflow"))?
    } else {
        ctx.backend.resolve_address(end)?.0
    };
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
