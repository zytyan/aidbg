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

enum Address {
    Location(String),
    Value(usize),
    Length(u64),
}

pub(super) struct Search<'a> {
    start: Address,
    end: Address,
    inputs: Vec<Prepared<'a>>,
    bytes: Vec<u8>,
    patches: Vec<(usize, usize, usize)>,
    limit: usize,
}

impl<'a> ParseArg<'a> for Search<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let spec = Slash::<Spec>::parse(cursor)?.0.unwrap_or_default();
        let source = cursor.take_rest();
        let mut values = Prepared::arguments(source).map_err(Error::Syntax)?.into_iter();
        if values.len() < 3 { return Err(syntax("expected range and values")); }
        let mut inputs = Vec::new();
        let mut address = |arg: Prepared<'a>, end: bool| -> Result<_> {
            let text = arg.source();
            if end && let Some(length) = text.strip_prefix('+') {
                return Ok(Address::Length(VAddr::parse_hex_or_dec(length.trim())
                    .map_err(|_| syntax("invalid search length"))?.0));
            }
            if text.starts_with(['&','$','(']) || text.contains(['[','>']) {
                inputs.push(arg);
                Ok(Address::Value(inputs.len()-1))
            } else {
                Ok(Address::Location(text.into()))
            }
        };
        let start = address(values.next().unwrap(), false)?;
        let end = address(values.next().unwrap(), true)?;
        let mut bytes = Vec::new();
        let mut patches = Vec::new();
        for arg in values {
            let value = arg.source();
            if value.starts_with('"') {
                let value: String = serde_json::from_str(value).map_err(|_| syntax("invalid quoted string"))?;
                bytes.extend_from_slice(value.as_bytes());
                bytes.push(0);
            } else if let Ok(n) = integer(value) {
                let small = n <= u32::MAX as u64 || (value.starts_with('-') && (n as i64) >= i32::MIN as i64);
                let width = spec.width.unwrap_or(if small { 4 } else { 8 });
                bytes.extend_from_slice(&n.to_le_bytes()[..width]);
            } else {
                let width = spec.width.ok_or_else(|| syntax("specify b/h/w/g to search for an integer expression"))?;
                patches.push((bytes.len(), width, inputs.len()));
                bytes.resize(bytes.len()+width, 0);
                inputs.push(arg);
            }
        }
        Ok(Self { start, end, inputs, bytes, patches, limit: spec.limit.unwrap_or(512) })
    }
}

pub(crate) fn run(ctx: &mut GdbContext<'_>, search: &Search<'_>) -> Result<()> {
    let results = if search.inputs.is_empty() { vec![] } else { ctx.backend.eval_list(&search.inputs)? };
    let value = |index: usize| results[index].int_value
        .ok_or_else(|| Error::Backend("find expects an integer expression".into()));
    let mut address = |operand: &Address| match operand {
        Address::Value(index) => value(*index),
        Address::Location(name) => Ok(ctx.backend.resolve_address(name)?.0),
        Address::Length(_) => unreachable!(),
    };
    let start = address(&search.start)?;
    let last = match search.end {
        Address::Length(0) => {
            ctx.backend.automatic("numfound", 0, 8);
            ctx.backend.emit("Pattern not found.");
            return Ok(());
        }
        Address::Length(n) => start.checked_add(n-1).ok_or_else(|| syntax("search range overflow"))?,
        _ => address(&search.end)?,
    };
    let mut needle = std::borrow::Cow::Borrowed(search.bytes.as_slice());
    for &(offset, width, index) in &search.patches {
        needle.to_mut()[offset..offset+width].copy_from_slice(&value(index)?.to_le_bytes()[..width]);
    }
    let span = last
        .checked_sub(start)
        .ok_or_else(|| syntax("END precedes START"))?;
    if span >= 64 * 1024 * 1024 {
        return Err(syntax("find range exceeds 64 MiB"));
    }
    let finder = memchr::memmem::Finder::new(&needle);
    let limit = search.limit;
    let mut rows = Vec::new();
    let mut last_match = None;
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
            last_match = Some(at + i as u64);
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
    ctx.backend.automatic("numfound", rows.len() as u64, 8);
    if let Some(addr) = last_match { ctx.backend.automatic("_", addr, 1); }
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
