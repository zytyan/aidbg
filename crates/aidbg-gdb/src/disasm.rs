use crate::*;

#[derive(Clone, Copy)]
enum End<'a> {
    Address(&'a str),
    Length(u64),
}

#[derive(Clone, Copy)]
pub(super) struct Range<'a> {
    start: &'a str,
    end: Option<End<'a>>,
}

impl<'a> ParseArg<'a> for Range<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let DisasRange(start, stop) = DisasRange::parse(cursor)?;
        let end = match stop {
            Some(s) if s.starts_with('+') => {
                let len = s[1..].trim();
                let count = if let Some(h) = len.strip_prefix("0x") {
                    u64::from_str_radix(h, 16)
                } else { len.parse() }.map_err(|_| syntax("invalid byte length"))?;
                Some(End::Length(count))
            }
            Some(s) => Some(End::Address(s)),
            None => None,
        };
        Ok(Self { start, end })
    }
}

pub(crate) fn cmd_disassemble(
    ctx: &mut GdbContext<'_>,
    mode: Slash<DisasMode>,
    range: Range<'_>,
) -> Result<()> {
    let start = ctx.backend.resolve_address(range.start)?;
    let end = match range.end {
        Some(End::Length(n)) => Some(start.checked_add(n).ok_or_else(|| syntax("address overflow"))?),
        Some(End::Address(s)) => Some(ctx.backend.resolve_address(s)?),
        None => None,
    };
    if end.is_some_and(|e| e <= start) {
        return Err(syntax("END must exceed START"));
    }
    ctx.perform(Command::Disassemble { start, end, style: mode.0 })
}
