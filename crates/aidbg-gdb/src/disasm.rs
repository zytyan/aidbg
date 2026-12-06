use crate::*;
pub(crate) fn cmd_disassemble(
    ctx: &mut GdbContext<'_>,
    mode: Slash<DisasMode>,
    range: DisasRange<'_>,
) -> Result<()> {
    let start = ctx.backend.resolve_address(range.0)?;
    let end = match range.1 {
        Some(s) => Some(if let Some(len) = s.strip_prefix('+') {
            let len = len.trim();
            let len = if let Some(h) = len.strip_prefix("0x") {
                u64::from_str_radix(h, 16)
            } else {
                len.parse()
            }
            .map_err(|_| syntax("invalid byte length"))?;
            start
                .checked_add(len)
                .ok_or_else(|| syntax("address overflow"))?
        } else {
            ctx.backend.resolve_address(s)?
        }),
        None => None,
    };
    if end.is_some_and(|e| e <= start) {
        return Err(syntax("END must exceed START"));
    }
    ctx.perform(Command::Disassemble {
        start,
        end,
        style: mode.0,
    })
}
