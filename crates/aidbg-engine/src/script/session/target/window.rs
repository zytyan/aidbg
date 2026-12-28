use super::{
    Target,
    api::{AddressMatch, At},
};
use crate::{
    Result,
    disassembly::{MAX_FUNCTION_BYTES, MAX_FUNCTION_INSTRUCTIONS, MAX_INSTRUCTIONS},
    error,
};
use aidbg_model::disassembly::{Label, Mode};
#[derive(Debug)]
pub struct FunctionLimit(String);

impl std::fmt::Display for FunctionLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FunctionLimit {}

use aidbg_model::disassembly::DisasWindow as Window;
fn function_range(symbol: &aidbg_model::SymbolMatch, start: u64) -> Result<Option<u64>> {
    let Some(size) = symbol
        .size
        .and_then(|s| u64::try_from(s.get()).ok())
        .filter(|size| *size > 0)
    else {
        return Ok(None);
    };
    if symbol.kind.as_deref() != Some("text") {
        return Ok(None);
    }
    start
        .checked_add(size)
        .map(Some)
        .ok_or_else(|| error("function address range overflow"))
}

pub fn read_window(
    target: &Target,
    at: &At,
    count: Option<u32>,
    end: Option<u64>,
    mode: Mode,
) -> Result<Window> {
    let (mut start, mut end, mut whole) = if let At::Name(at) = at
        && mode == Mode::Script
        && count.is_none()
    {
        let symbol = target.named_symbol(at)?;
        let start = symbol.address.0;
        let end = symbol
            .size
            .filter(|s| s.get() > 0 && symbol.kind.as_deref() == Some("text"))
            .map(|s| {
                start
                    .checked_add(s.get() as u64)
                    .ok_or_else(|| error("function address range overflow"))
            })
            .transpose()?;
        (start, end, end.is_some())
    } else {
        (target.resolve_at(at)?, end, false)
    };
    if matches!(mode, Mode::Gdb | Mode::Bytes | Mode::Mixed)
        && end.is_none()
        && let Some(AddressMatch::Symbol(symbol)) = target.symbol_at(start)?
        && matches!(symbol.r#match.as_deref(), Some("within" | "exact"))
    {
        let entry = symbol.address.0;
        if let Some(limit) = function_range(&symbol, entry)? {
            start = entry;
            end = Some(limit);
            whole = true;
        }
    }
    if end.is_some_and(|end| end <= start) {
        return Err(error("END must exceed START"));
    }
    let mut next_addr = start;
    let mut instructions = Vec::new();
    if let Some(end) = end.filter(|_| whole) {
        let guidance =
            || format!(" Use an explicit address and instruction count starting at {start:#x}.");
        if end - start > MAX_FUNCTION_BYTES {
            return Err(FunctionLimit(format!(
                "Function symbol exceeds the {} KiB limit.{}",
                MAX_FUNCTION_BYTES / 1024,
                guidance()
            ))
            .into());
        }
        while next_addr < end {
            let remaining = MAX_FUNCTION_INSTRUCTIONS - instructions.len();
            if remaining == 0 {
                return Err(FunctionLimit(format!(
                    "Function exceeds the {MAX_FUNCTION_INSTRUCTIONS} instruction limit.{}",
                    guidance()
                ))
                .into());
            }
            let count = remaining.min((end - next_addr) as usize);
            let rows = target.disassemble(next_addr, count, Some(end), true)?;
            let Some(last) = rows.last() else { break };
            next_addr = last
                .address
                .checked_add(last.bytes.len() as u64)
                .ok_or_else(|| error("instruction range overflow"))?
                .0;
            instructions.extend(rows);
        }
        if mode == Mode::Script && next_addr < end {
            return Err(error(format!(
                "Function only partially decoded at {next_addr:#x}."
            )));
        }
    } else {
        let count = count.map(|count| count as usize).unwrap_or_else(|| {
            end.map_or(16, |end| {
                (end - start).min(MAX_INSTRUCTIONS as u64) as usize
            })
        });
        if !(1..=MAX_INSTRUCTIONS).contains(&count) {
            return Err(error(format!(
                "instruction count must be in 1..={MAX_INSTRUCTIONS}"
            )));
        }
        instructions = target.disassemble(start, count, end, mode != Mode::Examine)?;
        if let Some(last) = instructions.last() {
            next_addr = last
                .address
                .checked_add(last.bytes.len() as u64)
                .ok_or_else(|| error("instruction range overflow"))?
                .0;
        }
    }
    Ok(Window {
        instructions,
        next_addr: aidbg_model::VAddr(next_addr),
        end: end.map(aidbg_model::VAddr),
        whole,
    })
}

pub fn label(target: &Target, at: aidbg_model::VAddr) -> Result<Option<Label>> {
    let Some(row) = target.symbol_at(at.0)? else {
        return Ok(None);
    };
    let (name, module, offset, code_end) = match row {
        AddressMatch::Module { module, offset, .. } => (module.path, true, offset, None),
        AddressMatch::Symbol(s) if s.r#match.as_deref() != Some("nearest") => {
            let end = function_range(&s, s.address.0).ok().flatten().map(aidbg_model::VAddr);
            (s.demangled_name.unwrap_or(s.name), false, s.offset, end)
        }
        _ => return Ok(None),
    };
    Ok(Some(Label {
        name,
        module,
        offset: offset.map_or(0, |o| o.0),
        code_end,
    }))
}
