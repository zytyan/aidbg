use super::{State, Target, no_target, target::Lookup};
use super::{
    serde_qjs::Js,
    target::api::{AddressMatch, At},
};
use crate::{
    Result,
    disassembly::{
        MAX_FUNCTION_BYTES, MAX_FUNCTION_INSTRUCTIONS, MAX_INSTRUCTIONS, SessionInstruction,
    },
    error,
};
use aidbg_model::{Bytes, VAddr};
use rquickjs::{BigInt, Ctx, Exception, Function, Object};
use serde_json::Value;
use std::{cell::RefCell, fmt::Write, rc::Rc};

const CHUNK_BYTES: usize = 14 * 1024;

#[derive(Debug)]
struct FunctionLimit(String);

impl std::fmt::Display for FunctionLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FunctionLimit {}

fn js_error(ctx: &Ctx<'_>, err: Box<dyn std::error::Error + Send + Sync>) -> rquickjs::Error {
    if err.is::<FunctionLimit>() {
        Exception::throw_range(ctx, &err.to_string())
    } else {
        Exception::throw_message(ctx, &err.to_string())
    }
}

use aidbg_gdb::disassembly::{Listing, Mode};
fn mode(name: &str) -> Result<Mode> {
    match name {
        "script" => Ok(Mode::Script),
        "gdb" => Ok(Mode::Gdb),
        "bytes" => Ok(Mode::Bytes),
        "examine" => Ok(Mode::Examine),
        _ => Err(error("invalid disassembly format")),
    }
}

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

fn read_window(
    target: &Target,
    at: &At,
    count: Option<u32>,
    end: Option<u64>,
    mode: Mode,
) -> Result<Window> {
    let (mut start, mut end, mut whole) = if let At::Name(at) = at
        && mode == Mode::Script
        && count.is_none()
        && !at.starts_with("0x")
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
        (
            match at {
                At::Address(a) => a.0,
                At::Name(n) => target.address_text(n)?,
            },
            end,
            false,
        )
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
            next_addr = last.address + last.bytes.len() as u64;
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
            next_addr = last.address + last.bytes.len() as u64;
        }
    }
    Ok(Window {
        instructions,
        next_addr,
        end,
        whole,
    })
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Instruction {
    address: u64,
    bytes: Bytes,
    mnemonic: String,
    op_str: String,
    byte_source: &'static str,
    references: Vec<Reference>,
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Reference {
    address: u64,
    kind: &'static str,
    slot: Option<u64>,
    requested: Option<String>,
    plt: Option<bool>,
    resolved: Option<String>,
    resolved_address: Option<u64>,
    resolved_module: Option<String>,
    resolved_offset: Option<u64>,
}
impl From<SessionInstruction> for Instruction {
    fn from(i: SessionInstruction) -> Self {
        let references = i
            .references
            .into_iter()
            .map(|r| {
                let import = r.import.as_ref();
                let binding = import.and_then(|i| i.binding.as_ref());
                Reference {
                    address: r.address,
                    kind: r.kind,
                    slot: import.map(|i| i.slot),
                    requested: import.map(|i| i.requested.clone()),
                    plt: import.and_then(|i| i.plt.then_some(true)),
                    resolved: binding.map(|b| b.name.clone()),
                    resolved_address: binding.map(|b| b.address),
                    resolved_module: binding.map(|b| b.module.clone()),
                    resolved_offset: binding.map(|b| b.offset),
                }
            })
            .collect();
        Self {
            address: i.address,
            bytes: Bytes(i.bytes),
            mnemonic: i.mnemonic,
            op_str: i.op_str,
            byte_source: i.byte_source,
            references,
        }
    }
}
fn listing(target: &Target, window: &Window, mode: Mode) -> Result<Listing> {
    aidbg_gdb::disassembly::listing(
        &|at| {
            let Some(row) = target.symbol_at(at)? else {
                return Ok(None);
            };
            let (name, module, offset) = match row {
                AddressMatch::Module { module, offset, .. } => (module.path, true, offset),
                AddressMatch::Symbol(s) if s.r#match.as_deref() != Some("nearest") => {
                    (s.demangled_name.unwrap_or(s.name), false, s.offset)
                }
                _ => return Ok(None),
            };
            Ok(Some(aidbg_gdb::disassembly::Label {
                name,
                module,
                offset: offset.map_or(0, |o| o.0),
            }))
        },
        window,
        mode,
    )
}
fn mix_source(listing: Listing, sources: super::target::api::LookupReply) -> Result<String> {
    let super::target::api::LookupReply::Sources(sources) = sources else {
        return Err(error("invalid disassembly source rows"));
    };
    if sources.len() != listing.source_rows.len() {
        return Err(error("invalid disassembly source rows"));
    }
    let mut text = String::with_capacity(listing.text.len());
    let mut previous = None;
    let mut start = 0;
    for ((_, offset), source) in listing.source_rows.into_iter().zip(&sources) {
        let site = source.as_ref().map(|l| (&l.file, l.line));
        if site != previous
            && let Some((file, line)) = site
        {
            text.push_str(&listing.text[start..offset]);
            writeln!(text, "{file}:{line}").unwrap();
            start = offset;
        }
        previous = site;
    }
    text.push_str(&listing.text[start..]);
    Ok(text)
}

fn emit(state: &mut State, id: u64, generation: u64, text: &str) -> Result<()> {
    if state.generation != generation {
        return Err(error("debugger target changed"));
    }
    emit_chunks(text, |row| state.log(id, row));
    Ok(())
}

pub(super) fn emit_chunks(text: &str, mut write: impl FnMut(Value)) {
    let mut remaining = text.strip_suffix('\n').unwrap_or(text);
    while remaining.len() > CHUNK_BYTES {
        let boundary = remaining.floor_char_boundary(CHUNK_BYTES);
        if let Some(line) = remaining.as_bytes()[..=boundary]
            .iter()
            .rposition(|&byte| byte == b'\n')
        {
            write(
                serde_json::to_value(TextLog {
                    kind: "fmt",
                    text: (&remaining[..line]),
                })
                .expect("serializable TextLog"),
            );
            remaining = &remaining[line + 1..];
        } else {
            write(
                serde_json::to_value(TextLog {
                    kind: "fmt",
                    text: &(format!(
                        "{}\n* Output truncated for display.",
                        &remaining[..boundary]
                    )),
                })
                .expect("serializable TextLog"),
            );
            remaining = remaining
                .find('\n')
                .map_or("", |line| &remaining[line + 1..]);
            if remaining.is_empty() {
                return;
            }
        }
    }
    write(
        serde_json::to_value(TextLog {
            kind: "fmt",
            text: remaining,
        })
        .expect("serializable TextLog"),
    );
}

pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    api: &Object<'js>,
    state: &Rc<RefCell<State>>,
) -> rquickjs::Result<()> {
    let native = Object::new(ctx.clone())?;
    let owner = state.clone();
    native.set(
        "read",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, Js(at): Js<At>, count: Option<u32>| {
                let rows = owner
                    .borrow()
                    .target
                    .as_ref()
                    .ok_or_else(no_target)
                    .and_then(|target| read_window(target, &at, count, None, Mode::Script))
                    .map_err(|err| js_error(&ctx, err))?;
                Ok::<_, rquickjs::Error>(Js(rows
                    .instructions
                    .into_iter()
                    .map(Instruction::from)
                    .collect::<Vec<_>>()))
            },
        )?,
    )?;
    let owner = state.clone();
    native.set(
        "print",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>,
                  id: u64,
                  generation: u64,
                  Js(at): Js<At>,
                  count: Option<u32>,
                  end: Option<Js<VAddr>>,
                  format: String| {
                let run = || -> Result<u64> {
                    let end = end.map(|Js(a)| a.0);
                    let mode = mode(&format)?;
                    let mut state = owner.borrow_mut();
                    let target = state.target.as_ref().ok_or_else(no_target)?;
                    let window = read_window(target, &at, count, end, mode)?;
                    let listing = listing(target, &window, mode)?;
                    emit(&mut state, id, generation, &listing.text)?;
                    Ok(window.next_addr)
                };
                let end = run().map_err(|err| js_error(&ctx, err))?;
                BigInt::from_u64(ctx, end)
            },
        )?,
    )?;
    api.get::<_, Function>("installDisassembly")?
        .call::<_, ()>((native,))
}

pub(super) fn gdb_listing(
    target: &Target,
    start: u64,
    count: Option<u32>,
    end: Option<u64>,
    style: Option<aidbg_gdb::DisasMode>,
) -> Result<(String, u64)> {
    let mode = match style {
        Some(aidbg_gdb::DisasMode::Bytes) => Mode::Bytes,
        Some(aidbg_gdb::DisasMode::Mixed) => Mode::Mixed,
        None if count.is_some() => Mode::Examine,
        None => Mode::Gdb,
    };
    let window = read_window(target, &At::Address(VAddr(start)), count, end, mode)?;
    let rows = listing(target, &window, mode)?;
    let text = if mode == Mode::Mixed {
        let sources = target.lookup_in_background(Lookup::SourceLines(
            rows.source_rows.iter().map(|r| r.0).collect(),
        ))?()?;
        mix_source(rows, sources)?
    } else {
        rows.text
    };
    Ok((text, window.next_addr))
}

#[derive(serde::Serialize)]
struct TextLog<'a> {
    kind: &'a str,
    text: &'a str,
}
