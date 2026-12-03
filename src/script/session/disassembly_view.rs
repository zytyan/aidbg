use super::{
    State, Target, files, no_target,
    target::{Lookup, parse_address, parse_address_text},
};
use crate::{
    Result,
    disassembly::{
        MAX_FUNCTION_BYTES, MAX_FUNCTION_INSTRUCTIONS, MAX_INSTRUCTIONS, SessionInstruction,
        SessionReference,
    },
    error,
};
use rquickjs::{Array, BigInt, Ctx, Exception, Function, Object, TypedArray};
use serde_json::{Value, json};
use std::{cell::RefCell, collections::BTreeMap, fmt::Write, rc::Rc};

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Script,
    Gdb,
    Bytes,
    Mixed,
    Examine,
}

fn mode(name: &str) -> Result<Mode> {
    match name {
        "script" => Ok(Mode::Script),
        "gdb" => Ok(Mode::Gdb),
        "bytes" => Ok(Mode::Bytes),
        "examine" => Ok(Mode::Examine),
        _ => Err(error("invalid disassembly format")),
    }
}

struct Window {
    instructions: Vec<SessionInstruction>,
    decoded_end: u64,
    end: Option<u64>,
    whole: bool,
}

fn function_range(symbol: &Value, start: u64) -> Result<Option<u64>> {
    let Some(size) = symbol["size"].as_u64().filter(|size| *size > 0) else {
        return Ok(None);
    };
    if symbol["kind"] != "text" {
        return Ok(None);
    }
    start
        .checked_add(size)
        .map(Some)
        .ok_or_else(|| error("function address range overflow"))
}

fn read_window(
    target: &Target,
    at: &str,
    count: Option<u32>,
    end: Option<u64>,
    mode: Mode,
) -> Result<Window> {
    let named = mode == Mode::Script && count.is_none() && !at.starts_with("0x");
    let (mut start, mut end, mut whole) = if named {
        let symbol = target.named_symbol(at)?;
        let start = parse_address(&symbol["address"])?;
        let end = function_range(&symbol, start)?;
        (start, end, end.is_some())
    } else {
        (target.address_text(at)?, end, false)
    };
    if matches!(mode, Mode::Gdb | Mode::Bytes | Mode::Mixed)
        && end.is_none()
        && let Some(symbol) = target.symbol_at(start)?
        && matches!(symbol["match"].as_str(), Some("within" | "exact"))
    {
        let entry = parse_address(&symbol["address"])?;
        if let Some(limit) = function_range(&symbol, entry)? {
            start = entry;
            end = Some(limit);
            whole = true;
        }
    }
    if end.is_some_and(|end| end <= start) {
        return Err(error("END must exceed START"));
    }
    let mut decoded_end = start;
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
        while decoded_end < end {
            let remaining = MAX_FUNCTION_INSTRUCTIONS - instructions.len();
            if remaining == 0 {
                return Err(FunctionLimit(format!(
                    "Function exceeds the {MAX_FUNCTION_INSTRUCTIONS} instruction limit.{}",
                    guidance()
                ))
                .into());
            }
            let count = remaining.min((end - decoded_end) as usize);
            let rows = target.disassemble(decoded_end, count, Some(end), true)?;
            let Some(last) = rows.last() else { break };
            decoded_end = last.address + last.bytes.len() as u64;
            instructions.extend(rows);
        }
        if mode == Mode::Script && decoded_end < end {
            return Err(error(format!(
                "Function only partially decoded at {decoded_end:#x}."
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
            decoded_end = last.address + last.bytes.len() as u64;
        }
    }
    Ok(Window {
        instructions,
        decoded_end,
        end,
        whole,
    })
}

fn objects<'js>(
    ctx: &Ctx<'js>,
    instructions: Vec<SessionInstruction>,
) -> rquickjs::Result<Array<'js>> {
    let address = |value| BigInt::from_u64(ctx.clone(), value);
    let missing = rquickjs::Value::new_undefined(ctx.clone());
    let rows = Array::new(ctx.clone())?;
    for (index, instruction) in instructions.into_iter().enumerate() {
        let row = Object::new(ctx.clone())?;
        row.set("address", address(instruction.address)?)?;
        row.set("bytes", TypedArray::new(ctx.clone(), instruction.bytes)?)?;
        row.set("mnemonic", instruction.mnemonic)?;
        row.set("opStr", instruction.op_str)?;
        row.set("byteSource", instruction.byte_source)?;
        let refs = Array::new(ctx.clone())?;
        for (index, reference) in instruction.references.into_iter().enumerate() {
            let object = Object::new(ctx.clone())?;
            object.set("address", address(reference.address)?)?;
            object.set("kind", reference.kind)?;
            if let Some(import) = reference.import {
                object.set("slot", address(import.slot)?)?;
                object.set("requested", import.requested)?;
                if import.plt {
                    object.set("plt", true)?;
                }
                if let Some(binding) = import.binding {
                    object.set("resolved", binding.name.as_str())?;
                    object.set("resolvedAddress", address(binding.address)?)?;
                    object.set("resolvedModule", binding.module.as_str())?;
                    object.set("resolvedOffset", address(binding.offset)?)?;
                } else {
                    object.set("resolvedAddress", missing.clone())?;
                    object.set("resolvedOffset", missing.clone())?;
                }
            } else {
                object.set("slot", missing.clone())?;
                object.set("resolvedAddress", missing.clone())?;
                object.set("resolvedOffset", missing.clone())?;
            }
            refs.set(index, object)?;
        }
        row.set("references", refs)?;
        rows.set(index, row)?;
    }
    Ok(rows)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn symbol_label(text: &mut String, symbol: Option<&Value>) {
    let Some(symbol) = symbol.filter(|symbol| symbol["match"] != "nearest") else {
        return;
    };
    let name = if symbol["match"] == "module" {
        symbol["module"]["path"].as_str().map(basename)
    } else {
        symbol["demangledName"]
            .as_str()
            .or_else(|| symbol["name"].as_str())
    };
    if let Some(name) = name {
        write!(text, " <{name}").unwrap();
        if let Ok(offset) = parse_address(&symbol["offset"])
            && offset != 0
        {
            write!(text, "+{offset:#x}").unwrap();
        }
        text.push('>');
    }
}

fn format_reference(
    text: &mut String,
    target: &Target,
    symbols: &mut BTreeMap<u64, String>,
    reference: &SessionReference,
) -> Result<()> {
    let import = reference.import.as_ref();
    let plt = import.filter(|import| import.plt && reference.kind == "branch_target");
    write!(text, "{} {:#x}", reference.kind, reference.address).unwrap();
    if let Some(plt) = plt {
        write!(text, " <{}@plt>", plt.requested).unwrap();
    } else {
        use std::collections::btree_map::Entry;
        let label = match symbols.entry(reference.address) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let mut label = String::new();
                symbol_label(&mut label, target.symbol_at(reference.address)?.as_ref());
                entry.insert(label)
            }
        };
        text.push_str(label);
    }
    if let Some(import) = import {
        let name = import.binding.as_ref().map(|binding| binding.name.as_str());
        if plt.is_none() && name != Some(import.requested.as_str()) {
            write!(text, " requested: {}", import.requested).unwrap();
        }
        if let Some(binding) = &import.binding {
            write!(
                text,
                ", resolved: {}@{}+{:#x}<{:#x}>",
                binding.name,
                basename(&binding.module),
                binding.offset,
                binding.address
            )
            .unwrap();
        }
    }
    Ok(())
}

struct Listing {
    text: String,
    source_rows: Vec<(u64, usize)>,
}

fn listing(target: &Target, window: &Window, mode: Mode) -> Result<Listing> {
    let mut text = String::with_capacity(window.instructions.len() * 40);
    let mut source_rows = if mode == Mode::Mixed {
        Vec::with_capacity(window.instructions.len())
    } else {
        Vec::new()
    };
    let mut symbols = BTreeMap::new();
    if (mode == Mode::Script || mode == Mode::Gdb && window.end.is_none())
        && let Some(first) = window.instructions.first()
    {
        let stub = first.references.iter().find_map(|reference| {
            reference
                .import
                .as_ref()
                .filter(|import| import.plt && reference.kind == "indirect_slot")
        });
        if let Some(stub) = stub {
            writeln!(text, "{:#x} <{}@plt>", first.address, stub.requested).unwrap();
        } else if let Some(symbol) = target.symbol_at(first.address)?
            && symbol["match"] == "module"
        {
            write!(text, "{:#x}", first.address).unwrap();
            symbol_label(&mut text, Some(&symbol));
            text.push('\n');
        }
    }
    for row in &window.instructions {
        if mode == Mode::Mixed {
            source_rows.push((row.address, text.len()));
        }
        write!(text, "{:#x}  ", row.address).unwrap();
        if mode == Mode::Bytes {
            for (index, byte) in row.bytes.iter().enumerate() {
                if index != 0 {
                    text.push(' ');
                }
                write!(text, "{byte:02x}").unwrap();
            }
            text.push_str("  ");
        }
        write!(text, "{} {}", row.mnemonic, row.op_str).unwrap();
        if mode != Mode::Examine {
            for (index, reference) in row.references.iter().enumerate() {
                text.push_str(if index == 0 { "  ; " } else { ", " });
                format_reference(&mut text, target, &mut symbols, reference)?;
            }
        }
        text.push('\n');
    }
    if window.end.is_some_and(|end| window.decoded_end < end) {
        if window.whole {
            writeln!(
                text,
                "Function only partially decoded at {:#x}.",
                window.decoded_end
            )
            .unwrap();
        } else {
            writeln!(
                text,
                "Requested range only partially decoded (up to {MAX_INSTRUCTIONS} instructions)."
            )
            .unwrap();
        }
    }
    Ok(Listing { text, source_rows })
}

fn mix_source(listing: Listing, sources: Value) -> Result<String> {
    let sources = sources
        .as_array()
        .filter(|rows| rows.len() == listing.source_rows.len())
        .ok_or_else(|| error("invalid disassembly source rows"))?;
    let mut text = String::with_capacity(listing.text.len());
    let mut previous = None;
    let mut start = 0;
    for ((_, offset), source) in listing.source_rows.into_iter().zip(sources) {
        let site = source["file"].as_str().map(|file| (file, &source["line"]));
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
    let mut remaining = text.strip_suffix('\n').unwrap_or(text);
    while remaining.len() > CHUNK_BYTES {
        let boundary = remaining.floor_char_boundary(CHUNK_BYTES);
        if let Some(line) = remaining.as_bytes()[..=boundary]
            .iter()
            .rposition(|&byte| byte == b'\n')
        {
            state.log(id, json!({"kind":"fmt", "text": &remaining[..line]}));
            remaining = &remaining[line + 1..];
        } else {
            state.log(id, json!({"kind":"fmt", "text": format!("{}\n* Output truncated for display.", &remaining[..boundary])}));
            remaining = remaining
                .find('\n')
                .map_or("", |line| &remaining[line + 1..]);
            if remaining.is_empty() {
                return Ok(());
            }
        }
    }
    state.log(id, json!({"kind":"fmt", "text":remaining}));
    Ok(())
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
            move |ctx: Ctx<'js>, at: String, count: Option<u32>| {
                let rows = owner
                    .borrow()
                    .target
                    .as_ref()
                    .ok_or_else(no_target)
                    .and_then(|target| read_window(target, &at, count, None, Mode::Script))
                    .map_err(|err| js_error(&ctx, err))?;
                objects(&ctx, rows.instructions)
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
                  at: String,
                  count: Option<u32>,
                  end: Option<String>,
                  format: String| {
                let run = || -> Result<u64> {
                    let end = end.as_deref().map(parse_address_text).transpose()?;
                    let mode = mode(&format)?;
                    let mut state = owner.borrow_mut();
                    let target = state.target.as_ref().ok_or_else(no_target)?;
                    let window = read_window(target, &at, count, end, mode)?;
                    let listing = listing(target, &window, mode)?;
                    emit(&mut state, id, generation, &listing.text)?;
                    Ok(window.decoded_end)
                };
                let end = run().map_err(|err| js_error(&ctx, err))?;
                BigInt::from_u64(ctx, end)
            },
        )?,
    )?;
    let owner = state.clone();
    native.set(
        "mixed",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, at: String, end: Option<String>| {
                let prepare = || -> Result<_> {
                    let end = end.as_deref().map(parse_address_text).transpose()?;
                    let state = owner.borrow();
                    let target = state.target.as_ref().ok_or_else(no_target)?;
                    let window = read_window(target, &at, None, end, Mode::Mixed)?;
                    let listing = listing(target, &window, Mode::Mixed)?;
                    let lookup = target.lookup_in_background(Lookup::SourceLines(
                        listing.source_rows.iter().map(|row| row.0).collect(),
                    ))?;
                    Ok((listing, lookup, state.cancelled.clone()))
                };
                let (listing, lookup, cancelled) = prepare().map_err(|err| js_error(&ctx, err))?;
                files::submit_lookup_text(&ctx, move || {
                    if cancelled.load(std::sync::atomic::Ordering::Relaxed) {
                        return Err(error("debugger session ended"));
                    }
                    mix_source(listing, lookup()?)
                })
            },
        )?,
    )?;
    let owner = state.clone();
    native.set(
        "emit",
        Function::new(
            ctx.clone(),
            move |ctx: Ctx<'js>, id: u64, generation: u64, text: String| {
                emit(&mut owner.borrow_mut(), id, generation, &text)
                    .map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
            },
        )?,
    )?;
    api.get::<_, Function>("installDisassembly")?
        .call::<_, ()>((native,))
}
