use aidbg_model::VAddr;
use aidbg_model::disassembly::{
    DisasWindow as Window, InstructionRef as SessionReference, MAX_INSTRUCTIONS,
};
pub use aidbg_model::disassembly::{Label, Mode};
use std::{collections::BTreeMap, fmt::Write};
fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn symbol_label(text: &mut String, symbol: Option<&Label>) {
    let Some(label) = symbol else { return };
    let name = if label.module {
        basename(&label.name)
    } else {
        &label.name
    };
    write_symbol(text, name, label.offset);
}
fn write_symbol(text: &mut String, name: &str, offset: u64) {
    write!(text, " <{name}").unwrap();
    if offset != 0 {
        write!(text, "+{offset:#x}").unwrap();
    }
    text.push('>');
}
fn format_reference<E>(
    text: &mut String,
    target: &impl Fn(VAddr) -> Result<Option<Label>, E>,
    symbols: &mut BTreeMap<VAddr, String>,
    reference: &SessionReference,
) -> Result<(), E> {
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
                symbol_label(&mut label, target(reference.address)?.as_ref());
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

pub struct Listing {
    pub text: String,
    pub source_rows: Vec<(VAddr, usize)>,
}

pub fn listing<E>(
    target: &impl Fn(VAddr) -> Result<Option<Label>, E>,
    window: &Window,
    mode: Mode,
) -> Result<Listing, E> {
    let mut text = String::with_capacity(window.instructions.len() * 40);
    let mut source_rows = if mode == Mode::Mixed {
        Vec::with_capacity(window.instructions.len())
    } else {
        Vec::new()
    };
    let mut symbols = BTreeMap::new();
    // One optional lookup per x/i window. A missing symbol must not hide
    // decodable bytes, and a nearby symbol cannot establish a code range.
    let function = if mode == Mode::Examine
        && let Some(first) = window.instructions.first()
        && let Ok(Some(label)) = target(first.address)
        && let Some(end) = label.code_end
        && let Some(start) = first.address.0.checked_sub(label.offset)
        && label.name.len() <= 128
    {
        Some((label.name, start..end.0))
    } else {
        None
    };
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
        } else if let Some(symbol) = target(first.address)?
            && symbol.module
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
        write!(text, "{:#x}", row.address).unwrap();
        if let Some((name, range)) = &function && range.contains(&row.address.0) {
            write_symbol(&mut text, name, row.address.0 - range.start);
        }
        text.push_str("  ");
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
    if window.end.is_some_and(|end| window.next_addr < end) {
        if window.whole {
            writeln!(
                text,
                "Function only partially decoded at {:#x}.",
                window.next_addr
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
fn mix_source(
    listing: Listing,
    sources: Vec<Option<aidbg_model::SourceLine>>,
) -> crate::Result<String> {
    if sources.len() != listing.source_rows.len() {
        return Err(crate::Error::Backend(
            "invalid disassembly source rows".into(),
        ));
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

pub(crate) fn render(
    target: &mut dyn aidbg_model::DebugTarget,
    start: VAddr,
    count: Option<u32>,
    end: Option<VAddr>,
    style: Option<crate::DisasMode>,
) -> crate::Result<(String, VAddr)> {
    let mode = match style {
        Some(crate::DisasMode::Bytes) => Mode::Bytes,
        Some(crate::DisasMode::Mixed) => Mode::Mixed,
        None if count.is_some() => Mode::Examine,
        None => Mode::Gdb,
    };

    let window = target.disassemble(aidbg_model::disassembly::DisasRequest {
        start,
        count,
        end,
        mode,
    })?;
    if mode == Mode::Examine && window.instructions.is_empty() {
        return Err(crate::Error::Backend(format!(
            "No instruction decoded at {start:#x}. x/i needs an instruction boundary. \
             Try disassemble {start:#x} to start at the containing function when symbols are available, \
             or x/16xb {start:#x} to inspect the bytes."
        )));
    }
    let rows = listing(&|at| target.label(at), &window, mode)?;
    let text = if mode == Mode::Mixed {
        let sources =
            target.source_lines(&rows.source_rows.iter().map(|r| r.0).collect::<Vec<_>>())?;
        mix_source(rows, sources)?
    } else {
        rows.text
    };
    Ok((text, window.next_addr))
}
