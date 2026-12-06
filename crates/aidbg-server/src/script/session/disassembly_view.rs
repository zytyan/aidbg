use super::{State, Target, no_target};
use super::{serde_qjs::Js, target::api::At};
use crate::{Result, disassembly::SessionInstruction, error};
use aidbg_model::{Bytes, VAddr};
use rquickjs::{BigInt, Ctx, Exception, Function, Object};
use serde_json::Value;
use std::{cell::RefCell, rc::Rc};

const CHUNK_BYTES: usize = 14 * 1024;

use super::target::window::{FunctionLimit, label, read_window};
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
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Instruction {
    address: VAddr,
    bytes: Bytes,
    mnemonic: String,
    op_str: String,
    byte_source: &'static str,
    references: Vec<Reference>,
}
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Reference {
    address: VAddr,
    kind: &'static str,
    slot: Option<VAddr>,
    requested: Option<String>,
    plt: Option<bool>,
    resolved: Option<String>,
    resolved_address: Option<VAddr>,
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
    aidbg_gdb::disassembly::listing(&|at| label(target, at), window, mode)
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
                    Ok(window.next_addr.0)
                };
                let end = run().map_err(|err| js_error(&ctx, err))?;
                BigInt::from_u64(ctx, end)
            },
        )?,
    )?;
    api.get::<_, Function>("installDisassembly")?
        .call::<_, ()>((native,))
}

#[derive(serde::Serialize)]
struct TextLog<'a> {
    kind: &'a str,
    text: &'a str,
}
