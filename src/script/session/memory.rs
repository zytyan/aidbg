use super::{State, Target, execution::Execution, heap, no_target, target};
use crate::{Result, error};
use rquickjs::{Ctx, Exception, Function, Object, TypedArray, function::Opt};
use serde_json::json;
use std::{cell::RefCell, rc::Rc};

pub(super) fn core_search<'js>(
    ctx: &Ctx<'js>,
    state: Rc<RefCell<State>>,
    execution: Rc<Execution>,
) -> rquickjs::Result<Function<'js>> {
    Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, pattern: TypedArray<'js, u8>, start: String, end: String| {
            let state = state.borrow();
            let Some(Target::Core(core)) = &state.target else {
                return Ok(None);
            };
            let result = (|| -> Result<_> {
                let start = target::parse_address(&json!(start))?;
                let end = target::parse_address(&json!(end))?;
                let pattern = pattern
                    .as_bytes()
                    .ok_or_else(|| error("detached search pattern"))?;
                let matches = core.search_pattern(pattern, start, end, |address, bytes| {
                    if unsafe { execution.interrupted(&state.cancelled, ctx.as_raw().as_ptr()) } {
                        return Err(error("memory search interrupted"));
                    }
                    core.read_at(address, bytes)?;
                    execution.read(bytes.len() as u64);
                    Ok(())
                })?;
                Ok(json!(matches).to_string())
            })();
            result
                .map(Some)
                .map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
        },
    )
}

pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    api: &Object<'js>,
    state: &Rc<RefCell<State>>,
    execution: &Rc<Execution>,
) -> rquickjs::Result<()> {
    let install_memory: Function = api.get("installMemory")?;
    let read_state = state.clone();
    let read_execution = execution.clone();
    let read_bytes = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, address: String, length: f64| {
            let result = (|| -> Result<_> {
                let address = target::parse_address(&json!(address))?;
                let length = checked_read_length(length)?;
                let state = read_state.borrow();
                let bytes = state
                    .target
                    .as_ref()
                    .ok_or_else(no_target)?
                    .read(address, length)?;
                read_execution.read(bytes.len() as u64);
                Ok(bytes)
            })();
            let bytes = result.map_err(|err| Exception::throw_message(&ctx, &err.to_string()))?;
            TypedArray::<u8>::new_copy(ctx, bytes)
        },
    )?;
    let read_state = state.clone();
    let read_execution = execution.clone();
    let read_into = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, output: TypedArray<'js, u8>, address: String, length: f64| {
            let result = (|| -> Result<_> {
                let address = target::parse_address(&json!(address))?;
                let length = checked_read_length(length)?;
                let buffer = output
                    .as_raw()
                    .ok_or_else(|| error("detached memory read buffer"))?;
                if length > buffer.len {
                    return Err(error("memory read exceeds destination length"));
                }
                let state = read_state.borrow();
                let target = state.target.as_ref().ok_or_else(no_target)?;
                // The caller supplies a non-shared JS buffer. The owning QuickJS
                // thread is blocked here and target reads do not call back into JS.
                let output = unsafe { std::slice::from_raw_parts_mut(buffer.ptr.as_ptr(), length) };
                target.read_into(address, output)?;
                read_execution.read(length as u64);
                Ok(length)
            })();
            result.map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
        },
    )?;
    let heap_info = Function::new(ctx.clone(), |ctx: Ctx<'_>, Opt(limit): Opt<f64>| {
        let result = (|| -> Result<_> {
            let limit = limit
                .map(|bytes| {
                    if bytes.fract() != 0.0 || !(0.0..=1024.0 * 1024.0 * 1024.0).contains(&bytes) {
                        return Err(error("invalid script heap limit"));
                    }
                    Ok(bytes as usize)
                })
                .transpose()?;
            Ok(ctx
                .userdata::<heap::Heap>()
                .unwrap()
                .info(&ctx, limit)?
                .to_string())
        })();
        result.map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
    })?;
    install_memory.call::<_, ()>((read_bytes, read_into, heap_info))
}

fn checked_read_length(length: f64) -> Result<usize> {
    if length.fract() != 0.0 || !(0.0..=u32::MAX as f64).contains(&length) {
        return Err(error("invalid read length"));
    }
    Ok(length as usize)
}
