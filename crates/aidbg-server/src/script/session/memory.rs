use super::serde_qjs::Js;
use super::{State, Target, execution::Execution, heap, no_target};
use crate::{Result, error};
use aidbg_model::VAddr;
use rquickjs::{Ctx, Exception, Function, Object, TypedArray, function::Opt};
use std::{cell::RefCell, rc::Rc};

pub(super) fn core_search<'js>(
    ctx: &Ctx<'js>,
    state: Rc<RefCell<State>>,
    execution: Rc<Execution>,
) -> rquickjs::Result<Function<'js>> {
    Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>,
              pattern: TypedArray<'js, u8>,
              Js(VAddr(start)): Js<VAddr>,
              Js(VAddr(end)): Js<VAddr>| {
            let state = state.borrow();
            let Some(Target::Core(core)) = &state.target else {
                return Ok(None);
            };
            let result = (|| -> Result<_> {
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
                Ok(super::serde_qjs::Js(matches))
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
        move |ctx: Ctx<'js>, Js(VAddr(address)): Js<VAddr>, length: f64| {
            let result = (|| -> Result<_> {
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
        move |ctx: Ctx<'js>,
              output: TypedArray<'js, u8>,
              Js(VAddr(address)): Js<VAddr>,
              length: f64| {
            let result = (|| -> Result<_> {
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
            Ok(Js(ctx
                .userdata::<heap::Heap>()
                .ok_or_else(|| error("script heap is unavailable"))?
                .info(&ctx, limit)?))
        })();
        result.map_err(|err| Exception::throw_message(&ctx, &err.to_string()))
    })?;
    let writer = state.clone();
    let write = Function::new(
        ctx.clone(),
        move |ctx: Ctx<'js>, Js(VAddr(address)): Js<VAddr>, bytes: TypedArray<'js, u8>| {
            let result = (|| -> Result<()> {
                let bytes = bytes
                    .as_bytes()
                    .ok_or_else(|| error("detached write buffer"))?;
                if bytes.len() > 16 * 1024 * 1024
                    || address.checked_add(bytes.len() as u64).is_none()
                {
                    return Err(error("memory write exceeds the maximum range"));
                }
                writer
                    .borrow_mut()
                    .target
                    .as_mut()
                    .ok_or_else(no_target)?
                    .write(address, bytes)
            })();
            result.map_err(|e| Exception::throw_message(&ctx, &e.to_string()))
        },
    )?;
    install_memory.call::<_, ()>((read_bytes, read_into, heap_info, write))
}

fn checked_read_length(length: f64) -> Result<usize> {
    if length.fract() != 0.0 || !(0.0..=u32::MAX as f64).contains(&length) {
        return Err(error("invalid read length"));
    }
    Ok(length as usize)
}
