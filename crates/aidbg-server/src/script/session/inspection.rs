use super::{State, host, no_target, serde_qjs::Js, target::api::AddressMatch};
use aidbg_model::VAddr;
use rquickjs::{Ctx, Exception, Function, Object};
use std::{cell::RefCell, rc::Rc};

pub(super) fn bind_symbol_at<'js>(
    inspect: &Object<'js>,
    lookup: impl Fn(VAddr) -> crate::Result<Option<AddressMatch>> + 'js,
) -> rquickjs::Result<()> {
    inspect.set("symbolAt", Function::new(inspect.ctx().clone(), move |ctx: Ctx<'js>, Js(addr): Js<VAddr>| {
        match crate::snapshot_timing::measure("debugger_api", || lookup(addr)) {
            Ok(hit) => Ok(Js(hit)),
            Err(err) => host::throw(&ctx, err),
        }
    })?)
}

/// Fixed native signatures shared by the script and GDB adapters. Both backends
/// construct frame rows with SessionFrame before adding available variables.
pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    api: &Object<'js>,
    state: &Rc<RefCell<State>>,
) -> rquickjs::Result<()> {
    let inspect = Object::new(ctx.clone())?;
    let owner = state.clone();
    bind_symbol_at(&inspect, move |addr| {
        owner.borrow().target.as_ref().ok_or_else(no_target)?.symbol_at(addr.0)
    })?;
    let owner = state.clone();
    inspect.set(
        "status",
        Function::new(ctx.clone(), move || owner.borrow().status())?,
    )?;
    let owner = state.clone();
    inspect.set(
        "threads",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>| {
            owner
                .borrow()
                .target
                .as_ref()
                .ok_or_else(no_target)
                .and_then(|target| target.thread_ids())
                .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))
        })?,
    )?;
    let owner = state.clone();
    inspect.set(
        "threadStatus",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, tid: i32| {
            owner
                .borrow()
                .target
                .as_ref()
                .ok_or_else(no_target)
                .map(|target| target.thread_status(tid))
                .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))
        })?,
    )?;
    let owner = state.clone();
    inspect.set(
        "frames",
        Function::new(ctx.clone(), move |ctx: Ctx<'js>, tid: i32, limit: u32| {
            let rows = owner
                .borrow_mut()
                .target
                .as_mut()
                .ok_or_else(no_target)
                .and_then(|target| {
                    aidbg_model::ThreadView::frames(target, tid, limit.min(1024) as usize)
                        .map_err(Into::into)
                })
                .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))?;
            Ok::<_, rquickjs::Error>(super::serde_qjs::Js(rows))
        })?,
    )?;
    api.get::<_, Function>("installInspection")?
        .call::<_, ()>((inspect,))
}
