use super::{State, no_target};
use rquickjs::{Ctx, Exception, Function, Object};
use std::{cell::RefCell, rc::Rc};

/// Fixed native signatures shared by the script and GDB adapters. Both backends
/// construct frame rows with SessionFrame before adding available variables.
pub(super) fn install<'js>(
    ctx: &Ctx<'js>,
    api: &Object<'js>,
    state: &Rc<RefCell<State>>,
) -> rquickjs::Result<()> {
    let inspect = Object::new(ctx.clone())?;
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
                .and_then(|target| target.backtrace(tid, limit.min(1024) as usize))
                .and_then(|rows| Ok(serde_json::to_vec(&rows)?))
                .map_err(|e| Exception::throw_message(&ctx, &e.to_string()))?;
            ctx.json_parse(rows)
        })?,
    )?;
    api.get::<_, Function>("installInspection")?
        .call::<_, ()>((inspect,))
}
