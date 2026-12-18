//! QuickJS propagates just the ID. The session owns every grant and can revoke
//! it even if the interpreter aborts without unwinding JS finally blocks.
use super::*;
use rquickjs::qjs;

#[derive(serde::Deserialize)]
pub(super) struct Enter {
    tid: i32,
    pause: Option<u64>,
    sequence: Option<u64>,
}

pub(super) struct Scope {
    pub tid: i32,
    pub steps: bool,
    pub pending: Option<gdb::PendingBatch>,
    owner: Enter,
    generation: u64,
    identity: String,
}

#[derive(Default)]
pub(super) struct Scopes {
    next: u64,
    active: BTreeMap<u64, Scope>,
}

impl Scopes {
    pub fn clear(&mut self) { self.active.clear(); }
    pub fn revoke(&mut self, tid:i32) { self.active.retain(|_,scope| scope.tid != tid); }
    pub fn close(&mut self, id:u64) { self.active.remove(&id); }
    pub fn get(&mut self, id:u64) -> Result<&mut Scope> {
        self.active.get_mut(&id).ok_or_else(|| error("The callback no longer controls this stop"))
    }
}

impl State {
    fn owns(&self, entry:&Enter) -> bool {
        match (entry.pause, entry.sequence) {
            (Some(id), None) => self.pause.as_ref().is_some_and(|p|
                p.id == id && p.single && p.threads.tids.as_slice() == [entry.tid]),
            (None, Some(seq)) => self.dispatches.get(&entry.tid).is_some_and(|rows| rows.contains(&seq)),
            _ => false,
        }
    }

    pub(super) fn open_context(&mut self, owner:Enter) -> Result<u64> {
        if !self.owns(&owner) { return Err(error("No matching single-thread callback")); }
        let tid = owner.tid;
        let steps = owner.pause.is_some() || owner.sequence.and_then(|seq|self.events.row(seq))
            .is_some_and(|e| e.breakpoint_id.is_some());
        let identity = self.target_mut()?.inspect_identity(tid)?;
        // Timer closures can outlive a scope. Never recycle an ID.
        if self.contexts.next == u64::MAX { return Err(error("Callback IDs exhausted")); }
        self.contexts.next += 1;
        let id = self.contexts.next;
        self.contexts.active.insert(id, Scope {
            tid, steps, owner, identity, generation:self.generation, pending:None,
        });
        Ok(id)
    }

    pub(super) fn check_context(&mut self, id:u64) -> Result<i32> {
        let scope = self.contexts.active.get(&id).ok_or_else(||error("The callback no longer controls this stop"))?;
        if self.generation != scope.generation || !self.owns(&scope.owner)
            || self.target.as_mut().ok_or_else(no_target)?.inspect_identity(scope.tid)? != scope.identity {
            return Err(error("Callback target or thread changed"));
        }
        Ok(scope.tid)
    }
}

pub(super) fn current(ctx:&Ctx<'_>) -> u64 {
    // SAFETY: the runtime outlives its context and is accessed on its owner thread.
    unsafe { qjs::JS_GetAsyncContextID(qjs::JS_GetRuntime(ctx.as_raw().as_ptr())) }
}

pub(super) fn install<'js>(api:&Object<'js>, ctx:&Ctx<'js>) -> rquickjs::Result<()> {
    // Only private runtime modules receive these functions. The callback may
    // call back into the host, so do not hold a RefCell borrow across JS_Call.
    api.set("contextId", Function::new(ctx.clone(), |ctx:Ctx<'js>| serde_qjs::Js(current(&ctx)))?)?;
    api.set("runInContext", Function::new(ctx.clone(), |ctx:Ctx<'js>, serde_qjs::Js(id):serde_qjs::Js<u64>, f:Function<'js>| {
        // SAFETY: f belongs to ctx. The C call borrows f, takes no arguments,
        // restores the parent ID on every exit and returns an owned JSValue.
        unsafe {
            let value=qjs::JS_CallWithAsyncContextID(ctx.as_raw().as_ptr(), id, f.as_raw(),
                qjs::JS_UNDEFINED, 0, std::ptr::null_mut());
            if qjs::JS_IsException(value) { return Err(rquickjs::Error::Exception); }
            Ok(JsValue::from_raw(ctx, value))
        }
    })?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn async_jobs_inherit_the_subscriber_and_restore_the_caller() {
        let rt = rquickjs::Runtime::new().unwrap();
        let js = rquickjs::Context::full(&rt).unwrap();
        js.with(|ctx| {
            let api = Object::new(ctx.clone()).unwrap();
            install(&api, &ctx).unwrap();
            ctx.globals().set("host", api).unwrap();
            let result: rquickjs::Promise = ctx.eval(r#"
                (async () => {
                    const {contextId: id, runInContext: run} = host;
                    let release;
                    const ready = new Promise(resolve => { release = resolve; });
                    const a = run(11n, async () => { await ready; return id(); });
                    const b = run(22n, () => ready.then(id));
                    run(33n, release);
                    try { run(44n, () => { throw Error(); }); } catch {}
                    const g = run(55n, () => (async function*() {
                        await Promise.resolve();
                        yield id();
                    })());
                    let denied = false;
                    try { await g.next(); } catch (e) { denied = e instanceof TypeError; }
                    const row = await run(55n, () => g.next());
                    return [id(), await a, await b, denied, row.value, id()].join();
                })()
            "#).unwrap();
            assert_eq!(result.finish::<String>().unwrap(), "0,11,22,true,55,0");
            assert_eq!(current(&ctx), 0);
        });
    }
}
