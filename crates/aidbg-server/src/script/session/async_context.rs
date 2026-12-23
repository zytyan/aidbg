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
    pub selected: Option<i32>,
    // Pinned batches and unqualified GDB commands share a frame per member.
    pub frames: BTreeMap<i32, usize>,
    pub members: BTreeMap<i32, u64>,
    pub signal_pending: bool,
    // Unqualified batches share this callback's selection. Explicit handles
    // can independently await one batch per thread.
    pub pending: BTreeMap<Option<i32>,gdb::PendingBatch>,
    owner: Enter,
    generation: u64,
}

#[derive(Default)]
pub(super) struct Scopes {
    next: u64,
    active: BTreeMap<u64, Scope>,
}

impl Scopes {
    pub fn clear(&mut self) { self.active.clear(); }
    pub fn close_callback(&mut self, rows:&[u64]) {
        self.active.retain(|_,s|s.owner.sequence.is_none_or(|seq|!rows.contains(&seq)));
    }
    pub fn revoke(&mut self, tid:i32) { self.active.retain(|_,scope| !scope.members.contains_key(&tid)); }
    pub fn close_pause(&mut self, id:u64) { self.active.retain(|_,s|s.owner.pause != Some(id)); }
    pub fn close(&mut self, id:u64) { self.active.remove(&id); }
    pub fn get(&mut self, id:u64) -> Result<&mut Scope> {
        self.active.get_mut(&id).ok_or_else(|| error("The callback no longer controls this stop"))
    }
}

impl State {
    fn owns(&self, entry:&Enter) -> bool {
        match (entry.pause, entry.sequence) {
            (Some(id), None) => self.pause.as_ref().is_some_and(|p|
                p.id == id && p.threads.tids.first() == Some(&entry.tid)),
            (None, Some(seq)) => self.dispatches.get(&entry.tid).is_some_and(|rows| rows.contains(&seq)),
            _ => false,
        }
    }

    pub(super) fn open_context(&mut self, owner:Enter) -> Result<u64> {
        if !self.owns(&owner) { return Err(error("No matching controlled callback")); }
        let target = self.target.as_ref().ok_or_else(no_target)?;
        let mut members = BTreeMap::new();
        let selected = if let Some(p) = self.pause.as_ref().filter(|_|owner.pause.is_some()) {
            for (&tid, &identity) in p.threads.tids.iter().zip(p.threads.identities()) {
                if target.inspect_identity(tid)? != identity {
                    return Err(error("Callback thread changed"));
                }
                members.insert(tid, identity);
            }
            p.single.then_some(owner.tid)
        } else {
            members.insert(owner.tid, target.inspect_identity(owner.tid)?);
            Some(owner.tid)
        };
        let signal_pending = owner.sequence.and_then(|seq|self.events.row(seq))
            .is_some_and(|e| e.signal_number.is_some());
        // Timer closures can outlive a scope. Never recycle an ID.
        if self.contexts.next == u64::MAX { return Err(error("Callback IDs exhausted")); }
        self.contexts.next += 1;
        let id = self.contexts.next;
        self.contexts.active.insert(id, Scope {
            selected, members, frames: BTreeMap::new(), signal_pending, owner, generation:self.generation, pending:BTreeMap::new(),
        });
        Ok(id)
    }

    pub(super) fn check_context(&mut self, id:u64, requested:Option<i32>) -> Result<Option<i32>> {
        let scope = self.contexts.active.get(&id).ok_or_else(||error("The callback no longer controls this stop"))?;
        if self.generation != scope.generation || !self.owns(&scope.owner) {
            return Err(error("Callback target or thread changed"));
        }
        let tid = requested.or(scope.selected);
        if let Some(tid) = tid {
            let identity = scope.members.get(&tid).ok_or_else(||error("Thread outside this callback"))?;
            if self.target.as_mut().ok_or_else(no_target)?.inspect_identity(tid)? != *identity {
                return Err(error("Callback thread changed"));
            }
        }
        Ok(tid)
    }

}

// Script IDs start at zero. QuickJS reserves origin zero for unrelated jobs.
// The tag is independent of control grants and is never exposed to JS.
pub(super) fn with_origin<T>(ctx: &Ctx<'_>, script: u64, f: impl FnOnce() -> T) -> T {
    // SAFETY: evaluation and job pumping run on the owner thread, and this
    // guard is destroyed before the context can go away.
    struct Restore(*mut qjs::JSRuntime, u64);
    impl Drop for Restore {
        fn drop(&mut self) { unsafe { qjs::JS_SwapJobOrigin(self.0, self.1); } }
    }
    let rt = unsafe { qjs::JS_GetRuntime(ctx.as_raw().as_ptr()) };
    let _restore = Restore(rt, unsafe { qjs::JS_SwapJobOrigin(rt, script + 1) });
    f()
}

pub(super) fn pending_origin(ctx: &Ctx<'_>) -> Option<u64> {
    // SAFETY: the session polls and runs the next job without yielding.
    unsafe { qjs::JS_PendingJobOrigin(qjs::JS_GetRuntime(ctx.as_raw().as_ptr())) }.checked_sub(1)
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
    fn job_origin_follows_each_subscriber_not_the_resolver() {
        let rt = rquickjs::Runtime::new().unwrap();
        let js = rquickjs::Context::full(&rt).unwrap();
        js.with(|ctx| {
            ctx.eval::<(), _>("globalThis.ready = new Promise(r => globalThis.release = r);").unwrap();
            for id in [0, 7] {
                with_origin(&ctx, id, || {
                    ctx.eval::<(), _>("void ready.then(() => { Promise.resolve().then(() => {}); })").unwrap();
                });
            }
            with_origin(&ctx, 42, || ctx.eval::<(), _>("release()").unwrap());
            ctx.eval::<(), _>("void Promise.resolve().then(() => {})").unwrap();
            for expected in [Some(0), Some(7), None, Some(0), Some(7)] {
                assert_eq!(pending_origin(&ctx), expected);
                assert!(ctx.execute_pending_job());
                assert_eq!(current(&ctx), 0);
            }
            assert!(!ctx.execute_pending_job());
        });
    }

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
