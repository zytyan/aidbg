//! Native backing for the short-lived script APIs. A bound method retains only
//! the private state. Keeping the cache on the public handle avoids an RC cycle.
use rquickjs::{
    Class, Ctx, Function, JsLifetime, Object, Result, Value,
    class::{JsClass, Readable, Trace, Tracer, Writable},
    function::{Constructor, This},
    object::Accessor,
};

#[cfg(test)]
thread_local! {
    pub(super) static THREAD_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

struct State<'js> {
    id: Value<'js>,
    generation: Value<'js>,
    thread: Option<(Value<'js>, Value<'js>)>, // identity and callback
}

unsafe impl<'js> JsLifetime<'js> for State<'js> {
    type Changed<'to> = State<'to>;
}

impl<'js> Trace<'js> for State<'js> {
    fn trace<'a>(&self, tracer: Tracer<'a, 'js>) {
        self.id.trace(tracer);
        self.generation.trace(tracer);
        self.thread.trace(tracer);
    }
}

impl<'js> JsClass<'js> for State<'js> {
    const NAME: &'static str = "ApiState";
    type Mutable = Readable;

    fn constructor(_: &Ctx<'js>) -> Result<Option<Constructor<'js>>> {
        Ok(None)
    }
}

type StateRef<'js> = Class<'js, State<'js>>;
type Binding<'js> = (Function<'js>, Value<'js>);

struct Handle<'js> {
    thread: bool,
    state: StateRef<'js>,
    // Most requests read zero or one method (typically fmt.gdb).
    first: Option<Binding<'js>>,
    rest: Vec<Binding<'js>>,
}

unsafe impl<'js> JsLifetime<'js> for Handle<'js> {
    type Changed<'to> = Handle<'to>;
}

impl<'js> Trace<'js> for Handle<'js> {
    fn trace<'a>(&self, tracer: Tracer<'a, 'js>) {
        self.state.trace(tracer);
        self.first.trace(tracer);
        self.rest.trace(tracer);
    }
}

impl<'js> JsClass<'js> for Handle<'js> {
    const NAME: &'static str = "ApiHandle";
    type Mutable = Writable;

    fn constructor(_: &Ctx<'js>) -> Result<Option<Constructor<'js>>> {
        Ok(None)
    }
}

fn cached<'js>(handle: Class<'js, Handle<'js>>, factory: Function<'js>) -> Result<Value<'js>> {
    let state = {
        let data = handle.borrow();
        if let Some((_, value)) = data.first.iter().chain(&data.rest).find(|(f, _)| f == &factory) {
            return Ok(value.clone());
        }
        data.state.clone()
    };
    // Release the borrow before entering JS, including for a possible GC.
    let value: Value = factory.call((state,))?;
    let mut data = handle.borrow_mut();
    let entry = (factory, value.clone());
    if data.first.is_none() {
        data.first = Some(entry);
    } else {
        data.rest.push(entry);
    }
    Ok(value)
}

pub(super) fn install<'js>(ctx: &Ctx<'js>, api: &Object<'js>) -> Result<()> {
    let output = Object::new_proto(ctx.clone(), None)?;
    let thread: Object = api.get("threadStatePrototype")?;
    for (proto, key) in [(&output, "id"), (&thread, "tid")] {
        proto.prop(key, Accessor::from(|this: This<StateRef<'js>>| this.borrow().id.clone()))?;
        proto.prop("generation", Accessor::from(|this: This<StateRef<'js>>| this.borrow().generation.clone()))?;
    }
    thread.prop("identity", Accessor::from(|this: This<StateRef<'js>>| {
        this.borrow().thread.as_ref().map(|(identity, _)| identity.clone())
    }))?;
    thread.prop("callback", Accessor::from(|this: This<StateRef<'js>>| {
        this.borrow().thread.as_ref().map(|(_, callback)| callback.clone())
    }))?;
    let native = Object::new_proto(ctx.clone(), None)?;
    native.set("output", Function::new(ctx.clone(), |proto, id, generation| {
        Class::instance_proto(State { id, generation, thread: None }, proto)
    })?)?;
    native.set("thread", Function::new(ctx.clone(), |proto, id, generation, identity, callback| {
        #[cfg(test)]
        THREAD_COUNT.set(THREAD_COUNT.get() + 1);
        Class::instance_proto(State { id, generation, thread: Some((identity, callback)) }, proto)
    })?)?;
    native.set("handle", Function::new(ctx.clone(), |proto, state, thread| {
        Class::instance_proto(Handle { state, thread, first: None, rest: Vec::new() }, proto)
    })?)?;
    native.set("threadId", Function::new(ctx.clone(), |value: Object<'js>| {
        if let Some(handle) = value.as_class::<Handle>() {
            let data = handle.borrow();
            if data.thread {
                return data.state.borrow().id.clone();
            }
        }
        Value::new_undefined(value.ctx().clone())
    })?)?;
    native.set("state", Function::new(ctx.clone(), |handle: Class<'js, Handle<'js>>| {
        handle.borrow().state.clone()
    })?)?;
    native.set("cached", Function::new(ctx.clone(), cached)?)?;
    api.get::<_, Function>("installApi")?.call((native, output))
}
