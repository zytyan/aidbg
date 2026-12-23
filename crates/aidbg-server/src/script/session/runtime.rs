use rquickjs::{Ctx, Module, Object};
pub(super) const MODULES: &[(&str, &str)] = &[
    ("aidbg:runtime/index", include_str!("runtime/index.js")),
    ("aidbg:runtime/api", include_str!("runtime/api.js")),
    ("aidbg:runtime/bridge", include_str!("runtime/bridge.js")),
    ("aidbg:runtime/value", include_str!("runtime/value.js")),
    ("aidbg:runtime/expressions", include_str!("runtime/expressions.js")),
    ("aidbg:runtime/format", include_str!("runtime/format.js")),
    ("aidbg:runtime/timers", include_str!("runtime/timers.js")),
    ("aidbg:runtime/console", include_str!("runtime/console.js")),
    ("aidbg:runtime/dbg", include_str!("runtime/dbg.js")),
    ("aidbg:runtime/memory", include_str!("runtime/memory.js")),
    (
        "aidbg:runtime/dwarf_types",
        include_str!("runtime/dwarf_types.js"),
    ),
    ("aidbg:runtime/types", include_str!("runtime/types.js")),
    (
        "aidbg:runtime/value_format",
        include_str!("runtime/value_format.js"),
    ),
    (
        "aidbg:runtime/stl_previews",
        include_str!("runtime/stl_previews.js"),
    ),
];
pub(super) fn install<'js>(ctx: &Ctx<'js>) -> rquickjs::Result<Object<'js>> {
    let (module, ready) = Module::declare(ctx.clone(), MODULES[0].0, MODULES[0].1)?.eval()?;
    ready.finish::<()>()?;
    let api = module.get("default")?;
    super::native_api::install(ctx, &api)?;
    Ok(api)
}

#[test]
fn install_failure_and_private_imports() {
    let runtime = rquickjs::Runtime::new().unwrap();
    let context = rquickjs::Context::full(&runtime).unwrap();
    context.with(|ctx| {
        assert!(install(&ctx).is_err());
        ctx.catch();
    });
    drop(context);
    for _ in 0..2 {
        let runtime = rquickjs::Runtime::new().unwrap();
        super::files::install(&runtime);
        rquickjs::Context::full(&runtime).unwrap().with(|ctx| {
            install(&ctx).unwrap();
            assert!(
                Module::evaluate(ctx.clone(), "user", "import 'aidbg:runtime/index'")
                    .and_then(|p| p.finish::<()>())
                    .is_err()
            );
            ctx.catch();
        });
    }
}

#[cfg(test)]
mod symbol_tests;

#[cfg(test)]
mod thread_tests;
