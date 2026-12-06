use super::super::{
    host::{Reply, Request},
    native_value,
    serde_qjs::Js,
    target::api::{AddressMatch, Location, ModuleOnly},
};
use aidbg_model::{JsInt, ModulePath, SymbolMatch, VAddr};
use rquickjs::{CatchResultExt, Context, Function, Runtime};

fn lookup(address: VAddr) -> Option<AddressMatch> {
    let module = ModulePath {
        path: "/fixture".into(),
    };
    let (relation, offset) = match address.0 {
        0 => return None,
        1 => {
            return Some(AddressMatch::Module {
                address,
                module,
                offset: None,
                r#match: ModuleOnly::Module,
            });
        }
        101 => ("within", 1),
        110 => ("nearest", 10),
        _ => ("exact", 0),
    };
    Some(AddressMatch::Symbol(SymbolMatch {
        name: "fixture".into(),
        address: VAddr(address.0 - offset),
        offset: Some(VAddr(offset)),
        demangled_name: None,
        module: Some(module),
        kind: Some("data".into()),
        size: Some(JsInt::try_from(8).unwrap()),
        section: None,
        r#match: Some(relation.into()),
    }))
}

#[test]
fn symbol_at_public_contract() {
    let rt = Runtime::new().unwrap();
    super::super::files::install(&rt);
    let context = Context::full(&rt).unwrap();
    context.with(|ctx| {
        let api = super::install(&ctx).catch(&ctx).unwrap();
        native_value::install(&ctx, &api).unwrap();
        let inspect = rquickjs::Object::new(ctx.clone()).unwrap();
        super::super::inspection::bind_symbol_at(&inspect, |addr| {
            if addr.0 == 2 { return Err(crate::error("NotSupport: fixture unavailable")); }
            Ok(lookup(addr))
        }).unwrap();
        api.get::<_, Function>("installInspection").unwrap().call::<_, ()>((inspect,)).unwrap();
        let host = Function::new(ctx.clone(), |Js(req): Js<Request>| {
            Js(match req {
                Request::StorageLocation(args) => Reply::StorageLocation(Some(Location {
                    build_id: "abcd".into(), offset: Some(args.address), symbol: None, instance: None,
                })),
                Request::ResolveStorage(args) => Reply::Address(args.offset),
                _ => panic!("unexpected host operation"),
            })
        }).unwrap();
        let generation = Function::new(ctx.clone(), || 1).unwrap();
        api.get::<_, Function>("initialize").unwrap()
            .call::<_, ()>((host, crate::regs::ARCH, generation)).unwrap();
        ctx.eval::<(), _>(r#"
            function check(ok, label) { if (!ok) throw Error(label); }
            let unavailable;
            try { dbg.symbolAt(2n); } catch (e) { unavailable = e; }
            check(unavailable?.name === "NotSupport" && unavailable.message === "fixture unavailable", "host error");
            const max = 0xffffffffffffffffn;
            const exact = dbg.symbolAt(max);
            check(exact.match === "exact" && exact.address === max && exact.offset === 0n, "exact");
            check(exact.name === "fixture" && exact.size === 8 && exact.module.path === "/fixture", "fields");
            check(exact.demangledName === undefined && exact.annotation === undefined, "optional");
            check(Object.isFrozen(exact), "frozen symbol");
            for (const [address, relation] of [[101n, "within"], [110n, "nearest"]]) {
                const hit = dbg.symbolAt(address);
                check(hit.match === relation && hit.address === 100n && hit.offset === address - 100n, relation);
            }
            const mod = dbg.symbolAt(1n);
            check(mod.match === "module" && mod.address === 1n && mod.module.path === "/fixture", "module");
            check(mod.offset === undefined && !("name" in mod) && Object.isFrozen(mod), "module fields");
            check(dbg.symbolAt(0n) === null, "missing");
            for (const addr of [1, "0x1", -1n, max + 1n]) {
                let rejected = false;
                try { dbg.symbolAt(addr); } catch (e) { rejected = e instanceof RangeError; }
                check(rejected, "invalid address " + addr);
            }
            m.annotate({buildId:"abcd", offset:100n}, m.u8());
            const tagged = dbg.symbolAt(100n);
            check(tagged.annotation.offset === 100n && tagged.annotation.buildId === "abcd", "annotation");
            check(Object.isFrozen(tagged) && dbg.symbolAt(101n).annotation === undefined, "annotation scope");
        "#).catch(&ctx).unwrap();
    });
}
