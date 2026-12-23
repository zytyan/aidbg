use aidbg_expr::{Access, Kind, batch, syntax, syntax_with_types};
use std::sync::Arc;

#[test]
fn only_standalone_call_can_dispatch() {
    assert_eq!(batch("call fn($i)").unwrap().reads, ["i"]);
    for command in ["p fn(1)", "call fn(other())", "thread apply all call fn(1)",
                    "p 1; call fn(1)", "call fn(1)\np 2"] {
        assert!(batch(command).is_err(), "{command}");
    }
    assert!(batch("whatis fn(1)").is_ok());
}

#[test]
fn shares_syntax_without_sharing_context_or_call_permission() {
    let tree = syntax("conns[$i]->rbytes").unwrap();
    let plan = batch("p conns[$i]->rbytes").unwrap();
    assert_eq!(plan.reads, ["i"]);
    let other = std::thread::spawn(|| syntax_with_types("conns[$i]->rbytes", &|_| panic!()).unwrap())
        .join().unwrap();
    assert!(Arc::ptr_eq(&tree, &other));
    assert!(tree.needs_frame);

    let text = "(CastType)*p";
    assert!(matches!(syntax(text).unwrap().root.kind, Kind::Binary(..)));
    let cast = syntax_with_types(text, &|name| name == "CastType").unwrap();
    assert!(matches!(cast.root.kind, Kind::Cast(..)));
    assert!(Arc::ptr_eq(&cast, &syntax_with_types(text, &|_| true).unwrap()));
    assert!(matches!(syntax(text).unwrap().root.kind, Kind::Binary(..)));

    let size = "sizeof(context)";
    assert!(!syntax_with_types(size, &|_| true).unwrap().needs_frame);
    assert!(syntax_with_types(size, &|_| false).unwrap().needs_frame);
    let expr = "sizeof(T) + sizeof(U) + sizeof(T)";
    let _ = syntax_with_types(expr, &|_| true).unwrap();
    let asked = std::cell::RefCell::new(Vec::new());
    let changed = syntax_with_types(expr, &|n| {
        asked.borrow_mut().push(n.to_string());
        n == "T"
    }).unwrap();
    assert_eq!(asked.into_inner(), ["T", "U"]);
    assert!(changed.needs_frame);

    let call = syntax("compute(1)").unwrap();
    call.check(Access::AllowCalls).unwrap();
    assert!(syntax("compute(1)").unwrap().check(Access::Read).is_err());
    let skipped = syntax("0 && compute(x)").unwrap();
    assert!(!skipped.needs_frame);
    skipped.check(Access::Read).unwrap();
    assert!(syntax("f(g())").unwrap().check(Access::AllowCalls).is_err());
}

#[test]
fn concurrent_parses_share_the_same_resolved_tree() {
    // Both readers miss the cache before either finishes resolving the typedef.
    let barrier = std::sync::Barrier::new(2);
    let parse = || syntax_with_types("(ConcurrentType)*p", &|name| {
        assert_eq!(name, "ConcurrentType");
        barrier.wait();
        true
    }).unwrap();
    std::thread::scope(|scope| {
        let peer = scope.spawn(parse);
        let tree = parse();
        assert!(Arc::ptr_eq(&tree, &peer.join().unwrap()));
    });
}

#[test]
fn plans_frame_access_before_stopping_a_thread() {
    for (text, value, ty) in [
        ("$pc", true, false),
        ("sizeof($pc)", false, false),
        ("sizeof(local)", true, true),
        ("sizeof(f(local))", false, false),
        ("0 && *ptr", false, true),
        ("1 || *ptr", false, true),
        ("false ? local : $bound", false, true),
        ("$bound ? local : 1", true, true),
        ("((int *)$addr)[3]", false, false),
    ] {
        let t = syntax(text).unwrap();
        assert_eq!((t.root.plan.value_frame, t.root.plan.type_frame), (value, ty), "{text}");
    }
}

#[test]
fn plans_only_reachable_implicit_call_checks() {
    use aidbg_expr::Reach::*;
    for text in ["sizeof(obj + obj)", "0 && obj[0]", "1 ? 5 : obj->x", "s.field", "1 + 2 * 3"] {
        let e = syntax(text).unwrap();
        assert_eq!(e.root.bound_calls(&mut |_| panic!("unexpected type query for {text}")), Never);
    }
    for (text, expected) in [
        ("obj[0]", Always), ("obj->x", Always), ("1 + obj", Always),
        ("flag ? obj[0] : 1", Conditional), ("flag ? obj[0] : f()", Always),
        ("flag && obj[0]", Conditional), ("1 && obj[0]", Always),
    ] {
        let e = syntax(text).unwrap();
        assert_eq!(e.root.bound_calls(&mut |x| matches!(&x.kind, Kind::Name(s) if s == "obj")),
                   expected, "{text}");
    }
    let text = "a.x + b.y + c.z + d.w";
    let e = syntax(text).unwrap();
    let mut probes = Vec::new();
    let reach = e.root.bound_calls(&mut |x| { probes.push(&text[x.span.clone()]); false });
    probes.sort();
    assert_eq!(reach, Never);
    assert_eq!(probes, ["a.x", "b.y", "c.z", "d.w"]);
}

#[test]
fn prepared_operands_preserve_read_checks_and_type_dependencies() {
    use aidbg_expr::Prepared;
    let args = Prepared::arguments("conns[$i]->rbytes, (T)*p, 0 && f()").unwrap();
    assert_eq!(args[0].source(), "conns[$i]->rbytes");
    assert!(args[0].unambiguous().is_some());
    assert!(args[1].unambiguous().is_none());
    assert!(!args[2].unambiguous().unwrap().needs_frame);
    assert!(Prepared::arguments("1, f()").is_err());
    assert!(Prepared::read("visits++").is_err());
    assert!(aidbg_expr::printf::parse(r#""%d" + 1, i"#).is_err());
}
