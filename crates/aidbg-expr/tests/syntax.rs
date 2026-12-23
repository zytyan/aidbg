use aidbg_expr::*;
#[test]
fn references() {
    for data in [
        include_str!("../cases/c.tsv"),
        include_str!("../cases/cpp.tsv"),
    ] {
        for line in data.lines().skip(1) {
            let row: Vec<_> = line.split('\t').collect();
            let (verb, s) = row[2].split_once(' ').unwrap();
            if verb == "printf" {
                arguments(s).unwrap();
                continue;
            }
            let ast = parse(s.strip_prefix("/o ").unwrap_or(s))
                .unwrap_or_else(|err| panic!("{line}: {err}"));
            if row[1] == "unevaluated" && verb == "p" {
                ast.check(Access::Read).unwrap()
            }
        }
    }
}
#[test]
fn effects() {
    for (s, r) in [
        ("0 && f()", Reach::Never),
        ("sizeof(f())", Reach::Never),
        ("flag && f()", Reach::Conditional),
        ("flag ? f() : g()", Reach::Always),
    ] {
        assert_eq!(parse(s).unwrap().calls(&|_| false), r);
    }
    for s in [
        "f(x++)",
        "0 && (x = 2)",
        "a+=1",
        "x--",
        "--*p",
        "f(g())",
        "f()+2",
    ] {
        assert!(
            parse(s).and_then(|a| a.check(Access::AllowCalls)).is_err(),
            "{s}"
        );
    }
    for s in ["0 && f()", "1 ? 2 : f()", "sizeof(f())"] {
        parse(s).unwrap().check(Access::Read).unwrap()
    }
    for s in ["(*p)()", "f()", "f()+1", "a ? f() : g()"] {
        assert!(parse(s).unwrap().check(Access::Read).is_err())
    }
    assert!(matches!(
        parse_with_types("(T)*p", &|n| n == "T").unwrap().kind,
        Kind::Cast(..)
    ));
    assert!(matches!(parse("(fd)*2").unwrap().kind, Kind::Binary(..)));
}
#[test]
fn command_boundaries_and_format_limits() {
    let plan = batch(r#"set $p = conns[$i]; printf "state=%d; $ignored", $p->state"#).unwrap();
    assert_eq!(plan.reads, ["i"]);
    assert_eq!(plan.writes, ["p"]);
    for bad in [
        r#""%n",&x"#,
        r#""%10000000d",x"#,
        r#""%.60000s",x"#,
        r#""%d",1,2"#,
        r#""%d",f()"#,
    ] {
        assert!(printf::parse(bad).is_err(), "{bad}");
    }
    let plan = printf::parse(r#""%#08x %ui %lld %%\n",1,2,-1"#).unwrap();
    let s = plan
        .render(|i, _, _| Ok([1, 2, u64::MAX][i].to_string()))
        .unwrap();
    assert_eq!(s, "0x000001 2i -1 %\n");
    assert!(parse(&"(".repeat(500)).is_err());
    assert!(parse(&"1+".repeat(10000)).is_err());
}
#[test]
fn observed_entries_have_explicit_policy() {
    let mut count = 0;
    for line in include_str!("../cases/observed.tsv").lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let mut text = fields[5].to_owned();
        while let Some(i) = text.find("${") {
            let end = i + text[i..].find('}').unwrap();
            let value = if &text[i..=end] == "${field}" {
                "rbytes"
            } else {
                "1"
            };
            text.replace_range(i..=end, value);
        }
        let cmd = if fields[1] == "eval" {
            format!("p {text}")
        } else {
            text
        };
        let result = batch(&cmd);
        if cmd.starts_with("set *") || cmd.starts_with("set {") {
            assert!(assignment(&cmd[4..]).is_err());
        } else if cmd.starts_with("call (void*)malloc(") {
            // An outer return cast cannot stand in for a verified prototype.
            assert_eq!(result.err().as_deref(), Some(CALL_FORM), "{line}");
        } else if let Err(reason) = result {
            assert!(
                reason.contains(DENIED) || reason.contains(WRITE),
                "{line}: {reason}"
            );
        }
        count += 1;
    }
    assert_eq!(count, 485)
}
