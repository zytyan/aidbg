//! Recognize loops whose first assignment visits every slot exactly once.
//! Keep the original control flow. Only the indexed operand gets a read plan.
use super::*;
use aidbg_expr::{Expr, Kind, bytecode::decimal};

fn number(e:&Expr) -> Option<i32> {
    let Kind::Literal(s) = &e.kind else { return None };
    decimal(s)
}

fn name(e:&Expr) -> Option<&str> {
    let Kind::Name(s) = &e.kind else { return None };
    s.strip_prefix('$')
}

fn assignment<'a,'s>(step:&'s Step<'a>) -> Option<&'s inspect::Assignment<'a>> {
    let Step::Command(cmd) = step else { return None };
    let Op::Set(a) = &cmd.op else { return None };
    Some(a)
}

fn plan(steps:&[Step<'_>], pc:usize) -> Option<ArrayScan> {
    let Step::Test(condition, end) = &steps[pc] else { return None };
    let end = *end;
    if end < pc+4 || !matches!(steps[end-1],Step::Jump(to) if to==pc) { return None; }
    let init = assignment(steps.get(pc.checked_sub(1)?)?)?;
    let index = init.key;
    let start = number(&init.value.unambiguous()?.root)?;
    let Kind::Binary(op,lhs,rhs) = &condition.unambiguous()?.root.kind else { return None };
    if name(lhs)? != index { return None; }
    let limit = match op.as_str() {
        "<" => number(rhs)?,
        "<=" => number(rhs)?.checked_add(1)?,
        _ => return None,
    };
    if limit <= start || limit-start > 65536 { return None; }
    let inc = assignment(&steps[end-2])?;
    let Kind::Binary(add,x,one) = &inc.value.unambiguous()?.root.kind else {return None};
    if inc.key!=index || add!="+" || name(x)?!=index || number(one)?!=1 { return None; }

    let site = pc+1;
    let load = assignment(&steps[site])?;
    let Kind::Index(base,subscript) = &load.value.unambiguous()?.root.kind else { return None };
    let Kind::Name(base) = &base.kind else { return None };
    if name(subscript)?!=index { return None; }
    let pointer = base.strip_prefix('$');
    if pointer.is_some_and(|p| p==index || p.is_empty() || p.starts_with('$')
        || p.as_bytes()[0].is_ascii_digit() || aidbg_expr::register(p)) { return None; }

    // No early exit, nested loop, continue, thread/frame switch, or write to
    // either the induction variable or a pointer held in a convenience slot.
    for step in &steps[site..end-2] {
        match step {
            Step::Command(cmd) => match &cmd.op {
                Op::Set(a) if a.key!=index && Some(a.key)!=pointer => (),
                Op::Print(..) | Op::Printf(..) => (),
                _ => return None,
            },
            Step::Test(_,to) if *to <= end-2 => (),
            _ => return None,
        }
    }
    Some(ArrayScan { site, start, end:limit })
}

pub(super) fn plans(steps:&[Step<'_>]) -> Vec<ArrayScan> {
    (1..steps.len()).filter_map(|pc| plan(steps,pc)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn planned(src:&str) -> Option<ArrayScan> {
        let program = compile(&crate::tests::FakeBackend::scripted(),src).unwrap();
        program.commands.iter().find_map(|cmd| match &cmd.op {
            Op::Set(a) => a.value.program()?.location.as_ref()?.scan,
            _ => None,
        })
    }

    #[test]
    fn only_bounded_unit_stride_scans_are_planned() {
        let src = "set $i=7; while $i<=10; set $c=$p[$i]; if $c; p $c; end; set $i=$i+1; end";
        let plan = planned(src).unwrap();
        assert_eq!((plan.start,plan.end,plan.site),(7,11,2));
        assert!(planned(&src.replace("$p","conns")).is_some());
        for (from,to) in [
            ("<=10","<7"), ("<=10","<$n"), ("<=10","<=2147483647"),
            ("<=10","<100000"), ("$i=7","$i=$start"), ("$i+1","$i+2"),
            ("$p[$i]","$p[$i+1]"), ("p $c","loop_break"), ("p $c","loop_continue"),
            ("p $c","set $p=$c"), ("p $c","set $i=10"), ("$p[$i]","$1[$i]"),
        ] {
            let input = src.replace(from,to);
            assert!(planned(&input).is_none(),"{input}");
        }
    }
}
