//! Bottom-up decisions shared by the parser, preflight and read-only executor.
//! A plan describes work, never a resolved target type, address or value.
use super::{Expr, Kind, Reach, Reach::*, register};

#[derive(Debug, Clone, Copy)]
enum Flow {
    Unevaluated, Call, All, Left, MaybeRight, Then, Else, Choice,
}

#[derive(Debug, Clone, Copy)]
pub struct Plan {
    pub value_frame: bool,
    pub type_frame: bool,
    pub explicit: Reach,
    flow: Flow,
    check_first: bool,
    check_second: bool,
    dynamic: bool,
}

// A successful built-in arithmetic operation produces a scalar or pointer.
// An overloaded one is checked at its own node, before reading any operand.
fn may_be_class(x: &Expr) -> bool {
    use Kind::*;
    match &x.kind {
        Literal(_) | Size(_) | SizeType(_) | Call(..) => false,
        Name(s) => !s.strip_prefix('$').is_some_and(register),
        Unary(op, _) => op == "*",
        Binary(op, ..) => matches!(op.as_str(), ".*" | "->*"),
        Cast(_, ty, _) if ty.trim_end().ends_with('*') => false,
        _ => true,
    }
}

impl Plan {
    pub(super) fn build(kind: &Kind) -> Self {
        use Kind::*;
        let flow = match kind {
            Size(_) | SizeType(_) => Flow::Unevaluated,
            Call(..) => Flow::Call,
            Conditional(c, ..) => match c.truth() {
                Some(true) => Flow::Then,
                Some(false) => Flow::Else,
                None => Flow::Choice,
            },
            Binary(op, a, _) if op == "&&" || op == "||" => match a.truth() {
                Some(v) if v == (op == "||") => Flow::Left,
                Some(_) => Flow::All,
                None => Flow::MaybeRight,
            },
            _ => Flow::All,
        };
        let (check_first, check_second) = match kind {
            Index(x, _) | Member(x, true, _) | Conditional(x, ..) => (may_be_class(x), false),
            Binary(op, a, b) if !matches!(flow, Flow::Left)
                && !matches!(op.as_str(), ".*" | "->*" | "@") =>
                (may_be_class(a), may_be_class(b)),
            Cast(mode, ty, x) if !(mode == "static_cast" && ty.ends_with('&')) => (may_be_class(x), false),
            Unary(op, x) if op != "&" => (may_be_class(x), false),
            _ => (false, false),
        };
        let mut dynamic = check_first || check_second;
        let explicit = flow.combine(kind, |x| {
            dynamic |= x.plan.dynamic;
            x.plan.explicit
        });
        // An unevaluated register has a known type. A lexical variable still
        // needs the selected PC to choose its declaration, even inside sizeof.
        let (value_frame, type_frame) = match kind {
            Name(n) => (n.strip_prefix('$').is_none_or(register), !n.starts_with('$')),
            Size(x) => (x.plan.type_frame, x.plan.type_frame),
            Call(f, args) => (!matches!(f.kind, Name(_)) || args.iter().any(|a| a.plan.value_frame),
                              !matches!(f.kind, Name(_)) && (f.plan.type_frame || args.iter().any(|a| a.plan.type_frame))),
            _ => {
                let children = kind.children();
                let value = match (flow, kind) {
                    (Flow::Left, Binary(_, x, _)) => x.plan.value_frame,
                    (Flow::Then, Conditional(_, yes, _)) => yes.plan.value_frame,
                    (Flow::Else, Conditional(_, _, no)) => no.plan.value_frame,
                    _ => children.iter().any(|x| x.plan.value_frame),
                };
                (value, children.iter().any(|x| x.plan.type_frame))
            }
        };
        Self { value_frame, type_frame, explicit, flow, check_first, check_second, dynamic }
    }
}

impl Flow {
    fn combine(self, kind: &Kind, mut reach: impl FnMut(&Expr) -> Reach) -> Reach {
        use Kind::*;
        match (self, kind) {
            (Self::Unevaluated, _) => Never,
            (Self::Call, _) => Always,
            (Self::Left, Binary(_, a, _)) => reach(a),
            (Self::MaybeRight, Binary(_, a, b)) => reach(a).max(reach(b).either(Never)),
            (Self::Then, Conditional(_, a, _)) => reach(a),
            (Self::Else, Conditional(_, _, b)) => reach(b),
            (Self::Choice, Conditional(c, a, b)) => reach(c).max(reach(a).either(reach(b))),
            (_, Unary(_, x) | Member(x, ..) | Cast(_, _, x)) => reach(x),
            (_, Index(a, b) | Binary(_, a, b)) => reach(a).max(reach(b)),
            (_, Array(xs)) => xs.iter().map(reach).max().unwrap_or(Never),
            _ => Never,
        }
    }
}

impl Expr {
    /// Only ask the engine about operands whose current type can introduce
    /// an implicit target call. A purely static subtree takes one branch.
    pub fn bound_calls(&self, class: &mut impl FnMut(&Expr) -> bool) -> Reach {
        use Kind::*;
        let p = self.plan;
        if !p.dynamic || p.explicit == Always { return p.explicit }
        if p.check_first {
            let x = match &self.kind {
                Index(x, _) | Member(x, ..) | Conditional(x, ..) | Binary(_, x, _)
                | Cast(_, _, x) | Unary(_, x) => x,
                _ => unreachable!(),
            };
            if class(x) { return Always }
        }
        if p.check_second && let Binary(_, _, x) = &self.kind && class(x) { return Always }
        p.flow.combine(&self.kind, |x| x.bound_calls(class))
    }

    pub fn calls(&self, implicit: &impl Fn(&Expr) -> bool) -> Reach {
        if !matches!(self.plan.flow, Flow::Unevaluated | Flow::Call) && implicit(self) {
            return Always;
        }
        self.plan.flow.combine(&self.kind, |x| x.calls(implicit))
    }
}
