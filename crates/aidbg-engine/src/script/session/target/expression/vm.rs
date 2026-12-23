//! Register execution for prepared assignments and conditions. The scalar
//! prefix only inspects immediate values. Any guard miss can restart in the
//! full evaluator without replaying a target read or a variable write.
use super::*;
use aidbg_expr::bytecode::{Expression, Op};

pub(super) enum Output<'a> {
    Scalar(N),
    Load { site:u8, base:u8, name:&'a str, access:AccessPath<'a> },
}

pub(super) enum AccessPath<'a> {
    Index(i128),
    Member { arrow:bool, key:&'a String },
}

pub(super) fn operand<'a>(expr: &'a Prepared<'_>, vars: &Bindings, budget: LoopBudget) -> Result<Option<Output<'a>>> {
    let result = run(expr,vars);
    // A guard miss can turn even a compiled scalar into a target read.
    if !matches!(result, Some(Output::Scalar(_))) {
        budget.check().map_err(error)?;
    }
    Ok(result)
}

pub(super) fn run<'a>(expr: &'a Prepared<'_>, vars: &Bindings) -> Option<Output<'a>> {
    let program = expr.program()?;
    // Register reuse is bounded by the expression nesting depth. Keep the
    // common one- and two-register case cheap, without allocating a Vec.
    match program.registers {
        0..=4 => execute::<4>(program,vars),
        5..=33 => execute::<33>(program,vars),
        _ => None,
    }
}

fn execute<'a,const R: usize>(program: &'a Expression, vars: &Bindings) -> Option<Output<'a>> {
    use Op::*;
    let mut regs = [N::I32(0); R];
    let mut pc=0;
    while let Some(ins) = program.code.next(&mut pc) {
        let a = ins.a as usize;
        regs[a] = match ins.op {
            LoadSlot => vars.immediate(&program.slots[ins.bx() as usize])?,
            LoadSmall => N::I32(ins.bx() as i32),
            LoadInt => N::I32(ins.extra as i32),
            Index | Field | Arrow => {
                let location=program.location.as_ref()?;
                let access=match ins.op {
                    Index => AccessPath::Index(regs[ins.b as usize].integer()?),
                    _ => AccessPath::Member { arrow:ins.op==Arrow, key:location.field.as_ref()? },
                };
                return Some(Output::Load { site:ins.c, base:ins.extra as u8, name:&location.base, access });
            }
            Not => N::I32(i32::from(!regs[ins.b as usize].truth())),
            Neg => arithmetic("-",N::I32(0),regs[ins.b as usize]).ok()?,
            Invert => arithmetic("^",regs[ins.b as usize],N::I32(-1)).ok()?,
            op => {
                let x = regs[ins.b as usize];
                let y = if op == AddSmall { N::I32(ins.c.into()) } else { regs[ins.c as usize] };
                binary(op,x,y)?
            }
        };
    }
    Some(Output::Scalar(regs[0]))
}

fn binary(op: Op, x:N, y:N) -> Option<N> {
    use Op::*;
    // Specialize the loop counter operations. Guard failure (including
    // signed overflow) goes back through normal C diagnostics.
    if let (N::I32(a),N::I32(b))=(x,y) {
        match op {
            Add | AddSmall => return a.checked_add(b).map(N::I32),
            Sub => return a.checked_sub(b).map(N::I32),
            Lt => return Some(N::I32((a<b) as i32)),
            Le => return Some(N::I32((a<=b) as i32)),
            Gt => return Some(N::I32((a>b) as i32)),
            Ge => return Some(N::I32((a>=b) as i32)),
            Eq => return Some(N::I32((a==b) as i32)),
            Ne => return Some(N::I32((a!=b) as i32)),
            _ => {}
        }
    }
    if (matches!(x,N::Pointer(_)) || matches!(y,N::Pointer(_)))
        && !matches!(op,Eq|Ne|Lt|Le|Gt|Ge) { return None; }
    let operator = match op {
        Add | AddSmall => "+", Sub => "-", Mul => "*", Div => "/", Rem => "%",
        Lt => "<", Le => "<=", Gt => ">", Ge => ">=", Eq => "==", Ne => "!=",
        BitAnd => "&", BitOr => "|", BitXor => "^", Shl => "<<", Shr => ">>",
        _ => unreachable!("non-arithmetic instruction"),
    };
    match arithmetic(operator,x,y).ok()? {
        N::Bool(b) => Some(N::I32(b as i32)),
        n => Some(n),
    }
}

impl Reader<'_> {
    pub(super) fn read_operand(&mut self, e:&Expr, result:Option<&Output<'_>>) -> Result<Val> {
        let Some(Output::Load { site, base, name, access }) = result else { return self.read(e); };
        let (site,base)=(*site,*base);
        // Check possible operator[] or operator-> before reading any operand.
        // Direct dot access to an aggregate is allowed.
        if Instant::now() >= self.deadline { return Err(error("expression read budget exceeded")); }
        if !matches!(access,AccessPath::Member { arrow:false,.. })
            && self.root(base,name,true)?.aggregate() {
            return Err(error(format!("{DENIED}: C++ operator or conversion")));
        }
        let value = self.root(base,name,false)?;
        match access {
            AccessPath::Index(offset) => {
                if value.aggregate() { return Err(error(format!("{DENIED}: overloaded operator[]"))); }
                self.deref(site,value,*offset,false)
            }
            AccessPath::Member { arrow,key } => {
                let obj = if *arrow {
                    if value.aggregate() { return Err(error(format!("{DENIED}: overloaded operator->"))); }
                    self.deref(site,value,0,false)?
                } else { value };
                self.member(site,obj,key)
            }
        }
    }
}
