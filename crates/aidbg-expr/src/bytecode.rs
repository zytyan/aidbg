//! Private, in-process instruction format shared by the GDB front end and
//! expression evaluator. PC and relative displacements count 32-bit words.
use crate::{Expr, Kind};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Instant;

/// Shared by the command dispatcher and the guarded expression evaluator.
/// An absent deadline leaves ordinary, non-looping batches unchanged.
#[derive(Clone, Copy, Default)]
pub struct LoopBudget(pub Option<Instant>);

impl LoopBudget {
    #[inline]
    pub fn check(self) -> Result<(), &'static str> {
        if self.0.is_some_and(|end| Instant::now() >= end) {
            Err("GDB loop budget exceeded (250 ms). Narrow the range or split the scan into smaller batches.")
        } else {
            Ok(())
        }
    }
}

macro_rules! opcodes {
    ($($op:ident),* ; $($ext:ident),*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[repr(u8)]
        pub enum Op { $($op,)* $($ext,)* }
        impl Op {
            pub const fn words(self) -> usize {
                if cfg!(feature="wide-bytecode") || matches!(self, $(Self::$ext)|*) { 2 } else { 1 }
            }
            fn decode(raw: u8) -> Self {
                match raw {
                    $(x if x == Self::$op as u8 => Self::$op,)*
                    $(x if x == Self::$ext as u8 => Self::$ext,)*
                    _ => unreachable!("only the encoder constructs code"),
                }
            }
        }
    }
}

opcodes! {
    Command, Apply, Jump,
    LoadSlot, LoadSmall, Add, Sub, Mul, Div, Rem, Eq, Ne, Lt, Le, Gt, Ge,
    BitAnd, BitOr, BitXor, Shl, Shr, Neg, Not, Invert, AddSmall;
    Test, LoadInt, Index, Field, Arrow
}

#[derive(Clone, Copy, Debug)]
pub struct Instruction {
    pub op: Op,
    pub a: u8,
    pub b: u8,
    pub c: u8,
    pub extra: u32,
}
impl Instruction {
    pub fn abc(op: Op, a: u8, b: u8, c: u8) -> Self {
        Self { op, a, b, c, extra: 0 }
    }
    pub fn abx(op: Op, a: u8, bx: u16) -> Self {
        let [b,c] = bx.to_le_bytes();
        Self::abc(op,a,b,c)
    }
    pub fn bx(self) -> u16 { u16::from_le_bytes([self.b,self.c]) }
    pub fn jump(delta: i32) -> Option<Self> {
        if !(-(1<<23)..(1<<23)).contains(&delta) { return None; }
        let [a,b,c,_] = delta.to_le_bytes();
        Some(Self::abc(Op::Jump,a,b,c))
    }
    pub fn displacement(self) -> i32 {
        match self.op {
            Op::Jump => i32::from_le_bytes([0,self.a,self.b,self.c]) >> 8,
            Op::Test => self.extra as i32,
            _ => unreachable!(),
        }
    }
}

#[derive(Debug)]
pub struct Code(Box<[u32]>);
impl Code {
    pub fn encode(ir: &[Instruction]) -> Self {
        let mut words = Vec::with_capacity(ir.iter().map(|i| i.op.words()).sum());
        for &Instruction { op,a,b,c,extra } in ir {
            words.push(u32::from_le_bytes([op as u8,a,b,c]));
            if op.words() == 2 { words.push(extra); } else { assert_eq!(extra,0); }
        }
        Self(words.into_boxed_slice())
    }
    pub fn words(&self) -> usize { self.0.len() }
    #[inline]
    pub fn next(&self, pc: &mut usize) -> Option<Instruction> {
        let [tag,a,b,c] = self.0.get(*pc)?.to_le_bytes();
        let op = Op::decode(tag);
        let extra = if op.words()==2 { self.0[*pc+1] } else { 0 };
        *pc += op.words();
        Some(Instruction { op,a,b,c,extra })
    }
}

// A hint is local to this operand in a prepared command. Imports and
// swap_remove can change the slot, so the engine must still compare names.
pub struct Slot {
    pub name: Box<str>,
    index: AtomicU16,
}
impl Slot {
    pub fn hint(&self) -> usize { self.index.load(Ordering::Relaxed) as usize }
    pub fn remember(&self, i: u16) { self.index.store(i,Ordering::Relaxed); }
}

/// Static bounds for a forward unit-stride loop. No target state lives here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArrayScan {
    pub site: usize,
    pub start: i32,
    pub end: i32,
}

pub struct Location {
    pub scan: Option<ArrayScan>,
    pub base: String,
    pub field: Option<String>,
}

pub struct Expression {
    pub code: Code,
    pub slots: Box<[Slot]>,
    pub registers: u8,
    pub location: Option<Box<Location>>,
}

#[derive(Clone, Copy)]
struct Reg(u8);
#[derive(Default)]
struct Compiler {
    ir: Vec<Instruction>,
    slots: Vec<Slot>,
    registers: u8,
}

impl Compiler {
    fn scalar(&mut self, e: &Expr, dst: Reg) -> Option<()> {
        use Op::*;
        let a=dst.0;
        self.registers=self.registers.max(a.checked_add(1)?);
        let i = match &e.kind {
            Kind::Literal(s) => {
                let value = decimal(s)?;
                if let Ok(short) = u16::try_from(value) {
                    Instruction::abx(LoadSmall,a,short)
                } else {
                    Instruction { extra:value as u32, ..Instruction::abc(LoadInt,a,0,0) }
                }
            }
            Kind::Name(s) => {
                let key=s.strip_prefix('$')?;
                if key.is_empty() || key.starts_with('$') || key.as_bytes()[0].is_ascii_digit()
                    || crate::register(key) { return None; }
                let index=u16::try_from(self.slots.len()).ok()?;
                self.slots.push(Slot { name:key.into(), index:AtomicU16::new(u16::MAX) });
                Instruction::abx(LoadSlot,a,index)
            }
            Kind::Unary(op,x) => {
                let opcode=match op.as_str() {"-"=>Neg, "!"=>Not, "~"=>Invert, _=>return None};
                self.scalar(x,dst)?;
                Instruction::abc(opcode,a,a,0)
            }
            Kind::Binary(op,x,y) => {
                let opcode=match op.as_str() {
                    "+"=>Add, "-"=>Sub, "*"=>Mul, "/"=>Div, "%"=>Rem,
                    "=="=>Eq, "!="=>Ne, "<"=>Lt, "<="=>Le, ">"=>Gt, ">="=>Ge,
                    "&"=>BitAnd, "|"=>BitOr, "^"=>BitXor, "<<"=>Shl, ">>"=>Shr,
                    _=>return None,
                };
                self.scalar(x,dst)?;
                if opcode==Add && let Kind::Literal(s)=&y.kind
                    && let Some(n)=decimal(s).and_then(|v| u8::try_from(v).ok()) {
                    Instruction::abc(AddSmall,a,a,n)
                } else {
                    let rhs=Reg(a.checked_add(1)?);
                    self.scalar(y,rhs)?;
                    Instruction::abc(opcode,a,a,rhs.0)
                }
            }
            _=>return None,
        };
        self.ir.push(i);
        Some(())
    }
}

pub fn decimal(s: &str) -> Option<i32> {
    // Preserve C octal, suffixes and the full literal parser for other forms.
    if s.len()>1 && s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) { return None; }
    s.parse().ok()
}

impl Expression {
    pub(crate) fn compile(root: &Expr) -> Option<Self> {
        let mut compiler=Compiler::default();
        let location = match &root.kind {
            Kind::Index(base,index) if matches!(index.kind,Kind::Literal(_) | Kind::Name(_)) => {
                compiler.scalar(index,Reg(0))?;
                Some((base,Op::Index,None))
            }
            Kind::Member(base,arrow,key) => {
                Some((base,if *arrow {Op::Arrow} else {Op::Field},Some(key.clone())))
            }
            // A bare variable preserves its exact declared type, lvalue and
            // bitfield. Leave that case to the existing lookup path.
            Kind::Name(_) => return None,
            _ => { compiler.scalar(root,Reg(0))?; None }
        };
        let location = if let Some((base,op,field))=location {
            let Kind::Name(name)=&base.kind else {return None};
            if name.strip_prefix('$').is_some_and(crate::register) { return None; }
            // Terminal typed loads consume the scalar index (if any) and
            // carry both layout site IDs, never an address or target bytes.
            compiler.ir.push(Instruction { extra:base.id.into(),
                ..Instruction::abc(op,0,0,root.id) });
            Some(Box::new(Location {base:name.clone(),field,scan:None}))
        } else {None};
        Some(Self { code:Code::encode(&compiler.ir), slots:compiler.slots.into_boxed_slice(),
            registers:compiler.registers, location })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Prepared;

    #[test]
    fn jump_boundaries_and_extension_words() {
        assert!(Instruction::jump(1<<23).is_none());
        assert!(Instruction::jump(-(1<<23)-1).is_none());
        for delta in [-(1<<23),-1,0,1,(1<<23)-1] {
            let src = [
                Instruction::abc(Op::Add,255,254,253),
                Instruction { extra:u32::MAX, ..Instruction::abx(Op::Test,255,65535) },
                Instruction::jump(delta).unwrap(),
            ];
            let code=Code::encode(&src);
            assert_eq!(code.words(), if cfg!(feature="wide-bytecode") {6} else {4});
            let mut pc=0;
            let add=code.next(&mut pc).unwrap();
            assert_eq!((add.op,add.a,add.b,add.c),(Op::Add,255,254,253));
            let test=code.next(&mut pc).unwrap();
            assert_eq!((test.op,test.bx(),test.displacement()),(Op::Test,65535,-1));
            assert_eq!(code.next(&mut pc).unwrap().displacement(),delta);
            assert_eq!(pc,code.words());
            assert!(code.next(&mut pc).is_none());
        }
    }

    #[test]
    fn scalar_lowering_reuses_registers_and_keeps_lazy_paths_lazy() {
        let mut e=Prepared::read("$i+1+2+3+4").unwrap();
        e.compile();
        let program=e.program().unwrap();
        assert_eq!(program.registers,1);
        assert_eq!(program.slots.len(),1);
        assert_eq!(program.code.words(),5*Op::AddSmall.words());
        for text in ["0 && missing","1 ? 2 : missing","$pc+1","$1+1","010","$x + foo","sizeof(int)","($x + 1) * $p->field"] {
            let mut e=Prepared::read(text).unwrap();
            e.compile();
            assert!(e.program().is_none(),"{text}");
        }
    }
}
