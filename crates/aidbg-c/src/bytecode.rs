//! Export verified CLIF into bounded register instructions. Operations with
//! debugger-visible effects are opaque CLIF calls; no host addresses enter IR.
use crate::{Error,Result,frontend::Ty,numeric::Math,output::Output};
use cranelift_codegen::ir::{self,Block,BlockCall,DataFlowGraph,Function,Opcode,condcodes::IntCC};
use std::{collections::HashMap,sync::Arc};

pub(crate) type Reg=u16;

#[derive(Debug,Clone,Copy)]
pub(crate) struct Access {
    pub offset:u32, pub bytes:u8, pub shift:u8, pub bits:u8, pub signed:bool, pub volatile:bool,
    pub repeated:bool,
}

#[derive(Debug)]
pub(crate) enum Bulk { Fill,Copy,Move,Compare }

impl Bulk {
    pub(crate) fn named(name:&str)->Option<Self> {
        Some(match name {
            "memset"=>Self::Fill, "memcpy"=>Self::Copy, "memmove"=>Self::Move,
            "memcmp"=>Self::Compare, _=>return None,
        })
    }
    pub(crate) fn writes(&self)->bool { !matches!(self,Self::Compare) }
}

#[derive(Debug)]
pub(crate) enum Action {
    Control(Control),
    DropCapture,
    Object(usize),
    Enter(usize),
    Seal(usize),
    Leave(usize),
    Offset{stride:u32,negative:bool,signed:bool},
    Load(Access),
    Store(Access),
    Bulk(Bulk,[Option<Arc<[u8]>>;2]),
    Library(crate::library::Library),
    Snprintf(Output),
    Initialize(usize,Arc<[u8]>),
    Cast(Ty,Ty),
    Float(Math,Ty),
    Native(usize),
    Print(Output),
    Flush(Option<crate::Stream>),
}

#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Location { Name(String), Address, StringPointer }
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum BreakKind { Hardware, Software, Return }
/// Each arm consumes its own operands once on entry to Wait. A named
/// location is resolved by the checker. Only the ordinal crosses a hit.
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Site {
    Break{kind:BreakKind,location:Location,tids:usize},
    Watch,
    Signal,
    Syscall,
}
impl Site {
    pub fn operands(&self)->usize{
        match self {
            Self::Break{location,tids,..}=>tids+usize::from(!matches!(location,Location::Name(_))),
            Self::Signal=>1,
            Self::Syscall=>2,
            Self::Watch=>3,
        }
    }
    pub fn info(&self)->Option<Info>{
        match self{Self::Signal=>Some(Info::Signal),Self::Syscall=>Some(Info::Syscall),Self::Watch=>Some(Info::Watch),_=>None}
    }
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Info { Signal, Syscall, Watch, Thread, Frame }
impl Info {
    pub fn size(self)->u32 {
        match self {Self::Signal=>40,Self::Watch=>56,Self::Syscall=>400,Self::Thread=>72,Self::Frame=>1056}
    }
}

/// Non-breakpoint events also support their existing standalone millisecond window.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Window { Default{once:bool}, Timeout{once:bool}, Milliseconds }
impl Window {
    pub fn once(self)->bool {
        matches!(self,Self::Default{once:true}|Self::Timeout{once:true})
    }
}

/// Synchronous debugger operations, never inferior calls. A stop has one
/// lexical owner. Next releases an iteration but keeps the same deadline.
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum Control {
    Wait{sites:Vec<Site>,window:Window},
    Hit(u32),
    Pause(PauseScope),
    Select,
    Unselect,
    Next,
    Leave,
    Tid,
    Reg(String),
    Arg,
    Capture{name:String,key:u64,size:u32},
    Backtrace,
    Gdb(String),
    ShowThreads,
    ShowSignals(Option<String>),
    ShowVariables{arguments:bool},
    ShowRegisters(Vec<String>),
    ShowTrace(u32),
    Monotonic,
    Sleep, // one checked nanosecond duration, regardless of source units
    Threads,
    Frames{names:bool,source:bool},
    Item(Info),
    Advance,
    EndIter,
    Frame(Option<String>),
    Unframe,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum PauseScope {One,Some,All}

impl crate::Program {
    pub fn controls(&self)->impl Iterator<Item=(&Control,u32)> {
        self.effects.iter().filter_map(|e|match &e.action{
            Action::Control(c)=>Some((c,e.position)), _=>None,
        })
    }
}

#[derive(Debug)]
pub(crate) struct Effect {pub action:Action, pub position:u32, pub arity:usize}

#[derive(Clone,Copy,Debug)]
pub(crate) enum Binary { Add,Sub,Mul,Div,UDiv,Rem,URem,And,Or,Xor,Shl,Shr,UShr,Rotl,Rotr,Compare(IntCC) }
impl Binary {
    pub(crate) fn eval(self,x:u64,y:u64)->Result<u64> {
        use Binary::*;
        let (a,b)=(x as i64,y as i64);
        let arithmetic=||Error::new("C_ARITHMETIC",0,"division by zero or signed division overflow");
        Ok(match self {
            Add=>x.wrapping_add(y),Sub=>x.wrapping_sub(y),Mul=>x.wrapping_mul(y),
            Div=>a.checked_div(b).ok_or_else(arithmetic)? as u64,
            UDiv=>x.checked_div(y).ok_or_else(arithmetic)?,
            Rem=>a.checked_rem(b).ok_or_else(arithmetic)? as u64,
            URem=>x.checked_rem(y).ok_or_else(arithmetic)?,
            And=>x&y,Or=>x|y,Xor=>x^y,Shl=>x.wrapping_shl(y as u32),
            Shr=>a.wrapping_shr(y as u32) as u64,UShr=>x.wrapping_shr(y as u32),
            Rotl=>x.rotate_left(y as u32),Rotr=>x.rotate_right(y as u32),
            Compare(c)=>u64::from(match c {
                IntCC::Equal=>x==y,IntCC::NotEqual=>x!=y,
                IntCC::SignedLessThan=>a<b,IntCC::SignedLessThanOrEqual=>a<=b,
                IntCC::SignedGreaterThan=>a>b,IntCC::SignedGreaterThanOrEqual=>a>=b,
                IntCC::UnsignedLessThan=>x<y,IntCC::UnsignedLessThanOrEqual=>x<=y,
                IntCC::UnsignedGreaterThan=>x>y,IntCC::UnsignedGreaterThanOrEqual=>x>=y,
            }),
        })
    }
}
#[derive(Clone,Copy,Debug)]
pub(crate) enum Instruction {
    Imm(Reg,u64),
    Move(Reg,Reg),
    Narrow(Reg,Reg,u8,bool),
    Neg(Reg,Reg),
    Not(Reg,Reg),
    Op(Binary,Reg,Reg,Reg),
    Select(Reg,Reg,Reg,Reg),
    Effect{dst:Reg,index:u32,args:u32},
    Zero(Reg,u32),
    Jump(u32),
    Return(Reg),
}

#[derive(Debug,Default)]
pub(crate) struct Code {
    pub registers:usize,
    pub instructions:Vec<Instruction>,
    pub args:Vec<Reg>,
}

#[derive(Default)]
struct Emitter {
    code:Code,
    labels:HashMap<Block,u32>,
    jumps:Vec<(usize,Block)>,
}

fn index(n:usize)->Result<u32> {u32::try_from(n).map_err(|_|Error::limit("C bytecode too large"))}
fn reg(df:&DataFlowGraph,v:ir::Value)->Reg {df.resolve_aliases(v).as_u32() as Reg}

impl Emitter {
    // SSA block parameters denote simultaneous assignment. Save any old value
    // consumed by a later move before overwriting it (including loop swaps).
    fn edge(&mut self,df:&DataFlowGraph,dest:&BlockCall)->Result<()> {
        let to=dest.block(&df.value_lists);
        let mut moves=Vec::new();
        for (&param,arg) in df.block_params(to).iter().zip(dest.args(&df.value_lists)) {
            let dst=reg(df,param);
            let src=reg(df,arg.as_value().ok_or_else(||Error::internal("invalid branch argument"))?);
            if dst!=src {moves.push((dst,src));}
        }
        let mut scratch=df.num_values();
        for i in 0..moves.len() {
            let (d,s)=moves[i];
            if moves[i+1..].iter().any(|&(_,r)| r==d) {
                let tmp=Reg::try_from(scratch).map_err(|_|Error::limit("branch scratch registers exhausted"))?;
                scratch+=1;
                self.code.instructions.push(Instruction::Move(tmp,d));
                for (_,src) in &mut moves[i+1..] { if *src==d { *src=tmp; } }
            }
            self.code.instructions.push(Instruction::Move(d,s));
        }
        self.code.registers=self.code.registers.max(scratch);
        self.jumps.push((self.code.instructions.len(),to));
        self.code.instructions.push(Instruction::Jump(0));
        Ok(())
    }
}

impl Code {
    pub fn emit(f:&Function,effects:&[Effect])->Result<Self> {
        use ir::InstructionData::*;
        let df=&f.dfg;
        if df.num_values()>32_768 {return Err(Error::limit("C virtual register limit exceeded"));}
        let r=|v|reg(df,v);
        let params=df.block_params(f.layout.entry_block().ok_or_else(||Error::internal("no entry block"))?);
        if !params.is_empty() {return Err(Error::internal("incorrect input count"));}
        let mut e=Emitter::default();
        e.code.registers=df.num_values();
        for block in f.layout.blocks() {
            e.labels.insert(block,index(e.code.instructions.len())?);
            for inst in f.layout.block_insts(block) {
                let data=&df.insts[inst];
                let op=data.opcode();
                let result=||df.inst_results(inst)[0];
                let dst=||r(result());
                let unsupported=||Error::unsupported(0,format!("CLIF instruction {op}"));
                let ins=match data {
                    UnaryImm {imm,..} if op==Opcode::Iconst => {
                        let bits=df.value_type(result()).bits();
                        Instruction::Imm(dst(),crate::numeric::extend(imm.bits() as u64,bits,false))
                    }
                    Unary{arg,..}=>match op {
                        Opcode::Uextend|Opcode::Ireduce|Opcode::Sextend=>{
                            let bits=df.value_type(*arg).bits().min(df.value_type(result()).bits()) as u8;
                            Instruction::Narrow(dst(),r(*arg),bits,op==Opcode::Sextend)
                        }
                        Opcode::Ineg if df.value_type(*arg)==ir::types::I64=>Instruction::Neg(dst(),r(*arg)),
                        Opcode::Bnot if df.value_type(*arg)==ir::types::I64=>Instruction::Not(dst(),r(*arg)),
                        _=>return Err(unsupported()),
                    }
                    Binary{args:[a,b],..} if df.value_type(*a)==ir::types::I64=>{
                        use self::Binary as B;
                        let kind=match op {
                            Opcode::Iadd=>B::Add,Opcode::Isub=>B::Sub,Opcode::Imul=>B::Mul,
                            Opcode::Sdiv=>B::Div,Opcode::Udiv=>B::UDiv,Opcode::Srem=>B::Rem,Opcode::Urem=>B::URem,
                            Opcode::Band=>B::And,Opcode::Bor=>B::Or,Opcode::Bxor=>B::Xor,
                            Opcode::Ishl=>B::Shl,Opcode::Sshr=>B::Shr,Opcode::Ushr=>B::UShr,
                            Opcode::Rotl=>B::Rotl,Opcode::Rotr=>B::Rotr,
                            _=>return Err(unsupported()),
                        };
                        Instruction::Op(kind,dst(),r(*a),r(*b))
                    }
                    IntCompare{args:[a,b],cond,..} if df.value_type(*a)==ir::types::I64=>
                        Instruction::Op(self::Binary::Compare(*cond),dst(),r(*a),r(*b)),
                    Ternary{args:[c,a,b],..} if op==Opcode::Select=>Instruction::Select(dst(),r(*c),r(*a),r(*b)),
                    Call{func_ref,..}=>{
                        let i=func_ref.as_u32();
                        let args=index(e.code.args.len())?;
                        let effect=effects.get(i as usize).ok_or_else(||Error::internal("unrecognized effect"))?;
                        if df.inst_args(inst).len()!=effect.arity {return Err(Error::internal("effect arity mismatch"));}
                        e.code.args.extend(df.inst_args(inst).iter().copied().map(r));
                        Instruction::Effect{dst:dst(),index:i,args}
                    }
                    Brif{arg,blocks,..}=>{
                        let pc=e.code.instructions.len();
                        e.code.instructions.push(Instruction::Zero(r(*arg),0));
                        e.edge(df,&blocks[0])?;
                        e.code.instructions[pc]=Instruction::Zero(r(*arg),index(e.code.instructions.len())?);
                        e.edge(df,&blocks[1])?;
                        continue;
                    }
                    Jump{destination,..}=>{e.edge(df,destination)?;continue;}
                    _ if op==Opcode::Return=>Instruction::Return(r(df.inst_args(inst)[0])),
                    _=>return Err(unsupported()),
                };
                e.code.instructions.push(ins);
            }
        }
        for (pc,to) in e.jumps {e.code.instructions[pc]=Instruction::Jump(e.labels[&to]);}
        e.code.verify(effects)?;
        Ok(e.code)
    }

    fn verify(&self,effects:&[Effect])->Result<()> {
        use Instruction::*;
        let valid=|r:Reg|(r as usize)<self.registers;
        let target=|pc:u32|(pc as usize)<self.instructions.len();
        if self.instructions.len()>65536 || self.args.len()>131072 {return Err(Error::limit("C bytecode limit exceeded"));}
        if !self.args.iter().copied().all(valid) ||
            !matches!(self.instructions.last(),Some(Return(_)|Jump(_))) {
            return Err(Error::internal("bad input or unterminated C block"));
        }
        for &ins in &self.instructions {
            let ok=match ins {
                Imm(d,_)|Return(d)=>valid(d),
                Move(d,s)|Narrow(d,s,..)|Neg(d,s)|Not(d,s)=>valid(d)&&valid(s),
                Op(_,d,a,b)=>[d,a,b].into_iter().all(valid),
                Select(d,c,a,b)=>[d,c,a,b].into_iter().all(valid),
                Effect{dst,index,args}=>valid(dst)&&effects.get(index as usize).is_some_and(|e|args as usize+e.arity<=self.args.len()),
                Jump(pc)=>target(pc),
                Zero(r,pc)=>valid(r)&&target(pc),
            };
            if !ok {return Err(Error::internal(format!("invalid C instruction {ins:?}")));}
        }
        Ok(())
    }
}

impl crate::Program {
    /// A back edge is a hint, not proof that a loop will run. Start a read
    /// only after reaching its load, and only within a verified plain object.
    /// Singleton field inspections should not fetch an entire array.
    pub(crate) fn mark_loop_reads(&mut self) {
        let code=&self.code.instructions;
        let mut ends=vec![0;code.len()];
        for (i,&ins) in code.iter().enumerate() {
            if let Instruction::Jump(dest)|Instruction::Zero(_,dest)=ins && (dest as usize)<=i {
                let end=&mut ends[dest as usize];
                *end=(*end).max(i+1);
            }
        }
        let mut end=0;
        let mut loads=0;
        let mut repeated=false;
        for (i,&ins) in code.iter().enumerate() {
            end=end.max(ends[i]);
            if let Instruction::Effect{index,..}=ins
                && let Action::Load(a)=&mut self.effects[index as usize].action && !a.volatile {
                a.repeated=i<end;
                repeated|=a.repeated;
                loads+=1;
            }
        }
        // Ordinary fields reached via &record keep the same object bounds.
        // Restrict straight-line lookahead to small objects and never widen
        // a single scalar inspection into an array or large record scan.
        for import in &mut self.imports {
            // An extern array may acquire a checked byte extent at bind time.
            import.batchable=!import.volatile && !import.mixed &&
                if import.stride!=0 {repeated} else {(1..=64).contains(&import.size) && (loads>1 || repeated)};
        }
    }

    // Walk the def-use graph backwards from store destinations. This also
    // finds aliases that have passed through local SSA variables, loop phis,
    // inlined C helpers, member offsets and array-to-pointer decay.
    pub(crate) fn mark_stores(&mut self)->Result<()> {
        use crate::library::Library::*;
        use crate::module::Region;
        if !self.effects.iter().any(|e|e.action.store_operand().is_some()){return Ok(())}
        let mut edges=vec![Vec::new();self.code.registers];
        let mut work=Vec::new();
        let mut origins=Vec::new();
        for &ins in &self.code.instructions{
            match ins {
                Instruction::Effect{dst,index,args}=>{
                    let effect=&self.effects[index as usize];
                    if let Some((operand,_))=effect.action.store_operand() {
                        work.push(self.code.args[args as usize+operand]);
                    }
                    match effect.action{
                        Action::Bulk(Bulk::Copy|Bulk::Fill|Bulk::Move,_)
                        |Action::Library(Strcpy|Strncpy|Strcat|Strchr|Strrchr|Strstr|Memchr)
                        |Action::Offset{..}=>edges[dst as usize].push(self.code.args[args as usize]),
                        Action::Object(i)=>origins.push((dst,i)),
                        _=>()
                    }
                }
                Instruction::Move(dst,src)=>edges[dst as usize].push(src),
                Instruction::Select(dst,_,a,b)=>edges[dst as usize].extend([a,b]),
                _=>()
            }
        }
        let mut seen=vec![false;self.code.registers];
        while let Some(reg)=work.pop(){
            if !std::mem::replace(&mut seen[reg as usize],true){work.extend_from_slice(&edges[reg as usize])}
        }
        for (reg,id) in origins{
            if !seen[reg as usize] {continue}
            let object=self.objects.get(id).ok_or_else(||Error::internal("missing store object"))?;
            if let Region::External(i)=object.region {self.imports[i].write=true;}
        }
        Ok(())
    }

    pub fn first_store(&self)->Option<u32>{
        self.effects.iter().find(|e|matches!(e.action.store_operand(),Some((_,true)))).map(|e|e.position)
    }
}

impl Action {
    // Optional destinations (NULL endptr, time(NULL), snprintf(NULL,0,...))
    // participate in alias checking but do not require a storage grant.
    fn store_operand(&self)->Option<(usize,bool)>{
        use crate::library::Library::*;
        match self {
            Self::Store(_)|Self::Library(Strcpy|Strcat)=>Some((0,true)),
            Self::Bulk(op,_) if op.writes()=>Some((0,true)),
            Self::Library(Clock)=>Some((1,true)),
            Self::Library(Time|Strncpy)|Self::Snprintf(_)=>Some((0,false)),
            Self::Library(Strtol|Strtoul)=>Some((1,false)),
            _=>None,
        }
    }
}
