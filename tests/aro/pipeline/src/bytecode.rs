use crate::Result;
use cranelift_codegen::ir::{*, condcodes::IntCC, types::*};
use std::collections::HashMap;

// Fixed-width register instructions. Edge copies use temporary registers only
// when an edge overwrites an incoming argument still needed by another copy.
pub type Reg = u8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Callee { Adjust, Start, Wait }

impl Callee {
    pub const ALL:[Self;3]=[Self::Adjust,Self::Start,Self::Wait];
    pub fn name(self)->&'static str {
        match self {Self::Adjust=>"adjust",Self::Start=>"start_async",Self::Wait=>"wait_for_completion"}
    }
    pub fn arity(self)->usize {usize::from(self!=Self::Wait)}
}

#[derive(Debug, PartialEq, Eq)]
pub enum Linkage {
    Global(u32),
    Internal(u32),
    BlockStatic(u32),
    Extern(Option<String>),
}

#[derive(Debug)]
pub struct Object {
    pub name:String,
    pub signed:bool,
    pub linkage:Linkage,
}

#[derive(Debug, Clone, Copy)]
pub enum Bin { Add32, Add64, Mul64, Shl64, Shr32, And32, Ult, Ne }

#[derive(Debug, Clone, Copy)]
pub enum Op {
    Imm(Reg,u32),
    Mov(Reg,Reg),
    Trunc32(Reg,Reg),
    Binary(Bin,Reg,Reg,Reg),
    Load { dst:Reg, ptr:Reg, bytes:u8, volatile:bool, offset:i16 },
    Store { ptr:Reg, src:Reg, offset:i16 },
    Call { callee:Callee, dst:Reg, ptr:Option<Reg> },
    Zero(Reg,u16),
    Jump(u16),
    Ret(Reg),
}

#[derive(Debug)]
pub struct Program {
    pub code: Vec<Op>,
    pub base: Reg,
    pub extent: usize,
    pub frame: Option<Reg>,
    pub words: usize,
    pub objects: Vec<Object>,
    pub object_regs: Vec<Reg>,
    pub inputs: Vec<(String,Reg)>,
}

fn reg(df:&DataFlowGraph, v:Value) -> Reg {
    df.resolve_aliases(v).as_u32() as Reg
}

#[derive(Default)]
struct Emitter {
    code:Vec<Op>,
    labels:HashMap<Block,u16>,
    jumps:Vec<(usize,Block)>,
}

impl Emitter {
    fn edge(&mut self, df:&DataFlowGraph, dest:&BlockCall) -> Result<()> {
        let to=dest.block(&df.value_lists);
        let args=dest.args(&df.value_lists);
        let mut moves=Vec::new();
        for (&param,arg) in df.block_params(to).iter().zip(args) {
            let dst=reg(df,param);
            let src=reg(df,arg.as_value().ok_or("non-value block argument")?);
            if dst!=src {moves.push((dst,src));}
        }
        let mut scratch=df.num_values();
        for i in 0..moves.len() {
            let (d,s)=moves[i];
            if moves[i+1..].iter().any(|&(_,r)| r==d) {
                let tmp=Reg::try_from(scratch)?;
                scratch+=1;
                self.code.push(Op::Mov(tmp,d));
                for (_,src) in &mut moves[i+1..] { if *src==d { *src=tmp; } }
            }
            self.code.push(Op::Mov(d,s));
        }
        self.jumps.push((self.code.len(),to));
        self.code.push(Op::Jump(0));
        Ok(())
    }
}

impl Program {
    pub fn emit(f:&Function, extent:usize, words:usize, objects:Vec<Object>, names:Vec<String>) -> Result<Self> {
        use InstructionData::*;
        let df=&f.dfg;
        if df.num_values()>256 {return Err("too many virtual registers".into());}
        let r=|v|reg(df,v);
        let params=df.block_params(f.layout.entry_block().ok_or("no entry block")?);
        let base=r(params[0]);
        let frame=(words!=0).then(||r(params[1]));
        let (addresses,inputs)=params[1+usize::from(frame.is_some())..].split_at(objects.len());
        let object_regs=addresses.iter().copied().map(r).collect();
        if names.len()!=inputs.len() {return Err("input count mismatch".into());}
        let inputs=names.into_iter().zip(inputs.iter().copied().map(r)).collect();
        let mut e=Emitter::default();
        for block in f.layout.blocks() {
            e.labels.insert(block,e.code.len().try_into()?);
            for i in f.layout.block_insts(block) {
                let data=&df.insts[i];
                let op=data.opcode();
                let dst=||r(df.inst_results(i)[0]);
                let ins=match data {
                    UnaryImm {imm,..} if op==Opcode::Iconst => Op::Imm(dst(),imm.bits().try_into()?),
                    // i32 operations always zero their upper 32 bits in this VM.
                    Unary {arg,..} if op==Opcode::Uextend && df.value_type(*arg)==I32 =>
                        Op::Mov(dst(),r(*arg)),
                    Unary {arg,..} if op==Opcode::Ireduce && df.value_type(df.inst_results(i)[0])==I32 =>
                        Op::Trunc32(dst(),r(*arg)),
                    Binary {args:[a,b],..} => {
                        let kind=match (op,df.value_type(*a)) {
                            (Opcode::Iadd,I32)=>Bin::Add32,
                            (Opcode::Iadd,I64)=>Bin::Add64,
                            (Opcode::Imul,I64)=>Bin::Mul64,
                            (Opcode::Ishl,I64)=>Bin::Shl64,
                            (Opcode::Ushr,I32)=>Bin::Shr32,
                            (Opcode::Band,I32)=>Bin::And32,
                            _=>return Err(format!("unknown arithmetic {op}").into()),
                        };
                        Op::Binary(kind,dst(),r(*a),r(*b))
                    }
                    IntCompare {args:[a,b],cond,..} => {
                        let kind=match cond {
                            IntCC::UnsignedLessThan=>Bin::Ult,
                            IntCC::NotEqual=>Bin::Ne,
                            _=>return Err(format!("unknown comparison {cond}").into()),
                        };
                        Op::Binary(kind,dst(),r(*a),r(*b))
                    }
                    Load {arg,offset,flags,..} => {
                        let bytes=match op {
                            Opcode::Uload8=>1,
                            Opcode::Load if df.value_type(df.inst_results(i)[0])==I32=>4,
                            _=>return Err(format!("unknown load {op}").into()),
                        };
                        Op::Load{dst:dst(),ptr:r(*arg),bytes,volatile:df.mem_flags[*flags].volatile(),
                                 offset:i32::from(*offset).try_into()?}
                    }
                    Store {args:[src,ptr],offset,..} if op==Opcode::Store && df.value_type(*src)==I32 =>
                        Op::Store{ptr:r(*ptr),src:r(*src),offset:i32::from(*offset).try_into()?},
                    Call {func_ref,..} => {
                        let callee=Callee::ALL.into_iter().find(|c|
                            df.ext_funcs[*func_ref].name==ExternalName::testcase(c.name())
                        ).ok_or("unknown target function")?;
                        Op::Call{callee,dst:dst(),ptr:df.inst_args(i).first().copied().map(r)}
                    }
                    Brif {arg,blocks,..} => {
                        let pos=e.code.len();
                        e.code.push(Op::Zero(r(*arg),0));
                        e.edge(df,&blocks[0])?;
                        e.code[pos]=Op::Zero(r(*arg),e.code.len().try_into()?);
                        e.edge(df,&blocks[1])?;
                        continue;
                    }
                    Jump {destination,..} => {e.edge(df,destination)?; continue;}
                    _ if op==Opcode::Return => Op::Ret(r(df.inst_args(i)[0])),
                    _=>return Err(format!("unhandled optimized instruction {op}").into()),
                };
                e.code.push(ins);
            }
        }
        for (pc,to) in e.jumps { e.code[pc]=Op::Jump(e.labels[&to]); }
        Ok(Self {code:e.code,base,extent,frame,words,objects,object_regs,inputs})
    }
}
