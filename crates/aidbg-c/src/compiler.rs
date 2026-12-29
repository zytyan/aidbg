//! Typed Aro tree -> SSA -> optimized register bytecode. No machine-code ISA
//! or code buffer. An unsupported optimizer rewrite falls back before execution.
mod expression;
mod flow;
mod control;
mod inspect;
mod library;
use control::Lifetime;
mod place;

use crate::{
    Arch,Error,Result,Program,Definitions,Function,Import,Abi,Types,
    bytecode::{Action,Access,Bulk,Code,Effect},
    frontend::{self,Id,Kind,Node,Ty},
    module::{self,Unit,Object,Region},
    numeric::Math,
};
use cranelift_codegen::{
    Context,control::ControlPlane,ir::{AbiParam, Block, ExtFuncData, ExternalName, InstBuilder, Signature, Value, types::{I8,I16,I32,I64},condcodes::IntCC},
    isa::{CallConv,TargetFrontendConfig},settings::{self,Configurable},
};
use cranelift_frontend::{FunctionBuilder,FunctionBuilderContext,Variable};
use std::{collections::{BTreeMap,HashMap},sync::Arc,time::Instant};

pub struct Compiler {
    arch:Arch,
    page:usize,
    flags:settings::Flags,
    ctx:Context,
}

impl Compiler {
    pub fn new(arch:Arch,page:usize)->Self {
        let mut settings=settings::builder();
        settings.set("opt_level","speed").unwrap();
        settings.set("enable_verifier","true").unwrap();
        Self{arch,page,flags:settings::Flags::new(settings),ctx:Context::new()}
    }

    pub fn compile(&mut self,src:&str,types:&mut dyn Types,env:&Definitions)->Result<Program> {
        let begin=Instant::now();
        let tree=frontend::parse(src,env.prelude(),self.arch,types)?;
        let timings=tree.timings;
        let unit=Arc::new(Unit::create(tree,self.page)?);
        let mut program=Self::empty(&unit);
        let parsed=Instant::now();
        program.timings=crate::Timings{parse:parsed-begin,..timings};
        // Validate exported bodies now, including units without main. Only
        // reachable calls are inlined into the eventual entry. A declaration
        // alone never binds a target function, input or live storage.
        if unit.functions.len()>128 {return Err(Error::limit("too many C functions in one unit"));}
        let mut instructions=0;
        for &id in unit.functions.values() {
            if Some(id)==unit.main {continue}
            let mut helper=Self::empty(&unit);
            self.lower(&mut helper,env,id)?;
            instructions+=helper.instructions();
            if instructions>131072 {return Err(Error::limit("expanded C helpers exceed instruction budget"))}
            program.timings.lower+=helper.timings.lower;
            program.timings.optimize+=helper.timings.optimize;
            program.timings.emit+=helper.timings.emit;
        }
        if let Some(main)=unit.main {self.lower(&mut program,env,main)?;}
        Ok(program)
    }

    fn empty(unit:&Arc<Unit>)->Program{
        Program {
            unit:unit.clone(),objects:vec![],code:Code::default(),effects:vec![],
            dependencies:BTreeMap::new(),literals:BTreeMap::new(),
            functions:vec![],imports:vec![],stack_bytes:0,timings:Default::default(),
        }
    }

    fn lower(&mut self,program:&mut Program,env:&Definitions,root:Id)->Result<()> {
            let unit=program.unit.clone();
            let parsed=Instant::now();
            self.ctx.clear();
            let func=&mut self.ctx.func;
            func.signature=Signature::new(CallConv::SystemV);
            func.signature.returns.push(AbiParam::new(I64));
            let mut context=FunctionBuilderContext::new();
            let mut b=FunctionBuilder::new(func,&mut context);
            let entry=b.create_block();
            b.switch_to_block(entry);
            b.seal_block(entry);
            let exit=b.create_block();
            let frame=Frame::new(unit.clone(),exit,b.declare_var(I64),0);
            let mut l=Lower {
                program,env,b,open:true,frame,capacity:self.page,
                active:vec![],used:0,objects:BTreeMap::new(),nesting:vec![],expanded:0,
            };
            let args=(1..unit.tree[root].kids.len()).map(|_|l.imm(0)).collect::<Vec<_>>();
            let result=l.invoke(unit,root,&args)?;
            l.b.ins().return_(&[result]);
            l.b.seal_all_blocks();
            l.b.finalize(TargetFrontendConfig{
                default_call_conv:CallConv::SystemV,pointer_width:target_lexicon::PointerWidth::U64,page_size_align_log2:12,
            });
            let lowered=Instant::now();
            program.timings.lower+=lowered-parsed;
            let ctx=&mut self.ctx;
            ctx.verify(&self.flags).map_err(|e|Error::internal(e.to_string()))?;
            ctx.flowgraph();
            ctx.eliminate_unreachable_code(&self.flags).map_err(|e|Error::internal(e.to_string()))?;
            ctx.remove_constant_phis(&self.flags).map_err(|e|Error::internal(e.to_string()))?;
            ctx.func.dfg.resolve_all_aliases();
            let original=ctx.func.clone();
            ctx.egraph_pass(&self.flags,&mut ControlPlane::default()).map_err(|e|Error::internal(e.to_string()))?;
            ctx.verify(&self.flags).map_err(|e|Error::internal(e.to_string()))?;
            let optimized=Instant::now();
            program.timings.optimize+=optimized-lowered;
            let emit=|func|Code::emit(func,&program.effects);
            program.code=match emit(&ctx.func) {
                Err(e) if e.code=="C_UNSUPPORTED"=>emit(&original)?,
                result=>result?,
            };
            program.mark_stores()?;
            program.mark_loop_reads();
            program.timings.emit+=optimized.elapsed();
            Ok(())
    }
}

#[derive(Clone,Copy)]
struct Address {
    ptr:Value,
    offset:u32,
    shift:u8,
    bits:u8,
    object:Option<usize>,
    volatile:bool,
}
impl Address {
    fn new(ptr:Value)->Self { Self{ptr,offset:0,shift:0,bits:0,object:None,volatile:false} }
}

#[derive(Clone,Copy)]
enum Place { Var(Variable), Memory(Address) }

struct Frame {
    unit:Arc<Unit>,
    bindings:HashMap<u32,Place>,
    exit:Block,
    result:Variable,
    base:usize,
    loops:Vec<(Block,Option<Block>,usize)>,
}
impl Frame {
    fn new(unit:Arc<Unit>,exit:Block,result:Variable,base:usize)->Self {
        Self{unit,bindings:HashMap::new(),exit,result,base,loops:vec![]}
    }
}

struct Lower<'a,'b> {
    program:&'a mut Program,
    env:&'a Definitions,
    b:FunctionBuilder<'b>,
    open:bool,
    frame:Frame,
    capacity:usize,
    active:Vec<Lifetime>,
    used:usize,
    objects:BTreeMap<module::Key,usize>,
    nesting:Vec<(u64,Id)>,
    expanded:usize,
}

impl Lower<'_, '_> {
    fn imm(&mut self,word:u64)->Value {self.b.ins().iconst(I64,word as i64)}
    fn effect(&mut self,action:Action,pos:u32,args:&[Value])->Result<Value> {
        if args.len()>256 || self.program.effects.len()>=16_384 {return Err(Error::limit("too many C effects or arguments"));}
        let id=self.program.effects.len();
        let mut signature=Signature::new(CallConv::SystemV);
        for _ in args {signature.params.push(AbiParam::new(I64));}
        signature.returns.push(AbiParam::new(I64));
        let signature=self.b.import_signature(signature);
        let func=self.b.import_function(ExtFuncData{
            name:ExternalName::testcase(format!("effect{id}").as_bytes()),signature,colocated:false,patchable:false,
        });
        if func.as_u32() as usize!=id {return Err(Error::internal("effect index changed"));}
        self.program.effects.push(Effect{action,position:pos,arity:args.len()});
        let inst=self.b.ins().call(func,args);
        Ok(self.b.inst_results(inst)[0])
    }

    fn invoke(&mut self,unit:Arc<Unit>,id:Id,args:&[Value])->Result<Value> {
        let n=&unit.tree[id];
        if self.nesting.len()>=32 || self.nesting.contains(&(unit.id,id)) {
            return Err(Error::unsupported(n.pos,"recursive or deeply nested script calls"));
        }
        if n.kids.len()!=args.len()+1 || n.bits&1!=0 {
            return Err(Error::unsupported(n.pos,"script function argument count or variadic function"));
        }
        if n.ty.aggregate() {return Err(Error::unsupported(n.pos,"aggregate return"));}
        let mark=(self.active.len(),self.used);
        self.nesting.push((unit.id,id));
        let exit=self.b.create_block();
        let result=self.b.declare_var(I64);
        let frame=Frame::new(unit.clone(),exit,result,mark.0);
        let parent=std::mem::replace(&mut self.frame,frame);
        for (param,&value) in n.kids.iter().zip(args) {
            let p=&unit.tree[*param];
            if p.ty.aggregate() {return Err(Error::unsupported(n.pos,"pass aggregate parameters by pointer"));}
            self.automatic(p,Some(value))?;
        }
        self.statement(*n.kids.last().unwrap())?;
        if self.open {
            let zero=self.imm(0);
            self.return_value(zero,n.pos)?;
        }
        self.switch(exit);
        self.active.truncate(mark.0);
        self.used=mark.1;
        self.frame=parent;
        self.nesting.pop();
        Ok(self.b.use_var(result))
    }

    fn call(&mut self,n:&Node)->Result<Value> {
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let id=module::callee(t,n).ok_or_else(||Error::unsupported(n.pos,"indirect call, declare a named function with a prototype"))?;
        let name=t[id].name();
        let forced=n.tag()=="target_call";
        let ids=&n.kids[1..];
        if forced {
            if (module::RESERVED.contains(&name) && (name.starts_with("aidbg_") || name=="target_signal"))
                || name.starts_with("__builtin_") {
                return Err(Error::new("C_TARGET_CALL",n.pos,"Debugger operations and compiler builtins cannot run in the target. Use an ordinary named function."));
            }
            if matches!(name,"sleep"|"usleep"|"nanosleep") && self.scope().is_some() {
                return Err(Error::new("C_CONTROL",n.pos,"Leave the pause or event block before sleeping."));
            }
            // The target may lack DWARF for its libc. Keep the same ABI
            // checks even when the user explicitly selects the native call.
            if let Some(op)=Bulk::named(name) { self.bulk_arguments(n,&op,ids)?; }
            else { self.checked_library(n,name,ids,false)?; }
        } else {
            if let Some(value)=self.control_call(n,name)? {return Ok(value);}
            if name=="fflush" {
                let stream=crate::output::flush_stream(t,n,|key|self.frame.bindings.contains_key(&key))?;
                return self.effect(Action::Flush(stream),n.pos,&[]);
            }
            if !unit.functions.contains_key(name) && self.env.helper(name).is_none()
                && let Some(v)=self.library(n,name,ids,false)? {return Ok(v);}
        }
        // Lower each operand once with normal binding. Forcing the outer
        // call must never redirect a nested helper or a debugger operation.
        let args=ids.iter().map(|a|self.expr(*a)).collect::<Result<Vec<_>>>()?;
        if !forced {
            if let Some(&f)=unit.functions.get(name) {return self.invoke(unit.clone(),f,&args);}
            if let Some((other,f))=self.env.helper(name) {
                self.program.dependencies.insert(name.into(),other.id);
                return self.invoke(other.clone(),*f,&args);
            }
        }
        if self.in_group() {
            return Err(Error::new("C_CONTROL",n.pos,"Call the target after leaving the group pause. Other held threads may own locks."));
        }
        if name=="main" {return Err(Error::unsupported(n.pos,"the target main cannot be the script entry"));}
        if t[id].bits&1!=0 {return Err(Error::unsupported(n.pos,"variadic target call"));}
        if t[id].bits&2!=0 && (forced || !args.is_empty()) {return Err(Error::unsupported(n.pos,"provide an exact function prototype before calling the target"));}
        let params=n.kids[1..].iter().map(|i|Abi::of(t[*i].ty,n.pos)).collect::<Result<Vec<_>>>()?;
        let returns=Abi::of(n.ty,n.pos)?;
        let index=self.program.functions.len();
        self.program.functions.push(Function{name:name.into(),params,returns,position:n.pos});
        self.effect(Action::Native(index),n.pos,&args)
    }

    fn bulk_arguments(&self,n:&Node,op:&Bulk,ids:&[Id])->Result<[Id;3]> {
        let t=&self.frame.unit.tree;
        let bad=||Error::new("C_ABI",n.pos,"Use the standard prototype from <string.h> for this memory operation.");
        let &[a,b,len]=ids else{return Err(bad())};
        let int=|ty:Ty|ty.kind==Kind::Signed && ty.size==4;
        if !t[a].ty.ptr() || t[len].ty.kind!=Kind::Unsigned || t[len].ty.size!=8
            || !(if matches!(op,Bulk::Fill){int(t[b].ty)}else{t[b].ty.ptr()})
            || !(if op.writes(){n.ty.void_pointer()}else{int(n.ty)}) {return Err(bad());}
        Ok([a,b,len])
    }

    fn bulk(&mut self,n:&Node,op:Bulk,ids:&[Id])->Result<Value> {
        let [a,b,len]=self.bulk_arguments(n,&op,ids)?;
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let mut literals=[None,None];
        let mut args=vec![];
        for (i,id) in [a,b].into_iter().enumerate() {
            if !(i==0 && op.writes() || i==1 && matches!(op,Bulk::Fill))
                && let Some(bytes)=module::literal(t,id) {
                let mut constant=bytes.to_vec();
                constant.push(0);
                literals[i]=Some(constant.into());
                args.push(self.imm(0));
            } else {args.push(self.expr(id)?);}
        }
        args.push(self.expr(len)?);
        self.effect(Action::Bulk(op,literals),n.pos,&args)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn build_control_and_effects() {
        let mut c=Compiler::new(Arch::X86_64,4096);
        for src in [
            "#include <aidbg.h>\nint main(){ aidbg_pause(one(7), 50) {return aidbg_tid();} return 0; }",
            "#include <stdio.h>\nstruct P{ char a; unsigned bits:3; unsigned id; }; extern struct P list[343]; int main(){unsigned sum=0; for(unsigned i=0;i<343;i++){ if(list[i].bits)sum+=list[i].id;} printf(\"sum=%u\\n\",sum);return sum;}",
            "static int x=3; int main(void){int a=0; while(x-->0){ a+=3; if(a>20) break; }return a;}",
            "extern int fill(char *, unsigned); int main(void) { char s[64]={0}; int r=fill(s,sizeof s); if(r) return r; printf(\"%.64s\\n\",s); }",
            "extern int status(int, const int*, int*); int main(void){int x=1,y=0; if(status(42,&x,&y))return 1; return y;}",
            "int add(int a,int b){return a+b;} int main(){return add(1,2);}",
            "int main(){int x=0; do x++;while(x<4); return x==4 && x!=0 ? x : 0;}",
            "int main(){for(;;){} }",
            "int main(void){double x=1.25; printf(\"%.2f\",2*x+0.25); return x;}",
        ] {
            let p=c.compile(src,&mut (),&Definitions::default()).unwrap_or_else(|e|panic!("{src}: {e}"));
            assert!(p.instructions()>0);
        }
    }
}
