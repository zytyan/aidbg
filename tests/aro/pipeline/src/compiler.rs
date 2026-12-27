// Translate the Aro probe's stack operations, including its actual CFG,
// into SSA. No special-case loop shape, field offsets, or induction bounds.
use crate::{Result, frontend::Types, bytecode::{Callee, Linkage, Object, Program}};
use cranelift_codegen::{Context, control::ControlPlane, ir::{*, types::*},
    isa::{CallConv, TargetFrontendConfig}, settings::{self,Configurable}};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use std::{collections::{HashMap,HashSet}, time::Instant};

enum Operand {
    V(Value),
    Function(Callee),
    Pointer(Value),
    Local(Variable),
    Address(Value, u32, u32),
}

fn value(stack: &mut Vec<Operand>) -> Result<Value> {
    match stack.pop() {
        Some(Operand::V(v)) => Ok(v),
        _ => Err("expected a value".into())
    }
}

// Fixed-size stack layout. Rewind at each lexical scope exit and reserve
// only the maximum simultaneous storage on entry to f. Aro keys each local
// by its declaration, so shadowed names never alias by accident.
#[derive(Default)]
struct Layout<'a> {
    slots:HashMap<&'a str,i64>,
    words:usize,
    objects:Vec<Object>,
}

fn layout(ir:&str) -> Result<Layout<'_>> {
    let taken:HashSet<_>=ir.lines().filter_map(|s|s.strip_prefix("take ")).collect();
    let mut layout=Layout::default();
    let mut marks=Vec::new();
    let mut sp=0usize;
    for line in ir.lines() {
        let mut fields=line.split_ascii_whitespace();
        match fields.next() {
            Some("scope")=>marks.push(sp),
            Some("end_scope")=>sp=marks.pop().ok_or("unmatched scope")?,
            Some("local")=>{
                let name=fields.next().ok_or("local name")?;
                if taken.contains(name) {
                    layout.slots.insert(name,i64::try_from(sp*4)?);
                    sp+=1;
                    layout.words=layout.words.max(sp);
                }
            }
            Some("object")=>{
                let kind=fields.next().ok_or("object linkage")?;
                let name=fields.next().ok_or("object name")?;
                let signed=match fields.next() {
                    Some("i32")=>true,Some("u32")=>false,
                    _=>return Err("unsupported object type".into()),
                };
                let initial=fields.next().ok_or("object initializer")?;
                let linkage=match kind {
                    "global"=>Linkage::Global(initial.parse()?),
                    "internal"=>Linkage::Internal(initial.parse()?),
                    "private"=>Linkage::BlockStatic(initial.parse()?),
                    "extern"=>Linkage::Extern((initial!="-").then(||initial.to_owned())),
                    _=>return Err("unsupported linkage".into()),
                };
                if let Some(prev)=layout.objects.iter().find(|o| o.name==name) {
                    if matches!(linkage,Linkage::Extern(_)) && prev.linkage==linkage && prev.signed==signed {continue;}
                    return Err(format!("conflicting declarations for {name}").into());
                }
                layout.objects.push(Object{name:name.into(),signed,linkage});
            }
            _=>{}
        }
    }
    if !marks.is_empty() {return Err("unclosed scope".into());}
    Ok(layout)
}

fn lower(ctx: &mut Context, bc: &mut FunctionBuilderContext, ir: &str, inputs:&[String]) -> Result<(usize, usize, Vec<Object>)> {
    ctx.clear();
    let Layout{slots,words,objects}=layout(ir)?;
    let mut sig = Signature::new(CallConv::SystemV);
    sig.params.push(AbiParam::new(I64)); // address of the fixture's array
    if words != 0 {sig.params.push(AbiParam::new(I64));} // target VA, never a host pointer
    for _ in &objects {sig.params.push(AbiParam::new(I64));}
    for _ in inputs {sig.params.push(AbiParam::new(I64));}
    sig.returns.push(AbiParam::new(I32));
    ctx.func.signature = sig;
    let mut b = FunctionBuilder::new(&mut ctx.func, bc);
    let entry = b.create_block();
    b.append_block_params_for_function_params(entry);
    b.switch_to_block(entry);
    b.seal_block(entry);
    let base = b.block_params(entry)[0];
    let shared = (words!=0).then(||b.block_params(entry)[1]);
    let mut addresses = HashMap::new();
    for (i,object) in objects.iter().enumerate() {
        addresses.insert(object.name.as_str(),b.block_params(entry)[1+usize::from(shared.is_some())+i]);
    }
    let frame_flags = MemFlagsData::new().with_volatile(true);
    let mut blocks = HashMap::new();
    for name in ir.lines().filter_map(|line| line.strip_prefix("label ")) {
        blocks.insert(name,b.create_block());
    }
    let mut stack = Vec::new();
    let mut vars = HashMap::new();
    let mut open = true;
    let mut extent = 0;
    let mut volatile = false;
    let mut started = false;
    let mut returned = false;
    for line in ir.lines() {
        if line.starts_with("object ") {continue;} // Bound through entry parameters.
        let mut parts = line.split_ascii_whitespace();
        let words = [parts.next(),parts.next(),parts.next(),parts.next()];
        let n = words.iter().flatten().count();
        let fields = words.map(|v|v.unwrap_or(""));
        match &fields[..n] {
            ["array","ports",size,vol] if !started => {
                extent = size.parse()?;
                volatile = *vol == "1";
            }
            ["scope"] | ["end_scope"] => {},
            ["fn","f"|"main"] if !started => started = true,
            ["input",name] => {
                let i=inputs.iter().position(|key| key==name).ok_or("unknown input")?;
                let reg=b.block_params(entry)[1+usize::from(shared.is_some())+objects.len()+i];
                stack.push(Operand::V(reg));
            }
            ["pointer"] => {
                let ptr=value(&mut stack)?;
                if b.func.dfg.value_type(ptr)!=I64 {return Err("expected uintptr_t".into());}
                stack.push(Operand::V(ptr));
            }
            ["local",name,"8","8"] if started && !inputs.is_empty() => {
                if slots.contains_key(name) {return Err("address of pointer not supported".into());}
                vars.insert(*name,b.declare_var(I64));
            }
            ["local",name,"4","4"] if started => {
                if vars.contains_key(name) || addresses.contains_key(name) {return Err("shadowed local".into());}
                if let Some(&offset)=slots.get(name) {
                    let ptr=b.ins().iadd_imm_u(shared.unwrap(),offset);
                    addresses.insert(*name,ptr);
                } else { vars.insert(*name,b.declare_var(I32)); }
            }
            ["const",num] => stack.push(Operand::V(b.ins().iconst(I32,num.parse::<u32>()? as i64))),
            ["addr","ports"] if extent>0 => stack.push(Operand::Address(base,0,0)),

            ["take",name] => stack.push(Operand::Pointer(*addresses.get(name).ok_or("expected a shared local")?)),
            ["addr",name] if addresses.contains_key(name) => stack.push(Operand::Address(addresses[name],0,0)),
            ["addr",name] => {
                if let Some(callee)=Callee::ALL.into_iter().find(|c|c.name()==*name) {
                    stack.push(Operand::Function(callee));
                } else {
                    stack.push(Operand::Local(*vars.get(name).ok_or("unknown local")?));
                }
            }
            [op @ ("init"|"inc32"|"set"),name] if addresses.contains_key(name) => {
                let ptr=addresses[name];
                let mut v=value(&mut stack)?;
                if *op=="inc32" {
                    let current=b.ins().load(I32,frame_flags,ptr,0);
                    v=b.ins().iadd(current,v);
                }
                b.ins().store(frame_flags,v,ptr,0);
            }
            ["discard"] => {value(&mut stack)?;}
            ["call_target",n @ ("0"|"1")] => {
                let pointer=if *n=="1" {
                    let Some(Operand::Pointer(ptr))=stack.pop() else {return Err("expected &object".into())};
                    Some(ptr)
                } else {None};
                let Some(Operand::Function(callee))=stack.pop() else {return Err("expected callee".into())};
                if pointer.as_slice().len()!=callee.arity() {return Err("wrong target arity".into());}
                let mut s=Signature::new(CallConv::SystemV);
                if pointer.is_some() {s.params.push(AbiParam::new(I64));}
                s.returns.push(AbiParam::new(I32));
                let signature=b.import_signature(s);
                let func=b.import_function(ExtFuncData{
                    name:ExternalName::testcase(callee.name()),signature,colocated:false,patchable:false
                });
                let call=b.ins().call(func,pointer.as_slice());
                stack.push(Operand::V(b.inst_results(call)[0]));
            }
            [op @ ("init"|"inc32"|"set"),name] => {
                let var = *vars.get(name).ok_or("missing variable")?;
                let mut v = value(&mut stack)?;
                if *op == "inc32" {
                    let current = b.use_var(var);
                    v = b.ins().iadd(current,v);
                }
                b.def_var(var,v);
            }
            ["index",stride] => {
                let idx = value(&mut stack)?;
                let Some(Operand::Address(ptr,0,0)) = stack.pop() else {return Err("index base".into())};
                let idx = b.ins().uextend(I64,idx);
                let delta = b.ins().imul_imm_u(idx,stride.parse::<i64>()?);
                stack.push(Operand::Address(b.ins().iadd(ptr,delta),0,0));
            }
            ["field",off,bits] => {
                let Some(Operand::Address(ptr,0,0)) = stack.pop() else {return Err("member base".into())};
                stack.push(Operand::Address(ptr,off.parse()?,bits.parse()?));
            }
            [op @ ("read"|"volatile_read"),size,"0"|"1"] => {
                let v = match stack.pop() {
                    Some(Operand::Local(var)) if *size=="8" => {
                        stack.push(Operand::Address(b.use_var(var),0,0));
                        continue;
                    }
                    Some(Operand::Local(var)) if *size=="4" => b.use_var(var),
                    Some(Operand::Address(ptr,off,bits)) => {
                        let flags = MemFlagsData::new().with_volatile(volatile || *op=="volatile_read");
                        let byte = (off/8) as i32;
                        match (bits,*size) {
                            (0,"4") => b.ins().load(I32,flags,ptr,byte),
                            (0,"1") => b.ins().uload8(I32,flags,ptr,byte),
                            (1..=8,_) if off%8+bits<=8 => {
                                let raw = b.ins().uload8(I32,flags,ptr,byte);
                                let shifted = b.ins().ushr_imm_u(raw,(off%8) as i64);
                                b.ins().band_imm_u(shifted,(1i64<<bits)-1)
                            }
                            _ => return Err("unsupported field width".into()),
                        }
                    }
                    _ => return Err("invalid load".into()),
                };
                stack.push(Operand::V(v));
            }
            ["cast","32",_] => {
                let mut v=value(&mut stack)?;
                if b.func.dfg.value_type(v)==I64 { v=b.ins().ireduce(I32,v); }
                stack.push(Operand::V(v));
            }
            ["ltu"] | ["add","32"] => {
                let rhs = value(&mut stack)?;
                let lhs = value(&mut stack)?;
                let v = if fields[0]=="ltu" {
                    b.ins().icmp(condcodes::IntCC::UnsignedLessThan,lhs,rhs)
                } else { b.ins().iadd(lhs,rhs) };
                stack.push(Operand::V(v));
            }
            ["label",name] => {
                if open { b.ins().jump(blocks[name],&[]); }
                b.switch_to_block(blocks[name]);
                open = true;
            }
            ["jump",name] => {
                b.ins().jump(blocks[name],&[]);
                open = false;
            }
            ["jz",name] => {
                let cond = value(&mut stack)?;
                let next = b.create_block();
                b.ins().brif(cond,next,&[],blocks[name],&[]);
                b.switch_to_block(next);
            }
            ["ret"] if !returned => {
                b.ins().return_(&[value(&mut stack)?]);
                returned = true;
                open = false;
            }
            _ => return Err(format!("unsupported Aro IR: {line}").into()),
        }
    }
    if !started || !returned || open || !stack.is_empty() {return Err("invalid function".into());}
    b.seal_all_blocks();
    b.finalize(TargetFrontendConfig {
        default_call_conv: CallConv::SystemV, pointer_width: target_lexicon::PointerWidth::U64,
        page_size_align_log2: 12,
    });
    Ok((extent,words,objects))
}

pub struct Compiler {
    types: Types,
    ctx: Context,
    builder: FunctionBuilderContext,
    flags: settings::Flags,
    buf: Vec<u8>,
}

impl Compiler {
    pub fn new(types: Types) -> Self {
        let mut config = settings::builder();
        config.set("opt_level","speed").unwrap();
        config.set("enable_verifier","true").unwrap();
        Self { types, ctx: Context::new(), builder: FunctionBuilderContext::new(),
               flags: settings::Flags::new(config), buf:vec![0;65536] }
    }

    pub fn compile(&mut self, src:&str, dump: bool) -> Result<(Program,[u64;4])> {
        let begin = Instant::now();
        let ir = self.types.translate(src,&mut self.buf)?;
        let parsed = Instant::now();
        let mut inputs=Vec::new();
        for name in ir.lines().filter_map(|s|s.strip_prefix("input ")) {
            if !inputs.iter().any(|k| k==name) { inputs.push(name.to_string()); }
        }
        if dump { eprintln!("{ir}"); }
        let (extent,words,objects) = lower(&mut self.ctx,&mut self.builder,ir,&inputs)?;
        let built = Instant::now();
        let c = &mut self.ctx;
        let flags = &self.flags;
        c.verify_if(flags)?;
        c.flowgraph();
        c.eliminate_unreachable_code(flags)?;
        c.remove_constant_phis(flags)?;
        c.func.dfg.resolve_all_aliases();
        c.egraph_pass(flags,&mut ControlPlane::default())?;
        let optimized = Instant::now();
        if dump { eprintln!("{}",c.func.display()); }
        let program = Program::emit(&c.func,extent,words,objects,inputs)?;
        let end = Instant::now();
        if dump { eprintln!("{program:?}"); }
        Ok((program,[(parsed-begin).as_nanos() as u64,(built-parsed).as_nanos() as u64,
           (optimized-built).as_nanos() as u64,(end-optimized).as_nanos() as u64]))
    }
}
