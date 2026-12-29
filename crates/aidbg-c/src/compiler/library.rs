use super::*;
use crate::{Control, library::Library, output::Output};

impl Lower<'_, '_> {
    pub(super) fn builtin(&mut self,n:&Node)->Result<Value>{
        let unsupported=||Error::unsupported(n.pos,format!("builtin {} is unavailable in the debugger VM",n.name()));
        let name=n.name().strip_prefix("__builtin_").ok_or_else(unsupported)?;
        self.library(n,name,&n.kids,true)?.ok_or_else(unsupported)
    }

    pub(super) fn checked_library(&self,n:&Node,name:&str,ids:&[Id],builtin:bool)->Result<Option<Library>>{
        let Some((op,ret,params))=Library::lookup(name,builtin) else{return Ok(None)};
        let bad=||Error::new("C_ABI",n.pos,format!("Use the standard prototype of {name} from its C header."));
        if Abi::of(n.ty,n.pos)?!=ret || ids.len()!=params.len() {return Err(bad())}
        for (&arg,&param) in ids.iter().zip(params) {
            let actual=Abi::of(self.frame.unit.tree[arg].ty,n.pos)?;
            // Aro may retain the original pointee for a conversion to void *.
            if actual!=param && !matches!((param,actual),(Abi::Pointer(0),Abi::Pointer(_))) {return Err(bad())}
        }
        Ok(Some(op))
    }

    pub(super) fn library(&mut self,n:&Node,name:&str,ids:&[Id],builtin:bool)->Result<Option<Value>>{
        let unit=self.frame.unit.clone();
        let t=&unit.tree;
        let bad=||Error::new("C_ABI",n.pos,format!("Use the standard prototype of {name} from its C header."));
        if let Some(op)=Bulk::named(name) {return self.bulk(n,op,ids).map(Some)}
        if matches!(name,"printf"|"fprintf"|"puts"|"fputs"|"putchar"|"snprintf"){
            let buffer=name=="snprintf";
            let fmt=if buffer {
                let [dst,count,_,..]=ids else{return Err(bad())};
                if !t[*dst].ty.byte_pointer() || Abi::of(t[*count].ty,n.pos)?!=Abi::UInt(8)
                    || Abi::of(n.ty,n.pos)?!=Abi::Int(4) {return Err(bad())}
                &ids[2..]
            }else{ids};
            let (plan,values)=Output::prepare(name,t,n.pos,fmt,|k|self.frame.bindings.contains_key(&k))?;
            let mut args=vec![];
            if buffer {args.push(self.expr(ids[0])?);args.push(self.expr(ids[1])?);}
            for id in values {args.push(self.expr(id)?);}
            let action=if buffer {Action::Snprintf(plan)}else{Action::Print(plan)};
            return self.effect(action,n.pos,&args).map(Some)
        }
        let Some(op)=self.checked_library(n,name,ids,builtin)? else{
            if !builtin && matches!(name,"sin"|"cos"|"sprintf"|"sscanf"|"vsnprintf"|"vprintf"|"qsort"|"bsearch"){
                let tip=match name {
                    "sprintf"|"vsnprintf"|"vprintf"=>"Use snprintf(buf, sizeof buf, \"...\", ...) or printf with a literal format.",
                    "sscanf"=>"Use strtol(text, &end, 10) or strtoul from <stdlib.h> for integers.",
                    "sin"|"cos"=>"Only use aidbg_run_in_target(function(args)) if you intend to call the target's libm on a specific thread.",
                    _=>"Use a C loop. Callback function pointers are unsupported.",
                };
                return Err(Error::unsupported(n.pos,format!("{name} has no debugger VM implementation. {tip}")))
            }
            return Ok(None)
        };
        if let Library::Sleep(scale)=op {return self.delay(n,ids[0],scale).map(Some)}
        if op==Library::Nanosleep && self.scope().is_some() {
            return Err(Error::new("C_CONTROL",n.pos,"Leave the pause or event block before sleeping."))
        }
        let args=ids.iter().map(|a|self.expr(*a)).collect::<Result<Vec<_>>>()?;
        let result=self.effect(Action::Library(op),n.pos,&args)?;
        if op==Library::Nanosleep {
            return self.effect(Action::Control(Control::Sleep),n.pos,&[result]).map(Some)
        }
        Ok(Some(result))
    }

    pub(super) fn delay(&mut self,n:&Node,id:Id,scale:u64)->Result<Value>{
        if self.scope().is_some(){return Err(Error::new("C_CONTROL",n.pos,"Leave the pause or event block before sleeping."))}
        if module::constant(&self.frame.unit.tree,id).is_some_and(|v|v>10_000_000_000/scale){
            return Err(Error::new("C_CONTROL",n.pos,"Maximum sleep is 10 seconds. Use sleep(2) or usleep(100000) without time suffixes."))
        }
        // All three declarations take an unsigned 32-bit argument.
        let value=self.expr(id)?;
        let scale=self.imm(scale);
        let ns=self.b.ins().imul(value,scale);
        self.effect(Action::Control(Control::Sleep),n.pos,&[ns])
    }
}
