//! System V AMD64 / AAPCS64 native call frames. No writes before dispatch.
//! The interpreter's addressable C locals live in a separate shared mapping.
use super::*;
use crate::modules::{Backing,CodeMapping,Mapping};
use std::ops::Range;

pub(super) struct Call {
    pub mapping:CodeMapping,
    pub int:Vec<u64>,
    pub fp:Vec<u64>,
    pub stack:Vec<u64>,
    pub variadic:bool,
    pub permit:Option<CDispatch>,
}

struct Frame {
    entry:u64,
    on_return:u64,
    needed:Range<u64>,
    data:Vec<u8>,
}

#[derive(Clone,Copy)]
enum Abi { SysV, Aapcs }

impl Frame {
    fn new(abi:Abi,sp:u64,caller:u64,args:&[u64])->Result<Self>{
        let n=(args.len() as u64).checked_mul(8).ok_or("argument size overflow")?;
        let subtract=|base:u64,bytes|base.checked_sub(bytes).ok_or("stack pointer underflow");
        let mut data=Vec::with_capacity(8+args.len()*8);
        let (entry,on_return,low)=match abi {
            Abi::SysV=>{
                let base=subtract(subtract(sp,128)?,n)? & !15;
                let entry=subtract(base,8)?;
                data.extend_from_slice(&caller.to_le_bytes());
                (entry,base,subtract(entry,128)?)
            }
            Abi::Aapcs=>{
                if !sp.is_multiple_of(16){return Err(error("unaligned AArch64 SP"))}
                let base=subtract(sp,n.max(16))? & !15;
                (base,base,base)
            }
        };
        data.extend(args.iter().flat_map(|word|word.to_le_bytes()));
        Ok(Self{entry,on_return,needed:low..sp,data})
    }

    fn validate(&self,file:&Backing,map:&Mapping)->Result<()> {
        let stack=file.inode==0 && (file.path.is_empty() || file.path==b"[stack]"
            || file.path.starts_with(b"[stack:") || file.path.starts_with(b"[anon:"));
        if !stack || map.perms!="rw-p" || !map.contains(self.needed.start) || map.end<self.needed.end {
            return Err(error(format!("no continuous writable private stack for {:#x}..{:#x}",
                self.needed.start,self.needed.end)))
        }
        Ok(())
    }

    // Restore only the bytes we wrote, and only on a failure known to have
    // happened before the resume. A successful resume transfers stack ownership
    // to the inferior. Replaying a stack snapshot on return could corrupt it.
    fn dispatch<T>(&self,target:&mut T,mut read:impl FnMut(&mut T,u64,&mut [u8])->Result<()>,
        mut write:impl FnMut(&mut T,u64,&[u8])->Result<()>,start:impl FnOnce(&mut T)->Result<()>)->Result<()>{
        if self.data.is_empty(){return start(target)}
        let mut original=vec![0;self.data.len()];
        read(target,self.entry,&mut original)?;
        let outcome=write(target,self.entry,&self.data).and_then(|_|start(target));
        if let Err(issue)=outcome {
            if let Err(restore)=write(target,self.entry,&original) {
                return Err(error(format!("before entry: {issue}. Stack restoration failed: {restore}")))
            }
            return Err(issue)
        }
        Ok(())
    }
}

impl Live {
    pub(super) fn dispatch_native(&mut self,tid:i32,general:libc::user_regs_struct,address:u64,
        caller:u64,args:Call,saved:&mut Vec<u8>)->Result<u64>{
        #[cfg(target_arch="x86_64")]
        let sp=general.rsp;
        #[cfg(target_arch="aarch64")]
        let sp=general.sp;
        let abi=if cfg!(target_arch="x86_64"){Abi::SysV}else{Abi::Aapcs};
        let prepare=||->Result<Frame>{
            self.verify()?;
            if self.protected_return(tid)? {return Err(error("protected return stack is active"))}
            let frame=Frame::new(abi,sp,caller,&args.stack)?;
            let entries=modules::map_entries(&self.root)?;
            if let Some(permit) = &args.permit {
                permit.check()?;
                permit.dependencies.validate_maps(&entries)?;
            }
            let (file,map)=entries.iter().find(|(_,m)|m.contains(sp-1)).ok_or("current stack is not mapped")?;
            frame.validate(file,map)?;
            if modules::private_code_mapping(&self.root,address,true)?.as_ref()!=Some(&args.mapping) {
                return Err(error("callee mapping changed before dispatch"))
            }
            if !matches!(modules::private_code_mapping(&self.root,caller,true)?,Some(CodeMapping::Anonymous{..}))
                || crate::software_breakpoint::read_instruction(tid,caller)?!=crate::software_breakpoint::TRAP {
                return Err(error("native return trap changed before dispatch"))
            }
            Ok(frame)
        };
        let describe=|e|error(format!("C_NATIVE_STACK: {} thread {tid}, SP {sp:#x}. {e}. Function not started.",crate::regs::ARCH));
        let frame=prepare().map_err(describe)?;
        *saved=regs::read_vectors(tid)?;
        let mut regs=general;
        set_call(&mut regs,address,frame.entry,caller,&args.int,if args.variadic{args.fp.len()}else{0});
        let vectors=if args.fp.is_empty(){None}else{
            let mut working=saved.clone();
            #[cfg(target_arch="x86_64")]
            {*working.get_mut(512).ok_or("short XSAVE header")?|=2;}
            for (slot,word) in vector_slice(&mut working,args.fp.len()*16)?.as_chunks_mut::<16>().0.iter_mut().zip(&args.fp) {
                slot.fill(0);
                slot[..8].copy_from_slice(&word.to_le_bytes());
            }
            Some(working)
        };
        // All ptrace operations run on this one session thread. trace.resume()
        // only returns an error when the task has not resumed.
        let trace=&mut self.trace;
        let pid=Pid::from_raw(tid);
        let result=frame.dispatch(trace,
            |trace,pos,out|trace.read_memory(pos,out),
            |trace,pos,bytes|trace.write_memory(pos,bytes),
            |trace|{
                if let Some(mut v)=vectors {regs::set_vectors(tid,&mut v)?;}
                ptrace::setregs(pid,regs)?;
                if let Some(permit) = &args.permit { permit.check()?; }
                trace.resume(tid)
            },
        );
        result.map_err(describe)?;
        if let Some(permit) = &args.permit { permit.started.store(true, Ordering::Release); }
        crate::audit::record(||crate::audit::Event::ExprCall{tid,address,state:"dispatch"});
        crate::audit::record(||crate::audit::Event::NativeFrame{tid,address,original_sp:sp,entry_sp:frame.entry,
            return_sp:frame.on_return,stack_bytes:frame.data.len()});
        self.trace.call_return=Some((tid,caller));
        Ok(frame.on_return)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout_and_red_zone()->Result<()> {
        let f=Frame::new(Abi::SysV,0x2008,0x1234,&[5,6,7])?;
        assert_eq!((f.entry+8)%16,0);
        assert_eq!(f.on_return,f.entry+8);
        assert!(f.entry+f.data.len() as u64<=0x2008-128);
        assert_eq!(f.needed.start,f.entry-128);
        assert_eq!(&f.data[..8],0x1234u64.to_le_bytes());
        assert_eq!(&f.data[8..16],5u64.to_le_bytes());
        let a=Frame::new(Abi::Aapcs,0x2000,0x1234,&[])?;
        assert_eq!((a.entry,a.on_return),(0x1ff0,0x1ff0));
        assert!(a.data.is_empty());
        let a=Frame::new(Abi::Aapcs,0x2000,0x1234,&[5,6,7])?;
        assert_eq!(a.entry,0x1fe0);
        assert_eq!(&a.data[..8],5u64.to_le_bytes());
        assert!(Frame::new(Abi::Aapcs,0x2018,1,&[]).is_err());
        assert!(Frame::new(Abi::SysV,0x100,1,&[]).is_err());
        let mut map=Mapping{start:0x1f00,end:0x3000,perms:"rw-p".into(),offset:0};
        let backing=Backing{major:0,minor:0,inode:0,path:vec![]};
        assert!(f.validate(&backing,&map).is_err());
        map.start=0x1000;
        f.validate(&backing,&map)?;
        map.perms="r--p".into();
        assert!(f.validate(&backing,&map).is_err());
        Ok(())
    }
    #[test]
    fn partial_write_or_register_failure_rolls_back()->Result<()> {
        let f=Frame::new(Abi::SysV,0x1000,7,&[10,20])?;
        for partial in [true,false] {
            let bytes=std::cell::RefCell::new(vec![0x55;f.data.len()]);
            let mut first=partial;
            let result=f.dispatch(&mut (),|_,_,out|{out.copy_from_slice(&bytes.borrow());Ok(())},
                |_,_,data|{
                    if std::mem::take(&mut first){
                        bytes.borrow_mut()[..4].copy_from_slice(&data[..4]);return Err(error("short write"))
                    }
                    bytes.borrow_mut().copy_from_slice(data);Ok(())
                },|_|Err(error("register failure")));
            assert!(result.is_err());
            assert!(bytes.borrow().iter().all(|&v|v==0x55));
        }
        Ok(())
    }
}
