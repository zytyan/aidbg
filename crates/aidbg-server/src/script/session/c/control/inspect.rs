//! A cursor owns only values from its opening snapshot. In particular it
//! never owns a stop or stores a pointer to a Rust object in C memory.
use super::*;
use aidbg_model::ThreadView;
use std::fmt::Write;

pub(in crate::script::session::c) enum Walk {
    Iterate(usize,target::StackDetail),
    Select{index:usize,name:Option<String>},
    Print{limit:usize,gdb:bool},
}
pub(super) struct Cursor {
    kind:Info,
    rows:std::vec::IntoIter<Vec<u8>>,
}

pub(super) fn copy_string(dst:&mut [u8],src:&str)->bool {
    let n=src.floor_char_boundary((dst.len()-1).min(src.len()));
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
    dst[n]=0;
    n!=src.len()
}
fn function(f:&aidbg_model::Frame)->&str {
    f.demangled_name.as_deref().or(f.symbol.as_deref()).unwrap_or("??")
}
fn frame_record(index:usize,f:&aidbg_model::Frame)->Vec<u8>{
    let mut data=vec![0;Info::Frame.size() as usize];
    data[..4].copy_from_slice(&(index as u32).to_le_bytes());
    data[4..8].copy_from_slice(&f.line.and_then(|v|u32::try_from(v.get()).ok()).unwrap_or(0).to_le_bytes());
    data[8..16].copy_from_slice(&f.pc.0.to_le_bytes());
    data[16..24].copy_from_slice(&f.sp.unwrap_or_default().0.to_le_bytes());
    let mut truncated=copy_string(&mut data[24..280],function(f));
    truncated|=copy_string(&mut data[280..536],f.module.as_ref().map_or("",|m|m.path.as_str()));
    truncated|=copy_string(&mut data[536..1048],f.file.as_deref().unwrap_or(""));
    data[1048]=u8::from(truncated);
    data
}

impl Scope {
    pub(super) fn selected_frame(&mut self,s:&mut State,tid:i32,float:bool,deadline:Instant)->Result<Arc<target::CFrame>>{
        if let Some(i)=self.frame_index {
            return Ok(self.stack.get(i).ok_or("C_FRAME: selected frame expired")?.frame.clone())
        }
        self.frame(s,tid,float,deadline)
    }

    fn registers(&mut self,s:&mut State,tid:i32)->Result<&Registers>{
        if self.registers.is_none(){
            self.registers=Some(match self.frame_index {
                Some(i) if i>0=>self.stack.get(i).ok_or("C_FRAME: selected frame expired")?.registers(),
                _=>{
                    let mut values=s.target_mut()?.inspect_registers(tid,false)?;
                    // A software trap on x86 leaves the kernel PC one byte
                    // past the breakpoint until the instruction is replayed.
                    if let Some(hit)=&self.current && hit.event.software {
                        let pc=crate::regs::integer_part("pc").unwrap().name;
                        values.insert(pc.into(),Register::Word(VAddr(hit.event.address)));
                    }
                    values
                }
            });
        }
        Ok(self.registers.as_ref().unwrap())
    }

    pub(super) fn register(&mut self,s:&mut State,tid:i32,name:&str)->Result<u64>{
        let part=crate::regs::integer_part(name).ok_or("C_REGISTER: unknown register")?;
        let word=match self.registers(s,tid)?.get(part.name) {
            Some(Register::Word(v))=>v.0,Some(Register::Number(n))=>u64::from(*n),
            _=>return Err(error(format!("C_REGISTER: {name:?} unavailable in this frame on {}",crate::regs::ARCH))),
        };
        Ok(part.extract(word))
    }
}

impl Task {
    fn begin_iter(&mut self,kind:Info,rows:Vec<Vec<u8>>)->Result<()>{
        if self.scope.cursors.len()>=16{return Err(error("C_LIMIT: too many nested iterators"))}
        let ready=!rows.is_empty();
        self.scope.cursors.push(Cursor{kind,rows:rows.into_iter()});
        self.resume(ready as u64)
    }
    pub(super) fn threads(&mut self,s:&mut State,print:bool)->Result<()> {
        let target=s.target.as_ref().ok_or_else(no_target)?;
        let tids=match &self.scope.pause{
            Some(p)=>p.token.tids.clone(),
            None=>target.thread_ids()?,
        };
        if tids.len()>4096{return Err(error("C_LIMIT: thread list exceeds 4096 entries"))}
        let mut rows=Vec::new();
        let mut out=String::new();
        for tid in tids {
            self.scope.check()?;
            self.scope.remember(tid,target.inspect_identity(tid)?)?;
            let name=target.thread_name(tid).unwrap_or_default();
            let stopped=match target{Target::Live(t)=>!t.thread_running(tid),Target::Core(_)=>true};
            if print {
                writeln!(out,"{} TID {tid}  {:<7} {name}",if Some(tid)==self.scope.selected{"*"}else{" "},if stopped{"stopped"}else{"running"})?;
            }else{
                let mut data=vec![0;Info::Thread.size() as usize];
                data[..4].copy_from_slice(&tid.to_le_bytes());
                data[4]=u8::from(stopped);
                copy_string(&mut data[8..],&name);
                rows.push(data);
            }
        }
        if print{self.print_result(&out,0)}else{self.begin_iter(Info::Thread,rows)}
    }
    pub(super) fn item(&mut self,kind:Info)->Result<()>{
        let data=match kind{
            Info::Thread|Info::Frame=>self.scope.cursors.last_mut().filter(|c|c.kind==kind)
                .and_then(|c|c.rows.next()).ok_or("C_ITER: no current element")?,
            _=>self.scope.current.as_ref().and_then(|hit|hit.event.data.as_ref())
                .filter(|(k,_)|*k==kind).ok_or("C_HIT_SCOPE: event data unavailable")?.1.clone(),
        };
        Ok(self.vm.as_mut().ok_or("missing C frame")?.resume_capture(data)?)
    }
    pub(super) fn advance_iter(&mut self)->Result<()>{
        let ready=self.scope.cursors.last().ok_or("C_ITER: no current iterator")?.rows.len()>0;
        self.resume(ready as u64)
    }
    pub(super) fn walk(&mut self,s:&mut State,tid:i32,deadline:Instant,action:Walk)->Result<()>{
        let (limit,detail)=match &action {
            Walk::Iterate(n,detail)=>(*n,*detail),
            Walk::Select{index,name}=>(index.saturating_add(1),if name.is_some(){target::StackDetail::Names}else{target::StackDetail::Registers}),
            Walk::Print{limit,..}=>(*limit,target::StackDetail::Names),
        };
        if !(1..=64).contains(&limit){return Err(error("C_FRAME: choose 1..64 frames or an index from 0 to 63"))}
        if self.scope.stack.len()>=limit && self.scope.detail>=detail{return self.walk_ready(action)}
        let float=self.plan.as_ref().unwrap().frames.values().any(|p|p.floating());
        let frame=self.scope.frame(s,tid,float,deadline)?;
        let limit=limit.max(self.scope.frame_index.map_or(0,|i|i+1));
        let query=s.target_mut()?.live()?.c_stack(frame,limit,detail,deadline);
        self.scope.detail=detail;
        self.jobs.submit(move||driver::Reply::Frames(query(),action))
    }
    pub(in crate::script::session::c) fn walked(&mut self,rows:Vec<target::CStackFrame>,action:Walk)->Result<()>{
        self.scope.stack=rows;
        self.walk_ready(action)
    }
    fn walk_ready(&mut self,action:Walk)->Result<()>{
        match action{
            Walk::Print{limit,gdb}=>{
                let mut out=String::new();
                let count=self.scope.stack.len().min(limit);
                for (i,f) in self.scope.stack.iter().take(count).enumerate(){
                    writeln!(out,"#{i} {} {}",f.row.pc,function(&f.row))?;
                }
                self.print_result(&out,if gdb{0}else{count as u64})
            }
            Walk::Iterate(limit,_)=>{
                let rows=self.scope.stack.iter().take(limit).enumerate().map(|(i,f)|frame_record(i,&f.row)).collect();
                self.begin_iter(Info::Frame,rows)
            }
            Walk::Select{index,name}=>{
                let frame=&self.scope.stack.get(index).ok_or_else(||error(format!("C_FRAME: frame #{index} was not recovered")))?.row;
                if let Some(expected)=name{
                    let address=self.plan.as_ref().and_then(|p|p.sites.get(&expected)).copied().ok_or("missing prepared frame identity")?;
                    if !frame.symbol_match.as_ref().is_some_and(|sym|sym.address.0==address && sym.r#match.as_deref()!=Some("nearest"))
                        && frame.lookup_pc.0!=address{
                        return Err(error(format!("C_FRAME_MISMATCH: expected {expected} at #{index}, found {}. Inspect aidbg_bt(8).",function(frame))))
                    }
                }
                self.scope.frame_index=Some(index);
                self.scope.registers=None;
                self.resume(0)
            }
        }
    }
    pub(super) fn show_registers(&mut self,s:&mut State,tid:i32,mut names:Vec<String>)->Result<()>{
        if names.is_empty(){names.extend(self.scope.registers(s,tid)?.keys().cloned())}
        let mut text=String::new();
        for name in names {
            let word=self.scope.register(s,tid,&name)?;
            writeln!(text,"{name:<12} 0x{word:x}  {word}")?;
        }
        self.print_result(&text,0)
    }
}
