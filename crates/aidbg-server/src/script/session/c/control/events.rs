//! Bridge Linux observations to the fixed LP64 records in <aidbg.h>.
//! Copy only the declared fields. No native ABI padding or host pointers.
use super::*;
use aidbg_engine::breakpoint::{Kind,WatchAccess};
use aidbg_model::session::StopEvent;
use target::CProbe;

pub(in crate::script::session) enum Cause<'a>{
    Point(u64,Option<&'a target::WatchHit>),
    Return{entry:u64,address:u64},
    Signal(Result<target::CSignal>),
    Syscall(&'a StopEvent),
}

#[derive(Default)]
pub(super) struct Observation{
    pub index:u32,
    pub address:u64,
    pub software:bool,
    pub data:Option<(Info,Vec<u8>)>,
    pub retained:bool,
}
impl Cause<'_>{
    pub(super) fn sample(self,p:&Probe)->Result<Observation>{
        let mut out=Observation::default();
        let index=match self{
            Self::Return{entry,address}=>{
                out.address=address;
                p.entries.iter().position(|site|*site==CProbe::Return{entry})
            }
            Self::Point(address,watch)=>{
                out.address=address;
                let index=p.entries.iter().position(|site|matches!(site,CProbe::Point{address:pc,..} if *pc==address));
                if let Some(w)=watch{
                    let Some(CProbe::Point{kind:Kind::Watch{access,..},..})=index.map(|i|&p.entries[i]) else{
                        return Err(error("C_CAPTURE: unexpected watchpoint"))
                    };
                    let mut data=vec![0;Info::Watch.size() as usize];
                    let (before,after)=w.before.zip(w.after).ok_or("C_CAPTURE: watched bytes unavailable")?;
                    data[..8].copy_from_slice(&address.to_le_bytes());
                    data[8..16].copy_from_slice(&before.to_le_bytes());
                    data[16..24].copy_from_slice(&after.to_le_bytes());
                    data[24..28].copy_from_slice(&(w.length as u32).to_le_bytes());
                    let configured=match access{WatchAccess::Write=>1,WatchAccess::Read=>2,WatchAccess::ReadWrite=>3};
                    // A change since an earlier x86 sample does not tell us
                    // which thread wrote the value. Keep access ambiguous.
                    data[28]=if configured==3 && cfg!(target_arch="aarch64") && w.access==Some("write"){1}else{configured};
                    data[32..40].copy_from_slice(&w.pc.ok_or("C_CAPTURE: missing watchpoint PC")?.to_le_bytes());
                    data[40]=configured;
                    data[44]=u8::from(data[28]!=3);
                    data[48]=u8::from(cfg!(target_arch="x86_64"));
                    out.data=Some((Info::Watch,data));
                }
                index
            }
            Self::Signal(result)=>{
                let sig=result?;
                let mut data=vec![0;Info::Signal.size() as usize];
                data[..4].copy_from_slice(&sig.number.to_le_bytes());
                data[4..8].copy_from_slice(&sig.code.to_le_bytes());
                data[8..12].copy_from_slice(&sig.errno.to_le_bytes());
                if let Some((pid,uid))=sig.sender{
                    data[12..16].copy_from_slice(&pid.to_le_bytes());
                    data[16..20].copy_from_slice(&uid.to_le_bytes());
                    data[20]=1;
                }
                out.address=sig.fault.unwrap_or_default();
                data[24..32].copy_from_slice(&out.address.to_le_bytes());
                data[32]=u8::from(sig.fault.is_some());
                data[36]=u8::from(sig.retained);
                out.data=Some((Info::Signal,data));
                out.retained=sig.retained;
                p.entries.iter().position(|site|*site==CProbe::Signal(sig.number))
            }
            Self::Syscall(row)=>{
                let n=row.number.ok_or("C_SYSCALL: missing number")?;
                let phase=match row.phase.as_deref(){Some("entry")=>1,Some("exit")=>2,_=>return Err(error("C_SYSCALL: missing phase"))};
                let mut data=vec![0;Info::Syscall.size() as usize];
                data[..8].copy_from_slice(&n.to_le_bytes());
                if phase==2 {
                    data[8..16].copy_from_slice(&row.result.ok_or("C_SYSCALL: missing result")?.to_le_bytes());
                    data[72]=u8::from(row.failed.ok_or("C_SYSCALL: missing error status")?);
                }
                for (dst,arg) in data[16..64].as_chunks_mut::<8>().0.iter_mut().zip(row.args.ok_or("C_SYSCALL: missing args")?){
                    dst.copy_from_slice(&arg.0.to_le_bytes());
                }
                data[64..68].copy_from_slice(&row.abi.ok_or("C_SYSCALL: missing ABI")?.to_le_bytes());
                data[68]=phase;
                let mut truncated=inspect::copy_string(&mut data[80..144],row.name.as_deref().unwrap_or(""));
                truncated|=inspect::copy_string(&mut data[144..400],row.pathname.as_deref().unwrap_or(""));
                data[76]=u8::from(truncated);
                out.data=Some((Info::Syscall,data));
                p.entries.iter().position(|site|matches!(site,CProbe::Syscall{number,phase:mask} if *number==n && *mask&phase!=0))
            }
        }.ok_or("C_CAPTURE: no entry owns this observation")?;
        out.index=index as u32;
        out.software=matches!(p.entries[index],CProbe::Point{kind:Kind::Software,..});
        Ok(out)
    }
}
