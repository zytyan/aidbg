use super::*;
use aidbg_model::{SourceRange,VAddr};
use symbols::inspect::offline::DwarfImage;

pub(super) fn relocated(image:&DwarfImage,link:u64,pc:u64,deadline:Instant) -> Result<Option<SourceRange>> {
    let Some(mut range)=image.step_range(link,deadline)? else {return Ok(None)};
    let runtime=|addr:u64|u64::try_from(i128::from(addr)+i128::from(pc)-i128::from(link));
    range.start=runtime(range.start)?;
    range.end=runtime(range.end)?;
    range.function=range.function.map(runtime).transpose()?;
    range.body=range.body.map(runtime).transpose()?;
    for (entry,_) in &mut range.inlines {*entry=runtime(*entry)?;}
    Ok(Some(range))
}

impl Live {
    pub(super) fn source_range(&self,pc:u64,deadline:Instant)->Result<Option<SourceRange>>{
        for attached in self.dwarf.iter().rev() {
            if let Some(link)=attached.link_address(pc) {
                return relocated(&attached.image,link,pc,deadline);
            }
        }
        let Some((image,link))=symbols::inspect::code_dwarf(&self.root,pc)? else {return Ok(None)};
        relocated(&image,link,pc,deadline)
    }

    fn line_sites(&self,file:&Path,line:u64,deadline:Instant)->Result<Vec<(u64,u64)>>{
        self.verify()?;
        let mut rows=Vec::new();
        for attached in &self.dwarf {
            for (n,link) in attached.image.executable_lines(file,line,deadline)? {
                if let Some(pc)=attached.runtime_address(link) {rows.push((n,pc))}
            }
        }
        if rows.is_empty(){rows=symbols::inspect::executable_lines(&self.root,file,line,deadline)?;}
        Ok(rows)
    }
}

impl Target {
    pub fn inspect_line_locations(&mut self,file:&str,line:u64)->Result<Vec<VAddr>>{
        if file.is_empty() || file.len()>4096 || line==0 {return Err(error("expected a source path and a positive line number"))}
        let deadline=Instant::now()+DEADLINE;
        let mut rows=match self {
            Target::Live(live)=>live.line_sites(Path::new(file),line,deadline)?,
            Target::Core(core)=>core.executable_lines(Path::new(file),line,deadline)?,
        };
        rows.sort_unstable();
        rows.dedup();
        let Some(&(first,_))=rows.first() else {return Ok(vec![])};
        Ok(rows.into_iter().take_while(|(n,_)|*n==first).map(|(_,pc)|VAddr(pc)).collect())
    }
}
