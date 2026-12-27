//! Compile-time search for a current-frame type when the stop PC is unknown.
//! Index only DIE offsets and lexical owners. Layouts are prepared for the
//! requested names, and an executing script can only use a prepared layout.
use super::*;

#[derive(Clone,Copy)]
struct Local { unit:Cu, owner:Offset, declaration:Offset, ty:Offset }
#[derive(Default)]
pub(in crate::symbols::inspect::type_graph) struct FrameNames(BTreeMap<String,Vec<Local>>);

impl Image {
    fn frame_names(&self,requested:&str,deadline:Instant)->Result<Option<Arc<FrameNames>>> {
        if let Some(index)=&self.graphs().c_frames {return Ok(Some(index.clone()))}
        let dwarf=self.data.borrow();
        if !cache::may_contain_name(&dwarf,requested) {return Ok(None)}
        self.data.schedule();
        let mut index=FrameNames::default();
        let mut units=dwarf.units();
        let mut scanned=0;
        let mut used=0;
        while let Some(header)=units.next()? {
            let Some(cu)=header.debug_info_offset() else {continue};
            let unit=dwarf.unit(header)?;
            let mut entries=unit.entries();
            let mut functions=Vec::new();
            while let Some(entry)=entries.next_dfs()? {
                scanned+=1;
                if scanned%128==0 && (Instant::now()>=deadline || scanned>MAX_DIES*8) {
                    return Err(error("C_LIMIT: frame name search exceeded its compilation budget"));
                }
                let depth=entry.depth();
                while functions.last().is_some_and(|&(d,_)|d>=depth) {functions.pop();}
                if matches!(entry.tag(),gimli::DW_TAG_subprogram|gimli::DW_TAG_inlined_subroutine) {
                    if !matches!(entry.attr_value(gimli::DW_AT_declaration),Some(AttributeValue::Flag(true))) {
                        functions.push((depth,entry.offset()));
                    }
                    continue
                }
                let Some(&(_,owner))=functions.last() else {continue};
                if !matches!(entry.tag(),gimli::DW_TAG_variable|gimli::DW_TAG_formal_parameter) {continue}
                let Some(name)=name(&dwarf,&unit,entry)? else {continue};
                let Ok(ty)=typedef_target(&unit,entry) else {continue};
                used+=name.len()+128;
                if used>32*1024*1024 {return Err(error("C_LIMIT: frame name index exceeds 32 MiB"))}
                index.0.entry(name).or_default().push(Local{unit:cu,owner,declaration:entry.offset(),ty});
            }
        }
        let mut cache=self.graphs();
        Ok(Some(cache.c_frames.get_or_insert_with(||Arc::new(index)).clone()))
    }
}
impl CTypes<'_> {
    pub fn frame_local(&mut self,name:&str,site:Option<u64>,siblings:&[&str])->Result<(u32,CFramePlan)> {
        self.check()?;
        let Some(TypeSource::Live{root,dwarf,pid,..})=self.source else{return Err(error("C_LOCAL_SCOPE: target_local needs a live stopped frame"))};
        let mut plan=CFramePlan::new(name);
        let deadline=self.deadline;
        if let Some(pc)=site {
            let mut bound=false;
            for file in dwarf.iter().rev() {
                if let Some(link)=file.link_address(pc) && file.uniform_bias().is_some() && plan.entry(&file.image,link,deadline,(*pid,pc))? {
                    bound=true;
                    break;
                }
            }
            if !bound && let Some((image,link))=code_dwarf(root,pc)? {plan.entry(&image,link,deadline,(*pid,pc))?;}
        } else {
            for image in self.load()? {
                let Some(names)=image.frame_names(name,deadline)? else{continue};
                let Some(candidates)=names.0.get(name) else{continue};
                let dwarf=image.data.borrow();
                for v in candidates {
                    if Instant::now()>=deadline{return Err(error("C_LIMIT: frame type comparison timed out"))}
                    if !siblings.iter().all(|sibling|names.0.get(*sibling).is_some_and(|entries|
                        entries.iter().any(|other|v.unit==other.unit && v.owner==other.owner))) {continue}
                    let unit=dwarf.unit(dwarf.unit_header(v.unit)?)?;
                    let graph=image.variable_graph_at(&dwarf,&unit,v.ty,deadline,false)?;
                    plan.add(image,v.unit,v.declaration,v.ty,graph)?;
                }
            }
        }
        let graph=plan.layout()?;
        Ok((self.graph(graph),plan))
    }
}
