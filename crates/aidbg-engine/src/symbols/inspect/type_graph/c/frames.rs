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
    /// Only a genuine lexical miss permits lookup in the global namespace.
    /// A read failure at the eventual stop must never change the binding.
    pub fn query_variable(&mut self,name:&str,pc:Option<u64>,frame:bool,selected:bool)->Result<Option<(u32,Option<CFramePlan>)>> {
        if frame {
            let plan=self.frame_plan(name,pc,&[],selected)?;
            if !plan.is_empty() {
                return Ok(Some((self.frame_type(&plan)?,Some(plan))))
            }
        }
        let Some(source)=self.source else{return Ok(None)};
        self.check()?;
        Ok(source.query_global_type(name,self.namespace)?.map(|g|(self.graph(g),None)))
    }

    pub fn frame_local(&mut self,name:&str,pc:Option<u64>,siblings:&[&str],selected:bool)->Result<(u32,CFramePlan)> {
        let plan=self.frame_plan(name,pc,siblings,selected)?;
        Ok((self.frame_type(&plan)?,plan))
    }
    /// A caller is stopped at a call site, not its prologue. Restrict the
    /// declarations to the requested function but resolve their locations
    /// using the unwinder's actual lookup PC at execution time.
    fn frame_plan(&mut self,name:&str,pc:Option<u64>,siblings:&[&str],selected:bool)->Result<CFramePlan> {
        self.check()?;
        let (site,function)=if selected{(None,pc)}else{(pc,None)};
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
            let selected=if let Some(pc)=function {
                let attached=dwarf.iter().rev().find_map(|a|a.link_address(pc).map(|link|(a.image.clone(),link)));
                Some(match attached{Some(v)=>v,None=>code_dwarf(root,pc)?.ok_or("no debug information for the selected function")?})
            }else{None};
            let images=match &selected{Some((image,_))=>std::slice::from_ref(image),None=>self.load()?};
            for image in images {
                let Some(names)=image.frame_names(name,deadline)? else{continue};
                let Some(candidates)=names.0.get(name) else{continue};
                let dwarf=image.data.borrow();
                for v in candidates {
                    if Instant::now()>=deadline{return Err(error("C_LIMIT: frame type comparison timed out"))}
                    if !siblings.iter().all(|sibling|names.0.get(*sibling).is_some_and(|entries|
                        entries.iter().any(|other|v.unit==other.unit && v.owner==other.owner))) {continue}
                    let unit=dwarf.unit(dwarf.unit_header(v.unit)?)?;
                    if let Some((_,entry))=&selected {
                        let owner=unit.entry(v.owner)?;
                        let mut ranges=dwarf.die_ranges(&unit,&owner)?;
                        let mut matches=false;
                        while let Some(range)=ranges.next()? {
                            if (range.begin..range.end).contains(entry){matches=true;break}
                        }
                        if !matches{continue}
                    }
                    let graph=image.variable_graph_at(&dwarf,&unit,v.ty,deadline,false)?;
                    plan.add(image,v.unit,v.declaration,v.ty,graph)?;
                }
            }
        }
        Ok(plan)
    }
    fn frame_type(&mut self,plan:&CFramePlan)->Result<u32> {
        let graph=plan.layout()?;
        let id=if matches!(graph.nodes[graph.root],Node::Aggregate{..}|Node::Pointer{..}|Node::Array{..})
            && let Some((data,cu,ty))=plan.type_origin() {
            // A known entry needs no cold search through unrelated images.
            let image=self.images.iter().position(|image|Arc::ptr_eq(&image.data,data)).unwrap_or_else(||{
                self.images.push(Image{data:data.clone(),path:graph.module.clone(),bias:0});
                self.images.len()-1
            });
            self.id(Key::Die(image,cu,ty))
        } else {
            self.graph(graph)
        };
        Ok(id)
    }
}
