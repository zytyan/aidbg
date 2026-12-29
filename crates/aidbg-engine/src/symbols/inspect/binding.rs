//! Resolve a lexical variable once, then locate it against the selected frame.
//! The image cache stores only unrelocated DWARF metadata, never a frame,
//! a runtime address, or an observed value.
use super::*;
use std::sync::Arc;
use gimli::DebugInfoOffset;
mod spill;

pub(super) type Recipes = recent::Recent<(Option<u64>, String), Option<Recipe>>;

#[derive(Clone, Copy)]
pub(super) struct Recipe {
    unit: DebugInfoOffset,
    die: Offset,
    ty: Offset,
    type_id: DebugInfoOffset,
    local: bool,
    prologue: bool,
    frame_base_owner: Option<Offset>,
    direct: Option<Direct>,
}

#[derive(Clone, Copy)]
enum Direct {
    LinkAddress(u64),
    FrameOffset(i64),
    Incoming(gimli::Register),
}

pub(crate) struct VariableBinding {
    pub graph: type_graph::Graph,
    data: Arc<cache::Data>,
    recipe: Recipe,
    link_pc: Option<u64>,
    bias: i128,
}

impl VariableBinding {
    fn direct(&self) -> Option<Direct> {
        if self.graph.info.refs.contains(&self.graph.root) { return None; }
        match self.recipe.direct {
            Some(Direct::FrameOffset(_)) if self.link_pc.is_none() || self.recipe.prologue => None,
            direct => direct,
        }
    }

    pub(crate) fn fixed_location(&self) -> bool { self.direct().is_some() }

    pub fn local(&self) -> bool { self.recipe.local }

    pub(crate) fn global_link(&self) -> Result<u64> {
        if !self.local() && !self.graph.info.refs.contains(&self.graph.root)
            && let Some(Direct::LinkAddress(address)) = self.recipe.direct
        {
            return Ok(address);
        }
        Err(error("expected a global with a fixed DWARF address"))
    }

    pub fn place(&self, memory: &dyn crate::unwind::UnwindMemory, regs: Registers,
                 cfa: impl FnOnce() -> Option<u64>) -> Result<Place> {
        let _phase = crate::snapshot_timing::phase("expression_location");
        let recipe = self.recipe;
        match self.direct() {
            Some(Direct::Incoming(reg)) => {
                return Ok(Place::Bytes(regs.get(reg)?.to_le_bytes().to_vec()))
            }
            Some(Direct::LinkAddress(link)) =>
                return Ok(Place::Address(u64::try_from(i128::from(link) + self.bias)?)),
            Some(Direct::FrameOffset(offset)) => {
                let base = cfa().ok_or_else(|| failure("unavailable_at_pc", "DWARF frame base unavailable"))?;
                return Ok(Place::Address(base.wrapping_add_signed(offset)));
            }
            None => {}
        }
        let dwarf = self.data.borrow();
        let unit = dwarf.unit(dwarf.unit_header(recipe.unit)?)?;
        let eval = Eval {
            dwarf: &dwarf, unit: &unit, memory, regs, link_pc: self.link_pc, bias: self.bias,
            cfa: if self.link_pc.is_some() { cfa() } else { None }, preview_deadline: None,
        };
        let entry = unit.entry(recipe.die)?;
        if recipe.prologue && value::frame_relative_location(&eval, &entry) {
            // At an actual function entry an incoming stack argument already
            // exists. Only accept a direct, nonnegative offset from the ABI
            // entry CFA. A spill below it may still contain unrelated bytes.
            if entry.tag()==gimli::DW_TAG_formal_parameter
                && let (Some(base),Some(Direct::FrameOffset(offset)))=(eval.cfa,recipe.direct)
                && offset>=0 && !self.graph.is_reference(self.graph.root)
                && let Ok(sp)=regs.get(regs::SP)
                && sp.checked_add(if cfg!(target_arch="x86_64"){8}else{0})==Some(base)
                && let Some(address)=base.checked_add(offset as u64)
                && self.graph.size().is_some_and(|n|n>0 && address.checked_add(n as u64).is_some())
            {return Ok(Place::Address(address))}
            return Err(failure("unavailable_at_pc", "Frame-relative storage may be uninitialized at function entry"));
        }
        let base = match recipe.frame_base_owner {
            Some(offset) => unit.entry(offset)?.attr_value(gimli::DW_AT_frame_base),
            None => None,
        };
        Ok(eval::variable_place(&eval, &entry, base)?.1)
    }
}

// Decode only complete, single-operation expressions here. Location lists,
// complex frame bases, TLS, pieces and references still use the evaluator.
fn direct_location(dwarf: &Dwarf<Reader<'_>>, unit: &Unit<Reader<'_>>, entry: &Die<'_>, base: Option<Attr<'_>>) -> Option<Direct> {
    use gimli::Operation;
    let AttributeValue::Exprloc(expr) = entry.attr_value(gimli::DW_AT_location)? else { return None };
    let mut ops = expr.operations(unit.encoding());
    let op = ops.next().ok()??;
    if ops.next().ok()?.is_some() { return None }
    match op {
        Operation::Address { address } => Some(Direct::LinkAddress(address)),
        Operation::AddressIndex { index } => Some(Direct::LinkAddress(dwarf.address(unit, index).ok()?)),
        Operation::FrameOffset { offset } if unit.encoding().address_size == 8 => {
            let AttributeValue::Exprloc(expr) = base? else { return None };
            let mut ops = expr.operations(unit.encoding());
            let Operation::CallFrameCFA = ops.next().ok()?? else { return None };
            ops.next().ok()?.is_none().then_some(Direct::FrameOffset(offset))
        }
        _ => None,
    }
}

impl offline::DwarfImage {
    fn variable_recipe(&self,name:&str,pc:Option<u64>,deadline:Instant)->Result<Option<Recipe>> {
        if Instant::now() >= deadline {
            return Err(failure("limit_reached", "DWARF variable lookup exceeded its capture budget"));
        }
        if pc.is_none() && !self.data.may_define_global(name) { return Ok(None) }
        let key = (pc, name.to_owned());
        let cached = self.data.bindings.lock().unwrap_or_else(|e| e.into_inner()).get(&key).copied();
        let recipe = match cached {
            Some(hit) => hit,
            None => {
                self.data.schedule();
                let dwarf = self.data.borrow();
                let found = self.data.lookup(&dwarf, name, pc, None, deadline, |_, unit, candidate| {
                    let entry = unit.entry(candidate.offset)?;
                    let ty = typedef_target(unit, &entry)?;
                    let absolute = |offset: Offset| offset.to_debug_info_offset(&unit.header)
                        .ok_or_else(|| error("variable outside .debug_info"));
                    Ok(Recipe {
                        unit: absolute(gimli::UnitOffset(0))?,
                        die: candidate.offset, ty, type_id: absolute(ty)?,
                        local: candidate.priority > 0, prologue: candidate.prologue,
                        frame_base_owner: candidate.frame_base_owner,
                        direct: direct_location(&dwarf, unit, &entry, candidate.frame_base),
                    })
                })?.map(|(_, recipe)| recipe).transpose()?;
                if name.len() <= 1024 {
                    self.data.bindings.lock().unwrap_or_else(|e| e.into_inner()).put(key, found, 256);
                }
                found
            }
        };
        Ok(recipe)
    }

    pub(crate) fn bind_variable(
        &self, name: &str, pc: Option<u64>, bias: i128, deadline: Instant, lazy: bool,
    ) -> Result<Option<VariableBinding>> {
        let Some(recipe) = self.variable_recipe(name,pc,deadline)? else { return Ok(None) };
        let graph = match self.cached_variable_graph(recipe.type_id, lazy) {
            Some(graph) => graph,
            None => {
                let dwarf = self.data.borrow();
                let unit = dwarf.unit(dwarf.unit_header(recipe.unit)?)?;
                self.variable_graph_at(&dwarf, &unit, recipe.ty, deadline, lazy)?
            }
        };
        Ok(Some(VariableBinding { graph, data: self.data.clone(), recipe, link_pc: pc, bias }))
    }
}


// At -O0 a formal often describes its future spill slot even at the first
// instruction. For an exact C/C++ entry, classify the *whole* prototype
// before using an incoming register. No aggregate returns, hidden arguments,
// variadic or alternate conventions, partial locations, or interior PCs.
fn incoming_register(image:&offline::DwarfImage,recipe:Recipe,link:u64,deadline:Instant,
                     process:(i32,u64),width:usize)->Option<(gimli::Register,Vec<u8>)>{
    let owner=recipe.frame_base_owner?;
    let dwarf=image.data.borrow();
    let unit=dwarf.unit(dwarf.unit_header(recipe.unit).ok()?).ok()?;
    let cpp=cache::cpp_unit(&unit).ok()?;
    if (!cpp && !cache::c_unit(&unit).ok()?) || unit.encoding().address_size!=8 {return None}
    let arg=unit.entry(recipe.die).ok()?;
    if arg.tag()!=gimli::DW_TAG_formal_parameter {return None}
    let AttributeValue::Exprloc(expr)=arg.attr_value(gimli::DW_AT_location)? else{return None};
    let mut ops=expr.operations(unit.encoding());
    if !matches!(ops.next().ok()??,gimli::Operation::FrameOffset{..}) || ops.next().ok()?.is_some(){return None}
    let mut children=unit.entries_at_offset(owner).ok()?;
    let function=children.next_dfs().ok()??;
    let level=function.depth();
    if function.tag()!=gimli::DW_TAG_subprogram
        || (!cpp && !matches!(function.attr_value(gimli::DW_AT_prototyped),Some(AttributeValue::Flag(true))))
        || !matches!(function.attr_value(gimli::DW_AT_calling_convention),None|Some(AttributeValue::CallingConvention(gimli::DW_CC_normal)))
        || [gimli::DW_AT_entry_pc,gimli::DW_AT_abstract_origin,gimli::DW_AT_specification,gimli::DW_AT_ranges]
            .iter().any(|&attr|function.attr_value(attr).is_some())
        {return None}
    let range=dwarf.die_ranges(&unit,function).ok()?.next().ok()??;
    if range.begin!=link {return None}
    let external=matches!(function.attr_value(gimli::DW_AT_external),Some(AttributeValue::Flag(true)));
    let mut args=vec![];
    while let Some(child)=children.next_dfs().ok()? {
        if child.depth()<=level {break}
        if Instant::now()>=deadline {return None}
        if child.depth()!=level+1 || child.tag()!=gimli::DW_TAG_formal_parameter {continue}
        if child.attr_value(gimli::DW_AT_artificial).is_some() {return None}
        args.push(child.offset());
    }
    let index=args.iter().position(|&arg|arg==recipe.die)?;
    let function=image.variable_graph_at(&dwarf,&unit,owner,deadline,true).ok()?;
    let (types,_,false)=function.signature()? else{return None};
    if types.len()!=args.len() {return None}
    let floating=matches!(types[index],"f32"|"f64");
    let slot=types[..index].iter().filter(|&&ty|matches!(ty,"f32"|"f64")==floating).count();
    if slot>=8 {return None}
    #[cfg(target_arch="x86_64")]
    let register={
        use gimli::X86_64 as X;
        if floating {gimli::Register(X::XMM0.0+slot as u16)}
        else {*[X::RDI,X::RSI,X::RDX,X::RCX,X::R8,X::R9].get(slot)?}
    };
    #[cfg(target_arch="aarch64")]
    let register={
        use gimli::AArch64 as A;
        let base=if floating {A::V0} else {A::X0};
        gimli::Register(base.0+slot as u16)
    };
    // C++ omits DW_AT_prototyped even on extern "C" functions. Always
    // require instruction evidence there, including for exported symbols.
    let code=if cpp || !external {
        let Direct::FrameOffset(offset)=recipe.direct? else{return None};
        if offset>=0 || floating {return None}
        spill::evidence(process.0,process.1,range.end.checked_sub(range.begin)?,offset,width,register)?
    }else{vec![]};
    Some((register,code))
}

/// A C declaration is checked against concrete DWARF identities, never just
/// its byte count. Retain the selected layouts outside the per-image cache.
#[derive(Clone)]
pub struct CFramePlan {
    name:String,
    entry:Option<(u64,u64,Recipe)>,
    code:Vec<u8>,
    alternatives:Vec<(Arc<cache::Data>, DebugInfoOffset, Offset, Offset, type_graph::Graph)>,
}
/// Complete DW_OP_reg location of a scalar or pointer at a known entry.
/// No ABI inference, stack memory, location list or piece evaluation here.
pub struct CEntryRegister {
    pub(crate) pc:u64,
    reg:gimli::Register,
    bytes:usize,
}
impl CEntryRegister {
    pub fn read(&self,regs:&Registers)->Result<Vec<u8>> {
        if regs.get(PC)?!=self.pc {return Err(error("C_STOP_STALE: register entry PC changed"))}
        Ok(regs.get(self.reg)?.to_le_bytes()[..self.bytes].to_vec())
    }
    pub fn floating(&self)->bool {
        #[cfg(target_arch="x86_64")]
        { (17..=32).contains(&self.reg.0) }
        #[cfg(target_arch="aarch64")]
        { (64..=95).contains(&self.reg.0) }
    }
}
impl CFramePlan {
    pub(crate) fn entry_register(&self,root:&Path)->Option<CEntryRegister> {
        let (pc,link,recipe)=self.entry?;
        let (data,_,_,_,graph)=self.alternatives.first()?;
        if !self.code.is_empty() || graph.is_reference(graph.root)
            || !matches!(graph.nodes[graph.root],type_graph::Node::Scalar{..}|type_graph::Node::Pointer{..}) {return None}
        let bytes=graph.size().filter(|v|(1..=8).contains(v))?;
        let dwarf=data.borrow();
        let unit=dwarf.unit(dwarf.unit_header(recipe.unit).ok()?).ok()?;
        let die=unit.entry(recipe.die).ok()?;
        let AttributeValue::Exprloc(expr)=die.attr_value(gimli::DW_AT_location)? else{return None};
        let mut ops=expr.operations(unit.encoding());
        let gimli::Operation::Register{register:reg}=ops.next().ok()?? else{return None};
        if ops.next().ok()?.is_some(){return None}
        // A persisted helper can bring a recipe from a previous submission.
        // Verify its DWARF identity against this plan's resolved executable.
        let (current,at)=code_dwarf(root,pc).ok()??;
        if at!=link || !Arc::ptr_eq(data,&current.data){return None}
        Some(CEntryRegister{pc,reg,bytes})
    }

    pub(super) fn new(name:&str)->Self { Self {name:name.into(),entry:None,code:vec![],alternatives:vec![]} }
    pub(super) fn is_empty(&self)->bool {self.alternatives.is_empty()}
    pub(super) fn add(&mut self,image:&offline::DwarfImage,cu:DebugInfoOffset,die:Offset,ty:Offset,graph:type_graph::Graph)->Result<()> {
        if let Some((_,_,_,_,first))=self.alternatives.first()
            && (!first.same_layout(&graph) || first.is_reference(first.root)!=graph.is_reference(graph.root)) {
            return Err(error(format!("C_LOCAL_AMBIGUOUS: incompatible declarations of {:?} in {} and {}. Use a literal function name in aidbg_breakpoint(\"function\") or name the caller in aidbg_frame(1, \"caller_function\").",
                self.name,first.module.display(),graph.module.display())));
        }
        if self.alternatives.len()>=256 {return Err(error("C_LOCAL_AMBIGUOUS: too many frame declarations, select an entry with aidbg_breakpoint"))}
        self.alternatives.push((image.data.clone(),cu,die,ty,graph));
        Ok(())
    }
    pub(crate) fn entry_code(&self)->&[u8] {&self.code}
    pub(super) fn entry(&mut self,image:&offline::DwarfImage,link:u64,deadline:Instant,process:(i32,u64))->Result<bool>{
        let Some(v)=image.bind_variable(&self.name,Some(link),image.bias.into(),deadline,false)?.filter(VariableBinding::local) else{return Ok(false)};
        let mut recipe=v.recipe;
        if recipe.prologue && let Some(width)=v.graph.size()
            && let Some((reg,code))=incoming_register(image,recipe,link,deadline,process,width) {
            self.code=code;
            recipe.direct=Some(Direct::Incoming(reg));
        }
        self.entry=Some((process.1,link,recipe));
        self.add(image,recipe.unit,recipe.die,recipe.ty,v.graph)?;
        Ok(true)
    }
    pub(super) fn layout(&self)->Result<type_graph::Graph> {
        let mut g=self.alternatives.first().ok_or_else(||error(format!(
            "C_LOCAL_NAME: no matching frame declaration for {0:?}. Check names with 'info scope FUNCTION' in gdb. For a caller, check aidbg_bt(6) and select its frame first, e.g. aidbg_frame(1) {{ target_local {0}; }}.",
            self.name)))?.4.clone();
        if g.is_reference(g.root) {
            let type_graph::Node::Pointer{element}=g.nodes[g.root] else{return Err(error("invalid DWARF reference"))};
            g.root=element; g.identity=None;
        }
        Ok(g)
    }
    /// A frame's graph is still needed to validate the runtime binding. For
    /// C declarations retain its exact origin so a field reached via the frame
    /// and the same type named in the script can share one compiler record.
    pub(super) fn type_origin(&self)->Option<(&Arc<cache::Data>,DebugInfoOffset,Offset)> {
        let (data,cu,_,ty,graph)=self.alternatives.first()?;
        if graph.is_reference(graph.root) {return None}
        Some((data,*cu,*ty))
    }
    pub fn floating(&self)->bool {
        self.alternatives.iter().any(|(_,_,_,_,graph)| graph.nodes.iter().any(|n|
            matches!(n,type_graph::Node::Scalar{scalar,..} if matches!(scalar.as_str(),"f32"|"f64"))))
    }
    pub(crate) fn at(&self,image:&offline::DwarfImage,link:u64,deadline:Instant)->Result<Option<VariableBinding>> {
        if !self.alternatives.iter().any(|(data,..)|Arc::ptr_eq(data,&image.data)){return Ok(None)}
        let recipe=if let Some((_,at,recipe))=self.entry {
            if link!=at {return Ok(None)}
            recipe
        }else{
            let Some(recipe)=image.variable_recipe(&self.name,Some(link),deadline)?.filter(|r|r.local) else{return Ok(None)};
            recipe
        };
        let Some((_,_,_,_,graph))=self.alternatives.iter().find(|(data,cu,die,ty,_)|
            Arc::ptr_eq(data,&image.data) && (*cu,*die,*ty)==(recipe.unit,recipe.die,recipe.ty)) else {
            return Err(error(format!("C_LOCAL_UNAVAILABLE: {:?} has a different declaration at this PC",self.name)));
        };
        Ok(Some(VariableBinding{graph:graph.clone(),data:image.data.clone(),recipe,link_pc:Some(link),bias:image.bias.into()}))
    }
}
