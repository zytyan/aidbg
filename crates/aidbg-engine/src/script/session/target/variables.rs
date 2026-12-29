use super::*;
use crate::symbols::inspect::{ExpressionImages, Place, VariableBinding, offline::DwarfImage};
use crate::unwind::UnwindMemory;
use aidbg_model::VAddr;

// Only a missing variable permits GDB print to try a function of the same
// name. An unreadable, ambiguous or optimized-out variable still shadows it.
#[derive(Debug)]
pub(super) struct MissingVariable(pub(super) String);
impl std::fmt::Display for MissingVariable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for MissingVariable {}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 1024 || name.contains('\0') {
        return Err(error("expected a variable name of 1 to 1024 bytes"));
    }
    Ok(())
}

impl TypeSource {
    pub(crate) fn query_global_type(&self,name:&str,types:&cdef::Namespace)->Result<Option<api::Graph>> {
        match self.resolve_global(name) {
            Ok(var) if var.graph.is_reference(var.graph.root)=>Err(error("Use an explicit C declaration for a reference global.")),
            Ok(var)=>Ok(Some(types.prefer(var.graph))),
            Err(e) if e.is::<MissingVariable>()=>Ok(None),
            Err(e)=>Err(e),
        }
    }

    pub fn resolve_global(&self, qualified: &str) -> Result<api::GlobalVariable> {
        validate_name(qualified)?;
        let (module, name) = qualified_name(qualified);
        let deadline = Instant::now() + DEADLINE;
        let mut found: Option<api::GlobalVariable> = None;
        let mut visit = |image: &DwarfImage,
                         bias: i128,
                         sections: Option<&super::super::dwarf::AttachedDwarf>|
         -> Result<()> {
            if module.is_some_and(|filter| !symbols::matches_module_path(&image.path, filter)) {
                return Ok(());
            }
            let Some(binding) = image.bind_variable(name, None, bias, deadline, false)? else {
                return Ok(());
            };
            let link = binding.global_link()?;
            let address = VAddr(match sections {
                Some(dwarf) => dwarf
                    .runtime_address(link)
                    .ok_or("missing section mapping for global variable")?,
                None => u64::try_from(i128::from(link) + bias)?,
            });
            if let Some(previous) = &found {
                if previous.address != address || previous.graph != binding.graph {
                    return Err(error(format!(
                        "ambiguous global {qualified:?}; qualify the symbol as module!name"
                    )));
                }
            } else {
                found = Some(api::GlobalVariable {
                    graph: binding.graph,
                    address,
                });
            }
            Ok(())
        };
        let attached = match self {
            Self::File(_) => return Err(error("resolving a global address requires a live process or core")),
            Self::Live { dwarf, .. } => dwarf.clone(),
            Self::Core(core) => core
                .attached_dwarf
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        };
        for file in &attached {
            visit(
                &file.image,
                file.image.bias.into(),
                file.uniform_bias().is_none().then_some(file),
            )?;
        }
        match self {
            Self::Live { root, start, .. } => {
                if procfs::start_ticks(root).ok() != Some(*start) {
                    return Err(error("debugger target changed"));
                }
                let images = ExpressionImages::capture(root, deadline)?;
                for (image, bias) in images.global_images() {
                    visit(image, bias, None)?
                }
            }
            Self::Core(core) => {
                for image in core.mapped_debug_images(module)? {
                    visit(&image, image.bias.into(), None)?
                }
            }
            Self::File(_) => unreachable!(),
        }
        found.ok_or_else(|| {
            MissingVariable(format!(
                "no DWARF global {qualified:?}. Check info address for a symbol, or info locals and info args for a stopped frame."
            )).into()
        })
    }
}

fn snapshot(
    types: &cdef::Namespace,
    binding: VariableBinding,
    place: Place,
    memory: &dyn UnwindMemory,
) -> Result<Vec<u8>> {
    let mut graph = binding.graph;
    // variable_place has already followed C++ references. Snapshot the referent.
    if graph.info.refs.contains(&graph.root) {
        let api::Node::Pointer { element } = graph.nodes[graph.root] else {
            return Err(error("invalid DWARF reference type"));
        };
        graph.root = element;
        graph.identity = None;
    }
    graph = types.prefer(graph);
    let size = graph
        .size()
        .filter(|s| (1..=65536).contains(s))
        .ok_or("target_local needs a known size of 1 to 65536 bytes")?;
    let bytes = match place {
        Place::Bytes(mut data) => {
            if data.len() < size {
                return Err(error("incomplete local variable location"));
            }
            data.truncate(size);
            data
        }
        Place::Address(start) => {
            let mut data = vec![0; size];
            for (i, part) in data.chunks_mut(8).enumerate() {
                let address = start
                    .checked_add((8 * i) as u64)
                    .ok_or("local variable address overflow")?;
                let word = memory.read_word(address, part.len())?;
                part.copy_from_slice(&word.to_le_bytes()[..part.len()]);
            }
            data
        }
    };
    Ok(bytes)
}

/// One immutable capture per (thread identity, stop). Queries may finish on
/// another thread after cancellation without further access to live memory.
pub struct CFrame {
    entry:std::sync::OnceLock<Vec<u8>>,
    captured:Arc<CapturedThread>,
    regs:regs::Registers,
    original:std::sync::OnceLock<std::result::Result<(DwarfImage,crate::unwind::OfflineFrame),String>>,
}
pub struct CStackFrame {
    pub row:aidbg_model::Frame,
    pub frame:Arc<CFrame>,
}
impl CStackFrame {
    pub fn registers(&self)->api::Registers {self.frame.regs.unwound(self.row.pc.0)}
}
impl Live {
    pub fn capture_c_registers(&self,tid:i32,floating:bool,deadline:Instant)->Result<regs::Registers> {
        if !self.trace.threads.get(&tid).is_some_and(|t|t.stop.is_some() && t.control.held()) {
            return Err(error("C_LOCAL_SCOPE: no active stop for this thread"));
        }
        let mut regs=self.frame_registers(tid,0,deadline)?.ok_or("missing top frame")?;
        if floating {regs.read_float_lanes(tid)?;}
        Ok(regs)
    }
    pub fn capture_c_frame(&mut self,tid:i32,floating:bool,deadline:Instant)->Result<Arc<CFrame>> {
        let regs=self.capture_c_registers(tid,floating,deadline)?;
        let red_zone=if cfg!(target_arch="x86_64"){128}else{0};
        let captured=CapturedThread::capture_stack(self,regs,128*1024,deadline,red_zone);
        Ok(Arc::new(CFrame{entry:Default::default(),regs,captured:Arc::new(captured),original:Default::default()}))
    }
    pub fn c_stack(&self,top:Arc<CFrame>,limit:usize,detail:StackDetail,deadline:Instant)->Query<Vec<CStackFrame>>{
        self.symbol_query(move |symbols|{
            let mut images=symbols.frame_images()?;
            let (rows,issue)=symbols.unwind_rows(top.captured.as_ref(),top.regs,limit,deadline,&mut images,detail)?;
            if rows.is_empty(){return Err(error(issue.unwrap_or_else(||"no frames in capture".into())))}
            Ok(rows.into_iter().enumerate().map(|(i,(row,data))|{
                let frame=if i==0 {top.clone()}else{Arc::new(CFrame{
                    entry:Default::default(),regs:data.registers,captured:top.captured.clone(),original:Default::default(),
                })};
                CStackFrame{row,frame}
            }).collect())
        })
    }
    pub fn c_frame_values(&self,frame:Arc<CFrame>,deadline:Instant)->Query<aidbg_model::Frame>{
        self.symbol_query(move |symbols|{
            let mut row=aidbg_model::Frame::default();
            symbols.frame_values(frame.captured.as_ref(),frame.regs,deadline)?.apply(&mut row);
            Ok(row)
        })
    }
    pub fn c_local(&self,frame:Arc<CFrame>,plan:Arc<CFramePlan>,deadline:Instant)->Query<Vec<u8>> {
        // Verify the compile-time instruction prefix once under stop ownership.
        // The asynchronous expression evaluator sees only captured data.
        if !plan.entry_code().is_empty() {
            let code=frame.entry.get_or_init(||{
                let mut code=vec![0;64];
                // Compare the actual instructions even at a patched software site.
                let size=frame.regs.get(regs::PC).ok().and_then(|pc|
                    self.trace.read_code_prefix(pc,&mut code).ok()).unwrap_or(0);
                code.truncate(size);
                code
            });
            if !code.starts_with(plan.entry_code()){
                return Box::new(||Err(error("C_PROGRAM_STALE: function prologue changed before entry")));
            }
        }
        let types=self.c_types.clone();
        self.symbol_query(move |symbols|{
            let memory=frame.captured.as_ref();
            let regs=frame.regs;
            let pc=regs.get(regs::PC)?;
            let original=frame.original.get_or_init(||symbols::inspect::stopped_dwarf(symbols.root,memory,regs)
                .map_err(|e|e.to_string()));
            let cfa=original.as_ref().ok().and_then(|(_,f)|f.cfa);
            let read=|binding:VariableBinding|->Result<Vec<u8>>{
                let place=binding.place(memory,regs,||cfa)?;
                snapshot(&types,binding,place,memory)
            };
            for file in symbols.dwarf.iter().rev() {
                if let Some(link)=file.link_address(pc) && file.uniform_bias().is_some()
                    && let Some(binding)=plan.at(&file.image,link,deadline)? {return read(binding)}
            }
            let (image,frame)=original.as_ref().map_err(|e|error(e.clone()))?;
            read(plan.at(image,frame.link.ok_or("missing frame link address")?,deadline)?
                .ok_or("no matching declaration in the current frame")?)
        })
    }
}
