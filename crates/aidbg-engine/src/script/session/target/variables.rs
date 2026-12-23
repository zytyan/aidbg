use super::*;
use crate::symbols::inspect::{ExpressionImages, Place, VariableBinding, offline::DwarfImage};
use crate::unwind::UnwindMemory;
use aidbg_model::{Bytes, VAddr};

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 1024 || name.contains('\0') {
        return Err(error("expected a variable name of 1 to 1024 bytes"));
    }
    Ok(())
}

impl TypeSource {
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
                        "ambiguous global {qualified:?}; use m.globalVar(\"module!name\")"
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
            Self::File(_) => return Err(error("globalVar needs a process or core")),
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
            error(format!(
                "no DWARF global {qualified:?}; for a local use await t.localVar(name)"
            ))
        })
    }
}

fn snapshot(
    types: &cdef::Namespace,
    binding: VariableBinding,
    place: Place,
    memory: &dyn UnwindMemory,
) -> Result<api::LocalVariable> {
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
        .ok_or("localVar needs a known size of 1 to 65536 bytes")?;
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
    Ok(api::LocalVariable {
        graph,
        bytes: Bytes(bytes),
    })
}

impl Target {
    pub fn prepare_local_var(
        &mut self,
        args: api::LocalVarArgs,
    ) -> Result<Query<api::LocalVariable>> {
        let api::LocalVarArgs { tid, name, frame } = args;
        validate_name(&name)?;
        let types = self.c_types();
        let index = frame as usize;
        if index >= 1024 {
            return Err(error("localVar frame must be in 0..1023"));
        }
        let missing = format!(
            "no local or argument {name:?} in frame {frame} of thread {tid}; for a global use await m.globalVar(name)"
        );
        match self {
            Self::Core(core) => {
                let core = core.clone();
                Ok(Box::new(move || {
                    let binding = core
                        .expression_variable(tid, index, &name, Instant::now() + DEADLINE, false)?
                        .filter(VariableBinding::local)
                        .ok_or_else(|| error(missing))?;
                    let place = core.expression_place(tid, index, &binding)?;
                    snapshot(&types, binding, place, core.as_ref())
                }))
            }
            Self::Live(live) => {
                // Never give the DWARF worker a trace handle or reread a running stack.
                let deadline = Instant::now() + DEADLINE;
                let captured = live.with_stopped_until(tid, deadline, |live| {
                    let regs = live
                        .frame_registers(tid, 0, deadline)?
                        .ok_or("missing top frame")?;
                    let red_zone = if cfg!(target_arch = "x86_64") { 128 } else { 0 };
                    let budget = ((index + 1) * 4096).clamp(128 * 1024, 1024 * 1024);
                    Ok(CapturedThread::capture_stack(
                        live, regs, budget, deadline, red_zone,
                    ))
                })?;
                Ok(live.symbol_query(move |symbols| {
                    let deadline = Instant::now() + DEADLINE;
                    let mut regs = captured.regs;
                    if index > 0 {
                        let mut loaded = symbols.frame_images()?;
                        let mut selected = None;
                        loaded.images.walk_prefix(
                            &captured,
                            regs,
                            &loaded.modules,
                            symbols.root,
                            loaded.executable.as_ref(),
                            deadline,
                            crate::unwind::WalkLimit::Registers(index + 1),
                            |frame, r| {
                                if frame == index {
                                    selected = Some(r)
                                }
                            },
                        );
                        regs = selected.ok_or_else(|| {
                            error(format!("frame {index} unavailable for thread {tid}"))
                        })?;
                    }
                    let original = symbols::inspect::stopped_dwarf(symbols.root, &captured, regs);
                    let pc = regs.get(regs::PC)?;
                    let resolve = |image: &DwarfImage,
                                   link,
                                   cfa|
                     -> Result<Option<api::LocalVariable>> {
                        let Some(binding) = image
                            .bind_variable(&name, Some(link), image.bias.into(), deadline, false)?
                            .filter(VariableBinding::local)
                        else {
                            return Ok(None);
                        };
                        let place = binding.place(&captured, regs, || cfa)?;
                        snapshot(&types, binding, place, &captured).map(Some)
                    };
                    for file in symbols.dwarf.iter().rev() {
                        if let Some(link) = file.link_address(pc)
                            && file.uniform_bias().is_some()
                            && let Some(value) = resolve(
                                &file.image,
                                link,
                                original.as_ref().ok().and_then(|(_, frame)| frame.cfa),
                            )?
                        {
                            return Ok(value);
                        }
                    }
                    let (image, frame) = original?;
                    resolve(
                        &image,
                        frame.link.ok_or("missing frame link address")?,
                        frame.cfa,
                    )?
                    .ok_or_else(|| error(missing))
                }))
            }
        }
    }
}
