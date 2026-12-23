//! Resolve a lexical variable once, then locate it against the selected frame.
//! The image cache stores only unrelocated DWARF metadata, never a frame,
//! a runtime address, or an observed value.
use super::*;
use std::sync::Arc;
use gimli::DebugInfoOffset;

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
        Err(error("globalVar requires a global with a fixed DWARF address"))
    }

    pub fn place(&self, memory: &dyn crate::unwind::UnwindMemory, regs: Registers,
                 cfa: impl FnOnce() -> Option<u64>) -> Result<Place> {
        let _phase = crate::snapshot_timing::phase("expression_location");
        let recipe = self.recipe;
        match self.direct() {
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
    pub(crate) fn bind_variable(
        &self, name: &str, pc: Option<u64>, bias: i128, deadline: Instant, lazy: bool,
    ) -> Result<Option<VariableBinding>> {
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
        let Some(recipe) = recipe else { return Ok(None) };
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
