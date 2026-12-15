use super::*;
fn backend(e: Box<dyn std::error::Error + Send + Sync>) -> g::Error {
    crate::into_model_error(e).into()
}
impl GdbHost for SessionGdbAdapter<'_> {
    fn check_execution(&self) -> g::Result<()> {
        if self.scoped {
            return Err(g::Error::Backend("GDB execution control is unavailable in pause and hit callbacks. Use the callback thread for stepping.".into()));
        }
        Ok(())
    }
    fn selected_frame(&self) -> usize {
        self.shared.frame
    }
    fn selected_tid(&self) -> Option<i32> {
        self.shared
            .tid
            .or_else(|| self.target.as_ref().map(Target::pid))
    }
    fn view(&mut self) -> g::Result<&mut dyn aidbg_model::DebugTarget> {
        Ok(self.target().map_err(backend)?)
    }
    fn select(&mut self, tid: i32, frame: usize) {
        self.shared.tid = Some(tid);
        self.shared.frame = frame
    }
    fn locking(&mut self, value: Option<SchedulerLocking>) -> SchedulerLocking {
        if let Some(v) = value {
            self.shared.locking = v
        }
        self.shared.locking
    }
    fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback {
        if let Some(v) = value {
            self.shared.fallback = v
        }
        self.shared.fallback
    }
    fn unset_paths(&mut self, from: Option<&str>) -> bool {
        let count = self.shared.paths.len();
        self.shared.paths.retain(|r| from.is_some_and(|key| r.from != key));
        count != self.shared.paths.len()
    }
    fn paths(&mut self, a: &str, b: &str) {
        self.shared.path(a, b)
    }
    fn source_paths(&self) -> Vec<(String, String)> {
        self.shared
            .paths
            .iter()
            .map(|p| (p.from.clone(), p.to.clone()))
            .collect()
    }
    fn next_point_id(&mut self) -> g::Result<u32> {
        self.shared.point_id().map_err(backend)
    }
    fn removed(&mut self, ids: &[u32]) {
        self.shared.removed_points.extend(ids);
    }
    fn locked(&mut self, locked: bool) {
        self.shared.locked = locked;
    }
    fn detached(&mut self) {
        self.detached = true;
    }
    fn type_layout(&mut self, expr: &str, layout: bool) -> g::Result<String> {
        self.layout(expr, layout).map_err(backend)
    }
    fn emit(&mut self, s: &str) {
        super::super::disassembly_view::emit_chunks(s, &mut self.output);
    }
}
impl SessionGdbAdapter<'_> {
    fn target(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }
    fn eval(&mut self, expr: &str) -> Result<Evaluation> {
        let args = EvalArgs {
            tid: self.tid()?,
            expr: expr.into(),
            frame: self.shared.frame.try_into()?,
        };
        self.target()?.inspect_eval(args)
    }
    fn layout(&mut self, expr: &str, layout: bool) -> Result<String> {
        if let Ok(v) = self.eval(expr)
            && let Some(ty) = v.r#type
        {
            if layout && let Ok(graph) = self.target()?.type_source().resolve_dwarf_type(&ty) {
                return Ok(type_layout(&graph, true));
            }
            return Ok(ty);
        }
        let args = TypeOfVarArgs {
            name: expr.into(),
            tid: Some(self.tid()?),
            frame: Some(self.shared.frame.try_into()?),
            local_only: false,
        };
        let t = self.target()?;
        let graph = match t.inspect_type_of_var(args)?.graph {
            Some(g) => g,
            None => t.type_source().resolve_dwarf_type(expr)?,
        };
        Ok(type_layout(&graph, layout))
    }
}
