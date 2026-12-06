use super::*;
fn backend(e: Box<dyn std::error::Error + Send + Sync>) -> g::Error {
    if let Some(d) = e.downcast_ref::<aidbg_model::ModelError>() {
        return d.clone().into();
    }
    if let Some(d) = e.downcast_ref::<crate::Diagnostic>() {
        let mut err = aidbg_model::ModelError::new(aidbg_model::ErrorKind::Backend, d.to_string());
        err.code = Some(d.code.into());
        err.hint = d.hint.map(String::from);
        return err.into();
    }
    g::Error::Backend(e.to_string())
}
impl GdbHost for SessionGdbAdapter<'_> {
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
    fn paths(&mut self, a: &str, b: &str) {
        self.shared.path(a, b)
    }
    fn registers(&mut self) -> g::Result<std::collections::BTreeMap<String, String>> {
        let tid = self.tid()?;
        let regs = self
            .target()
            .and_then(|t| t.inspect_registers(RegistersArgs { tid, full: false }))
            .map_err(backend)?;
        Ok(regs.into_iter().map(|(k, v)| (k, v.to_string())).collect())
    }
    fn evaluate(&mut self, expr: &str) -> g::Result<aidbg_model::EvalValue> {
        let row = self.eval(expr).map_err(backend)?;
        Ok(aidbg_model::EvalValue {
            text: row.text,
            int_value: g::integer(&row.value.to_string()).ok(),
        })
    }
    fn source_address(&mut self, file: &str, line: u64) -> g::Result<u64> {
        self.target()
            .and_then(|t| {
                t.inspect_line_to_addr(LineToAddrArgs {
                    file: file.into(),
                    line,
                })
            })
            .map_err(backend)?
            .map(|v| v.0)
            .ok_or_else(|| g::Error::Backend("source address unavailable".into()))
    }
    fn listing(&mut self, at: u64) -> g::Result<Option<aidbg_model::SourceListing>> {
        let source_paths = self.shared.paths.clone();
        Ok(self
            .target()
            .and_then(|t| {
                t.inspect_list_source(ListSourceArgs {
                    address: VAddr(at),
                    source_paths,
                    radius: None,
                })
            })
            .map_err(backend)?
            .map(|l| aidbg_model::SourceListing {
                file: l.file,
                lines: l
                    .lines
                    .into_iter()
                    .map(|r| aidbg_model::SourceText {
                        line: r.line.get() as u64,
                        text: r.text,
                    })
                    .collect(),
            }))
    }
    fn data_type(&mut self, at: u64) -> g::Result<Option<String>> {
        Ok(self
            .target()
            .and_then(|t| t.inspect_data_at(DataAtArgs { address: VAddr(at) }))
            .map_err(backend)?
            .and_then(|d| d.r#type))
    }
    fn mappings(&mut self, pattern: Option<&str>) -> g::Result<Vec<aidbg_model::Mapping>> {
        let mut rows = self
            .target()
            .and_then(|t| t.inspect_mappings(MappingsArgs {}))
            .map_err(backend)?;
        if let Some(pattern) = pattern {
            let re = regex::Regex::new(pattern).map_err(|e| backend(e.into()))?;
            rows.retain(|r| r.name.as_ref().is_some_and(|s| re.is_match(s)))
        }
        Ok(rows)
    }
    fn type_layout(&mut self, expr: &str, layout: bool) -> g::Result<String> {
        self.layout(expr, layout).map_err(backend)
    }
    fn disassemble(
        &mut self,
        start: u64,
        count: Option<u32>,
        end: Option<u64>,
        style: Option<g::DisasMode>,
    ) -> g::Result<(String, u64)> {
        self.target()
            .and_then(|t| gdb_listing(t, start, count, end, style))
            .map_err(backend)
    }
    fn point_status(&mut self) -> g::Result<String> {
        Ok(self
            .target()
            .and_then(Target::live)
            .map_err(backend)?
            .describe_status())
    }
    fn add_point(&mut self, at: u64, tid: Option<i32>, kind: g::PointKind) -> g::Result<u32> {
        self.point(
            at,
            tid,
            matches!(kind, g::PointKind::Hardware),
            matches!(kind, g::PointKind::Temporary),
        )
        .map_err(backend)
    }
    fn manage_points(&mut self, ids: Vec<u32>, action: g::PointAction) -> g::Result<()> {
        self.manage(
            ids,
            matches!(action, g::PointAction::Delete),
            matches!(action, g::PointAction::Enable),
        )
        .map(|_| ())
        .map_err(backend)
    }
    fn resume(&mut self, locked: Option<i32>) -> g::Result<()> {
        let live = self.target().and_then(Target::live).map_err(backend)?;
        if locked.is_some() {
            live.pause(None).map_err(backend)?;
        }
        live.continue_threads(locked).map_err(backend)?;
        self.shared.locked = locked.is_some();
        Ok(())
    }
    fn interrupt(&mut self) -> g::Result<()> {
        self.view()?
            .control()
            .ok_or_else(|| g::Error::Backend("NotSupport: core target".into()))?
            .pause_all()?;
        self.shared.locked = false;
        Ok(())
    }
    fn detach(&mut self) -> g::Result<i32> {
        let pid = self.target().map_err(backend)?.pid();
        self.target()
            .and_then(|t| t.live()?.close())
            .map_err(backend)?;
        self.detached = true;
        Ok(pid)
    }
    fn step_pc(&mut self, tid: i32) -> g::Result<u64> {
        self.target()
            .and_then(|t| t.inspect_step_pc(StepPcArgs { tid }))
            .map(|v| v.0)
            .map_err(backend)
    }
    fn advance(&mut self, r: &aidbg_model::StepRequest) -> g::Result<aidbg_model::StepOutcome> {
        use aidbg_model::{StepKind, StepOutcome};
        let mode = match r.kind {
            StepKind::Step => "step",
            StepKind::Next => "next",
            StepKind::Until => "until",
            StepKind::Finish => "untilFrame",
        };
        let args = StepArgs {
            tid: r.tid,
            mode: mode.into(),
            count: Some(r.count as u64),
            all_stop: true,
            return_pc: r.source,
            locked: r.locked,
            scratchpad: r.scratchpad,
            at: r.at,
            sp: r.sp,
            follow: None,
        };
        match self
            .target()
            .and_then(|t| t.inspect_step(args))
            .map_err(backend)?
        {
            StepResult::Advanced(pc) => Ok(StepOutcome::Advanced(pc)),
            StepResult::Complete => Ok(StepOutcome::Complete),
            StepResult::Interrupted { interrupted: peer } => {
                let live = self.target().and_then(Target::live).map_err(backend)?;
                let kind = match live.trace.threads.get(&peer).and_then(|t| t.stop) {
                    Some(
                        crate::trace::Stop::Software { .. } | crate::trace::Stop::Breakpoint { .. },
                    ) => "breakpoint",
                    Some(crate::trace::Stop::Syscall) => "syscall",
                    _ => "signal",
                };
                Ok(StepOutcome::Interrupted(peer, kind))
            }
        }
    }
    fn emit(&mut self, s: &str) {
        super::super::disassembly_view::emit_chunks(s, &mut self.output);
    }
}
impl SessionGdbAdapter<'_> {
    fn target(&mut self) -> Result<&mut Target> {
        self.target.as_mut().ok_or_else(no_target)
    }
    fn point(&mut self, at: u64, tid: Option<i32>, hardware: bool, temporary: bool) -> Result<u32> {
        let id = self.shared.point_id()?;
        self.target()?.inspect_add_point(AddPointArgs {
            id,
            at: At::Address(VAddr(at)),
            tid,
            kind: if hardware {
                "hardware_breakpoint"
            } else {
                "software_breakpoint"
            }
            .into(),
            temporary,
            ..Default::default()
        })?;
        Ok(id)
    }
    fn manage(&mut self, ids: Vec<u32>, remove: bool, enable: bool) -> Result<String> {
        let live = self.target()?.live()?;
        for &id in &ids {
            if !live.has_point(id) {
                return Err(error(format!("Breakpoint #{id} is unavailable")));
            }
        }
        for id in ids {
            self.target()?
                .inspect_point(PointArgs { id, remove, enable })?;
            if remove {
                self.shared.removed_points.push(id);
            }
        }
        Ok(String::new())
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
fn type_layout(graph: &Graph, layout: bool) -> String {
    fn name(g: &Graph, id: usize, depth: usize) -> String {
        if depth >= 8 {
            return "…".into();
        }
        match g.nodes.get(id) {
            Some(Node::Scalar { scalar, .. }) => scalar.clone(),
            Some(
                Node::Aggregate { name, .. }
                | Node::Opaque { name, .. }
                | Node::Incomplete { name },
            ) => name.clone().unwrap_or_else(|| "<anonymous>".into()),
            Some(Node::Pointer { element }) => format!("{} *", name(g, *element, depth + 1)),
            Some(Node::Array {
                element,
                dimensions,
            }) => format!("{}{:?}", name(g, *element, depth + 1), dimensions),
            Some(Node::Function { .. }) => "function".into(),
            Some(Node::BtfReference { id, .. }) => format!("BTF #{id}"),
            Some(Node::Void) => "void".into(),
            None => "<unknown>".into(),
        }
    }
    let mut out = name(graph, graph.root, 0);
    if layout && let Some(Node::Aggregate { fields, size, .. }) = graph.nodes.get(graph.root) {
        out.push_str(&format!(" ({size} bytes) {{"));
        for f in fields {
            out.push_str(&format!(
                "\n  +{}  {} {}",
                f.offset,
                name(graph, f.ty, 0),
                f.name.as_deref().unwrap_or("<anonymous>")
            ))
        }
        out.push_str("\n}");
    }
    out
}
