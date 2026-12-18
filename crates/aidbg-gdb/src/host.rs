use crate::*;
use aidbg_model::{self as m, Frame, StepKind, StepOutcome, StepRequest, VAddr};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
fn error(msg: impl Into<String>) -> Error {
    Error::Backend(msg.into())
}
impl From<m::ModelError> for Error {
    fn from(e: m::ModelError) -> Self {
        Self::Target(Box::new(e))
    }
}

pub trait GdbHost {
    /// A script must own a live stop and select a member before stepping.
    fn script_steps(&self) -> bool { false }
    fn script_tid(&self) -> Option<i32> { None }
    fn can_bind_thread(&self, _tid:i32) -> bool { false }
    fn bind_thread(&mut self, _tid:i32) {}
    /// The host may restrict commands by their resolved root name. Checked
    /// during preflight, before evaluating arguments or executing any command.
    fn disabled_command(&self, _name: &str) -> Option<String> { None }
    fn view(&mut self) -> Result<&mut dyn m::DebugTarget>;
    fn eval_expr(&mut self,s:&str)->Result<m::EvalValue>{self.evaluate(s)}
    fn eval_list(&mut self, src: &[Prepared<'_>]) -> Result<Vec<m::EvalValue>> {
        src.iter().map(|s| self.eval_expr(s.source())).collect()
    }
    fn eval_prepared(&mut self, expr: &Prepared<'_>) -> Result<m::EvalValue> {
        Ok(self.eval_list(std::slice::from_ref(expr))?.remove(0))
    }
    fn condition(&mut self, expr: &Prepared<'_>) -> Result<bool>;
    fn print_value(&mut self, expr: &Prepared<'_>) -> Result<m::EvalValue> { self.eval_prepared(expr) }
    fn history(&mut self, _center:Option<usize>) -> Result<String> { Ok(String::new()) }
    fn automatic(&mut self, _name:&str, _value:u64, _width:usize) {}
    fn fragment(&mut self, text:&str) { self.emit(text); }
    fn proc_info(&mut self, _what:ProcQuery) -> Result<String> {
        Err(error("Process information unavailable"))
    }
    fn binding_names(&self) -> Vec<String> { vec![] }
    fn check_binding(&self,_key:&str)->Result<()>{Ok(())}
    fn assign(&mut self,_key:&str,_s:&Prepared<'_>)->Result<()>{Err(syntax("bindings unavailable"))}
    fn selected_tid(&self) -> Option<i32>;
    fn selected_frame(&self) -> usize;
    fn select(&mut self, tid: i32, frame: usize);
    fn swap_selection(&mut self, selection: (Option<i32>,usize)) -> (Option<i32>,usize) {
        let saved = (self.selected_tid(), self.selected_frame());
        if let Some(tid) = selection.0 { self.select(tid,selection.1); }
        saved
    }
    fn locking(&mut self, value: Option<SchedulerLocking>) -> SchedulerLocking;
    fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback;
    fn unset_paths(&mut self, from: Option<&str>) -> bool;
    fn paths(&mut self, from: &str, to: &str);
    fn emit(&mut self, text: &str);
    fn type_layout(&mut self, expr: &str, layout: bool) -> Result<String>;
    fn source_paths(&self) -> Vec<(String, String)>;
    fn next_point_id(&mut self) -> Result<u32>;
    fn removed(&mut self, ids: &[u32]);
    fn locked(&mut self, locked: bool);
    fn detached(&mut self);
    fn tid(&self) -> Result<i32> {
        self.selected_tid().ok_or_else(|| error("No target"))
    }
    fn resolve_address(&mut self, s: &str) -> Result<VAddr> {
        crate::address::resolve(self, s)
    }
    fn describe_symbol(&mut self, at: VAddr) -> Result<String> {
        let Some(row) = self.symbol_at(at)? else {
            return Ok("No symbol".into());
        };
        let name = row.demangled_name.unwrap_or(row.name);
        let offset = at.0.saturating_sub(row.address.0);
        Ok(if offset == 0 {
            name
        } else {
            format!("{name}+{offset:#x}")
        })
    }
    fn eval_print(&mut self, s: &Prepared<'_>, fmt: Option<PrintFmt>) -> Result<String> {
        crate::address::print(self, s, fmt, true)
    }
    fn examine_memory(&mut self, at: VAddr, n: i32, f: char, u: char) -> Result<(String, VAddr)> {
        crate::examine::examine(self, at, n, f, u)
    }
}
impl<T: GdbHost + ?Sized> HostTools for T {}
pub(crate) trait HostTools: GdbHost {
    fn threads(&mut self) -> Result<Vec<i32>> {
        Ok(self.view()?.threads()?)
    }
    fn frames(&mut self, tid: i32, n: usize) -> Result<Vec<Frame>> {
        Ok(self.view()?.frames(tid, n)?)
    }
    fn frame(&mut self, i: usize) -> Result<Frame> {
        if i >= 128 {
            return Err(error("frame is unavailable"));
        }
        self.frames(self.tid()?, i + 1)?
            .into_iter()
            .nth(i)
            .ok_or_else(|| error("frame is unavailable"))
    }

    fn control(&mut self) -> Result<&mut dyn m::ExecControl> {
        self.view()?
            .control()
            .ok_or_else(|| m::ModelError::not_support("operation requires a live target").into())
    }
    fn registers(&mut self) -> Result<BTreeMap<String, String>> {
        let tid = self.tid()?;
        Ok(self.view()?.registers(tid)?)
    }
    fn evaluate(&mut self, expr: &str) -> Result<m::EvalValue> {
        let tid = self.tid()?;
        let frame = self
            .selected_frame()
            .try_into()
            .map_err(|_| error("invalid frame"))?;
        Ok(self.view()?.eval(tid, frame, expr)?)
    }
    fn source(&mut self, at: VAddr) -> Result<Option<m::SourceLine>> {
        Ok(self.view()?.source_at(at)?)
    }
    fn source_address(&mut self, file: &str, line: u64) -> Result<VAddr> {
        self.view()?
            .line_to_addr(file, line)?
            .ok_or_else(|| error("source address unavailable"))
    }
    fn symbol_at(&mut self, at: VAddr) -> Result<Option<m::SymbolRow>> {
        Ok(self.view()?.lookup_symbol(at)?)
    }
    fn symbols(&mut self, pattern: &str, data: bool) -> Result<Vec<m::SymbolRow>> {
        Ok(self.view()?.search_symbols(pattern, data, 512)?)
    }
    fn mappings(&mut self, pattern: Option<&regex::Regex>) -> Result<Vec<m::Mapping>> {
        let mut rows = self.view()?.mappings()?;
        if let Some(re) = pattern {
            rows.retain(|r| r.name.as_ref().is_some_and(|s| re.is_match(s)));
        }
        Ok(rows)
    }
}
fn trace(h: &mut dyn GdbHost, tid: i32, full: bool, n: Option<isize>) -> Result<String> {
    let limit = match n {
        Some(v) if v < 0 => 128,
        Some(v) => v.min(128) as usize,
        None => 24,
    };
    Ok(format::backtrace(&h.frames(tid, limit)?, tid, full, n))
}
fn select_frame(h: &mut dyn GdbHost, i: usize) -> Result<String> {
    let row = h.frame(i)?;
    h.select(h.tid()?, i);
    Ok(format!("Frame {}", format::frame(&row, i, true)))
}
fn step(
    h: &mut dyn GdbHost,
    kind: StepKind,
    count: usize,
    source: bool,
    at: Option<VAddr>,
) -> Result<String> {
    h.control()?;
    if h.selected_frame() != 0 {
        return Err(error("select frame 0 before stepping"));
    }
    if count == 0 || count > if source { 128 } else { 4096 } {
        return Err(error("invalid step count"));
    }
    let tid = h.tid()?;
    let locked = match h.locking(None) {
        SchedulerLocking::On => true,
        SchedulerLocking::Step => matches!(kind, StepKind::Step | StepKind::Next),
        _ => false,
    };
    let mut req = StepRequest {
        tid,
        kind,
        count: if source { 1 } else { count },
        source,
        locked,
        scratchpad: h.fallback(None) == NextFallback::Scratchpad,
        at,
        sp: None,
    };
    if kind == StepKind::Finish {
        let caller = h.frame(1)?;
        req.at = Some(caller.pc);
        req.sp = caller.sp;
    }
    let deadline = Instant::now() + Duration::from_millis(750);
    let mut line = if source {
        let pc = h.view()?.step_pc(tid)?;
        Some(
            h.source(pc)?
                .ok_or_else(|| error("No source at this PC; use stepi or nexti"))?,
        )
    } else {
        None
    };
    for _ in 0..if source { count } else { 1 } {
        for i in 0..128 {
            if Instant::now() >= deadline {
                return Err(error("source step deadline exceeded"));
            }
            match h.control()?.step(&req)? {
                StepOutcome::Interrupted(peer, kind) => {
                    h.select(peer, 0);
                    return Ok(format!("Stopped: {kind} in thread {peer}"));
                }
                StepOutcome::Complete => break,
                StepOutcome::Advanced(pc) => {
                    let next = h.source(pc)?;
                    if next.is_some() && next != line {
                        line = next;
                        break;
                    }
                }
            }
            if i == 127 {
                return Err(error("No source-line change after 128 instructions"));
            }
        }
    }
    if source || kind == StepKind::Until {
        select_frame(h, 0)
    } else {
        trace(h, tid, false, None)
    }
}

pub(crate) fn dispatch(h: &mut dyn GdbHost, op: Command<'_>) -> Result<String> {
    use Command::*;
    let index = h.selected_frame();
    Ok(match op {
        Identity => {
            let info = h.view()?.target_info();
            format!(
                "{:?} PID {} {:?} {}",
                info.kind,
                info.pid,
                info.arch,
                info.executable.unwrap_or_default()
            )
            .trim_end()
            .to_owned()
        }
        SetSchedulerLocking(v) => {
            h.locking(Some(v));
            String::new()
        }
        SetNextFallback(v) => {
            h.fallback(Some(v));
            String::new()
        }
        ShowSchedulerLocking => format!(
            "Mode for locking scheduler during execution is {:?}.",
            h.locking(None).name()
        ),
        ShowNextFallback => format!("next-fallback = {}", h.fallback(None).name()),
        Paths(a, b) => {
            h.paths(a, b);
            String::new()
        }
        Continue => {
            let tid = h.tid()?;
            let locked = h.locking(None) == SchedulerLocking::On;
            h.control()?.continue_threads(locked.then_some(tid))?;
            h.locked(locked);
            h.select(tid, 0);
            String::new()
        }
        Interrupt => {
            h.control()?.pause_all()?;
            h.locked(false);
            String::new()
        }
        Detach => format!("Detached from PID {}.", {
            let pid = h.control()?.detach()?;
            h.detached();
            pid
        }),
        StepInstruction {
            over,
            source,
            count,
        } => step(
            h,
            if over { StepKind::Next } else { StepKind::Step },
            count.unwrap_or(1),
            source,
            None,
        )?,
        Finish => step(h, StepKind::Finish, 1, false, None)?,
        Until(at) => step(h, StepKind::Until, 1, false, Some(at))?,
        AddPoint { address, tid, kind } => {
            format!("Breakpoint #{}", {
                h.control()?;
                let id = h.next_point_id()?;
                h.control()?.add_breakpoint(m::BreakpointAdd {
                    id,
                    at: address,
                    tid,
                    kind,
                })?
            })
        }
        ManagePoints(ids, action) => {
            let remove = matches!(action, PointAction::Delete);
            h.control()?.manage_breakpoints(&ids, action)?;
            if remove {
                h.removed(&ids);
            }
            String::new()
        }
        BreakpointStatus => h.control()?.breakpoint_status()?,
        SelectThread(tid) => {
            let row = h
                .frames(tid, 1)?
                .pop()
                .ok_or_else(|| error("thread unavailable"))?;
            h.select(tid, 0);
            format!("Thread {tid}\n{}", format::frame(&row, 0, true))
        }
        Frames(tid, full, n) => trace(h, tid, full, n)?,
        SelectFrame(i) => select_frame(h, i)?,
        FrameVariables { arguments, pattern } => {
            format::variables(&h.frame(index)?, arguments, pattern)
        }
        Registers(names) => {
            let map = h.registers()?;
            let keys = if names.is_empty() {
                map.keys().map(String::as_str).collect()
            } else {
                names
            };
            keys.into_iter()
                .map(|k| {
                    map.get(k)
                        .map(|v| format!("{k}  {v}"))
                        .ok_or_else(|| error(format!("Unknown register {k}")))
                })
                .collect::<Result<Vec<_>>>()?
                .join("\n")
        }
        Disassemble { start, end, style } => {
            crate::disassembly::render(h.view()?, start, None, end, style)?.0
        }
        Line(loc) => {
            let at = match loc {
                Some(v) => v,
                None => h.frame(index)?.lookup_pc,
            };
            h.source(at)?
                .map(|l| format!("{}:{}", l.file, l.line))
                .unwrap_or_else(|| "Source unavailable".into())
        }
        Address(at) => {
            let mut s = format!("{at} <{}>", h.describe_symbol(at)?);
            if let Some(l) = h.source(at)? {
                s.push_str(&format!(" at {}:{}", l.file, l.line))
            }
            if let Ok(Some(ty)) = h.view()?.data_type(at) {
                s.push_str(&format!("\nType: {ty}"))
            }
            s
        }
        Mappings => h
            .mappings(None)?
            .into_iter()
            .map(|r| {
                format!(
                    "{}-{} {} {}",
                    r.start,
                    r.end,
                    r.prot,
                    r.name.unwrap_or_default()
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Modules { libraries, pattern } => {
            let mut seen = std::collections::HashSet::new();
            let lines = h
                .mappings(pattern)?
                .into_iter()
                .filter_map(|r| {
                    let name = r.name?;
                    (name.starts_with('/')
                        && (!libraries || name.ends_with(".so") || name.contains(".so."))
                        && seen.insert(name.clone()))
                    .then(|| format!("{}  {name}", r.start))
                })
                .collect::<Vec<_>>();
            if libraries && lines.is_empty() {
                "No matching shared libraries.".into()
            } else {
                lines.join("\n")
            }
        }
        SearchSymbols { data, pattern } => {
            let symbols = h.symbols(pattern, data)?;
            if symbols.is_empty() {
                if data {
                    format!("No variable symbols matched {pattern:?}.")
                } else {
                    format!("No function symbols matched {pattern:?}. Search the source for a known field or string to find the function name.")
                }
            } else {
                symbols.into_iter()
                    .map(|r| format!("{}  {}", r.address, r.demangled_name.unwrap_or(r.name)))
                    .collect::<Vec<_>>()
                    .join("\n")
            }
        }
        Type { expr, layout } => h.type_layout(expr, layout)?,
    })
}
