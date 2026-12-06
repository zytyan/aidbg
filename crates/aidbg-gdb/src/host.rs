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
    fn view(&mut self) -> Result<&mut dyn m::DebugTarget>;
    fn selected_tid(&self) -> Option<i32>;
    fn selected_frame(&self) -> usize;
    fn select(&mut self, tid: i32, frame: usize);
    fn locking(&mut self, value: Option<SchedulerLocking>) -> SchedulerLocking;
    fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback;
    fn paths(&mut self, from: &str, to: &str);
    fn emit(&mut self, text: &str);
    fn registers(&mut self) -> Result<BTreeMap<String, String>>;
    fn evaluate(&mut self, expr: &str) -> Result<m::EvalValue>;
    fn source(&mut self, addr: u64) -> Result<Option<m::SourceLine>> {
        Ok(self.view()?.source_at(m::VAddr(addr))?)
    }
    fn source_address(&mut self, file: &str, line: u64) -> Result<u64>;
    fn listing(&mut self, addr: u64) -> Result<Option<m::SourceListing>>;
    fn symbol_at(&mut self, addr: u64) -> Result<Option<m::SymbolRow>> {
        Ok(self.view()?.lookup_symbol(m::VAddr(addr))?)
    }
    fn data_type(&mut self, addr: u64) -> Result<Option<String>>;
    fn mappings(&mut self, pattern: Option<&str>) -> Result<Vec<m::Mapping>>;
    fn symbols(&mut self, pattern: &str, data: bool) -> Result<Vec<m::SymbolRow>> {
        Ok(self.view()?.search_symbols(pattern, data, 512)?)
    }
    fn type_layout(&mut self, expr: &str, layout: bool) -> Result<String>;
    fn disassemble(
        &mut self,
        start: u64,
        count: Option<u32>,
        end: Option<u64>,
        style: Option<DisasMode>,
    ) -> Result<(String, u64)>;
    fn point_status(&mut self) -> Result<String>;
    fn add_point(&mut self, at: u64, tid: Option<i32>, kind: PointKind) -> Result<u32>;
    fn manage_points(&mut self, ids: Vec<u32>, action: PointAction) -> Result<()>;
    fn resume(&mut self, locked: Option<i32>) -> Result<()>;
    fn interrupt(&mut self) -> Result<()>;
    fn detach(&mut self) -> Result<i32>;
    fn step_pc(&mut self, tid: i32) -> Result<u64>;
    fn advance(&mut self, req: &StepRequest) -> Result<StepOutcome>;

    fn threads(&mut self) -> Result<Vec<i32>> {
        Ok(self.view()?.threads()?)
    }
    fn tid(&self) -> Result<i32> {
        self.selected_tid().ok_or_else(|| error("No target"))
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
    fn resolve_address(&mut self, s: &str) -> Result<u64> {
        crate::address::resolve(self, s)
    }
    fn describe_symbol(&mut self, at: u64) -> Result<String> {
        let Some(row) = self.symbol_at(at)? else {
            return Ok("No symbol".into());
        };
        let name = row.demangled_name.unwrap_or(row.name);
        let offset = at.saturating_sub(row.address.0);
        Ok(if offset == 0 {
            name
        } else {
            format!("{name}+{offset:#x}")
        })
    }
    fn eval_print(&mut self, s: &str, fmt: Option<PrintFmt>) -> Result<String> {
        crate::address::print(self, s, fmt)
    }
    fn examine_memory(&mut self, at: u64, n: i32, f: char, u: char) -> Result<(String, u64)> {
        crate::examine::examine(self, at, n, f, u)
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
    at: Option<u64>,
) -> Result<String> {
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
        at: at.map(VAddr),
        sp: None,
    };
    if kind == StepKind::Finish {
        let caller = h.frame(1)?;
        req.at = Some(caller.pc);
        req.sp = caller.sp;
    }
    let deadline = Instant::now() + Duration::from_millis(750);
    let mut line = if source {
        let pc = h.step_pc(tid)?;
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
            match h.advance(&req)? {
                StepOutcome::Interrupted(peer, kind) => {
                    h.select(peer, 0);
                    return Ok(format!("Stopped: {kind} in thread {peer}"));
                }
                StepOutcome::Complete => break,
                StepOutcome::Advanced(pc) => {
                    let next = h.source(pc.0)?;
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
            h.resume(locked.then_some(tid))?;
            h.select(tid, 0);
            String::new()
        }
        Interrupt => {
            h.interrupt()?;
            String::new()
        }
        Detach => format!("Detached from PID {}.", h.detach()?),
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
            format!("Breakpoint #{}", h.add_point(address, tid, kind)?)
        }
        ManagePoints(ids, action) => {
            h.manage_points(ids, action)?;
            String::new()
        }
        BreakpointStatus => h.point_status()?,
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
        FrameVariables { arguments } => format::variables(&h.frame(index)?, arguments),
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
        Disassemble { start, end, style } => h.disassemble(start, None, end, style)?.0,
        Line(loc) => {
            let at = match loc {
                Some(v) => v,
                None => h.frame(index)?.lookup_pc.0,
            };
            h.source(at)?
                .map(|l| format!("{}:{}", l.file, l.line))
                .unwrap_or_else(|| "Source unavailable".into())
        }
        List(loc) => {
            let at = match loc {
                Some(v) => v,
                None => h.frame(index)?.lookup_pc.0,
            };
            if let Some(row) = h.listing(at)? {
                let mut lines = vec![row.file];
                lines.extend(
                    row.lines
                        .into_iter()
                        .map(|l| format!("{}  {}", l.line, l.text)),
                );
                lines.join("\n")
            } else {
                "Source unavailable".into()
            }
        }
        Address(at) => {
            let mut s = format!("{at:#x} <{}>", h.describe_symbol(at)?);
            if let Some(l) = h.source(at)? {
                s.push_str(&format!(" at {}:{}", l.file, l.line))
            }
            if let Ok(Some(ty)) = h.data_type(at) {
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
                .mappings(Some(pattern))?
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
        SearchSymbols { data, pattern } => h
            .symbols(pattern, data)?
            .into_iter()
            .map(|r| format!("{}  {}", r.address, r.demangled_name.unwrap_or(r.name)))
            .collect::<Vec<_>>()
            .join("\n"),
        Type { expr, layout } => h.type_layout(expr, layout)?,
    })
}
