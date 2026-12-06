use crate::*;
pub use aidbg_model::{PointKind,PointAction};
pub(crate) enum Command<'a> {
    Identity,
    FrameVariables {
        arguments: bool,
    },
    Modules {
        libraries: bool,
        pattern: &'a str,
    },
    BreakpointStatus,
    SearchSymbols {
        data: bool,
        pattern: &'a str,
    },
    Line(Option<aidbg_model::VAddr>),
    Registers(Vec<&'a str>),
    Address(aidbg_model::VAddr),
    Mappings,
    Type {
        expr: &'a str,
        layout: bool,
    },
    Disassemble {
        start: aidbg_model::VAddr,
        end: Option<aidbg_model::VAddr>,
        style: Option<DisasMode>,
    },
    List(Option<aidbg_model::VAddr>),
    SelectThread(i32),
    Frames(i32, bool, Option<isize>),
    SelectFrame(usize),
    StepInstruction {
        over: bool,
        source: bool,
        count: Option<usize>,
    },
    AddPoint {
        address: aidbg_model::VAddr,
        tid: Option<i32>,
        kind: PointKind,
    },
    ManagePoints(Vec<u32>, PointAction),
    Continue,
    Finish,
    Interrupt,
    Detach,
    Until(aidbg_model::VAddr),
    SetSchedulerLocking(SchedulerLocking),
    SetNextFallback(NextFallback),
    ShowSchedulerLocking,
    ShowNextFallback,
    Paths(&'a str, &'a str),
}
