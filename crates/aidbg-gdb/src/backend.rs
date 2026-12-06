use crate::*;
pub enum PointKind {
    Software,
    Hardware,
    Temporary,
}
pub enum PointAction {
    Enable,
    Disable,
    Delete,
}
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
    Line(Option<u64>),
    Registers(Vec<&'a str>),
    Address(u64),
    Mappings,
    Type {
        expr: &'a str,
        layout: bool,
    },
    Disassemble {
        start: u64,
        end: Option<u64>,
        style: Option<DisasMode>,
    },
    List(Option<u64>),
    SelectThread(i32),
    Frames(i32, bool, Option<isize>),
    SelectFrame(usize),
    StepInstruction {
        over: bool,
        source: bool,
        count: Option<usize>,
    },
    AddPoint {
        address: u64,
        tid: Option<i32>,
        kind: PointKind,
    },
    ManagePoints(Vec<u32>, PointAction),
    Continue,
    Finish,
    Interrupt,
    Detach,
    Until(u64),
    SetSchedulerLocking(SchedulerLocking),
    SetNextFallback(NextFallback),
    ShowSchedulerLocking,
    ShowNextFallback,
    Paths(&'a str, &'a str),
}
