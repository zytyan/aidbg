use crate::*;
impl GdbContext<'_> {
    pub(crate) fn perform(&mut self, op: Command<'_>) -> Result<()> {
        let text = host::dispatch(self.backend, op)?;
        if !text.is_empty() {
            self.backend.emit(&text)
        }
        Ok(())
    }
}
pub const ROOT: &[CommandEntry] = gdb_table! {
    "print" | "p" (fmt: Slash<PrintFmt>, expr: Expr<'_>) => inspect::cmd_print, "[/xduotac] EXPR";
    "print-object" | "po" (expr: Expr<'_>) => inspect::unsupported, "Unsupported. Use script_run";
    "printf" (args: Expr<'_>) => inspect::unsupported, "Unsupported. Use fmt.printf in script_run";
    "x" (spec: Slash<ExamineSpec>, addr: Option<Location<'_>>) => inspect::cmd_examine, "[/[COUNT][FMT][UNIT]] [ADDR]";
    "info" | "i" => group(INFO), "Inspect target state";
    "help" (topic: Option<Expr<'_>>) => cmd_help, "Show command help";
    "ptype" (arg: Expr<'_>) => inspect::cmd_ptype, "NAME_OR_EXPR";
    "whatis" (arg: Expr<'_>) => inspect::cmd_whatis, "NAME_OR_EXPR";
    "disassemble" | "disas" (mode: Slash<DisasMode>, range: DisasRange<'_>) => disasm::cmd_disassemble, "[/r|/b|/m|/s] [START[,END|,+LEN]]";
    "list" | "l" (arg: Option<Location<'_>>) => inspect::cmd_list, "[LOCATION]";
    "thread" (arg: i32) => exec::cmd_select_thread => group(THREAD), "TID | apply all bt";
    "backtrace" | "bt" | "where" (full: OptKw<Full>, limit: Option<isize>) => inspect::cmd_trace, "[full] [N]";
    "frame" | "f" (arg: Option<usize>) => inspect::cmd_frame, "[N]";
    "up" (arg: Option<usize>) => inspect::cmd_up, "[N]";
    "down" (arg: Option<usize>) => inspect::cmd_down, "[N]";
    "step" | "s" [resumes] (arg: Option<usize>) => exec::cmd_step, "[N]";
    "next" | "n" [resumes] (arg: Option<usize>) => exec::cmd_next, "[N]";
    "stepi" | "si" (arg: Option<usize>) => exec::cmd_stepi, "[N]";
    "nexti" | "ni" [resumes] (arg: Option<usize>) => exec::cmd_nexti, "[N]";
    "break" | "b" | "br" (arg: BreakLocation<'_>) => breakpoint::cmd_break, "[LOC] [thread TID]";
    "tbreak" (arg: BreakLocation<'_>) => breakpoint::cmd_tbreak, "[LOC] [thread TID]";
    "hbreak" (arg: BreakLocation<'_>) => breakpoint::cmd_hbreak, "[LOC] [thread TID]";
    "delete" | "del" (arg: IdRanges) => breakpoint::cmd_delete, "ID...";
    "enable" (arg: IdRanges) => breakpoint::cmd_enable, "ID...";
    "disable" (arg: IdRanges) => breakpoint::cmd_disable, "ID...";
    "continue" | "c" | "cont" | "resume" [resumes] () => exec::cmd_continue, "Resume immediately";
    "finish" [resumes] () => exec::cmd_finish, "finish";
    "interrupt" () => exec::cmd_interrupt, "interrupt";
    "detach" [resumes] () => exec::cmd_detach, "detach";
    "until" | "u" [resumes] (arg: Location<'_>) => exec::cmd_until, "LOC";
    "set" => group(SET), "help set";
    "show" => group(SHOW), "help show";
};
pub const INFO: &[CommandEntry] = gdb_table! {
    "threads" () => info::cmd_threads,"List threads";
    "symbol" (addr:Expr<'_>) => info::cmd_symbol,"ADDR";
    "system" () => info::cmd_info_system, "system";
    "target" () => info::cmd_info_target, "target";
    "tasks" () => info::cmd_info_tasks, "tasks";
    "args" () => info::cmd_info_args, "args";
    "locals" () => info::cmd_info_locals, "locals";
    "frame" () => info::cmd_info_frame, "frame";
    "files" () => info::cmd_info_files, "files";
    "breakpoints" () => info::cmd_info_breakpoints, "breakpoints";
    "functions" (arg: Option<Expr<'_>>) => info::cmd_functions, "[PATTERN]";
    "variables" (arg: Option<Expr<'_>>) => info::cmd_variables, "[PATTERN]";
    "sharedlibrary" (arg: Option<Expr<'_>>) => info::cmd_sharedlibrary, "[PATTERN]";
    "line" (arg: Option<Expr<'_>>) => info::cmd_line, "[LOCATION]";
    "registers" | "r" (arg: Rest<Word<'_>>) => info::cmd_registers, "[REG...]";
    "address" (arg: Expr<'_>) => info::cmd_address, "SYMBOL";
    "proc" => group(PROC), "help proc";
};
pub const PROC: &[CommandEntry] = gdb_table! {
    "mappings" () => info::cmd_mappings, "mappings";
};
pub const THREAD: &[CommandEntry] = gdb_table! {
    "apply" => group(APPLY), "help apply";
};
pub const APPLY: &[CommandEntry] = gdb_table! {
    "all" => group(ALL), "help all";
};
pub const ALL: &[CommandEntry] = gdb_table! {
    "backtrace" | "bt" | "where" (full: OptKw<Full>, limit: Option<isize>) => exec::cmd_trace_all, "[full] [N]";
};
pub const SET: &[CommandEntry] = gdb_table! {
    "scheduler-locking" (arg: SchedulerLocking) => set_show::cmd_set_locking, "off|on|step|replay";
    "next-fallback" (arg: NextFallback) => set_show::cmd_set_fallback, "software|scratchpad";
    "substitute-path" (from: Word<'_>, to: Word<'_>) => set_show::cmd_paths, "FROM TO";
};
pub const SHOW: &[CommandEntry] = gdb_table! {
    "scheduler-locking" () => set_show::cmd_show_locking, "off|on|step|replay";
    "next-fallback" () => set_show::cmd_show_fallback, "software|scratchpad";
};
