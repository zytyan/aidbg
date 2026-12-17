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
    "print" | "p" [query] (fmt: Slash<PrintFmt>, expr: Expr<'_>) => inspect::cmd_print, "[/xduotac] EXPR";
    "print-object" | "po" (expr: Expr<'_>) => inspect::unsupported, "Unsupported. Use script_run";
    "printf" (args: Expr<'_>) => inspect::printf, "FORMAT, EXPR...";
    "x" [query] (spec: Slash<ExamineSpec>, addr: Option<Location<'_>>) => inspect::cmd_examine, "[/[COUNT][FMT][UNIT]] [ADDR]";
    "find" [query] (spec: Slash<find::Spec>, args: Expr<'_>) => find::run, "[/[b|h|w|g][COUNT]] START, END|+LEN, VALUE...";
    "clear" (arg: Option<Location<'_>>) => breakpoint::cmd_clear, "[LOCATION]";
    "info" | "i" => group(INFO), "Inspect target state";
    "apropos" (query: Expr<'_>) => cmd_apropos, "[-v] REGEXP";
    "help" (topic: Option<Expr<'_>>) => cmd_help, "Show command help";
    "ptype" [query] (arg: Expr<'_>) => inspect::cmd_ptype, "NAME_OR_EXPR";
    "whatis" [query] (arg: Expr<'_>) => inspect::cmd_whatis, "NAME_OR_EXPR";
    "disassemble" | "disas" [query] (mode: Slash<DisasMode>, range: DisasRange<'_>) => disasm::cmd_disassemble, "[/r|/b|/m|/s] [START[,END|,+LEN]]";
    "list" | "l" [query] (arg: Option<Location<'_>>) => inspect::cmd_list, "[LOCATION|+|-|.]";
    "thread" (arg: i32) => exec::cmd_select_thread => group(THREAD), "TID | apply all bt";
    "backtrace" | "bt" | "where" [query] (full: OptKw<Full>, limit: Option<isize>) => inspect::cmd_trace, "[full] [N]";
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
    "set" (args: Expr<'_>) => inspect::assign => group(SET), "$name = EXPR | help set";
    "unset" => group(UNSET), "help unset";
    "show" => group(SHOW), "help show";
};
pub const INFO: &[CommandEntry] = gdb_table! {
    "threads" [query] () => info::cmd_threads,"List threads";
    "symbol" [query] (addr:Expr<'_>) => info::cmd_symbol,"ADDR";
    "system" [query] () => info::cmd_info_system, "system";
    "target" [query] () => info::cmd_info_target, "target";
    "tasks" [query] () => info::cmd_info_tasks, "tasks";
    "args" [query] (pattern: Option<Expr<'_>>) => info::cmd_info_args, "[NAMEREGEXP]";
    "locals" [query] (pattern: Option<Expr<'_>>) => info::cmd_info_locals, "[NAMEREGEXP]";
    "frame" [query] () => info::cmd_info_frame, "frame";
    "files" [query] () => info::cmd_info_files, "files";
    "breakpoints" [query] () => info::cmd_info_breakpoints, "breakpoints";
    "source" [query] () => info::cmd_source, "Current frame's source and compilation unit";
    "scope" [query] (arg: Location<'_>) => info::cmd_scope, "LOCATION";
    "sources" [query] (pattern: Option<Expr<'_>>) => info::cmd_sources, "[REGEXP]";
    "types" [query] (pattern: Option<Expr<'_>>) => info::cmd_types, "[REGEXP]";
    "functions" [query] (arg: Option<Expr<'_>>) => info::cmd_functions, "[REGEXP]";
    "variables" [query] (arg: Option<Expr<'_>>) => info::cmd_variables, "[REGEXP]";
    "sharedlibrary" [query] (arg: Option<Expr<'_>>) => info::cmd_sharedlibrary, "[PATTERN]";
    "line" [query] (arg: Option<Expr<'_>>) => info::cmd_line, "[LOCATION]";
    "registers" | "r" [query] (arg: Rest<Word<'_>>) => info::cmd_registers, "[REG...]";
    "address" [query] (arg: Expr<'_>) => info::cmd_address, "SYMBOL";
    "proc" => group(PROC), "help proc";
};
pub const PROC: &[CommandEntry] = gdb_table! {
    "mappings" [query] () => info::cmd_mappings, "mappings";
};
pub const THREAD: &[CommandEntry] = gdb_table! {
    "apply" => group(APPLY), "help apply";
};
pub const APPLY: &[CommandEntry] = gdb_table! {
    "all" => group(ALL), "help all";
};
pub const ALL: &[CommandEntry] = gdb_table! {
    "backtrace" | "bt" | "where" [query] (full: OptKw<Full>, limit: Option<isize>) => exec::cmd_trace_all, "[full] [N]";
};
pub const SET: &[CommandEntry] = gdb_table! {
    "scheduler-locking" (arg: SchedulerLocking) => set_show::cmd_set_locking, "off|on|step|replay";
    "next-fallback" (arg: NextFallback) => set_show::cmd_set_fallback, "software|scratchpad";
    "substitute-path" (from: Word<'_>, to: Word<'_>) => set_show::cmd_paths, "FROM TO";
};
pub const UNSET: &[CommandEntry] = gdb_table! {
    "substitute-path" (from: Option<Word<'_>>) => set_show::cmd_unset_paths, "[FROM]";
};
pub const SHOW: &[CommandEntry] = gdb_table! {
    "substitute-path" (path: Option<Word<'_>>) => set_show::cmd_show_paths, "[PATH]";
    "scheduler-locking" () => set_show::cmd_show_locking, "off|on|step|replay";
    "next-fallback" () => set_show::cmd_show_fallback, "software|scratchpad";
};
