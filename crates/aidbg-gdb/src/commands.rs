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
// Each declaration generates the parser, typed node and dispatch arm together.
// Borrow prepared arguments on every visit. Small scalar arguments are Copy.
macro_rules! gdb_table {
    ($life:lifetime; $( $table:ident {
        $( $name:literal $(| $alias:literal)* $([$effect:ident])?
            $( @ $marker:ident )?
            $( $node:ident ( $( $arg:ident : $ty:ty $(as $pass:ident)? ),* ) => $handler:path )?
            $( => group($sub:ident) )? , $help:literal ;
        )*
    } )*) => {
        pub(super) enum Op<$life> {
            $($( $( $node($($ty),*), )? )*)*
        }
        impl Op<'_> {
            pub(super) fn execute(&self, ctx: &mut GdbContext<'_>) -> Result<()> {
                match self {
                    $($( $(Self::$node($($arg),*) =>
                        $handler(ctx $(, gdb_table!(@pass $arg $($pass)?))*), )? )*)*
                }
            }
        }
        $(pub const $table: &[CommandEntry] = &[
            $(CommandEntry {
                name: $name, aliases: &[$($alias),*], help: $help,
                effect: gdb_table!(@effect $($effect)?),
                subcommands: gdb_table!(@sub $($sub)?),
                parser: gdb_table!(@parser $life $(@ $marker)? $( $node($($arg : $ty),*) )?),
            },)*
        ];)*
    };
    (@pass $arg:ident) => { *$arg };
    (@pass $arg:ident borrow) => { $arg };
    (@pass $arg:ident owned) => { $arg.clone() };
    (@effect) => { Effect::Local };
    (@effect $effect:ident) => { Effect::$effect };
    (@sub) => { &[] };
    (@sub $sub:ident) => { $sub };
    (@parser $life:lifetime) => { Parser::Group };
    (@parser $life:lifetime @ $marker:ident) => { Parser::$marker };
    (@parser $life:lifetime $node:ident($($arg:ident : $ty:ty),*)) => {
        {
            fn parse<$life>(cursor: &mut Cursor<$life>) -> Result<Op<$life>> {
                $(let $arg = <$ty as ParseArg>::parse(cursor)?;)*
                cursor.finish()?;
                Ok(Op::$node($($arg),*))
            }
            Parser::Leaf(parse)
        }
    };
}

gdb_table! { 'a;
ROOT {
    "print" | "p" [Query] Print(fmt: Slash<PrintFmt>, expr: inspect::PrintOperand<'a> as borrow) => inspect::cmd_print, "[/xduotac] [EXPR]";
    "output" [Query] Output(fmt: Slash<PrintFmt>, expr: Prepared<'a> as borrow) => inspect::output, "[/xduotac] EXPR";
    "echo" [Output] Echo(arg: inspect::Echo as borrow) => inspect::echo, "TEXT";
    "if" @If, "EXPR; COMMANDS; [else; COMMANDS;] end";
    "while" @While, "EXPR; COMMANDS; end (250 ms shared loop budget)";
    "else" @Else, "Alternative arm of if";
    "end" @End, "End if or while";
    "loop_break" @LoopBreak, "Leave the innermost while";
    "loop_continue" @LoopContinue, "Retest the innermost while";
    "print-object" | "po" PrintObject(expr: Expr<'a>) => inspect::unsupported, "Unsupported. Use print EXPR or c_run";
    "printf" [Output] Printf(args: inspect::Printf<'a> as borrow) => inspect::printf, "FORMAT, EXPR...";
    "x" [Query] X(spec: Slash<ExamineSpec>, addr: Option<inspect::ExamineAddress<'a>> as borrow) => inspect::cmd_examine, "[/[COUNT][FMT][UNIT]] [ADDR]";
    "find" [Query] Find(plan: find::Search<'a> as borrow) => find::run, "[/[b|h|w|g][COUNT]] START, END|+LEN, VALUE...";
    "clear" [Probe] Clear(arg: Option<LocationSpec<'a>>) => breakpoint::cmd_clear, "[LOCATION]";
    "info" | "i" => group(INFO), "Inspect target state";
    "apropos" Apropos(query: SearchHelp as borrow) => cmd_apropos, "[-v] REGEXP";
    "help" Help(topic: Option<Expr<'a>>) => cmd_help, "Show command help";
    "ptype" [Query] Ptype(arg: Expr<'a>) => inspect::cmd_ptype, "NAME_OR_EXPR";
    "call" [Control] @Call, "FUNCTION(ARGS) Execute on the selected live thread at frame 0. Send alone. Requires a DWARF prototype. Use c_run for explicit prototypes";
    "whatis" [Query] Whatis(arg: Expr<'a>) => inspect::cmd_whatis, "NAME_OR_EXPR";
    "disassemble" | "disas" [Query] Disassemble(mode: Slash<DisasMode>, range: disasm::Range<'a>) => disasm::cmd_disassemble, "[/r|/b|/m|/s] [START[,END|,+LEN]]";
    "list" | "l" [Query] List(arg: Option<Location<'a>>) => inspect::cmd_list, "[LOCATION|+|-|.]";
    "thread" Thread(arg: Option<i32>) => exec::cmd_select_thread => group(THREAD), "[TID] | apply all bt | apply all info locals";
    "backtrace" | "bt" | "where" [Query] Backtrace(full: OptKw<Full>, limit: Option<isize>) => inspect::cmd_trace, "[full] [N]";
    "frame" | "f" Frame(arg: Option<usize>) => inspect::cmd_frame, "[N]";
    "up" Up(arg: Option<usize>) => inspect::cmd_up, "[N]";
    "down" Down(arg: Option<usize>) => inspect::cmd_down, "[N]";
    "step" | "s" [Resume] Step(arg: Option<usize>) => exec::cmd_step, "[N]";
    "next" | "n" [Resume] Next(arg: Option<usize>) => exec::cmd_next, "[N]";
    "stepi" | "si" [Control] Stepi(arg: Option<usize>) => exec::cmd_stepi, "[N]";
    "nexti" | "ni" [Resume] Nexti(arg: Option<usize>) => exec::cmd_nexti, "[N]";
    "break" | "b" | "br" [Probe] Break(arg: BreakLocation<'a>) => breakpoint::cmd_break, "[LOC] [thread TID]";
    "tbreak" [Probe] Tbreak(arg: BreakLocation<'a>) => breakpoint::cmd_tbreak, "[LOC] [thread TID]";
    "hbreak" [Probe] Hbreak(arg: BreakLocation<'a>) => breakpoint::cmd_hbreak, "[LOC] [thread TID]";
    "delete" | "del" [Probe] Delete(arg: IdRanges as owned) => breakpoint::cmd_delete, "ID...";
    "enable" [Probe] Enable(arg: IdRanges as owned) => breakpoint::cmd_enable, "ID...";
    "disable" [Probe] Disable(arg: IdRanges as owned) => breakpoint::cmd_disable, "ID...";
    "continue" | "c" | "cont" | "resume" [Resume] Continue() => exec::cmd_continue, "Resume immediately";
    "finish" [Resume] Finish() => exec::cmd_finish, "finish";
    "interrupt" [Control] Interrupt() => exec::cmd_interrupt, "interrupt";
    "detach" [Resume] Detach() => exec::cmd_detach, "detach";
    "until" | "u" [Resume] Until(arg: Option<LocationSpec<'a>>) => exec::cmd_until, "[LOC]";
    "set" Set(assignment: inspect::Assignment<'a> as borrow) => inspect::assign => group(SET), "$name = EXPR | help set";
    "unset" => group(UNSET), "help unset";
    "show" => group(SHOW), "help show";
}
INFO {
    "threads" [Query] InfoThreads() => info::cmd_threads,"List threads";
    "signals" [Query] InfoSignals(arg: Option<Expr<'a>>) => info::cmd_signals,"[SIGNAL]  Show process dispositions and debugger delivery policy";
    "symbol" [Query] InfoSymbol(addr:Expr<'a>) => info::cmd_symbol,"ADDR";
    "system" [Query] InfoSystem() => info::cmd_info_system, "system";
    "target" [Query] InfoTarget() => info::cmd_info_target, "target";
    "tasks" [Query] InfoTasks() => info::cmd_info_tasks, "tasks";
    "args" [Query] InfoArgs(pattern: Option<regex::Regex> as borrow) => info::cmd_info_args, "[NAMEREGEXP]";
    "locals" [Query] InfoLocals(pattern: Option<regex::Regex> as borrow) => info::cmd_info_locals, "[NAMEREGEXP]";
    "frame" [Query] InfoFrame() => info::cmd_info_frame, "frame";
    "files" [Query] InfoFiles() => info::cmd_info_files, "files";
    "breakpoints" [Query] InfoBreakpoints() => info::cmd_info_breakpoints, "breakpoints";
    "source" [Query] InfoSource() => info::cmd_source, "Current frame's source and compilation unit";
    "scope" [Query] InfoScope(arg: Location<'a>) => info::cmd_scope, "LOCATION";
    "sources" [Query] InfoSources(pattern: Option<Expr<'a>>) => info::cmd_sources, "[REGEXP]";
    "types" [Query] InfoTypes(pattern: Option<Expr<'a>>) => info::cmd_types, "[REGEXP]";
    "functions" [Query] InfoFunctions(arg: Option<Expr<'a>>) => info::cmd_functions, "[REGEXP]";
    "variables" [Query] InfoVariables(arg: Option<Expr<'a>>) => info::cmd_variables, "[REGEXP]";
    "sharedlibrary" [Query] InfoSharedlibrary(arg: Option<regex::Regex> as borrow) => info::cmd_sharedlibrary, "[PATTERN]";
    "line" [Query] InfoLine(arg: Option<LocationSpec<'a>>) => info::cmd_line, "[LOCATION]";
    "registers" | "r" [Query] InfoRegisters(arg: Rest<Word<'a>> as owned) => info::cmd_registers, "[REG...]";
    "address" [Query] InfoAddress(arg: Expr<'a>) => info::cmd_address, "SYMBOL";
    "proc" [Query] InfoProc() => info::proc_summary => group(PROC), "Current process, help info proc";
}
PROC {
    "all" [Query] ProcAll() => info::proc_all, "Process, status, files and mappings";
    "cmdline" [Query] ProcCmdline() => info::proc_cmdline, "Current process cmdline";
    "cwd" [Query] ProcCwd() => info::proc_cwd, "Current process cwd";
    "exe" [Query] ProcExe() => info::proc_exe, "Current process exe";
    "status" [Query] ProcStatus() => info::proc_status, "Current process status";
    "stat" [Query] ProcStat() => info::proc_stat, "Current process stat";
    "files" [Query] ProcFiles() => info::proc_files, "Current process files";
    "mappings" [Query] ProcMappings() => info::cmd_mappings, "mappings";
}
THREAD {
    "apply" => group(APPLY), "help apply";
}
APPLY {
    "all" @ThreadApply, "COMMAND  Apply an inspection command to each thread at frame 0";
}
SET {
    "pagination" SetPagination(arg: set_show::Off) => set_show::fixed_off, "off";
    "confirm" SetConfirm(arg: set_show::Off) => set_show::fixed_off, "off";
    "may-call-functions" SetMayCallFunctions(arg: set_show::Off) => set_show::fixed_off, "off";
    "scheduler-locking" SetSchedulerLocking(arg: UnlockedScheduler) => set_show::cmd_set_locking, "off|replay";
    "next-fallback" SetNextFallback(arg: NextFallback) => set_show::cmd_set_fallback, "software|scratchpad";
    "substitute-path" SetSubstitutePath(from: Word<'a>, to: Word<'a>) => set_show::cmd_paths, "FROM TO";
}
UNSET {
    "substitute-path" UnsetSubstitutePath(from: Option<Word<'a>>) => set_show::cmd_unset_paths, "[FROM]";
}
SHOW {
    "args" [Query] ShowArgs() => info::launch_args, "Arguments used at launch";
    "architecture" [Query] ShowArchitecture() => set_show::architecture, "Show the architecture of the current target";
    "pagination" [Query] ShowPagination() => set_show::pagination, "Show pagination mode";
    "confirm" [Query] ShowConfirm() => set_show::confirm, "Show confirmation mode";
    "may-call-functions" [Query] ShowMayCallFunctions() => set_show::calls, "Show permission to call target functions";
    "values" [Query] ShowValues(center: Option<usize>) => set_show::values, "[N] Show recent print history or entries around N";
    "convenience" [Query] ShowConvenience() => set_show::convenience, "List convenience variables";
    "substitute-path" ShowSubstitutePath(path: Option<Word<'a>>) => set_show::cmd_show_paths, "[PATH]";
    "scheduler-locking" ShowSchedulerLocking() => set_show::cmd_show_locking, "Show the fixed off policy";
    "next-fallback" ShowNextFallback() => set_show::cmd_show_fallback, "software|scratchpad";
}
}
