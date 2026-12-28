mod backend;
mod linespec;
pub use linespec::LocationSpec;
mod script_guard;
mod control;
use aidbg_expr::{Prepared, bytecode::LoopBudget};
pub use backend::*;
mod args;
mod breakpoint;
pub mod cursor;
mod disasm;
mod exec;
mod info;
mod inspect;
mod find;
mod set_show;
pub use args::*;
mod commands;
pub use commands::*;

pub use cursor::{
    Cursor, ExamineSpec, Expr, Location, ParseArg, ParseSlash, PrintFmt, Slash, Word,
};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Syntax(String),
    UnknownCommand {
        path: Vec<&'static str>,
        token: String,
        shown: Vec<&'static str>,
        total: usize,
    },
    AmbiguousCommand {
        path: Vec<&'static str>,
        prefix: String,
        shown: Vec<&'static str>,
        total: usize,
    },
    Backend(String),
    Target(Box<aidbg_model::ModelError>),
}
impl Error {
    fn is_inspection_error(&self) -> bool {
        use aidbg_model::ErrorKind::*;
        match self {
            Self::Backend(_) => true,
            Self::Target(e) => matches!(e.kind, NotFound | Ambiguous | Unavailable | SourceUnavailable | Backend | InvalidInput),
            _ => false,
        }
    }
    fn at(mut self, parents: &[&'static str]) -> Self {
        match &mut self {
            Self::UnknownCommand { path, .. } | Self::AmbiguousCommand { path, .. } => {
                path.extend_from_slice(parents)
            }
            _ => {}
        }
        self
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (path, shown, total) = match self {
            Self::Target(e) => return fmt::Display::fmt(e, f),
            Self::Syntax(msg) | Self::Backend(msg) => return f.write_str(msg),
            Self::UnknownCommand {
                path,
                token,
                shown,
                total,
            } => {
                write!(f, "Unknown command {token:?}. Try: ")?;
                (path, shown, total)
            }
            Self::AmbiguousCommand {
                path,
                prefix,
                shown,
                total,
            } => {
                write!(f, "Ambiguous command {prefix:?}: ")?;
                (path, shown, total)
            }
        };
        f.write_str(&shown.join(", "))?;
        if *total > shown.len() {
            write!(
                f,
                " (and {} more; narrow the prefix or run help{})",
                total - shown.len(),
                if path.is_empty() {
                    String::new()
                } else {
                    format!(" {}", path.join(" "))
                }
            )?
        }
        f.write_str(".")
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

mod address;
mod format;
pub use format::variables as format_variables;
/// Narrow, stable SPI injected by the host debugger (`aidbg`).
/// Keep the command layer independent of RPC, compilers and ptrace.
mod host;
pub use host::GdbHost;
use host::HostTools;
/// Pure GDB-private state (resets when the target changes).
#[derive(Debug, Clone, Copy)]
pub struct ExamineState {
    pub next_addr: Option<aidbg_model::VAddr>,
    pub format: char,
    pub unit: char,
}

impl Default for ExamineState {
    fn default() -> Self {
        Self {
            next_addr: None,
            format: 'x',
            unit: 'w',
        }
    }
}

pub struct GdbContext<'a> {
    budget: LoopBudget,
    page: &'a mut Option<inspect::SourcePage>,
    pub examine: &'a mut ExamineState,
    pub backend: &'a mut dyn GdbHost,
}

type ParseFn = for<'a> fn(&mut Cursor<'a>) -> Result<Op<'a>>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect { Local, Query, Output, Probe, Control, Resume }
impl Effect {
    fn per_thread(self) -> bool { matches!(self, Self::Query | Self::Output) }
}

#[derive(Clone, Copy)]
enum Parser {
    Group, Leaf(ParseFn), Call, If, While, Else, End, LoopBreak, LoopContinue, ThreadApply,
}

#[derive(Clone, Copy)]
pub struct CommandEntry {
    effect: Effect,
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub help: &'static str,
    pub subcommands: &'static [CommandEntry],
    parser: Parser,
}

impl fmt::Debug for CommandEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandEntry")
            .field("name", &self.name)
            .field("aliases", &self.aliases)
            .finish()
    }
}

pub const MAX_ERROR_CANDIDATES: usize = 8;
pub const MAX_HELP_ITEMS: usize = 16;
fn bounded<T: AsRef<str>>(items: &[T], limit: usize, sep: &str) -> String {
    let mut out = items
        .iter()
        .take(limit)
        .map(AsRef::as_ref)
        .collect::<Vec<_>>()
        .join(sep);
    if items.len() > limit {
        out.push_str(&format!(
            " (and {} more; use a longer prefix)",
            items.len() - limit
        ))
    }
    out
}
fn help(table: &[CommandEntry]) -> String {
    let rows = table
        .iter()
        .map(|e| {
            format!(
                "{}  {}{}",
                e.name,
                e.help,
                if e.aliases.is_empty() {
                    String::new()
                } else {
                    format!(" (aliases: {})", e.aliases.join(", "))
                }
            )
        })
        .collect::<Vec<_>>();
    bounded(&rows, MAX_HELP_ITEMS, "\n")
}
struct SearchHelp { re: regex::Regex, verbose: bool }
impl<'a> ParseArg<'a> for SearchHelp {
    fn parse(args: &mut Cursor<'a>) -> Result<Self> {
        let verbose = args.peek_word() == Some("-v");
        if verbose {
            args.next_word();
        }
        let pattern = Expr::parse(args)?;
        let re = regex::RegexBuilder::new(pattern.0)
            .case_insensitive(true)
            .build()
            .map_err(|e| Error::Syntax(format!("invalid search pattern: {e}")))?;
        Ok(Self { re, verbose })
    }
}

fn cmd_apropos(ctx: &mut GdbContext<'_>, query: &SearchHelp) -> Result<()> {
    let SearchHelp { re, verbose } = query;
    fn search(table: &[CommandEntry], prefix: &str, re: &regex::Regex, verbose: bool, rows: &mut Vec<String>) {
        for entry in table {
            let path = format!("{prefix}{}", entry.name);
            if re.is_match(&path) || re.is_match(entry.name) || re.is_match(entry.help)
                || entry.aliases.iter().any(|alias| re.is_match(alias)) {
                let mut row = format!("{path}  {}", entry.help);
                if verbose && !entry.aliases.is_empty() {
                    row.push_str(&format!(" (aliases: {})", entry.aliases.join(", ")));
                }
                rows.push(row);
            }
            if matches!(entry.parser, Parser::ThreadApply) {
                search(&inspection_commands(), &format!("{path} "), re, verbose, rows);
            } else if !entry.subcommands.is_empty() {
                search(entry.subcommands, &format!("{path} "), re, verbose, rows);
            }
        }
    }
    let mut rows = Vec::new();
    let available: Vec<_> = ROOT.iter().copied()
        .filter(|entry| ctx.backend.disabled_command(entry.name).is_none()).collect();
    search(&available, "", re, *verbose, &mut rows);
    if rows.is_empty() {
        ctx.backend.emit("No matching commands.");
    } else {
        if rows.len() > MAX_HELP_ITEMS {
            let remaining = rows.len() - MAX_HELP_ITEMS;
            rows.truncate(MAX_HELP_ITEMS);
            rows.push(format!("({remaining} more; narrow the search pattern)"));
        }
        ctx.backend.emit(&rows.join("\n"));
    }
    Ok(())
}
fn inspection_commands() -> Vec<CommandEntry> {
    ROOT.iter().copied().filter(|e| e.effect.per_thread() || e.name == "info").collect()
}

fn cmd_help(ctx: &mut GdbContext<'_>, topic: Option<Expr<'_>>) -> Result<()> {
    let inspections = std::cell::OnceCell::new();
    let mut table = ROOT;
    let mut selected = None;
    let mut path = vec![];
    let mut words = topic.map_or("", |x| x.0).split_whitespace().peekable();
    while let Some(word) = words.next() {
        let e = match resolve(table, word) {
            Err(Error::AmbiguousCommand { .. }) if words.peek().is_none() => {
                let matches: Vec<_> = table.iter().copied()
                    .filter(|e| e.name.starts_with(word))
                    .filter(|e| !path.is_empty() || ctx.backend.disabled_command(e.name).is_none())
                    .collect();
                ctx.backend.emit(&help(&matches));
                return Ok(());
            }
            result => result.map_err(|e| e.at(&path))?,
        };
        path.push(e.name);
        selected = Some(e);
        table = if matches!(e.parser, Parser::ThreadApply) {
            inspections.get_or_init(inspection_commands)
        } else { e.subcommands };
    }
    if let Some(e) = selected {
        if let Some(message) = ctx.backend.disabled_command(path[0]) {
            ctx.backend.emit(&message);
            return Ok(());
        }
        ctx.backend.emit(&help(std::slice::from_ref(e)))
    }
    if !table.is_empty() {
        let available: Vec<_> = table.iter().copied()
            .filter(|entry| !path.is_empty() || ctx.backend.disabled_command(entry.name).is_none()).collect();
        ctx.backend.emit(&help(&available))
    }
    Ok(())
}
pub fn resolve<'a>(table: &'a [CommandEntry], token: &str) -> Result<&'a CommandEntry> {
    if let Some(entry) = table
        .iter()
        .find(|e| e.name == token || e.aliases.contains(&token))
    {
        return Ok(entry);
    }
    let mut hits = table.iter().filter(|e| e.name.starts_with(token));
    match (hits.next(), hits.next()) {
        (Some(only), None) => Ok(only),
        (None, _) => {
            let mut valid: Vec<_> = table.iter().map(|e| e.name).collect();
            valid.sort_unstable();
            valid.sort_by_key(|name| {
                std::cmp::Reverse(
                    name.bytes()
                        .zip(token.bytes())
                        .take_while(|(a, b)| a == b)
                        .count(),
                )
            });
            valid.truncate(MAX_ERROR_CANDIDATES);
            Err(Error::UnknownCommand {
                path: vec![],
                token: token.into(),
                shown: valid,
                total: table.len(),
            })
        }
        (Some(first), Some(second)) => {
            let mut shown = vec![first.name, second.name];
            shown.extend(hits.map(|e| e.name));
            let total = shown.len();
            shown.sort_unstable();
            shown.truncate(MAX_ERROR_CANDIDATES);
            Err(Error::AmbiguousCommand {
                path: vec![],
                prefix: token.into(),
                shown,
                total,
            })
        }
    }
}
/// Holds the memory and source listing cursors for the current target.
#[derive(Default)]
pub struct GdbFrontend {
    examine: ExamineState,
    page: Option<inspect::SourcePage>,
}

impl GdbFrontend {
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn execute(&mut self, backend: &mut dyn GdbHost, input: &str) -> Result<()> {
        control::compile(backend, input)?.run(self, backend)
    }
    fn lookup(
        mut table: &'static [CommandEntry],
        cursor: &mut Cursor<'_>,
    ) -> Result<(&'static CommandEntry, Vec<&'static str>)> {
        let mut path = vec![];
        loop {
            let Some(verb) = cursor.next_verb()? else {
                return Err(Error::Syntax("expected a subcommand".into()));
            };
            if path.is_empty() || verb.starts_with('$') {
                script_guard::check(verb)?;
            }
            let entry = resolve(table, verb).map_err(|e| e.at(&path))?;
            path.push(entry.name);

            // Descend into subcommands if this entry is a command group.
            if !entry.subcommands.is_empty() {
                if let Some(slash) = cursor.take_verb_slash() {
                    return Err(Error::Syntax(format!(
                        "\"{}\" does not accept \"/{slash}\"",
                        entry.name
                    )));
                }
                if let Some(next) = cursor.peek_word() {
                    if matches!(entry.parser, Parser::Group) || resolve(entry.subcommands, next).is_ok() {
                        table = entry.subcommands;
                        continue;
                    }
                } else if matches!(entry.parser, Parser::Group) {
                    let sub_names: Vec<_> = entry.subcommands.iter().map(|e| e.name).collect();
                    return Err(Error::Syntax(format!(
                        "\"{}\" requires a subcommand: {}.",
                        entry.name,
                        bounded(&sub_names, MAX_ERROR_CANDIDATES, ", ")
                    )));
                }
            }

            return Ok((entry, path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[derive(Default)]
    pub(super) struct FakeBackend {
        iterations: usize,
        paths: Vec<(String, String)>,
        steps: u64,
        selected: Option<(i32, usize)>,
        core: bool,
        stack: Vec<m::Frame>,
        output: Vec<String>,
    }

    use aidbg_model as m;
    impl m::MemoryView for FakeBackend {
        #[allow(unused_variables)]
        fn mappings(&mut self) -> m::Result<Vec<m::Mapping>> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        fn read_into(&mut self, at: m::VAddr, dst: &mut [u8]) -> m::Result<()> {
            for (i, v) in dst.iter_mut().enumerate() {
                *v = at.0.wrapping_add(i as u64) as u8;
            }
            Ok(())
        }
        fn read_prefix(&mut self, _: m::VAddr, _: usize) -> m::Result<Vec<u8>> {
            Ok(vec![0])
        }
    }
    impl m::ModuleView for FakeBackend {
        fn compilation_unit(&mut self, _: m::VAddr) -> m::Result<Option<m::CompilationUnit>> { Ok(None) }
        fn lexical_scope(&mut self, _: m::VAddr) -> m::Result<Option<Vec<String>>> { Ok(None) }
        fn debug_names(&mut self, _: bool, _: &str) -> m::Result<Vec<String>> { Ok(vec![]) }
        #[allow(unused_variables)]
        fn list_source(
            &mut self,
            location: m::SourceLine,
            before: u64,
            after: u64,
            paths: &[(String, String)],
        ) -> m::Result<Option<m::SourceListing>> {
            let first = location.line.saturating_sub(before).max(1);
            let last = location.line.saturating_add(after).min(19);
            Ok(Some(m::SourceListing {
                file: location.file,
                lines: (first..=last).map(|line| m::SourceText { line, text: "text".into() }).collect(),
            }))
        }

        #[allow(unused_variables)]
        fn source_lines(
            &mut self,
            addresses: &[m::VAddr],
        ) -> m::Result<Vec<Option<m::SourceLine>>> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn label(&self, at: m::VAddr) -> m::Result<Option<m::disassembly::Label>> {
            Ok(None)
        }

        #[allow(unused_variables)]
        fn data_type(&mut self, at: m::VAddr) -> m::Result<Option<String>> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn line_to_addr(&mut self, file: &str, line: u64) -> m::Result<Option<m::VAddr>> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        fn source_at(&mut self, _: m::VAddr) -> m::Result<Option<m::SourceLine>> {
            Ok(Some(m::SourceLine {
                file: "a.c".into(),
                line: 1,
            }))
        }
        fn lookup_symbol(&mut self, _: m::VAddr) -> m::Result<Option<m::SymbolRow>> {
            Ok(None)
        }
        fn search_symbols(&mut self, _: &str, _: bool, _: usize) -> m::Result<Vec<m::SymbolRow>> {
            Ok(vec![])
        }
        fn resolve_symbol(&mut self, _: &str) -> m::Result<m::VAddr> {
            Ok(m::VAddr(0x5000))
        }
    }
    impl m::ThreadView for FakeBackend {
        fn thread_name(&self, tid: i32) -> Option<String> { (tid == 1001).then(|| "main".into()) }
        #[allow(unused_variables)]
        fn disassemble(
            &mut self,
            r: m::disassembly::DisasRequest,
        ) -> m::Result<m::disassembly::DisasWindow> {
            Ok(m::disassembly::DisasWindow {
                instructions: vec![m::disassembly::Instruction {
                    address: r.start,
                    bytes: vec![0x90],
                    mnemonic: "nop".into(),
                    op_str: String::new(),
                    byte_source: "memory",
                    references: vec![],
                }],
                next_addr: r.start.checked_add(1).unwrap(),
                end: None,
                whole: false,
            })
        }

        #[allow(unused_variables)]
        fn step_pc(&mut self, tid: i32) -> m::Result<m::VAddr> {
            if tid == 1002 { return Err(m::ModelError::new(m::ErrorKind::Unavailable, "exited")); }
            Ok(m::VAddr(self.steps))
        }

        #[allow(unused_variables)]
        fn eval(&mut self, tid: i32, frame: u32, expr: &str) -> m::Result<m::EvalValue> {
            if expr == "$sp" { return Ok(m::EvalValue { text: "0x7fff0000".into(), int_value: Some(0x7fff0000) }); }
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn registers(&mut self, tid: i32) -> m::Result<std::collections::BTreeMap<String, String>> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        fn target_info(&self) -> m::TargetInfo {
            m::TargetInfo {
                kind: if self.core {
                    m::TargetKind::Core
                } else {
                    m::TargetKind::Live
                },
                arch: m::Arch::X86_64,
                pid: 1001,
                executable: None,
            }
        }
        fn threads(&mut self) -> m::Result<Vec<i32>> {
            Ok(vec![1001, 1002])
        }
        fn frames(&mut self, tid: i32, _: usize) -> m::Result<Vec<m::Frame>> {
            if tid == 1002 {
                Err(m::ModelError::new(
                    m::ErrorKind::Unavailable,
                    "unwind failed",
                ))
            } else {
                Ok(self.stack.clone())
            }
        }
    }
    impl m::ExecControl for FakeBackend {
        fn breakpoint_sites(&mut self) -> m::Result<Vec<(u32, m::VAddr)>> { Ok(vec![]) }
        #[allow(unused_variables)]
        fn step(&mut self, r: &m::StepRequest) -> m::Result<m::StepOutcome> {
            self.steps += 1;
            Ok(m::StepOutcome::Advanced(m::VAddr(self.steps)))
        }

        #[allow(unused_variables)]
        fn manage_breakpoints(&mut self, ids: &[u32], action: m::PointAction) -> m::Result<()> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn add_breakpoint(&mut self, r: m::BreakpointAdd) -> m::Result<u32> {
            Ok(r.id)
        }

        #[allow(unused_variables)]
        fn breakpoint_status(&mut self) -> m::Result<String> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn detach(&mut self) -> m::Result<i32> {
            Err(m::ModelError::not_support("fixture unavailable"))
        }

        #[allow(unused_variables)]
        fn continue_threads(&mut self) -> m::Result<()> {
            Ok(())
        }

        fn pause_all(&mut self) -> m::Result<()> {
            Ok(())
        }
        fn write_memory(&mut self, _: m::VAddr, _: &[u8]) -> m::Result<()> {
            Ok(())
        }
    }
    impl m::InspectView for FakeBackend {}
    impl m::DebugTarget for FakeBackend {
        fn control(&mut self) -> Option<&mut dyn m::ExecControl> {
            if self.core { None } else { Some(self) }
        }
    }
    #[test]
    fn discover_commands_and_source_rules() {
        let mut h = FakeBackend::default();
        let mut g = GdbFrontend::default();
        for (command, expected) in [
            ("apropos -v ^BT$", "thread apply all backtrace"),
            ("apropos ^info proc mappings$", "info proc mappings"),
            ("apropos missing-cmd", "No matching commands."),
            ("apropos .", "more;"),
            ("show substitute-path", "No substitution rules."),
            ("set substitute-path /src /one; set substitute-path /src/sub /two; show substitute-path /src/sub/main.c", "/src -> /one"),
            ("show substitute-path /src2/main.c", "No substitution rule matches"),
            ("show substitute-path", "/src -> /one\n/src/sub -> /two"),
        ] {
            g.execute(&mut h, command).unwrap();
            assert!(h.output.last().unwrap().contains(expected), "{command}");
        }
        for command in ["apropos [", "apropos -v"] {
            assert!(matches!(g.execute(&mut h, command), Err(Error::Syntax(_))));
        }
    }
    #[test]
    fn source_pages_handle_partial_pages_and_reset() {
        let mut backend = FakeBackend::default();
        let mut gdb = GdbFrontend::default();
        gdb.execute(&mut backend, "list main; list -; list; list; list +; list -; list -").unwrap();
        let page = |first, last| {
            let mut rows = vec!["a.c".to_string()];
            rows.extend((first..=last).map(|i| format!("{i}  text")));
            rows.join("\n")
        };
        assert_eq!(backend.output, [
            page(1, 6), "Beginning of source file.".into(), page(7, 17), page(18, 19),
            "End of source file.".into(), page(7, 17), page(1, 6),
        ]);
        gdb.reset();
        backend.stack.push(m::Frame::default());
        gdb.execute(&mut backend, "list").unwrap();
        assert_eq!(backend.output.last(), Some(&page(1, 6)));
    }
    #[test]
    fn find_preserves_matches_across_read_windows() {
        let mut h = FakeBackend::default();
        let mut g = GdbFrontend::default();
        for (command, expected) in [
            ("find/b 0x5000,+65537,255,0", "0x14fff"),
            ("find/b1 0x5000,+9,2,3", "0x5002"),
            ("find/h 0x5000,+2,0x0100", "0x5000"),
            ("find/b 0x5000,+1,0,1", "not found"),
            ("find/b 0x5000,+0,0", "not found"),
        ] {
            g.execute(&mut h, command).unwrap();
            assert!(h.output.last().unwrap().contains(expected), "{command}");
        }
        assert!(g.execute(&mut h, "find/b 0x5000,+67108865,0").is_err());
    }
    #[test]
    fn examine_limits_offsets_to_the_containing_function() {
        use m::disassembly::{DisasWindow, Instruction, Label, Mode};
        let window = DisasWindow {
            instructions: (0x500e..0x5011).map(|pc| Instruction {
                address: m::VAddr(pc), bytes: vec![0x90], mnemonic: "nop".into(),
                op_str: String::new(), byte_source: "memory", references: vec![],
            }).collect(),
            next_addr: m::VAddr(0x5011), end: None, whole: false,
        };
        let lookups = std::cell::Cell::new(0);
        let rows = disassembly::listing(&|pc| {
            lookups.set(lookups.get() + 1);
            assert_eq!(pc, m::VAddr(0x500e));
            Ok::<_, ()>(Some(Label {
                name: "work".into(), offset: 14, module: false, code_end: Some(m::VAddr(0x5010)),
            }))
        }, &window, Mode::Examine).unwrap();
        assert_eq!(lookups.get(), 1);
        assert!(rows.text.contains("0x500e <work+0xe>  nop"));
        assert!(rows.text.contains("0x500f <work+0xf>  nop"));
        assert!(rows.text.contains("0x5010  nop"));
        let raw = disassembly::listing(&|_| Err(()), &window, Mode::Examine).unwrap();
        assert_eq!(raw.text.matches("  nop").count(), 3);
    }
    #[test]
    fn live_and_core_disassembly() {
        for core in [false, true] {
            let mut h = FakeBackend {
                core,
                ..Default::default()
            };
            let mut g = GdbFrontend::default();
            g.execute(&mut h, "show architecture").unwrap();
            assert!(h.output.last().unwrap().contains("i386:x86-64"));
            g.execute(&mut h, "disassemble main").unwrap();
            assert!(h.output.last().unwrap().contains("nop"));
            let (text, next) = examine::examine(&mut h, m::VAddr(0x5000), 1, 'i', 'b').unwrap();
            assert!(text.contains("nop"));
            assert_eq!(next, m::VAddr(0x5001));
            if core {
                for command in ["continue", "stepi", "interrupt", "detach", "break main"] {
                    let result = g.execute(&mut h, command);
                    assert!(
                        matches!(&result,Err(Error::Target(e)) if e.kind==m::ErrorKind::NotSupport),
                        "{command} {result:?}"
                    );
                }
            }
        }
    }
    #[test]
    fn reverse_bytes() {
        let mut h = FakeBackend::default();
        assert_eq!(
            examine::examine(&mut h, m::VAddr(0x5000), -2, 'x', 'b').unwrap(),
            ("0x4ffe: 0xfe\n0x4fff: 0xff".into(), m::VAddr(0x4ffe))
        );
        assert!(examine::examine(&mut h, m::VAddr(0x5000), -2, 'i', 'b').is_err());
        assert_eq!(integer("-0X2").unwrap(), u64::MAX - 1);
    }
    #[test]
    fn outer_frames_and_one_source_request() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for i in 0..4 {
            b.stack.push(m::Frame {
                pc: m::VAddr(i),
                symbol: Some(format!("call{i}")),
                ..Default::default()
            });
        }
        g.execute(&mut b, "bt -2").unwrap();
        let text = b.output.join("\n");
        assert!(
            text.contains("call3") && text.contains("call2") && !text.contains("call1"),
            "{text}"
        );
        g.execute(&mut b, "step").unwrap();
        assert_eq!(b.steps, 1);
    }
    impl GdbHost for FakeBackend {
        fn condition(&mut self, expr: &Prepared<'_>, _budget: LoopBudget) -> Result<bool> {
            match expr.source() {
                "1" => Ok(true),
                "0" => Ok(false),
                "$more" => {
                    let more = self.iterations > 0;
                    self.iterations = self.iterations.saturating_sub(1);
                    Ok(more)
                }
                _ => Err(syntax("fixture expects a literal condition")),
            }
        }
        fn selected_frame(&self) -> usize {
            self.selected.map_or_else(|| usize::from(self.stack.is_empty()), |s| s.1)
        }
        #[allow(unused_variables)]
        fn view(&mut self) -> Result<&mut dyn aidbg_model::DebugTarget> {
            Ok(self)
        }
        #[allow(unused_variables)]
        fn select(&mut self, tid: i32, frame: usize) { self.selected = Some((tid, frame)); }
        #[allow(unused_variables)]
        fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback {
            value.unwrap_or_default()
        }
        fn unset_paths(&mut self, from: Option<&str>) -> bool {
            let count = self.paths.len();
            self.paths.retain(|r| from.is_some_and(|key| r.0 != key));
            count != self.paths.len()
        }
        fn paths(&mut self, from: &str, to: &str) {
            self.paths.push((from.into(), to.into()));
        }
        fn source_paths(&self) -> Vec<(String, String)> {
            self.paths.clone()
        }
        fn next_point_id(&mut self) -> Result<u32> {
            Ok(1)
        }
        fn removed(&mut self, _: &[u32]) {}
        fn detached(&mut self) {}
        #[allow(unused_variables)]
        fn type_layout(&mut self, expr: &str, layout: bool) -> Result<String> {
            Err(Error::Backend("unavailable".into()))
        }
        #[allow(unused_variables)]
        fn selected_tid(&self) -> Option<i32> {
            Some(self.selected.map_or(1001, |s| s.0))
        }
        fn resolve_address(&mut self, expr: &str) -> Result<m::VAddr> {
            match expr {
                "main" => Ok(m::VAddr(0x401000)),
                "0x5000" => Ok(m::VAddr(0x5000)),
                "bad" => Err(syntax("bad address")),
                "$sp" => Ok(m::VAddr(0x7fff_0000)),
                _ => Ok(m::VAddr(0x1234)),
            }
        }
        fn eval_print(&mut self, prepared: &Prepared<'_>, fmt: Option<PrintFmt>) -> Result<String> {
            let expr = prepared.source();
            Ok(format!("PRINT(fmt={fmt:?}, expr={expr})"))
        }
        fn examine_memory(
            &mut self,
            addr: m::VAddr,
            count: i32,
            format: char,
            unit: char,
        ) -> Result<(String, m::VAddr)> {
            Ok((
                format!("X(addr={addr}, count={count}, fmt={format}, unit={unit})"),
                addr.checked_add_signed(
                    i64::from(count)
                        * match format {
                            'i' => 3,
                            's' => 7,
                            _ => 1,
                        },
                )
                .unwrap(),
            ))
        }
        fn describe_symbol(&mut self, addr: m::VAddr) -> Result<String> {
            Ok(format!("sym@{addr}"))
        }
        fn emit(&mut self, text: &str) {
            self.output.push(text.to_owned());
        }
    }

    #[test]
    fn print_examine_and_info_prefix_matching() {
        let mut gdb = GdbFrontend::default();
        let mut backend = FakeBackend::default();

        gdb.execute(
            &mut backend,
            "p/x foo->bar; print a + b; x/16xb $sp; x; i th; info sym main",
        )
        .unwrap();

        assert_eq!(
            backend.output,
            vec![
                "PRINT(fmt=Some(Hex), expr=foo->bar)",
                "PRINT(fmt=None, expr=a + b)",
                "X(addr=0x7fff0000, count=16, fmt=x, unit=b)",
                "X(addr=0x7fff0010, count=1, fmt=x, unit=b)", // remembers next_addr, format, unit!
                "* 1001 \"main\"  0x0 at a.c:1\n  1002 ?  <location unavailable>",
                "0x401000: sym@0x401000",
            ]
        );
    }

    #[test]
    fn semicolon_inside_quotes_is_preserved() {
        let mut gdb = GdbFrontend::default();
        let mut backend = FakeBackend::default();

        gdb.execute(&mut backend, r#"p "a;b""#).unwrap();
        assert_eq!(backend.output, vec![r#"PRINT(fmt=None, expr="a;b")"#]);
    }

    #[test]
    fn rejects_unused_slash_and_reports_ambiguity() {
        let mut gdb = GdbFrontend::default();
        let mut backend = FakeBackend::default();

        // `info` does not accept `/x`
        let err = gdb.execute(&mut backend, "info/x threads").unwrap_err();
        assert!(matches!(err, Error::Syntax(_)), "got {err:?}");

        // Ambiguous prefix on `info` (`symbol` vs `system`)
        let err = gdb.execute(&mut backend, "info s").unwrap_err();
        assert_eq!(
            err,
            Error::AmbiguousCommand {
                prefix: "s".into(),
                path: vec!["info"],
                total: 7,
                shown: vec!["scope", "sharedlibrary", "signals", "source", "sources", "symbol", "system"],
            }
        );
        let err = gdb.execute(&mut backend, "info sy").unwrap_err();
        assert_eq!(
            err,
            Error::AmbiguousCommand {
                prefix: "sy".into(),
                path: vec!["info"],
                total: 2,
                shown: vec!["symbol", "system"],
            }
        );
        gdb.execute(&mut backend, "info sys").unwrap();
        assert_eq!(backend.output.last().unwrap(), "Live PID 1001 X86_64");
    }

    #[test]
    fn gdb_print_slash_and_prefix_ambiguity_cases() {
        let mut gdb = GdbFrontend::default();
        let mut backend = FakeBackend::default();

        // After the bare slash, "x 209" is not a valid expression.
        assert!(gdb.execute(&mut backend,"p / x 209").is_err());

        // Both `p /x 209` and `p/x 209` parse fmt=Hex, expr=209
        gdb.execute(&mut backend, "p /x 209").unwrap();
        assert_eq!(
            backend.output.last().unwrap(),
            "PRINT(fmt=Some(Hex), expr=209)"
        );
        gdb.execute(&mut backend, "p/x 209").unwrap();
        assert_eq!(
            backend.output.last().unwrap(),
            "PRINT(fmt=Some(Hex), expr=209)"
        );

        // `pr/x 32`, `pri/x 32`, `prin/x 32` are all ambiguous across print / print-object / printf
        for prefix in ["pr", "pri", "prin"] {
            let err = gdb
                .execute(&mut backend, &format!("{prefix}/x 32"))
                .unwrap_err();
            assert_eq!(
                err,
                Error::AmbiguousCommand {
                    prefix: prefix.into(),
                    path: vec![],
                    total: 3,
                    shown: vec!["print", "print-object", "printf"],
                }
            );
        }

        // Exact `print/x 32` wins over longer commands starting with `print`
        gdb.execute(&mut backend, "print/x 32").unwrap();
        assert_eq!(
            backend.output.last().unwrap(),
            "PRINT(fmt=Some(Hex), expr=32)"
        );

        // `info t` / `info th` / `info ta` / `info tas`
        assert_eq!(
            gdb.execute(&mut backend, "info t").unwrap_err(),
            Error::AmbiguousCommand {
                prefix: "t".into(),
                path: vec!["info"],
                total: 4,
                shown: vec!["target", "tasks", "threads", "types"],
            }
        );
        gdb.execute(&mut backend, "info th").unwrap();
        assert_eq!(backend.output.last().unwrap(), "* 1001 \"main\"  0x0 at a.c:1\n  1002 ?  <location unavailable>");

        assert_eq!(
            gdb.execute(&mut backend, "info ta").unwrap_err(),
            Error::AmbiguousCommand {
                prefix: "ta".into(),
                path: vec!["info"],
                total: 2,
                shown: vec!["target", "tasks"],
            }
        );
        assert!(
            gdb.execute(&mut backend, "info tas")
                .unwrap_err()
                .to_string()
                .contains("Ada")
        );
    }

    #[test]
    fn static_command_tables_have_no_duplicates() {
        fn check(table: &[CommandEntry]) {
            let mut seen = BTreeSet::new();
            for entry in table {
                assert!(seen.insert(entry.name), "duplicate command: {}", entry.name);
                for &alias in entry.aliases {
                    assert!(seen.insert(alias), "duplicate alias: {alias}");
                }
                if !entry.subcommands.is_empty() {
                    check(entry.subcommands);
                }
            }
        }
        check(ROOT);
    }

    #[test]
    fn bounded_diagnostics() {
        let table = Box::leak(
            (0..25)
                .map(|n| CommandEntry {
                    name: Box::leak(format!("item{n}").into_boxed_str()),
                    aliases: &[],
                    ..ROOT[0]
                })
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        for token in ["ite", "unknown"] {
            let e = resolve(table, token).unwrap_err();
            assert!(e.to_string().contains("and 17 more"));
            match e {
                Error::AmbiguousCommand { shown, total, .. }
                | Error::UnknownCommand { shown, total, .. } => {
                    assert_eq!(shown.len(), 8);
                    assert_eq!(total, 25)
                }
                _ => panic!(),
            }
        }
        let group = Box::leak(Box::new([CommandEntry {
            name: "group",
            parser: Parser::Group,
            subcommands: table,
            ..ROOT[0]
        }]));
        assert!(
            GdbFrontend::lookup(group, &mut Cursor::new("group"))
                .unwrap_err()
                .to_string()
                .contains("and 17 more")
        );
        let h = help(table);
        assert!(h.contains("and 9 more") && !h.contains("item16"));
    }
    #[test]
    fn examine_commit_and_reset() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for (cmd, next) in [
            ("x/-2xb 0x5000", 0x4ffe),
            ("x", 0x4fff),
            ("x/i", 0x5002),
            ("x/s", 0x5009),
        ] {
            g.execute(&mut b, cmd).unwrap();
            assert_eq!(g.examine.next_addr, Some(m::VAddr(next)))
        }
        for cmd in ["x/-4i main", "x/-2s $sp", "x/-1", "x/gx bad"] {
            assert!(g.execute(&mut b, cmd).is_err());
            assert_eq!(
                (g.examine.next_addr, g.examine.format, g.examine.unit),
                (Some(m::VAddr(0x5009)), 's', 'b')
            )
        }
        g.reset();
        assert!(g.examine.next_addr.is_none());
    }
    #[test]
    fn execution_preflight_and_selection() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for cmd in ["c", "n", "cont", "res", "ni", "s", "u main", "finish"] {
            assert!(g.execute(&mut b, &format!("b main; {cmd}; bt")).is_err());
            assert!(b.output.is_empty())
        }
        g.execute(&mut b, "b main; c").unwrap();
        assert_eq!(b.output.len(), 1);
        b.select(1001, 1);
        g.execute(&mut b, "thread apply all bt full 2").unwrap();
        assert!(b.output.last().unwrap().contains("unwind"));
        assert_eq!((b.selected_tid(), b.selected_frame()), (Some(1001), 1));
        for cmd in ["define f", "commands", "python", "shell true", "source file"] {
            assert!(
                g.execute(&mut b, cmd)
                    .unwrap_err()
                    .to_string()
                    .contains("c_run")
            )
        }
        assert!(
            g.execute(&mut b, "bt/x")
                .unwrap_err()
                .to_string()
                .contains("Usage")
        );
        for cmd in ["p $x = 2", "p counted()", "find/w &x,+0,counted()", "printf \"%n\", &x"] {
            assert!(g.execute(&mut b,cmd).is_err());
        }
        g.execute(&mut b, "help pr").unwrap();
        assert!(b.output.last().unwrap().contains("printf"));
    }
    #[test]
    fn bytecode_size_for_m02_scan() {
        let b = FakeBackend::default();
        let program = control::compile(&b, r#"set $i=0; while $i<256; set $c=conns[$i]; if $c!=0; printf "%d", $i; end; set $i=$i+1; end"#).unwrap();
        // Seven control instructions and eleven expression instructions.
        // Only the two tests and the indexed load need extension words.
        let wide = aidbg_expr::bytecode::Op::Command.words() == 2;
        assert_eq!(program.instruction_bytes(), if wide {144} else {84});
    }

    #[test]
    fn resume_requires_end_of_batch_before_any_command_runs() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for cmd in ["echo early; continue; echo late", "if 0; echo skip; end; ni; si", "finish; p 1"] {
            let err = g.execute(&mut b,cmd).unwrap_err().to_string();
            assert!(err.contains("must be last"),"{cmd} => {err}");
        }
        assert!(b.output.is_empty());
        assert_eq!(b.steps,0);
    }

    #[test]
    fn finite_loop_can_run_past_the_old_step_limit() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend { iterations:5000, ..Default::default() };
        g.execute(&mut b, "while $more; loop_continue; end; echo done").unwrap();
        assert_eq!(b.iterations,0);
        assert_eq!(b.output,["done"]);
    }

    #[test]
    fn block_preflight_and_nearest_loop() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for cmd in ["if 1", "while 1", "else", "end", "loop_continue", "loop_break",
                    "if 1; else; else; end", "while 0; if 0; c; end; end", "if 0; si; end",
                    "while 0; b main; end", "if 0; set $i += counted(); end"] {
            assert!(g.execute(&mut b,&format!("echo earlier; {cmd}")).is_err(),"{cmd}");
            assert!(b.output.is_empty(),"{cmd}");
        }
        g.execute(&mut b, "while 1; while 1; loop_break; end; if 0; echo no; else; echo yes; end; loop_break; end; echo done").unwrap();
        assert_eq!(b.output, ["yes","done"]);
        assert!(g.execute(&mut b,"while 1; loop_continue; end").unwrap_err().to_string().contains("budget"));
        g.execute(&mut b,"thread apply all p 4").unwrap();
        assert_eq!(b.output[2], "Thread 1001:");
        assert_eq!(b.output[4], "Thread 1002:");
    }
    #[test]
    fn all_operands_checked_before_effects() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        for bad in [
            "bt bad", "if 0; x/zz main; end", "disas main,+bad", "x/-2s main", "if 0; else; frame -1; end",
            "thread apply all i args [", "thread apply all set $n=2",
            "thread apply all c", "thread apply all b main", "thread apply all thread apply all p 1",
            "while 0; thread apply all printf \"%d\", f(); end", "if 0; apropos [; end",
            "set may-call-functions on", "find/w main,+4", "if 1; echo ok; else; bt/x; end",
        ] {
            let input = format!("set substitute-path /a /b; echo before; {bad}");
            assert!(g.execute(&mut b, &input).is_err(), "{bad}");
            assert!(b.paths.is_empty() && b.output.is_empty(), "{bad}");
        }
        let nested = |n| format!("{}echo leaf;{}", "if 1;".repeat(n), "end;".repeat(n));
        assert!(g.execute(&mut b, &nested(65)).is_err());
        g.execute(&mut b, &nested(64)).unwrap();
        assert_eq!(b.output, ["leaf"]);
    }

    #[test]
    fn apply_reuses_normal_commands_and_restores_selection() {
        let mut g = GdbFrontend::default();
        let mut b = FakeBackend::default();
        b.select(1002, 3);
        g.execute(&mut b, "thr app all i sym main").unwrap();
        assert_eq!(b.output, ["Thread 1001:", "0x401000: sym@0x401000", "Thread 1002:", "0x401000: sym@0x401000"]);
        assert!(g.execute(&mut b, "thread apply all x/gx bad").is_err());
        assert_eq!(b.selected, Some((1002, 3)));
        g.execute(&mut b, "help thread apply all info symbol").unwrap();
        assert!(b.output.last().unwrap().contains("symbol"));
    }

    #[test]
    fn operands() {
        for name in ["foo(int, int)", "ns::bar<int, long>"] {
            let text = format!("{name}, +32");
            assert_eq!(
                DisasRange::parse(&mut Cursor::new(&text)).unwrap(),
                DisasRange(name, Some("+32"))
            )
        }
        assert!(IdRanges::parse(&mut Cursor::new("1-9999")).is_err());
        assert_eq!(
            IdRanges::parse(&mut Cursor::new("1 3-5 4")).unwrap().0,
            [1, 3, 4, 5]
        );
        assert!(cursor::split_commands("p 'unterminated").is_err());
    }
}

mod examine;
pub use examine::integer;
pub mod disassembly;
