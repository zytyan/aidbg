mod backend;
mod script_guard;
pub use backend::*;
mod args;
mod breakpoint;
pub mod cursor;
mod disasm;
mod exec;
mod info;
mod inspect;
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
/// Narrow, stable SPI injected by the host debugger (`aidbg`).
/// Notice: zero dependency on `rquickjs`, `tonic`, `tsrs`, or `ptrace`.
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
    pub examine: &'a mut ExamineState,
    pub backend: &'a mut dyn GdbHost,
}

pub type HandlerFn = for<'a> fn(&mut GdbContext<'_>, &mut Cursor<'a>) -> Result<()>;

#[derive(Clone, Copy)]
pub struct CommandEntry {
    pub resumes_target: bool,
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub help: &'static str,
    pub subcommands: &'static [CommandEntry],
    pub handler: Option<HandlerFn>,
}

impl fmt::Debug for CommandEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CommandEntry")
            .field("name", &self.name)
            .field("aliases", &self.aliases)
            .finish()
    }
}

/// Flat, zero-recursion declarative command table macro.
/// Compiles in milliseconds: generates plain `const` tables and non-generic `fn invoke` thunks.
#[macro_export]
macro_rules! gdb_table {
    (
        $(
             $name:literal $(| $alias:literal)* $([$flag:ident])?
            $( ( $($arg:ident : $ty:ty),* $(,)? ) => $handler:path )?
            $( => group($sub:expr) )?
            , $help:literal
        );* $(;)?
    ) => {
        &[
            $(
                $crate::CommandEntry {
                    name: $name, resumes_target:$crate::gdb_table!(@flag $($flag)?),
                    aliases: &[$($alias),*],
                    help: $help,
                    subcommands: $crate::gdb_table!(@sub $($sub)?),
                    handler: $crate::gdb_table!(@handler $( ( $($arg : $ty),* ) => $handler )?),
                },
            )*
        ]
    };

    (@flag) => {false}; (@flag resumes) => {true};
    (@sub) => { &[] };
    (@sub $sub:expr) => { $sub };

    (@handler) => { None };
    (@handler ( $($arg:ident : $ty:ty),* ) => $handler:path) => {
        Some({
            fn invoke<'a>(
                ctx: &mut $crate::GdbContext<'_>,
                cursor: &mut $crate::Cursor<'a>,
            ) -> $crate::Result<()> {
                $(
                    let $arg: $ty = <$ty as $crate::ParseArg<'a>>::parse(cursor)?;
                )*
                cursor.finish()?;
                $handler(ctx $(, $arg)*)
            }
            invoke
        })
    };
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
fn cmd_help(ctx: &mut GdbContext<'_>, topic: Option<Expr<'_>>) -> Result<()> {
    let mut table = ROOT;
    let mut selected = None;
    let mut path = vec![];
    let mut words = topic.map_or("", |x| x.0).split_whitespace().peekable();
    while let Some(word) = words.next() {
        let e = match resolve(table, word) {
            Err(Error::AmbiguousCommand { .. }) if words.peek().is_none() => {
                ctx.backend.emit(&help(
                    &table
                        .iter()
                        .filter(|e| e.name.starts_with(word))
                        .copied()
                        .collect::<Vec<_>>(),
                ));
                return Ok(());
            }
            result => result.map_err(|e| e.at(&path))?,
        };
        path.push(e.name);
        selected = Some(e);
        table = e.subcommands;
    }
    if let Some(e) = selected {
        ctx.backend.emit(&help(std::slice::from_ref(e)))
    }
    if !table.is_empty() {
        ctx.backend.emit(&help(table))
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
/// Stateful GDB command frontend owning only GDB-private state (`ExamineState`).
#[derive(Default)]
pub struct GdbFrontend {
    examine: ExamineState,
}

impl GdbFrontend {
    pub fn reset(&mut self) {
        self.examine = ExamineState::default();
    }

    pub fn execute(&mut self, backend: &mut dyn GdbHost, input: &str) -> Result<()> {
        if input.len() > 4096 {
            return Err(syntax("GDB command exceeds 4096 bytes"));
        }
        let commands = cursor::split_commands(input)?;
        if commands.is_empty() {
            return Err(syntax("expected a nonempty command"));
        }
        let mut plan = Vec::new();
        for (i, cmd) in commands.iter().enumerate() {
            let mut cursor = Cursor::new(cmd);
            let (entry, path) = Self::lookup(ROOT, &mut cursor)?;
            if entry.resumes_target && i + 1 != commands.len() {
                return Err(syntax(
                    "Execution control must be last. Wait for a stop before inspecting the target.",
                ));
            }
            plan.push((entry, cursor, path));
        }
        for (entry, mut cursor, path) in plan {
            (entry.handler.unwrap())(
                &mut GdbContext {
                    examine: &mut self.examine,
                    backend,
                },
                &mut cursor,
            )
            .map_err(|e| match e {
                Error::Syntax(msg) => {
                    Error::Syntax(format!("{msg}. Usage: {} {}", path.join(" "), entry.help))
                }
                e => e,
            })?;
        }
        Ok(())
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
                    if entry.handler.is_none() || resolve(entry.subcommands, next).is_ok() {
                        table = entry.subcommands;
                        continue;
                    }
                } else if entry.handler.is_none() {
                    let sub_names: Vec<_> = entry.subcommands.iter().map(|e| e.name).collect();
                    return Err(Error::Syntax(format!(
                        "\"{}\" requires a subcommand: {}.",
                        entry.name,
                        bounded(&sub_names, MAX_ERROR_CANDIDATES, ", ")
                    )));
                }
            }

            entry.handler.ok_or_else(|| {
                Error::Syntax(format!("\"{}\" requires a subcommand", entry.name))
            })?;
            return Ok((entry, path));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[derive(Default)]
    struct FakeBackend {
        steps: u64,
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
        #[allow(unused_variables)]
        fn list_source(
            &mut self,
            at: m::VAddr,
            paths: &[(String, String)],
        ) -> m::Result<Option<m::SourceListing>> {
            Err(m::ModelError::not_support("fixture unavailable"))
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
            Ok(m::VAddr(self.steps))
        }

        #[allow(unused_variables)]
        fn eval(&mut self, tid: i32, frame: u32, expr: &str) -> m::Result<m::EvalValue> {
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
        fn continue_threads(&mut self, locked: Option<i32>) -> m::Result<()> {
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
    fn live_and_core_disassembly() {
        for core in [false, true] {
            let mut h = FakeBackend {
                core,
                ..Default::default()
            };
            let mut g = GdbFrontend::default();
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
    fn outer_frames_and_bounded_source_step() {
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
        assert!(g.execute(&mut b, "step").is_err());
        assert_eq!(b.steps, 128);
    }
    impl GdbHost for FakeBackend {
        fn selected_frame(&self) -> usize {
            usize::from(self.stack.is_empty())
        }
        #[allow(unused_variables)]
        fn view(&mut self) -> Result<&mut dyn aidbg_model::DebugTarget> {
            Ok(self)
        }
        #[allow(unused_variables)]
        fn select(&mut self, tid: i32, frame: usize) {}
        #[allow(unused_variables)]
        fn locking(&mut self, value: Option<SchedulerLocking>) -> SchedulerLocking {
            value.unwrap_or_default()
        }
        #[allow(unused_variables)]
        fn fallback(&mut self, value: Option<NextFallback>) -> NextFallback {
            value.unwrap_or_default()
        }
        #[allow(unused_variables)]
        fn paths(&mut self, from: &str, to: &str) {}
        #[allow(unused_variables)]
        fn source_paths(&self) -> Vec<(String, String)> {
            vec![]
        }
        fn next_point_id(&mut self) -> Result<u32> {
            Ok(1)
        }
        fn removed(&mut self, _: &[u32]) {}
        fn locked(&mut self, _: bool) {}
        fn detached(&mut self) {}
        #[allow(unused_variables)]
        fn type_layout(&mut self, expr: &str, layout: bool) -> Result<String> {
            Err(Error::Backend("unavailable".into()))
        }
        #[allow(unused_variables)]
        fn selected_tid(&self) -> Option<i32> {
            Some(1001)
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
        fn eval_print(&mut self, expr: &str, fmt: Option<PrintFmt>) -> Result<String> {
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
                "* 1001\n  1002",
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
                total: 3,
                shown: vec!["sharedlibrary", "symbol", "system"],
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

        // `p / x 209`: bare `/` leaves fmt=None and passes `x 209` as expression
        gdb.execute(&mut backend, "p / x 209").unwrap();
        assert_eq!(
            backend.output.last().unwrap(),
            "PRINT(fmt=None, expr=x 209)"
        );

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
                total: 3,
                shown: vec!["target", "tasks", "threads"],
            }
        );
        gdb.execute(&mut backend, "info th").unwrap();
        assert_eq!(backend.output.last().unwrap(), "* 1001\n  1002");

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
            handler: None,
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
        assert!(
            g.execute(&mut b, "thread apply all bt full 2")
                .unwrap_err()
                .to_string()
                .contains("unwind")
        );
        assert_eq!((b.selected_tid(), b.selected_frame()), (Some(1001), 1));
        for cmd in [
            "if 1",
            "while 1",
            "define f",
            "commands",
            "python",
            "set $a = 2",
            "p $x = 2",
        ] {
            assert!(
                g.execute(&mut b, cmd)
                    .unwrap_err()
                    .to_string()
                    .contains("script_run")
            )
        }
        assert!(
            g.execute(&mut b, "bt/x")
                .unwrap_err()
                .to_string()
                .contains("Usage")
        );
        g.execute(&mut b, "help pr").unwrap();
        assert!(b.output.last().unwrap().contains("printf"));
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
