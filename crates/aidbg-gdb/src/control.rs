//! Build the structured command tree before touching the target, then lower
//! it to a flat program. Back edges only revisit prepared operands.
use crate::*;

struct Invocation<'a> {
    entry: &'static CommandEntry,
    path: Vec<&'static str>,
    op: Op<'a>,
}

fn usage(error: Error, entry: &CommandEntry, path: &[&str]) -> Error {
    match error {
        Error::Syntax(msg) => syntax(&format!("{msg}. Usage: {} {}", path.join(" "), entry.help)),
        e => e,
    }
}

impl<'a> Invocation<'a> {
    fn parse(backend: &dyn GdbHost, entry: &'static CommandEntry, path: Vec<&'static str>,
             cursor: &mut Cursor<'a>) -> Result<Self> {
        let Parser::Leaf(parse) = entry.parser else {
            return Err(syntax("Expected an inspection command"));
        };
        let op = parse(cursor).map_err(|e| usage(e, entry, &path))?;
        if let Op::Set(assignment) = &op {
            backend.check_binding(assignment.key)?;
        }
        Ok(Self { entry, path, op })
    }

    fn execute(&self, ctx: &mut GdbContext<'_>) -> Result<()> {
        let result = self.op.execute(ctx);
        if (self.entry.effect == Effect::Query || matches!(self.op, Op::Frame(None)))
            && let Err(err) = &result && err.is_inspection_error()
            && !err.to_string().contains(aidbg_expr::DENIED) {
            ctx.backend.emit(&format!("Error: {err}"));
            return Ok(());
        }
        result.map_err(|e| usage(e, self.entry, &self.path))
    }

    fn apply(&self, ctx: &mut GdbContext<'_>) -> Result<()> {
        for tid in ctx.backend.threads()? {
            let saved = ctx.backend.swap_selection((Some(tid), 0));
            if !matches!(self.op, Op::Backtrace(..)) { ctx.backend.emit(&format!("Thread {tid}:")); }
            let result = self.execute(ctx);
            ctx.backend.swap_selection(saved);
            result?;
        }
        Ok(())
    }
}

type Body<'a> = Vec<Statement<'a>>;
enum Statement<'a> {
    Command(Invocation<'a>),
    ThreadApply(Invocation<'a>),
    If(Prepared<'a>, Body<'a>, Body<'a>),
    While(Prepared<'a>, Body<'a>),
    Break,
    Continue,
}

fn lookup(backend: &dyn GdbHost, cursor: &mut Cursor<'_>) -> Result<(&'static CommandEntry, Vec<&'static str>)> {
    let (entry, path) = GdbFrontend::lookup(ROOT, cursor)?;
    if let Some(message) = backend.disabled_command(path[0]) {
        return Err(Error::Backend(message));
    }
    Ok((entry, path))
}

enum Scope { Top, Then, Else, Loop }
fn body<'a>(backend: &dyn GdbHost, lines: &mut std::slice::Iter<'_, &'a str>,
            scope: Scope, depth: usize, loops: usize) -> Result<(Body<'a>, bool)> {
    if depth > 64 { return Err(syntax("GDB block nesting exceeds 64 levels")); }
    let mut statements = Vec::new();
    while let Some(line) = lines.next() {
        let mut cursor = Cursor::new(line);
        let (entry, path) = lookup(backend, &mut cursor)?;
        let node = match entry.parser {
            Parser::If | Parser::While => {
                let test = Prepared::parse(&mut cursor)?;
                cursor.finish()?;
                if matches!(entry.parser, Parser::If) {
                    let (yes, alternative) = body(backend, lines, Scope::Then, depth+1, loops)?;
                    let no = if alternative { body(backend, lines, Scope::Else, depth+1, loops)?.0 } else { vec![] };
                    Statement::If(test, yes, no)
                } else {
                    Statement::While(test, body(backend, lines, Scope::Loop, depth+1, loops+1)?.0)
                }
            }
            Parser::Else | Parser::End => {
                cursor.finish()?;
                let alternative = matches!(entry.parser, Parser::Else);
                if alternative && !matches!(scope, Scope::Then) { return Err(syntax("else requires a matching if")); }
                if matches!(scope, Scope::Top) { return Err(syntax("unexpected end")); }
                return Ok((statements, alternative));
            }
            Parser::LoopBreak | Parser::LoopContinue => {
                cursor.finish()?;
                if loops == 0 { return Err(syntax("loop_break and loop_continue require a while block")); }
                if matches!(entry.parser, Parser::LoopBreak) { Statement::Break } else { Statement::Continue }
            }
            Parser::ThreadApply => {
                let mut nested = Cursor::new(cursor.take_rest());
                cursor.finish()?;
                let (inner, mut child) = lookup(backend, &mut nested)?;
                if !inner.effect.per_thread() {
                    return Err(syntax("thread apply all requires an inspection command"));
                }
                let mut path = path;
                path.append(&mut child);
                Statement::ThreadApply(Invocation::parse(backend, inner, path, &mut nested)?)
            }
            Parser::Leaf(_) => {
                if depth != 0 && matches!(entry.effect, Effect::Probe | Effect::Control | Effect::Resume) {
                    return Err(syntax("Execution control and breakpoint changes are unavailable inside GDB blocks"));
                }
                Statement::Command(Invocation::parse(backend, entry, path, &mut cursor)?)
            }
            Parser::Group => return Err(syntax("expected a subcommand")),
        };
        statements.push(node);
    }
    if depth != 0 { return Err(syntax("Missing end for if or while. Send the whole block in one request.")); }
    Ok((statements, false))
}

enum Step<'a> {
    Command(Invocation<'a>),
    ThreadApply(Invocation<'a>),
    Test(Prepared<'a>, usize),
    Jump(usize),
}

#[derive(Default)]
pub(super) struct Program<'a> {
    steps: Vec<Step<'a>>,
    looping: bool,
}

pub(super) fn compile<'a>(backend: &dyn GdbHost, input: &'a str) -> Result<Program<'a>> {
    if input.len() > 4096 { return Err(syntax("GDB command exceeds 4096 bytes")); }
    let lines = cursor::split_commands(input)?;
    if lines.is_empty() { return Err(syntax("expected a nonempty command")); }
    let (tree, _) = body(backend, &mut lines.iter(), Scope::Top, 0, 0)?;
    // Resolve all commands first so a disabled AI command still supplies
    // its safe replacement even when it follows a resume.
    if tree.iter().rev().skip(1).any(|s| matches!(s, Statement::Command(cmd) if cmd.entry.effect == Effect::Resume)) {
        return Err(syntax("Execution control must be last. Wait for a stop before inspecting the target."));
    }
    let mut program = Program::default();
    program.lower(tree, 0, &mut Vec::new());
    Ok(program)
}

impl<'a> Program<'a> {
    fn patch(&mut self, index: usize) {
        let end = self.steps.len();
        match &mut self.steps[index] {
            Step::Test(_, to) | Step::Jump(to) => *to = end,
            _ => unreachable!(),
        }
    }

    fn lower(&mut self, body: Body<'a>, head: usize, breaks: &mut Vec<usize>) {
        for stmt in body {
            let pc = self.steps.len();
            match stmt {
                Statement::Command(cmd) => self.steps.push(Step::Command(cmd)),
                Statement::ThreadApply(cmd) => self.steps.push(Step::ThreadApply(cmd)),
                Statement::If(test, yes, no) => {
                    self.steps.push(Step::Test(test, 0));
                    self.lower(yes, head, breaks);
                    if no.is_empty() { self.patch(pc); continue; }
                    let skip = self.steps.len();
                    self.steps.push(Step::Jump(0));
                    self.patch(pc);
                    self.lower(no, head, breaks);
                    self.patch(skip);
                }
                Statement::While(test, body) => {
                    self.looping = true;
                    self.steps.push(Step::Test(test, 0));
                    let mut exits = Vec::new();
                    self.lower(body, pc, &mut exits);
                    self.steps.push(Step::Jump(pc));
                    self.patch(pc);
                    for exit in exits { self.patch(exit); }
                }
                Statement::Break => { breaks.push(pc); self.steps.push(Step::Jump(0)); }
                Statement::Continue => self.steps.push(Step::Jump(head)),
            }
        }
    }

    pub(super) fn run(self, frontend: &mut GdbFrontend, backend: &mut dyn GdbHost) -> Result<()> {
        let mut ctx = GdbContext { page: &mut frontend.page, examine: &mut frontend.examine, backend };
        let started = std::time::Instant::now();
        let mut pc = 0;
        let mut remaining = 4096;
        while let Some(step) = self.steps.get(pc) {
            if self.looping && (remaining == 0 || started.elapsed() >= std::time::Duration::from_millis(250)) {
                return Err(syntax("GDB loop budget exceeded (4096 steps or 250 ms). Narrow the range or use script_run."));
            }
            remaining -= 1;
            pc += 1;
            match step {
                Step::Jump(to) => pc = *to,
                Step::Test(expr, to) => if !ctx.backend.condition(expr)? { pc = *to; },
                Step::Command(cmd) => cmd.execute(&mut ctx)?,
                Step::ThreadApply(cmd) => cmd.apply(&mut ctx)?,
            }
        }
        Ok(())
    }
}
