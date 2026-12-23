//! Build the structured command tree before touching the target, then lower
//! it to a flat program. Back edges only revisit prepared operands.
use crate::*;
use std::time::{Duration, Instant};
use aidbg_expr::bytecode::{ArrayScan, Code, Instruction, Op as Opcode};
mod scan;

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
            ctx.budget.check().map_err(syntax)?;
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
            // The session handles standalone calls asynchronously. No batch,
            // abbreviation, loop or thread-apply command can start one here.
            Parser::Call => return Err(syntax("send call function(args) as a standalone command")),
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

impl Invocation<'_> {
    fn print_field(&self) -> Option<(&str, &Prepared<'_>)> {
        let Op::Print(fmt, expr) = &self.op else { return None };
        if fmt.0.is_some() { return None; }
        let aidbg_expr::Kind::Member(obj,arrow,_) = &expr.0.unambiguous()?.root.kind else { return None };
        let aidbg_expr::Kind::Name(root) = &obj.kind else { return None };
        if let Some(key) = root.strip_prefix('$') {
            // Earlier p commands update history. It cannot be a shared base.
            if key.is_empty() || key.starts_with('$') || key.as_bytes()[0].is_ascii_digit()
                || aidbg_expr::register(key) { return None; }
        } else if *arrow { return None; }
        Some((root,&expr.0))
    }

    fn batch_read(&self) -> bool {
        matches!(self.op,
            Op::Print(..) | Op::Printf(..) | Op::InfoRegisters(..) | Op::Backtrace(..)
            | Op::InfoFrame() | Op::InfoArgs(..) | Op::InfoLocals(..) | Op::InfoLine(..)
            | Op::Frame(..) | Op::Up(..) | Op::Down(..) | Op::Whatis(..) | Op::Ptype(..)
            | Op::X(_, Some(crate::inspect::ExamineAddress::Value(_))))
    }
}

#[derive(Default)]
struct Lowering<'a> {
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
    if tree.iter().rev().skip(1).any(|s| matches!(s, Statement::Command(cmd)
        if cmd.entry.effect == Effect::Resume && !(backend.script_steps() && cmd.script_step().is_some()))) {
        return Err(syntax("Execution control must be last. Wait for a stop before inspecting the target."));
    }
    let mut program = Lowering::default();
    program.lower(tree, 0, &mut Vec::new());
    if backend.script_steps() {
        program.preflight_steps(backend)?;
    }
    program.encode()
}

impl<'a> Lowering<'a> {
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

    fn preflight_steps(&self, backend: &dyn GdbHost) -> Result<()> {
        let mut thread = backend.script_tid();
        let mut frame = Some(backend.selected_frame());
        let mut conditional_end = 0;
        let mut stepping = false;
        let mut apply = false;
        for (pc, op) in self.steps.iter().enumerate() {
            let cmd = match op {
                Step::Command(cmd) => cmd,
                Step::ThreadApply(_) => { apply = true; continue; }
                Step::Test(_, to) | Step::Jump(to) => {
                    // A skipped branch cannot guarantee a return to frame 0.
                    conditional_end = conditional_end.max(*to);
                    continue;
                }
            };
            let selected = match cmd.op {
                Op::Thread(Some(tid)) => {
                    if !backend.can_bind_thread(tid) {
                        return Err(syntax("Choose a TID owned by this callback and matching the supplied thread handle"));
                    }
                    thread = if pc < conditional_end && thread != Some(tid) { None } else { Some(tid) };
                    Some(0)
                }
                Op::Frame(Some(index)) => Some(index),
                Op::Up(n) => frame.and_then(|i| i.checked_add(n.unwrap_or(1))),
                Op::Down(n) => frame.and_then(|i| i.checked_sub(n.unwrap_or(1))),
                _ => frame,
            };
            frame = if pc < conditional_end && selected != frame { None } else { selected };
            if let Some(step) = cmd.script_step() {
                stepping = true;
                if thread.is_none() {
                    return Err(syntax("Select a paused thread first: await fmt.gdb(\"thread \" + tid + \"; ni\") or await t.fmt.gdb(\"ni\")"));
                }
                if frame != Some(0) { return Err(syntax("Select frame 0 before stepping")); }
                if !(1..=10_000).contains(&step.count) {
                    return Err(syntax("step count must be in 1..=10000"));
                }
            }
        }
        if stepping && apply {
            return Err(syntax("Keep thread apply separate from single-thread stepping"));
        }
        Ok(())
    }

    fn encode(self) -> Result<Program<'a>> {
        let reusable = self.steps.len() > 1 && !self.steps.iter().any(|step| {
            matches!(step, Step::Command(cmd) | Step::ThreadApply(cmd)
                if matches!(cmd.entry.effect, Effect::Probe | Effect::Control | Effect::Resume))
        });
        // Resolve symbolic step labels after choosing instruction sizes. Include
        // the end label, which is a legal target for a loop exit or a break.
        let mut offsets = Vec::with_capacity(self.steps.len()+1);
        let mut end=0;
        for step in &self.steps {
            offsets.push(end);
            end+=match step {
                Step::Test(..) => Opcode::Test,
                Step::Command(_) => Opcode::Command,
                Step::ThreadApply(_) => Opcode::Apply,
                Step::Jump(_) => Opcode::Jump,
            }.words();
        }
        offsets.push(end);
        let mut ir=Vec::with_capacity(self.steps.len());
        let mut commands=Vec::new();
        let mut tests=Vec::new();
        let too_long=|| syntax("GDB program exceeds bytecode range");
        let scans = scan::plans(&self.steps);
        let mut scans = scans.into_iter().peekable();
        for (i,step) in self.steps.into_iter().enumerate() {
            let delta=|to:usize| i32::try_from(offsets[to] as i64-offsets[i+1] as i64).map_err(|_|too_long());
            let apply=matches!(step,Step::ThreadApply(_));
            let inst=match step {
                Step::Jump(to) => Instruction::jump(delta(to)?).ok_or_else(too_long)?,
                Step::Test(mut test,to) => {
                    if self.looping { test.compile(); }
                    let operand=u16::try_from(tests.len()).map_err(|_|too_long())?;
                    tests.push(test);
                    Instruction { extra:delta(to)? as u32, ..Instruction::abx(Opcode::Test,0,operand) }
                }
                Step::Command(mut cmd) | Step::ThreadApply(mut cmd) => {
                    if self.looping && let Op::Set(assignment)=&mut cmd.op {
                        assignment.value.compile();
                        if let Some(plan) = scans.next_if(|plan| plan.site == i) {
                            assignment.value.plan_scan(plan);
                        }
                    }
                    let operand=u16::try_from(commands.len()).map_err(|_|too_long())?;
                    commands.push(cmd);
                    Instruction::abx(if apply {Opcode::Apply} else {Opcode::Command},0,operand)
                }
            };
            ir.push(inst);
        }
        let code=Code::encode(&ir);
        debug_assert_eq!(code.words(),end);
        Ok(Program { code, commands, tests, looping:self.looping, reusable })
    }
}

pub(super) struct Program<'a> {
    code: Code,
    commands: Vec<Invocation<'a>>,
    tests: Vec<Prepared<'a>>,
    looping: bool,
    reusable: bool,
}

impl Program<'_> {
    #[cfg(test)]
    pub(super) fn instruction_bytes(&self) -> usize {
        let assignments = self.commands.iter().filter_map(|cmd| match &cmd.op {
            Op::Set(assignment) => Some(&assignment.value),
            _ => None,
        });
        let operands = self.tests.iter().chain(assignments)
            .filter_map(Prepared::program).map(|p| p.code.words()).sum::<usize>();
        (self.code.words() + operands) * size_of::<u32>()
    }

    // The lookahead for grouped reads must never cross a branch or thread apply.
    fn command(&self, mut pc:usize) -> Option<&Invocation<'_>> {
        let ins=self.code.next(&mut pc)?;
        (ins.op==Opcode::Command).then(|| &self.commands[ins.bx() as usize])
    }

    pub(super) fn run(self, frontend: &mut GdbFrontend, backend: &mut dyn GdbHost) -> Result<()> {
        self.advance(frontend, backend, &mut Position::new(self.looping), false)?;
        Ok(())
    }

    fn advance(&self, frontend: &mut GdbFrontend, backend: &mut dyn GdbHost,
               pos: &mut Position, script: bool) -> Result<Option<ScriptStep>> {
        // Re-entering after a script step never renews the original budget.
        pos.budget.check().map_err(syntax)?;
        backend.cache_expressions(self.reusable);
        let result = self.run_steps(frontend, backend, pos, script);
        backend.cache_expressions(false);
        // Also release on a failed command, budget exhaustion or async yield.
        backend.read_batch(false)?;
        let step = result?;
        // Include a short final block and time spent resolving a script step.
        pos.budget.check().map_err(syntax)?;
        Ok(step)
    }

    fn run_steps(&self, frontend: &mut GdbFrontend, backend: &mut dyn GdbHost,
                 pos: &mut Position, script: bool) -> Result<Option<ScriptStep>> {
        let mut ctx = GdbContext { budget: pos.budget, page: &mut frontend.page, examine: &mut frontend.examine, backend };
        let mut sharing = false;
        while let Some(inst) = self.code.next(&mut pos.pc) {
            let cmd=(inst.op==Opcode::Command).then(|| &self.commands[inst.bx() as usize]);
            if self.looping {
                // Test and Set also check on entry to the slow expression path.
                let slow = inst.op == Opcode::Apply || cmd.is_some_and(|c| !matches!(c.op, Op::Set(_)));
                pos.tick(slow)?;
            }
            if !self.looping && !sharing && let Some((root,first)) = cmd.and_then(Invocation::print_field)
                && self.command(pos.pc).and_then(Invocation::print_field).is_some_and(|(r,_)| r == root)
            {
                let mut fields = vec![first];
                let stride=Opcode::Command.words();
                for i in 0..63 {
                    let Some((r,e))=self.command(pos.pc+i*stride).and_then(Invocation::print_field) else { break; };
                    if r != root { break; }
                    fields.push(e);
                }
                ctx.backend.read_batch(true)?;
                if let Some(rows) = ctx.backend.print_fields(&fields)? {
                    for row in rows { ctx.backend.emit(&row); }
                    pos.pc += (fields.len()-1)*stride;
                    continue;
                }
            }
            sharing = cmd.is_some_and(Invocation::batch_read) && (sharing
                || self.command(pos.pc).is_some_and(Invocation::batch_read)
                || cmd.is_some_and(|cmd| matches!(cmd.op, Op::InfoLine(..))));
            ctx.backend.read_batch(sharing)?;
            match inst.op {
                Opcode::Jump | Opcode::Test => {
                    if inst.op==Opcode::Jump || !ctx.backend.condition(&self.tests[inst.bx() as usize], ctx.budget)? {
                        pos.pc=pos.pc.checked_add_signed(inst.displacement() as isize)
                            .expect("linked GDB branch");
                    }
                }
                Opcode::Command => {
                    let cmd=cmd.unwrap();
                    if script && let Some(mut request) = cmd.script_step() {
                        if !ctx.backend.script_steps() || ctx.backend.selected_frame() != 0
                            || ctx.backend.script_tid().is_none() || ctx.backend.script_tid() != ctx.backend.selected_tid() {
                            return Err(syntax("Stepping requires a live single-thread callback at frame 0"));
                        }
                        if let Op::Until(Some(loc))=cmd.op {
                            request.locations=loc.resolve(ctx.backend)?;
                        }
                        return Ok(Some(request));
                    }
                    cmd.execute(&mut ctx)?;
                    if script && let Op::Thread(Some(tid)) = cmd.op { ctx.backend.bind_thread(tid); }
                }
                Opcode::Apply => self.commands[inst.bx() as usize].apply(&mut ctx)?,
                _ => unreachable!("expression opcode in command stream"),
            }
        }
        Ok(None)
    }
}

pub struct ScriptStep {
    pub locations:Vec<aidbg_model::VAddr>,
    pub method: &'static str,
    pub count: usize,
}

impl Invocation<'_> {
    fn script_step(&self) -> Option<ScriptStep> {
        let (method, count) = match self.op {
            Op::Step(n)=>("step",n),
            Op::Next(n)=>("next",n),
            Op::Until(_)=>("until",None),
            Op::Stepi(n) => ("stepi", n),
            Op::Nexti(n) => ("nexti", n),
            Op::Finish() => ("finish", None),
            _ => return None,
        };
        Some(ScriptStep { method, locations:vec![], count:count.unwrap_or(1) })
    }
}

struct Position {
    pc: usize,
    steps: u8,
    budget: LoopBudget,
}
impl Position {
    fn new(looping: bool) -> Self {
        let deadline = looping.then(|| Instant::now() + Duration::from_millis(250));
        Self { pc:0, steps:0, budget:LoopBudget(deadline) }
    }

    #[inline]
    fn tick(&mut self, slow: bool) -> Result<()> {
        // One tick per command, test or jump. The counter wraps every 256 steps.
        self.steps = self.steps.wrapping_add(1);
        if slow || self.steps == 0 { self.budget.check().map_err(syntax)?; }
        Ok(())
    }
}

// Own the command text while borrowed operands survive asynchronous stops.
// No session/target borrow is allowed to cross an await.
self_cell::self_cell! {
    struct OwnedProgram {
        owner: String,
        #[not_covariant]
        dependent: Program,
    }
}

pub struct ScriptPlan {
    code: OwnedProgram,
    pos: Position,
}

impl ScriptPlan {
    pub fn new(backend: &dyn GdbHost, command: String) -> Result<Self> {
        if !backend.script_steps() { return Err(syntax("No single-thread callback")); }
        let code = OwnedProgram::try_new(command, |text| compile(backend, text))?;
        let pos = code.with_dependent(|_, program| Position::new(program.looping));
        Ok(Self { code, pos })
    }

    pub fn advance(&mut self, frontend: &mut GdbFrontend, backend: &mut dyn GdbHost)
        -> Result<Option<ScriptStep>> {
        self.code.with_dependent(|_, code| code.advance(frontend, backend, &mut self.pos, true))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_clock_is_sampled_every_256_steps_and_before_slow_commands() {
        let mut pos = Position::new(true);
        pos.budget = LoopBudget(Some(Instant::now()));
        for _ in 0..255 { pos.tick(false).unwrap(); }
        assert!(pos.tick(false).unwrap_err().to_string().contains("250 ms"));
        assert!(pos.tick(true).is_err());

        let mut plain = Position::new(false);
        assert!(plain.budget.0.is_none());
        for _ in 0..512 { plain.tick(true).unwrap(); }
    }

    #[test]
    fn expired_loop_is_rejected_on_resume_even_at_the_end_of_the_batch() {
        let mut b = crate::tests::FakeBackend::scripted();
        let mut g = GdbFrontend::default();
        let mut plan = ScriptPlan::new(&b,"while 0; end; si".into()).unwrap();
        let deadline = plan.pos.budget.0.unwrap();
        assert_eq!(plan.advance(&mut g,&mut b).unwrap().unwrap().method, "stepi");
        assert_eq!(plan.pos.budget.0, Some(deadline));
        plan.pos.budget = LoopBudget(Some(Instant::now()));
        assert!(matches!(plan.advance(&mut g,&mut b), Err(e) if e.to_string().contains("budget")));
    }
}
