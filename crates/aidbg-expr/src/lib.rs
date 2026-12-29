//! Bounded C/C++ and GDB expression syntax. No target or scripting capabilities.
use std::ops::Range;
mod parser;
mod syntax;
mod plan;
mod examine;
pub use examine::ExamineSpec;
pub mod bytecode;
pub use plan::Plan;
pub use syntax::{Prepared, Syntax, syntax, syntax_with_types, needs_frame};
pub use parser::{arguments, parse, parse_with_types, unquote};
pub mod printf;
pub mod c_types;

#[derive(Debug, Clone)]
pub struct Expr {
    pub span: Range<usize>,
    pub kind: Kind,
    pub plan: Plan,
    /// Unique within this parse, including parenthesized subexpressions.
    pub id: u8,
}
#[derive(Debug, Clone)]
pub enum Kind {
    Name(String),
    Literal(String),
    SizeType(String),
    Size(Box<Expr>),
    Unary(String, Box<Expr>),
    Cast(String, String, Box<Expr>),
    Member(Box<Expr>, bool, String),
    Index(Box<Expr>, Box<Expr>),
    Binary(String, Box<Expr>, Box<Expr>),
    Conditional(Box<Expr>, Box<Expr>, Box<Expr>),
    Call(Box<Expr>, Vec<Expr>),
    Array(Vec<Expr>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    Never,
    Conditional,
    Always,
}
use Reach::*;
impl Reach {
    fn either(self, other: Self) -> Self {
        if self == other { self } else { Conditional }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    AllowCalls,
    Type,
}
pub const DENIED: &str = "target calls are disabled in read-only expressions";
pub const CALL_FORM: &str = "use standalone call function(args) with a DWARF prototype and read-only arguments. For an explicit C prototype use c_run with tid";
pub const WRITE: &str = "direct target writes are disabled in expressions";
impl Kind {
    fn children(&self) -> Vec<&Expr> {
        use Kind::*;
        match self {
            Unary(_, x) | Size(x) | Cast(_, _, x) | Member(x, ..) => vec![x],
            Index(a, b) | Binary(_, a, b) => vec![a, b],
            Conditional(a, b, c) => vec![a, b, c],
            Call(a, args) => std::iter::once(a.as_ref()).chain(args).collect(),
            Array(v) => v.iter().collect(),
            _ => vec![],
        }
    }
}
impl Expr {
    pub fn children(&self) -> Vec<&Expr> { self.kind.children() }
    pub fn any(&self, f: &impl Fn(&Self) -> bool) -> bool {
        f(self) || self.children().into_iter().any(|x| x.any(f))
    }
    pub fn truth(&self) -> Option<bool> {
        match &self.kind {
            Kind::Literal(s) => match s.as_str() {
                "true" => Some(true),
                "false" | "nullptr" => Some(false),
                s => s.parse::<i64>().ok().map(|v| v != 0),
            },
            Kind::Unary(op, x) if op == "!" => x.truth().map(|v| !v),
            _ => None,
        }
    }
    pub fn check(&self, access: Access) -> Result<(), String> {
        if access != Access::Type && self.plan.explicit == Always {
            if access == Access::Read {
                return Err(DENIED.into());
            }
            if !matches!(&self.kind,Kind::Call(fun,args) if fun.plan.explicit==Never && args.iter().all(|a|a.plan.explicit==Never))
            {
                return Err(
                    "only one explicit top-level target call with read-only arguments is supported"
                        .into(),
                );
            }
        }
        Ok(())
    }
}
/// Only a bare debugger variable can be updated. Lower compound operators
/// to a read-only RHS so that every caller uses the same effect checks.
pub fn assignment(s: &str) -> Result<(&str, std::borrow::Cow<'_,str>), String> {
    let s = s.trim();
    let s = match s.split_once(char::is_whitespace) {
        Some(("var" | "variable", rest)) => rest.trim_start(),
        _ => s,
    };
    let body = s.strip_prefix('$').ok_or(WRITE)?;
    let end = body.find(|c:char| !c.is_ascii_alphanumeric() && c!='_').unwrap_or(body.len());
    let name = &body[..end];
    if !identifier(name) || matches!(name, "__proto__" | "constructor" | "prototype") {
        return Err(WRITE.into());
    }
    let suffix = body[end..].trim();
    if let Some(rhs) = suffix.strip_prefix('=') {
        return Ok((name, rhs.trim().into()));
    }
    if matches!(suffix,"++"|"--") {
        return Ok((name, format!("${name} {} 1", &suffix[..1]).into()));
    }
    if let Some((op,rhs)) = suffix.split_once('=')
        && matches!(op, "+"|"-"|"*"|"/"|"%"|"&"|"|"|"^"|"<<"|">>") {
        return Ok((name, format!("${name} {op} ({rhs})").into()));
    }
    Err(WRITE.into())
}
pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[derive(Default)]
pub struct Batch {
    pub writes: Vec<String>,
    pub reads: Vec<String>,
}
/// Extract variable names from expressions only. Quoted text and command
/// settings are not variable references.
pub fn batch(text: &str) -> Result<Batch, String> {
    let mut out = Batch::default();
    let commands = split_commands(text)?;
    let structured = commands.iter().any(|s| matches!(s.split_whitespace().next(), Some("if"|"while")));
    for cmd in commands {
        // Only the inspection subset accepted by the GDB thread table.
        let cmd = cmd.strip_prefix("thread apply all ").unwrap_or(cmd).trim_start();
        let Some((verb, args)) = cmd.split_once(char::is_whitespace) else {
            continue;
        };
        let root = verb.split('/').next().unwrap();
        let args = args.trim();
        let mut key = None;
        let mut access = Access::Read;
        let assignment_rhs;
        let rhs = match root {
            "set" if args.starts_with('$') || matches!(args.split_whitespace().next(),Some("var"|"variable")) => {
                let (name, value) = assignment(args)?;
                if register(name) {
                    return Err(format!("register ${name} is read-only"));
                }
                key = Some(name);
                assignment_rhs = value;
                assignment_rhs.as_ref()
            }
            "set" if args.starts_with(['*', '{']) => return Err(WRITE.into()),
            "call" if standalone_call(text).is_some() => {
                access = Access::AllowCalls;
                args
            }
            "call" => return Err("use call function(args) as a standalone command".into()),
            "whatis" | "ptype" => {
                access = Access::Type;
                args.strip_prefix("/o ").unwrap_or(args)
            }
            "printf" | "find" | "if" | "while" => args,
            "x" | "p" | "print" | "pri" | "prin" | "output" => {
                if args.starts_with('/') {
                    args.split_once(char::is_whitespace).map_or("", |a| a.1)
                } else {
                    args
                }
            }
            _ => continue,
        };
        fn collect(e: &Expr, out: &mut Batch, structured: bool) {
            if let Kind::Name(n) = &e.kind
                && let Some(key) = n.strip_prefix('$')
                && (structured || !out.writes.iter().any(|k| k == key))
                && !out.reads.iter().any(|k| k == key)
            {
                out.reads.push(key.into())
            }
            for x in e.children() {
                collect(x, out, structured)
            }
        }
        match root {
            "printf" | "find" => {
                let nodes = if root == "printf" { printf::parse(rhs)?.args } else { Prepared::arguments(rhs)? };
                for e in nodes {
                    collect(&e.tree.root, &mut out, structured);
                }
            }
            _ if rhs.is_empty() => continue,
            _ => match syntax(rhs) {
                Ok(tree) => {
                    if access == Access::AllowCalls && !matches!(tree.root.kind, Kind::Call(..)) {
                        return Err(CALL_FORM.into());
                    }
                    tree.check(access)?;
                    collect(&tree.root, &mut out, structured);
                }
                Err(_) if access == Access::Type => {}
                Err(err) => return Err(err),
            },
        }
        if let Some(key) = key {
            out.writes.push(key.to_string())
        }
    }
    Ok(out)
}
/// Only an explicit standalone command may execute target code.
pub fn standalone_call(text: &str) -> Option<&str> {
    let (verb, _) = text.trim().split_once(char::is_whitespace)?;
    if verb != "call" { return None; }
    let commands = split_commands(text).ok()?;
    let [cmd] = commands.as_slice() else { return None };
    Some(cmd.strip_prefix("call")?.trim())
}

/// Split a multi-command line by `;` or `\n` without breaking quoted strings.
pub fn split_commands(line: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let bytes = line.as_bytes();
    let mut comment = false;

    for (i, &b) in bytes.iter().enumerate() {
        if comment {
            if b == b'\n' { comment = false; start = i + 1; }
            continue;
        }
        if quote.is_none() && b == b'#' && line[start..i].trim().is_empty() {
            comment = true;
            continue;
        }
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if escaped {
            escaped = false;
            continue;
        }
        if b == 92 {
            escaped = true;
            continue;
        }
        match b {
            b'"' | b'\'' => quote = Some(b),
            b';' | b'\n' => {
                let part = line[start..i].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    if quote.is_some() {
        return Err("unterminated string literal".into());
    }
    let tail = line[start..].trim();
    if !comment && !tail.is_empty() {
        out.push(tail);
    }
    Ok(out)
}

pub fn register(key: &str) -> bool {
    if matches!(key, "pc" | "fp" | "sp") {
        return true;
    }
    if std::env::consts::ARCH == "x86_64" {
        matches!(
            key,
            "rax"
                | "rbx"
                | "rcx"
                | "rdx"
                | "rsp"
                | "rbp"
                | "rdi"
                | "rsi"
                | "rip"
                | "eflags"
                | "orig_rax"
                | "cs"
                | "ds"
                | "es"
                | "ss"
                | "fs"
                | "gs"
                | "fs_base"
                | "gs_base"
                | "eax"
                | "ebx"
                | "ecx"
                | "edx"
                | "edi"
                | "esi"
                | "esp"
                | "ebp"
                | "eip"
        ) || key
            .strip_prefix('r')
            .and_then(|s| s.parse::<u8>().ok())
            .is_some_and(|n| (8..=15).contains(&n))
    } else {
        matches!(key, "lr" | "pstate")
            || key
                .strip_prefix(['x', 'w'])
                .and_then(|s| s.parse::<u8>().ok())
                .is_some_and(|n| n <= 30)
    }
}
