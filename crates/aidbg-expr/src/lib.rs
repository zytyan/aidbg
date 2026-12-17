//! Bounded C/C++ and GDB expression syntax. No target or scripting capabilities.
use std::ops::Range;
mod parser;
pub use parser::{arguments, parse, parse_with_types, unquote};
pub mod printf;

#[derive(Debug, Clone)]
pub struct Expr {
    pub span: Range<usize>,
    pub kind: Kind,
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
pub const WRITE: &str = "direct target writes are disabled in expressions";
impl Expr {
    pub fn children(&self) -> Vec<&Expr> {
        use Kind::*;
        match &self.kind {
            Unary(_, x) | Size(x) | Cast(_, _, x) | Member(x, ..) => vec![x],
            Index(a, b) | Binary(_, a, b) => vec![a, b],
            Conditional(a, b, c) => vec![a, b, c],
            Call(a, args) => std::iter::once(a.as_ref()).chain(args).collect(),
            Array(v) => v.iter().collect(),
            _ => vec![],
        }
    }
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
    // Binding can add implicit calls at operators/conversions. Never grant a call
    // based solely on syntax. An unresolved node still needs semantic checking.
    pub fn calls(&self, implicit: &impl Fn(&Expr) -> bool) -> Reach {
        use Kind::*;
        match &self.kind {
            Size(_) | SizeType(_) => Never,
            Call(..) => Always,
            _ if implicit(self) => Always,
            Conditional(a, b, c) => a.calls(implicit).max(match a.truth() {
                Some(true) => b.calls(implicit),
                Some(false) => c.calls(implicit),
                None => b.calls(implicit).either(c.calls(implicit)),
            }),
            Binary(op, a, b) if op == "&&" || op == "||" => {
                a.calls(implicit).max(match a.truth() {
                    Some(t) if t == (op == "&&") => b.calls(implicit),
                    Some(_) => Never,
                    None => b.calls(implicit).either(Never),
                })
            }
            _ => self
                .children()
                .iter()
                .map(|x| x.calls(implicit))
                .max()
                .unwrap_or(Never),
        }
    }
    pub fn check(&self, access: Access) -> Result<(), String> {
        if access == Access::Type {
            return Ok(());
        }
        if self.calls(&|_| false) == Always {
            if access == Access::Read {
                return Err(DENIED.into());
            }
            if !matches!(&self.kind,Kind::Call(fun,args) if fun.calls(&|_|false)==Never && args.iter().all(|a|a.calls(&|_|false)==Never))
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
pub fn assignment(s: &str) -> Result<(&str, &str), String> {
    let (key, value) = s
        .trim()
        .split_once('=')
        .ok_or("expected set $name = expression")?;
    let name = key.trim().strip_prefix('$').ok_or(WRITE)?;
    if !identifier(name) || matches!(name, "__proto__" | "constructor" | "prototype") {
        return Err(WRITE.into());
    }
    Ok((name, value.trim()))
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
    for cmd in split_commands(text)? {
        let Some((verb, args)) = cmd.split_once(char::is_whitespace) else {
            continue;
        };
        let root = verb.split('/').next().unwrap();
        let args = args.trim();
        let mut key = None;
        let mut access = Access::Read;
        let rhs = match root {
            "set" if args.starts_with('$') => {
                let (name, value) = assignment(args)?;
                if register(name) {
                    return Err(format!("register ${name} is read-only"));
                }
                key = Some(name);
                value
            }
            "set" if args.starts_with(['*', '{']) => return Err(WRITE.into()),
            "call" => return Err(DENIED.into()),
            "whatis" | "ptype" => {
                access = Access::Type;
                args.strip_prefix("/o ").unwrap_or(args)
            }
            "printf" | "find" => args,
            "x" | "p" | "print" | "pri" | "prin" => {
                if args.starts_with('/') {
                    args.split_once(char::is_whitespace).map_or("", |a| a.1)
                } else {
                    args
                }
            }
            _ => continue,
        };
        let nodes = match root {
            "printf" => printf::parse(rhs)?.args,
            "find" => arguments(rhs)?,
            _ if access == Access::Type => parse(rhs).into_iter().collect(),
            _ if rhs.is_empty() => continue,
            _ => vec![parse(rhs)?],
        };
        for e in nodes {
            e.check(access)?;
            fn collect(e: &Expr, out: &mut Batch) {
                if let Kind::Name(n) = &e.kind
                    && let Some(key) = n.strip_prefix('$')
                    && !out.writes.iter().any(|k| k == key)
                    && !out.reads.iter().any(|k| k == key)
                {
                    out.reads.push(key.into())
                }
                for x in e.children() {
                    collect(x, out)
                }
            }
            collect(&e, &mut out)
        }
        if let Some(key) = key {
            out.writes.push(key.to_string())
        }
    }
    Ok(out)
}
/// Split a multi-command line by `;` or `\n` without breaking quoted strings.
pub fn split_commands(line: &str) -> Result<Vec<&str>, String> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let bytes = line.as_bytes();

    for (i, &b) in bytes.iter().enumerate() {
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
    if !tail.is_empty() {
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
