use super::*;
type Res<T> = Result<T, String>;
#[derive(Clone, Copy)]
struct Token<'a> {
    s: &'a str,
    start: usize,
    end: usize,
}
fn lex(s: &str) -> Res<Vec<Token<'_>>> {
    if s.len() > 16384 {
        return Err("expression exceeds 16 KiB".into());
    }
    let mut v = vec![];
    let mut i = 0;
    let bytes = s.as_bytes();
    while i < s.len() {
        let start = i;
        let c = bytes[i];
        i += 1;
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'"' || c == b'\'' {
            loop {
                let b = *bytes.get(i).ok_or("unterminated literal")?;
                i += 1;
                if b == c {
                    break;
                }
                if b == b'\\' {
                    i += 1
                }
            }
        } else if c.is_ascii_alphanumeric()
            || matches!(c, b'_' | b'$')
            || c == b'.' && bytes.get(i).is_some_and(u8::is_ascii_digit)
        {
            let number = c.is_ascii_digit() || c == b'.';
            while i < s.len() {
                let b = bytes[i];
                if b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'$')
                    || number
                        && (b == b'.'
                            || matches!(b, b'+' | b'-')
                                && matches!(bytes[i - 1], b'e' | b'E')
                                && !s[start..i].starts_with("0x"))
                {
                    i += 1
                } else {
                    break;
                }
            }
        } else if !c.is_ascii() {
            return Err(format!("unexpected character at {start}"));
        } else if let Some(op) = [
            "->*", "<<=", ">>=", "::", "->", ".*", "&&", "||", "==", "!=", "<=", ">=", "<<", ">>",
            "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
        ]
        .iter()
        .find(|op| s[start..].starts_with(**op))
        {
            i = start + op.len()
        }
        let token = &s[start..i];
        if matches!(
            token,
            "=" | "++"
                | "--"
                | "+="
                | "-="
                | "*="
                | "/="
                | "%="
                | "&="
                | "|="
                | "^="
                | "<<="
                | ">>="
                | "new"
                | "delete"
        ) {
            return Err(format!("{WRITE} at byte {start}"));
        }
        if v.len() >= 512 {
            return Err("expression token limit exceeded".into());
        }
        v.push(Token {
            s: token,
            start,
            end: i,
        });
    }
    v.push(Token {
        s: "",
        start: s.len(),
        end: s.len(),
    });
    Ok(v)
}
pub fn unquote(s: &str) -> Res<String> {
    if s.len() < 2 || !s.starts_with(['"', '\'']) || s.as_bytes().first() != s.as_bytes().last() {
        return Err("expected quoted string".into());
    }
    let mut out = String::new();
    let mut it = s[1..s.len() - 1].chars();
    while let Some(c) = it.next() {
        out.push(if c == '\\' {
            match it.next().ok_or("invalid escape")? {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '0' => '\0',
                '\\' => '\\',
                '"' => '"',
                '\'' => '\'',
                _ => return Err("unsupported escape".into()),
            }
        } else {
            c
        });
    }
    Ok(out)
}
pub fn parse(s: &str) -> Res<Expr> {
    parse_with_types(s, &|_| false)
}
pub fn parse_with_types(s: &str, known: &dyn Fn(&str) -> bool) -> Res<Expr> {
    let mut p = Parser {
        s,
        v: lex(s)?,
        i: 0,
        known,
        nodes: 0,
    };
    let e = p.expr(0, 0)?;
    if p.peek() != "" {
        return Err(p.err("unexpected token"));
    }
    check_depth(&e, 0)?;
    Ok(e)
}
fn check_depth(e: &Expr, depth: u8) -> Res<()> {
    if depth > 32 {
        return Err("expression nesting exceeds limit".into());
    }
    for child in e.children() {
        check_depth(child, depth + 1)?
    }
    Ok(())
}
pub fn arguments(s: &str) -> Res<Vec<Expr>> {
    arguments_with_types(s, &|_| false)
}
pub(super) fn arguments_with_types(s: &str, known: &dyn Fn(&str) -> bool) -> Res<Vec<Expr>> {
    let mut p = Parser {
        s,
        v: lex(s)?,
        i: 0,
        known,
        nodes: 0,
    };
    let args = p.args("", 0)?;
    for e in &args {
        check_depth(e, 0)?
    }
    Ok(args)
}
struct Parser<'a> {
    s: &'a str,
    v: Vec<Token<'a>>,
    i: usize,
    known: &'a dyn Fn(&str) -> bool,
    nodes: usize,
}
fn builtin(s: &str) -> bool {
    matches!(
        s,
        "signed"
            | "unsigned"
            | "int"
            | "short"
            | "long"
            | "char"
            | "float"
            | "double"
            | "void"
            | "bool"
            | "_Bool"
            | "struct"
            | "union"
            | "class"
            | "enum"
            | "const"
            | "volatile"
            | "size_t"
    )
}
impl<'a> Parser<'a> {
    fn peek(&self) -> &'a str {
        self.v[self.i].s
    }
    fn eat(&mut self, t: &str) -> bool {
        if self.peek() == t {
            if !t.is_empty() {
                self.i += 1
            }
            true
        } else {
            false
        }
    }
    fn err(&self, msg: &str) -> String {
        format!(
            "{msg} at byte {} near {:?}",
            self.v[self.i].start,
            self.peek()
        )
    }
    fn need(&mut self, t: &str) -> Res<()> {
        if self.eat(t) {
            Ok(())
        } else {
            Err(self.err(&format!("expected {t}")))
        }
    }
    fn node(&mut self, start: usize, k: Kind) -> Res<Expr> {
        self.nodes += 1;
        if self.nodes > 128 {
            return Err("expression node limit exceeded".into());
        }
        Ok(Expr {
            span: start..self.v[self.i - 1].end,
            id: self.nodes as u8,
            plan: Plan::build(&k),
            kind: k,
        })
    }
    fn args(&mut self, end: &str, depth: usize) -> Res<Vec<Expr>> {
        let mut out = vec![];
        if !self.eat(end) {
            loop {
                if out.len() >= 64 {
                    return Err("too many arguments".into());
                }
                out.push(self.expr(0, depth + 1)?);
                if self.eat(end) {
                    break;
                }
                self.need(",")?;
            }
        }
        Ok(out)
    }
    fn name(&mut self) -> Res<String> {
        let start = self.v[self.i].start;
        self.eat("::");
        loop {
            if !identifier(self.peek()) && !self.peek().starts_with('$') {
                return Err(self.err("expected identifier"));
            }
            self.i += 1;
            if self.peek() == "<" {
                let mut nesting = 0;
                for j in self.i..self.v.len() - 1 {
                    match self.v[j].s {
                        "<" => nesting += 1,
                        ">" => nesting -= 1,
                        ">>" => nesting -= 2,
                        _ => {}
                    }
                    if nesting <= 0 {
                        if nesting == 0
                            && matches!(self.v[j + 1].s, "::" | "(" | ")" | "" | "." | "->")
                        {
                            self.i = j + 1
                        }
                        break;
                    }
                }
            }
            if !self.eat("::") {
                break;
            }
        }
        Ok(self.s[start..self.v[self.i - 1].end].into())
    }
    // A bare identifier followed by '*', '&', +/- or '(' may be a value.
    // Leave it grouped unless DWARF (or a builtin specifier) identifies a type.
    fn type_until(&mut self, close: &str, size: bool) -> Option<String> {
        let start = self.v[self.i].start;
        let first = self.peek();
        if !identifier(first) && first != "::" {
            return None;
        }
        let mut angles = 0;
        let mut parens = 0;
        for j in self.i..self.v.len() - 1 {
            let t = self.v[j].s;
            if t == close && angles == 0 && parens == 0 {
                let ty = self.s[start..self.v[j].start].trim();
                let next = self.v[j + 1].s;
                if builtin(first)
                    || ty.ends_with(['*', '&', '>'])
                    || ty.contains("(*")
                    || (!size
                        && (identifier(next)
                            || next.starts_with('$')
                            || next.as_bytes().first().is_some_and(u8::is_ascii_digit)))
                    || ((size || matches!(next, "*" | "&" | "+" | "-" | "(")) && (self.known)(ty))
                {
                    self.i = j + 1;
                    return Some(ty.to_string());
                }
                return None;
            }
            match t {
                "<" => angles += 1,
                ">" if angles > 0 => angles -= 1,
                ">>" if angles >= 2 => angles -= 2,
                "(" if self.v[j + 1].s == "*"
                    || parens > 0
                    || j > self.i && self.v[j - 1].s == ")" =>
                {
                    parens += 1
                }
                ")" if parens > 0 => parens -= 1,
                "::" | "*" | "&" => (),
                "," if angles > 0 || parens > 0 => (),
                s if identifier(s) || angles > 0 && s.parse::<usize>().is_ok() => (),
                _ => return None,
            }
        }
        None
    }
    fn expr(&mut self, min: u8, d: usize) -> Res<Expr> {
        use Kind::*;
        if d > 40 {
            return Err("expression nesting exceeds limit".into());
        }
        let start = self.v[self.i].start;
        let tok = self.peek();
        if tok.is_empty() {
            return Err(self.err("expected expression"));
        }
        self.i += 1;
        let k = match tok {
            "(" => {
                if let Some(ty) = self.type_until(")", false) {
                    Cast("C".into(), ty, Box::new(self.expr(15, d + 1)?))
                } else {
                    let v = self.expr(0, d + 1)?;
                    self.need(")")?;
                    v.kind
                }
            }
            "sizeof" => {
                let saved = self.i;
                if self.eat("(")
                    && let Some(t) = self.type_until(")", true)
                {
                    SizeType(t)
                } else {
                    self.i = saved;
                    Size(Box::new(self.expr(15, d + 1)?))
                }
            }
            "{" => {
                if let Some(ty) = self.type_until("}", false) {
                    Cast("memory".into(), ty, Box::new(self.expr(15, d + 1)?))
                } else {
                    Array(self.args("}", d)?)
                }
            }
            "static_cast" | "dynamic_cast" | "reinterpret_cast" | "const_cast" => {
                self.need("<")?;
                let at = self.i;
                let mut n = 1;
                while n > 0 {
                    match self.peek() {
                        "<" => n += 1,
                        ">" => n -= 1,
                        ">>" => n -= 2,
                        "" => return Err(self.err("expected >")),
                        _ => {}
                    }
                    self.i += 1
                }
                let ty = self.s[self.v[at].start..self.v[self.i - 1].end - 1].trim();
                self.need("(")?;
                let arg = self.expr(0, d + 1)?;
                self.need(")")?;
                Cast(tok.into(), ty.into(), Box::new(arg))
            }
            "*" | "&" | "!" | "~" | "-" | "+" => Unary(tok.into(), Box::new(self.expr(15, d + 1)?)),
            "true" | "false" | "nullptr" => Literal(tok.into()),
            s if s.starts_with(['\'', '"', '.']) || s.as_bytes()[0].is_ascii_digit() => {
                Literal(tok.into())
            }
            _ => {
                self.i -= 1;
                Name(self.name()?)
            }
        };
        let mut e = self.node(start, k)?;
        loop {
            let op = self.peek();
            let prec = match op {
                "?" => 1,
                "||" => 2,
                "&&" => 3,
                "|" => 4,
                "^" => 5,
                "&" => 6,
                "==" | "!=" => 7,
                "<" | ">" | "<=" | ">=" => 8,
                "<<" | ">>" => 9,
                "@" => 10,
                "+" | "-" => 11,
                "*" | "/" | "%" => 12,
                ".*" | "->*" => 13,
                "." | "->" | "[" | "(" => 16,
                _ => break,
            };
            if prec < min {
                break;
            }
            self.i += 1;
            let a = Box::new(e);
            let kind = match op {
                "(" => Call(a, self.args(")", d)?),
                "[" => {
                    let b = self.expr(0, d + 1)?;
                    self.need("]")?;
                    Index(a, Box::new(b))
                }
                "." | "->" => Member(a, op == "->", self.name()?),
                "?" => {
                    let b = self.expr(0, d + 1)?;
                    self.need(":")?;
                    Conditional(a, Box::new(b), Box::new(self.expr(1, d + 1)?))
                }
                _ => Binary(op.into(), a, Box::new(self.expr(prec + 1, d + 1)?)),
            };
            e = self.node(start, kind)?;
        }
        Ok(e)
    }
}
