use crate::{Error, Result};

/// Split a multi-command line by `;` or `\n` without breaking quoted strings.
pub fn split_commands(line: &str) -> Result<Vec<&str>> {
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
        return Err(Error::Syntax("unterminated string literal".into()));
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    Ok(out)
}

/// Lightweight zero-copy lexer for a single GDB command line.
pub struct Cursor<'a> {
    rest: &'a str,
    verb_slash: Option<&'a str>,
}

impl<'a> Cursor<'a> {
    pub fn new(input: &'a str) -> Self {
        Self {
            rest: input.trim(),
            verb_slash: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    /// Consume the next command word, separating an optional verb-attached `/spec`
    /// such as `p/x` or `x/16xb`.
    pub fn next_verb(&mut self) -> Result<Option<&'a str>> {
        let Some(token) = self.next_word() else {
            return Ok(None);
        };
        if let Some((name, slash)) = token.split_once('/') {
            if slash.contains('/') || name.is_empty() {
                return Err(Error::Syntax(format!(
                    "unexpected format modifier in \"{token}\""
                )));
            }
            if self.verb_slash.is_some() {
                return Err(Error::Syntax(
                    "multiple format modifiers are unsupported".into(),
                ));
            }
            self.verb_slash = Some(slash);
            Ok(Some(name))
        } else {
            Ok(Some(token))
        }
    }

    /// Peek the next whitespace-delimited word without advancing.
    pub fn peek_word(&self) -> Option<&'a str> {
        self.rest.split_whitespace().next()
    }

    /// Consume the next whitespace-delimited word.
    pub fn next_word(&mut self) -> Option<&'a str> {
        self.rest = self.rest.trim_start();
        if self.rest.is_empty() {
            return None;
        }
        let end = self
            .rest
            .find(char::is_whitespace)
            .unwrap_or(self.rest.len());
        let word = &self.rest[..end];
        self.rest = self.rest[end..].trim_start();
        Some(word)
    }

    /// Consume the entire remaining input (trimmed), e.g. for C/C++ expressions.
    pub fn take_rest(&mut self) -> &'a str {
        let out = self.rest.trim();
        self.rest = "";
        out
    }

    /// Take an attached verb `/spec` if present.
    pub fn take_verb_slash(&mut self) -> Option<&'a str> {
        self.verb_slash.take()
    }

    /// Verify no trailing arguments or unconsumed `/spec` remain.
    pub fn finish(&self) -> Result<()> {
        if let Some(slash) = self.verb_slash {
            return Err(Error::Syntax(format!(
                "this command does not accept \"/{slash}\""
            )));
        }
        if !self.rest.is_empty() {
            return Err(Error::Syntax(format!(
                "unexpected trailing arguments: \"{}\"",
                self.rest
            )));
        }
        Ok(())
    }
}

/// Implemented by every strongly-typed GDB argument atom.
pub trait ParseArg<'a>: Sized {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self>;
}

/// Implemented by verb-attached `/spec` format parsers (e.g. `p/x`, `x/16xb`).
pub trait ParseSlash: Sized {
    fn parse_slash(spec: &str) -> Result<Self>;
}

/// Optional `/fmt` modifier (supports both attached `p/x 209` and spaced `p /x 209`,
/// matching GDB; a bare `/` followed by whitespace leaves no format and passes the rest to args).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slash<T>(pub Option<T>);

impl<'a, T: ParseSlash> ParseArg<'a> for Slash<T> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        if let Some(spec) = cursor.take_verb_slash() {
            return if spec.is_empty() {
                Ok(Self(None))
            } else {
                Ok(Self(Some(T::parse_slash(spec)?)))
            };
        }
        if let Some(word) = cursor.peek_word()
            && let Some(spec) = word.strip_prefix('/')
        {
            cursor.next_word();
            return if spec.is_empty() {
                Ok(Self(None))
            } else {
                Ok(Self(Some(T::parse_slash(spec)?)))
            };
        }
        Ok(Self(None))
    }
}

impl<'a, T: ParseArg<'a>> ParseArg<'a> for Option<T> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        if cursor.is_empty() {
            Ok(None)
        } else {
            Ok(Some(T::parse(cursor)?))
        }
    }
}

/// Raw non-empty expression (consumes the rest of the command line).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Expr<'a>(pub &'a str);

impl<'a> ParseArg<'a> for Expr<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let text = cursor.take_rest();
        if text.is_empty() {
            return Err(Error::Syntax("expected an expression".into()));
        }
        Ok(Self(text))
    }
}

/// Target address or symbol location (e.g. `main`, `$sp+0x10`, `0x401000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location<'a>(pub &'a str);

impl<'a> ParseArg<'a> for Location<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        let text = cursor.take_rest();
        if text.is_empty() {
            return Err(Error::Syntax("expected an address or symbol".into()));
        }
        Ok(Self(text))
    }
}

/// Single whitespace-delimited token (e.g. symbol name, register name).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Word<'a>(pub &'a str);

impl<'a> ParseArg<'a> for Word<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        cursor
            .next_word()
            .map(Self)
            .ok_or_else(|| Error::Syntax("expected an argument".into()))
    }
}

/// `p/[xduotac]` format specifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrintFmt {
    Hex,
    Signed,
    Unsigned,
    Octal,
    Binary,
    Address,
    Char,
}

impl ParseSlash for PrintFmt {
    fn parse_slash(spec: &str) -> Result<Self> {
        match spec {
            "x" => Ok(Self::Hex),
            "d" => Ok(Self::Signed),
            "u" => Ok(Self::Unsigned),
            "o" => Ok(Self::Octal),
            "t" => Ok(Self::Binary),
            "a" => Ok(Self::Address),
            "c" => Ok(Self::Char),
            _ => Err(Error::Syntax(format!(
                "unsupported print format \"/{spec}\"; expected /x, /d, /u, /o, /t, /a or /c"
            ))),
        }
    }
}

/// `x/[COUNT][FMT][UNIT]` format specifier (also accepts `[COUNT][UNIT][FMT]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExamineSpec {
    pub count: Option<i32>,
    pub format: Option<char>,
    pub unit: Option<char>,
}

impl ParseSlash for ExamineSpec {
    fn parse_slash(spec: &str) -> Result<Self> {
        if spec.is_empty() {
            return Err(Error::Syntax(
                "empty examine format; e.g. x/16xb $sp or x/8i main".into(),
            ));
        }
        let bytes = spec.as_bytes();
        let mut i = 0;
        if bytes.first() == Some(&b'-') {
            i += 1;
        }
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let count = if i > 0 {
            let n: i32 = spec[..i]
                .parse()
                .map_err(|_| Error::Syntax(format!("invalid examine count in \"/{spec}\"")))?;
            if n == 0 {
                return Err(Error::Syntax("examine count cannot be 0".into()));
            }
            Some(n)
        } else {
            None
        };

        let mut format = None;
        let mut unit = None;
        for ch in spec[i..].chars() {
            match ch {
                'x' | 'd' | 'u' | 'o' | 't' | 'a' | 'c' | 'f' | 'i' | 's' if format.is_none() => {
                    format = Some(ch);
                }
                'b' | 'h' | 'w' | 'g' if unit.is_none() => {
                    unit = Some(ch);
                }
                _ => {
                    return Err(Error::Syntax(format!(
                        "invalid examine specifier \"/{spec}\"; use x/[COUNT][xduotacfis][bhwg]"
                    )));
                }
            }
        }
        Ok(Self {
            count,
            format,
            unit,
        })
    }
}
