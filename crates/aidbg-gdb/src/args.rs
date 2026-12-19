use crate::*;
pub fn syntax(s: &str) -> Error {
    Error::Syntax(s.into())
}
impl<'a> ParseArg<'a> for usize {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        Word::parse(c)?
            .0
            .parse()
            .map_err(|_| syntax("expected nonnegative integer"))
    }
}
impl<'a> ParseArg<'a> for i32 {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let n = usize::parse(c)?;
        if n == 0 || n > i32::MAX as usize {
            return Err(syntax("invalid TID"));
        }
        Ok(n as i32)
    }
}
#[derive(Clone)]
pub struct Rest<T>(pub Vec<T>);
impl<'a> ParseArg<'a> for Rest<Word<'a>> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        Ok(Self(c.take_rest().split_whitespace().map(Word).collect()))
    }
}
pub trait Keyword {
    const NAME: &'static str;
}
#[derive(Clone, Copy)]
pub struct Full;
impl Keyword for Full {
    const NAME: &'static str = "full";
}
pub struct Thread;
impl Keyword for Thread {
    const NAME: &'static str = "thread";
}
#[derive(Clone, Copy)]
pub struct OptKw<K>(pub bool, std::marker::PhantomData<K>);
impl<'a, K: Keyword> ParseArg<'a> for OptKw<K> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let found = c.peek_word() == Some(K::NAME);
        if found {
            c.next_word();
        }
        Ok(Self(found, std::marker::PhantomData))
    }
}
pub struct Kw<K, T>(pub T, std::marker::PhantomData<K>);
impl<'a, K: Keyword, T: ParseArg<'a>> ParseArg<'a> for Kw<K, T> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        if !OptKw::<K>::parse(c)?.0 {
            return Err(syntax(K::NAME));
        }
        Ok(Self(T::parse(c)?, std::marker::PhantomData))
    }
}
#[derive(Clone, Copy)]
pub struct BreakLocation<'a>(pub LocationSpec<'a>, pub Option<i32>);
impl<'a> ParseArg<'a> for BreakLocation<'a> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let s = c.take_rest();
        if let Some(w) = s.split_whitespace().rev().find(|w| *w == "thread") {
            let i = w.as_ptr() as usize - s.as_ptr() as usize;
            let mut tail = Cursor::new(&s[i..]);
            let tid = Kw::<Thread, i32>::parse(&mut tail)?.0;
            tail.finish()?;
            Ok(Self(LocationSpec::read(&s[..i])?, Some(tid)))
        } else {
            Ok(Self(LocationSpec::read(s)?, None))
        }
    }
}
#[derive(Clone)]
pub struct IdRanges(pub Vec<u32>);
impl<'a> ParseArg<'a> for IdRanges {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let mut ids = std::collections::BTreeSet::new();
        for word in Expr::parse(c)?.0.split_whitespace() {
            let (a, b) = word.split_once('-').unwrap_or((word, word));
            let parse = |s: &str| {
                s.parse::<u32>()
                    .map_err(|_| syntax("invalid breakpoint ID"))
            };
            let (a, b) = (parse(a)?, parse(b)?);
            if a == 0 || b < a || b - a > 4096 {
                return Err(syntax("invalid breakpoint range"));
            }
            ids.extend(a..=b);
            if ids.len() > 8192 {
                return Err(syntax("too many breakpoint IDs"));
            }
        }
        Ok(Self(ids.into_iter().collect()))
    }
}
#[derive(Debug, PartialEq, Clone, Copy)]
pub struct DisasRange<'a>(pub &'a str, pub Option<&'a str>);
impl<'a> ParseArg<'a> for DisasRange<'a> {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let s = c.take_rest();
        let mut depth = 0usize;
        for (i, ch) in s.char_indices() {
            match ch {
                '(' | '<' => depth += 1,
                ')' | '>' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    let end = s[i + 1..].trim();
                    if i == 0 || end.is_empty() {
                        return Err(syntax("expected START, END or +LEN"));
                    }
                    return Ok(Self(s[..i].trim(), Some(end)));
                }
                _ => {}
            }
        }
        Ok(Self(s, None))
    }
}
#[derive(Clone, Copy)]
pub enum DisasMode {
    Bytes,
    Mixed,
}
impl ParseSlash for DisasMode {
    fn parse_slash(s: &str) -> Result<Self> {
        match s {
            "r" | "b" => Ok(Self::Bytes),
            "m" | "s" => Ok(Self::Mixed),
            _ => Err(syntax("expected /r, /b, /m or /s")),
        }
    }
}
macro_rules! setting {
    ($ty:ident, $($v:ident = $s:literal),*) => {
        #[derive(Default, Clone, Copy, PartialEq, Eq)]
        pub enum $ty { #[default] $($v),* }

        impl $ty {
            pub fn name(self) -> &'static str {
                match self { $(Self::$v => $s),* }
            }
        }

        impl<'a> ParseArg<'a> for $ty {
            fn parse(c: &mut Cursor<'a>) -> Result<Self> {
                let prefix = Word::parse(c)?.0;
                let mut hits = [$(Self::$v),*].into_iter().filter(|v| v.name().starts_with(prefix));
                match (hits.next(), hits.next()) {
                    (Some(value), None) => Ok(value),
                    _ => Err(syntax(concat!("Unknown or ambiguous value. Choose ", $($s, " ",)*))),
                }
            }
        }
    };
}
// Compatibility syntax only. Reject locking during AST construction, even in
// a nested block or a batch that would otherwise run an earlier command.
#[derive(Clone, Copy)]
pub struct UnlockedScheduler;
impl<'a> ParseArg<'a> for UnlockedScheduler {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        let value = Word::parse(c)?.0;
        if value == "off" || value == "of" || "replay".starts_with(value) {
            Ok(Self)
        } else if value == "on" || "step".starts_with(value) {
            Err(syntax("Scheduler locking is disabled. To pause all threads for one step, use script_run: await dbg.withPauseAll(async ts => { await ts.find(t => t.tid === dbg.pid)!.stepi(); })"))
        } else {
            Err(syntax("Choose off or replay. Both leave peer threads runnable."))
        }
    }
}

setting!(
    NextFallback,
    Software = "software",
    Scratchpad = "scratchpad"
);

impl<'a> ParseArg<'a> for isize {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        Word::parse(c)?
            .0
            .parse::<isize>()
            .ok()
            .filter(|n| *n != 0)
            .ok_or_else(|| syntax("expected nonzero frame count"))
    }
}

impl<'a> ParseArg<'a> for Prepared<'a> {
    fn parse(cursor: &mut Cursor<'a>) -> Result<Self> {
        Self::read(Expr::parse(cursor)?.0).map_err(Error::Syntax)
    }
}

impl<'a> ParseArg<'a> for regex::Regex {
    fn parse(c: &mut Cursor<'a>) -> Result<Self> {
        Self::new(Expr::parse(c)?.0).map_err(|err| syntax(&err.to_string()))
    }
}
