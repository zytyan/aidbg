//! Host-side formatting. Validate the entire plan before asking for any values.
use super::*;
pub struct Format<'a> {
    parts: Vec<Part>,
    pub args: Vec<Prepared<'a>>,
}
#[derive(Debug)]
enum Part {
    Text(String),
    Slot {
        kind: char,
        flags: String,
        width: usize,
        precision: Option<usize>,
        bits: u32,
    },
}
fn digits(it: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<usize, String> {
    let mut n = 0;
    while let Some(v) = it.peek().and_then(|c| c.to_digit(10)) {
        n = n * 10 + v as usize;
        if n > 4096 {
            return Err("printf width and precision limited to 4096".into());
        }
        it.next();
    }
    Ok(n)
}
pub fn parse(s: &str) -> Result<Format<'_>, String> {
    let mut args = Prepared::arguments(s)?.into_iter();
    let Some(literal) = args.next() else {
        return Err("printf requires a literal format string".into());
    };
    let Kind::Literal(fmt) = &literal.tree.root.kind else {
        return Err("printf requires a literal format string".into());
    };
    if !fmt.starts_with('"') {
        return Err("expected printf format string".into());
    }
    let fmt = unquote(fmt)?;
    let mut it = fmt.chars().peekable();
    let mut parts = vec![];
    let mut count = 0;
    let mut buf = String::new();
    while let Some(c) = it.next() {
        if c != '%' {
            buf.push(c);
            continue;
        }
        if it.peek() == Some(&'%') {
            it.next();
            buf.push('%');
            continue;
        }
        parts.push(Part::Text(std::mem::take(&mut buf)));
        let mut flags = String::new();
        while it.peek().is_some_and(|c| "#0- +".contains(*c)) {
            flags.push(it.next().unwrap())
        }
        let width = digits(&mut it)?;
        let precision = if it.peek() == Some(&'.') {
            it.next();
            Some(digits(&mut it)?)
        } else {
            None
        };
        let bits = match it.peek() {
            Some('l') => {
                it.next();
                if it.peek() == Some(&'l') {
                    it.next();
                }
                64
            }
            Some('h') => {
                it.next();
                if it.peek() == Some(&'h') {
                    it.next();
                    8
                } else {
                    16
                }
            }
            Some('z' | 't' | 'j') => {
                it.next();
                64
            }
            _ => 32,
        };
        let kind = it.next().ok_or("incomplete printf conversion")?;
        if kind == 'n' {
            return Err(format!("{WRITE}: printf %n"));
        }
        if !"diuxXopcsfe".contains(kind) {
            return Err(format!("unsupported printf conversion %{kind}"));
        }
        parts.push(Part::Slot {
            kind,
            flags,
            width,
            precision,
            bits,
        });
        count += 1;
    }
    parts.push(Part::Text(buf));
    let args: Vec<_> = args.collect();
    if args.len() != count {
        return Err(format!(
            "printf expected {count} arguments, got {}",
            args.len()
        ));
    }
    Ok(Format { parts, args })
}
impl Format<'_> {
    pub fn render(
        &self,
        mut arg: impl FnMut(usize, char, usize) -> Result<String, String>,
    ) -> Result<String, String> {
        let mut out = String::new();
        let mut i = 0;
        for part in &self.parts {
            match part {
                Part::Text(t) => out.push_str(t),
                Part::Slot {
                    kind,
                    flags,
                    width,
                    precision,
                    bits,
                } => {
                    let raw = arg(i, *kind, precision.unwrap_or(4096))?;
                    i += 1;
                    let mut prefix = "";
                    let mut number = true;
                    let mut body = match kind {
                        's' => {
                            number = false;
                            raw
                        }
                        'f' | 'e' => {
                            let f = raw.parse::<f64>().map_err(|_| "expected a number")?;
                            let p = precision.unwrap_or(6);
                            if f.is_sign_negative() {
                                prefix = "-"
                            }
                            if *kind == 'f' {
                                format!("{:.*}", p, f.abs())
                            } else {
                                format!("{:.*e}", p, f.abs())
                            }
                        }
                        _ => {
                            let n = raw.parse::<u64>().map_err(|_| "expected an integer")?;
                            let x = if *kind == 'p' {
                                n
                            } else {
                                n & (!0u64 >> (64 - bits))
                            };
                            let signed = ((x << (64 - bits)) as i64) >> (64 - bits);
                            let digits = match kind {
                                'd' | 'i' => {
                                    if signed < 0 {
                                        prefix = "-"
                                    } else if flags.contains('+') {
                                        prefix = "+"
                                    } else if flags.contains(' ') {
                                        prefix = " "
                                    }
                                    signed.unsigned_abs().to_string()
                                }
                                'u' => x.to_string(),
                                'c' => {
                                    number = false;
                                    (x as u8 as char).to_string()
                                }
                                'p' | 'x' => {
                                    if *kind == 'p' || x != 0 && flags.contains('#') {
                                        prefix = "0x"
                                    }
                                    format!("{x:x}")
                                }
                                'X' => {
                                    if x != 0 && flags.contains('#') {
                                        prefix = "0X"
                                    }
                                    format!("{x:X}")
                                }
                                _ => {
                                    if x != 0 && flags.contains('#') {
                                        prefix = "0"
                                    }
                                    format!("{x:o}")
                                }
                            };
                            if let Some(p) = precision {
                                format!("{digits:0>p$}")
                            } else {
                                digits
                            }
                        }
                    };
                    let pad = width.saturating_sub(body.len() + prefix.len());
                    if flags.contains('-') {
                        body.push_str(&" ".repeat(pad))
                    } else if flags.contains('0') && number && precision.is_none() {
                        body.insert_str(0, &"0".repeat(pad))
                    } else {
                        out.push_str(&" ".repeat(pad))
                    }
                    out.push_str(prefix);
                    out.push_str(&body)
                }
            }
            if out.len() > 65536 {
                return Err("printf exceeds 64 KiB".into());
            }
        }
        Ok(out)
    }
}
