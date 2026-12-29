/// `x/[COUNT][FMT][UNIT]` format specifier (also accepts `[COUNT][UNIT][FMT]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExamineSpec {
    pub count: Option<i32>,
    pub format: Option<char>,
    pub unit: Option<char>,
}

impl std::str::FromStr for ExamineSpec {
    type Err = String;

    fn from_str(spec: &str) -> Result<Self, String> {
        if spec.is_empty() {
            return Err("empty examine format; e.g. x/16xb $sp or x/8i main".into());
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
                .map_err(|_| format!("invalid examine count in \"/{spec}\""))?;
            if n == 0 {
                return Err("examine count cannot be 0".into());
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
                    return Err(format!(
                        "invalid examine specifier \"/{spec}\"; use x/[COUNT][xduotacfis][bhwg]"
                    ));
                }
            }
        }
        if count.is_some_and(|n| n.unsigned_abs() > 4096 || n < 0 && matches!(format, Some('i' | 's'))) {
            return Err("x supports up to 4096 items and reverse counts only for fixed-size data".into());
        }
        Ok(Self { count, format, unit })
    }
}
