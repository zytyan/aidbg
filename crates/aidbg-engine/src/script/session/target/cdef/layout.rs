use super::{Builder, Result, c, error, integer, node_layout};

pub(super) const DEFAULT: usize = usize::MAX;

// lang-c consumes preprocessed input. Keep only pack transitions, keyed by
// byte offset in the exact string passed to lang-c (including its typedefs).
#[derive(Default)]
pub(super) struct Packing(Vec<(usize, usize)>);

impl Packing {
    pub(super) fn at(&self, end: usize) -> usize {
        let count = self.0.partition_point(|&(offset, _)| offset <= end);
        self.0[..count].last().map_or(DEFAULT, |&(_, cap)| cap)
    }

    pub(super) fn prepare(text: &str, mut source: String) -> Result<(String, Self)> {
        source.push('\n');
        let mut packing = Self::default();
        let mut stack = Vec::new();
        let mut cap = DEFAULT;
        let text = lower_alignas(text)?;
        for (line_no, line) in text.split_inclusive('\n').enumerate() {
            if let Some(directive) = line.trim().strip_prefix('#') {
                cap = pragma(directive.trim(), cap, &mut stack)
                    .map_err(|e| error(format!("C line {}: {e}", line_no + 1)))?;
                packing.0.push((source.len(), cap));
                source.push('\n');
            } else {
                if line.contains('#') {
                    return Err(error("put #pragma pack on its own line in the C declaration parser"));
                }
                source.push_str(line);
            }
        }
        Ok((source, packing))
    }
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn pragma<'a>(
    directive: &'a str,
    current: usize,
    stack: &mut Vec<(Option<&'a str>, usize)>,
) -> Result<usize> {
    let Some(args) = directive
        .strip_prefix("pragma")
        .filter(|tail| tail.starts_with(char::is_whitespace))
        .and_then(|tail| tail.trim_start().strip_prefix("pack"))
        .and_then(|tail| tail.trim_start().strip_prefix('('))
        .and_then(|tail| tail.strip_suffix(')'))
    else {
        return Err(error("the C declaration parser only accepts #pragma pack directives"));
    };
    let value = |s: &str| match s {
        "0" => Ok(DEFAULT),
        "1" | "2" | "4" | "8" | "16" => Ok(s.parse::<usize>()?),
        _ => Err(error(
            "use #pragma pack(n) with n = 1, 2, 4, 8 or 16, or #pragma pack() to reset",
        )),
    };
    let args: Vec<_> = args.split(',').map(str::trim).collect();
    match args.as_slice() {
        [""] => Ok(DEFAULT),
        [op @ ("push" | "pop"), rest @ ..] => {
            let (label, override_cap) = match rest {
                [] => (None, None),
                [name] if identifier(name) => (Some(*name), None),
                [n] => (None, Some(value(n)?)),
                [name, n] if identifier(name) => (Some(*name), Some(value(n)?)),
                _ => return Err(error("expected #pragma pack(push, n) or #pragma pack(pop)")),
            };
            let cap = if *op == "push" {
                stack.push((label, current));
                current
            } else {
                if let Some(label) = label {
                    let index = stack
                        .iter()
                        .rposition(|(name, _)| *name == Some(label))
                        .ok_or_else(|| error(format!("no matching #pragma pack(push, {label})")))?;
                    stack.truncate(index + 1);
                }
                stack
                    .pop()
                    .ok_or("unmatched #pragma pack(pop) in these C declarations")?
                    .1
            };
            Ok(override_cap.unwrap_or(cap))
        }
        [n] => value(n),
        _ => Err(error("invalid #pragma pack arguments")),
    }
}

// lang-c models _Alignas on declarations but omits it from struct field
// specifiers. Use the field attribute grammar and let lang-c parse the type.
fn lower_alignas(text: &str) -> Result<String> {
    let mut out = String::new();
    let mut from = 0;
    for (start, token) in text.match_indices("_Alignas") {
        let end = start + token.len();
        let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if start < from || text[..start].ends_with(word) || text[end..].starts_with(word) {
            continue;
        }
        let args = text[end..]
            .trim_start()
            .strip_prefix('(')
            .ok_or("expected _Alignas(n) or _Alignas(type)")?;
        let mut depth = 1;
        let close = args
            .find(|c| {
                match c {
                    '(' => depth += 1,
                    ')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .ok_or("unterminated _Alignas")?;
        let arg = &args[..close];
        out.push_str(&text[from..start]);
        out.push_str("__attribute__((");
        out.push_str(&text[start..text.len() - args.len()]);
        let first = arg.trim_start();
        if first.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
            && !first
                .strip_prefix("_Alignof")
                .is_some_and(|s| s.trim_start().starts_with('('))
        {
            out.push_str("_Alignof(");
            out.push_str(arg);
            out.push(')');
        } else {
            out.push_str(arg);
        }
        out.push_str(")))");
        from = text.len() - args.len() + close + 1;
    }
    out.push_str(&text[from..]);
    Ok(out)
}

impl Builder<'_> {
    pub(super) fn alignment(&mut self, expr: &c::Expression) -> Result<usize> {
        let align = if let c::Expression::AlignOf(ty) = expr {
            let ty = &ty.node.0.node;
            let mut specs = Vec::new();
            for spec in &ty.specifiers {
                match &spec.node {
                    c::SpecifierQualifier::TypeSpecifier(t) => specs.push(&t.node),
                    c::SpecifierQualifier::TypeQualifier(_) => (),
                    _ => return Err(error("unsupported _Alignas type qualifier")),
                }
            }
            let mut id = self.base(specs, Default::default())?;
            if let Some(d) = &ty.declarator {
                id = self.declarator(id, &d.node)?.1;
            }
            node_layout(&self.ns.nodes, &[], id)
                .ok_or("expected an object type in _Alignas")?
                .1
        } else {
            integer(expr)?
        };
        if align != 0 && (!align.is_power_of_two() || align > 4096) {
            return Err(error("_Alignas requires zero or a power of two up to 4096"));
        }
        Ok(align)
    }
}
