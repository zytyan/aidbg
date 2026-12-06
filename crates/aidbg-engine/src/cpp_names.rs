use serde::Serialize;
use std::{cell::RefCell, collections::HashMap};

#[derive(Clone, Serialize)]
pub(crate) struct Names {
    pub mangled_name: Option<String>,
    pub demangled_name: Option<String>,
    pub display_name: String,
}

pub(crate) fn names(raw: &str) -> Names {
    let demangled_name = cpp_demangle::Symbol::new(raw.as_bytes())
        .ok()
        .and_then(|symbol| symbol.demangle().ok());
    Names {
        mangled_name: demangled_name.as_ref().map(|_| raw.to_owned()),
        display_name: demangled_name
            .as_deref()
            .map(display)
            .unwrap_or_else(|| raw.to_owned()),
        demangled_name,
    }
}

#[derive(Default)]
pub(crate) struct LookupNames {
    pub(crate) signature: Option<String>,
    pub(crate) display: Option<String>,
    pub(crate) qualified: Option<String>,
}

impl LookupNames {
    pub(crate) fn parse(raw: &str) -> Self {
        let Ok(symbol) = cpp_demangle::Symbol::new(raw.as_bytes()) else {
            return Self::default();
        };
        let signature = symbol.demangle().ok();
        let display = signature.as_deref().map(display);
        let qualified = symbol
            .demangle_with_options(
                &cpp_demangle::DemangleOptions::default()
                    .no_params()
                    .no_return_type(),
            )
            .ok();
        Self {
            signature,
            display,
            qualified,
        }
    }

    fn matches(&self, name: &str, signature: bool) -> bool {
        if signature {
            return self.signature.as_deref() == Some(name)
                || self.display.as_deref() == Some(name);
        }
        self.qualified.as_deref().is_some_and(|qualified| {
            qualified == name
                || (!name.contains("::")
                    && qualified
                        .strip_suffix(name)
                        .is_some_and(|prefix| prefix.ends_with("::")))
        })
    }
}

pub(crate) fn matches_lookup(raw: &str, name: &str, signature: bool) -> bool {
    // The spelling depends only on the raw symbol, so it is safe to reuse
    // across module loads. Cache failed demangling as well as successful names.
    thread_local! {
        static CACHE: RefCell<(usize, HashMap<String, LookupNames>)> = RefCell::default();
    }
    CACHE.with_borrow_mut(|(bytes, cache)| {
        if let Some(parsed) = cache.get(raw) {
            return parsed.matches(name, signature);
        }
        let parsed = LookupNames::parse(raw);
        let matches = parsed.matches(name, signature);
        let size = raw.len()
            + [
                parsed.signature.as_ref(),
                parsed.display.as_ref(),
                parsed.qualified.as_ref(),
            ]
            .into_iter()
            .flatten()
            .map(|value| value.capacity())
            .sum::<usize>();
        if size <= 1024 {
            if cache.len() >= 4096 || *bytes + size > 1024 * 1024 {
                cache.clear();
                *bytes = 0;
            }
            *bytes += size;
            cache.insert(raw.to_owned(), parsed);
        }
        matches
    })
}

fn template(text: &str) -> Option<(Vec<&str>, usize)> {
    let mut nesting = 0;
    if !text.starts_with('<') {
        return None;
    }
    let mut parentheses = 0usize;
    let mut start = 1;
    let mut args = Vec::new();
    for (index, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => parentheses += 1,
            ')' | ']' | '}' => parentheses = parentheses.checked_sub(1)?,
            '<' if parentheses == 0 => nesting += 1,
            '>' if parentheses == 0 => {
                nesting -= 1;
                if nesting == 0 {
                    args.push(text[start..index].trim());
                    return Some((args, index + 1));
                }
            }
            ',' if nesting == 1 && parentheses == 0 => {
                args.push(text[start..index].trim());
                start = index + 1;
            }
            _ => (),
        }
    }
    None
}

fn alias(base: &str, args: &[String]) -> Option<String> {
    let first = args.first()?;
    let traits = format!("std::char_traits<{first}>");
    let allocator = format!("std::allocator<{first}>");
    let string = match first.as_str() {
        "char" => "string",
        "wchar_t" => "wstring",
        "char8_t" => "u8string",
        "char16_t" => "u16string",
        "char32_t" => "u32string",
        _ => "",
    };
    match (base, args) {
        ("basic_string", [_, t, a]) if !string.is_empty() && *t == traits && *a == allocator => {
            Some(format!("std::{string}"))
        }
        ("basic_string_view", [_, t]) if !string.is_empty() && *t == traits => {
            Some(format!("std::{string}_view"))
        }
        ("vector" | "list" | "deque" | "forward_list", [_, a]) if *a == allocator => {
            Some(format!("std::{base}<{first}>"))
        }
        ("set", [_, compare, a])
            if *compare == format!("std::less<{first}>") && *a == allocator =>
        {
            Some(format!("std::set<{first}>"))
        }
        ("unordered_set", [_, hash, equal, a])
            if *hash == format!("std::hash<{first}>")
                && *equal == format!("std::equal_to<{first}>")
                && *a == allocator =>
        {
            Some(format!("std::unordered_set<{first}>"))
        }
        ("map", [_, value, compare, a])
            if *compare == format!("std::less<{first}>") && map_allocator(first, value, a) =>
        {
            Some(format!("std::map<{first}, {value}>"))
        }
        ("unordered_map", [_, value, hash, equal, a])
            if *hash == format!("std::hash<{first}>")
                && *equal == format!("std::equal_to<{first}>")
                && map_allocator(first, value, a) =>
        {
            Some(format!("std::unordered_map<{first}, {value}>"))
        }
        ("unique_ptr", [_, d]) if *d == format!("std::default_delete<{first}>") => {
            Some(format!("std::{base}<{first}>"))
        }
        _ => None,
    }
}

fn map_allocator(key: &str, value: &str, allocator: &str) -> bool {
    allocator == format!("std::allocator<std::pair<{key} const, {value}>>")
        || (!key.contains('*')
            && allocator == format!("std::allocator<std::pair<const {key}, {value}>>"))
}

fn display(name: &str) -> String {
    rewrite(name, 0)
}

pub(crate) fn standard_type_alias(name: &str) -> Option<String> {
    if !name.starts_with("std::") {
        return None;
    }
    let name = display(name);
    let tail = name.strip_prefix("std::")?;
    if let Some(start) = tail.find('<') {
        let arguments = &tail[start..];
        if template(arguments).is_none_or(|(_, end)| end != arguments.len()) {
            return None;
        }
    }
    if let Some(args) = tail.strip_prefix("array")
        && let Some((args, _)) = template(args)
        && let [element, extent] = args.as_slice()
    {
        let digits = extent.trim_end_matches(['u', 'U', 'l', 'L']);
        if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(format!("std::array<{element}, {digits}>"));
        }
    }
    let base = tail.split_once('<').map_or(tail, |(base, _)| base);
    matches!(
        base,
        "string"
            | "wstring"
            | "u8string"
            | "u16string"
            | "u32string"
            | "string_view"
            | "wstring_view"
            | "u8string_view"
            | "u16string_view"
            | "u32string_view"
            | "vector"
            | "array"
            | "map"
            | "set"
            | "unordered_map"
            | "unordered_set"
            | "deque"
            | "list"
            | "forward_list"
            | "pair"
            | "tuple"
            | "optional"
            | "variant"
            | "unique_ptr"
            | "shared_ptr"
            | "weak_ptr"
    )
    .then_some(name)
}

pub(crate) fn is_short_vector(name: &str) -> bool {
    name.strip_prefix("std::vector")
        .and_then(template)
        .is_some_and(|(arguments, _)| arguments.len() == 1)
}

fn rewrite(mut text: &str, depth: usize) -> String {
    // GCC spells these built-in template arguments with the optional int suffix.
    text = match text {
        "long int" => "long",
        "short int" => "short",
        "long long int" => "long long",
        "long unsigned int" | "unsigned long int" => "unsigned long",
        "long long unsigned int" | "unsigned long long int" => "unsigned long long",
        "short unsigned int" | "unsigned short int" => "unsigned short",
        rest => rest,
    };
    if depth >= 32 {
        return text.to_owned();
    }
    let mut output = String::new();
    let mut boundary = true;
    while !text.is_empty() {
        let standard = boundary
            .then(|| {
                ["std::__cxx11::", "std::__1::", "std::__ndk1::", "std::"]
                    .into_iter()
                    .find_map(|prefix| text.strip_prefix(prefix))
            })
            .flatten();
        if let Some(tail) = standard {
            let end = tail
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(tail.len());
            let base = &tail[..end];
            let rest = &tail[end..];
            if rest.starts_with('<')
                && let Some((args, size)) = template(rest)
            {
                let args: Vec<_> = args
                    .into_iter()
                    .map(|arg| rewrite(arg, depth + 1))
                    .collect();
                output.push_str(
                    &alias(base, &args)
                        .unwrap_or_else(|| format!("std::{base}<{}>", args.join(", "))),
                );
                text = &rest[size..];
            } else {
                output.push_str("std::");
                output.push_str(base);
                text = rest;
            }
            boundary = true;
        } else {
            let c = text.chars().next().expect("nonempty");
            output.push(c);
            text = &text[c.len_utf8()..];
            boundary = !c.is_alphanumeric() && c != '_' && c != ':';
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::display;

    #[test]
    fn aliases_standard_default_parameters_only() {
        for abi in ["__cxx11", "__1"] {
            let string = format!(
                "std::{abi}::basic_string<char, std::{abi}::char_traits<char>, std::{abi}::allocator<char> >"
            );
            assert_eq!(display(&string), "std::string");
            assert_eq!(
                display(&format!(
                    "f(std::{abi}::vector<{string}, std::{abi}::allocator<{string}> >)"
                )),
                "f(std::vector<std::string>)"
            );
        }
        assert_eq!(
            display("std::__1::basic_string<char, my::traits, my::allocator>"),
            "std::basic_string<char, my::traits, my::allocator>"
        );
        assert_eq!(
            display("my::std::__1::vector<int>"),
            "my::std::__1::vector<int>"
        );
    }
}

#[test]
fn malformed_template() {
    assert!(template("类型>").is_none());
    assert!(template("<)>").is_none());
}

#[test]
fn template_offsets_are_utf8_boundaries() {
    let text = "<类型, T<字>>suffix";
    let (args, end) = template(text).unwrap();
    assert_eq!(args, ["类型", "T<字>"]);
    assert_eq!(&text[end..], "suffix");
    assert!(template("<T)>").is_none());
}
