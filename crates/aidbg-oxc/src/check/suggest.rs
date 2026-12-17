// Diagnostic hints only. Do not rewrite, invoke, or type-check a guessed callee.
use super::*;

fn words(name: &str) -> Vec<String> {
    if name.len() > 64 || !name.is_ascii() { return vec![]; }
    let mut result = Vec::new();
    for part in name.split(['_', '$']).filter(|s| !s.is_empty()) {
        let b = part.as_bytes();
        let mut start = 0;
        for i in 1..=b.len() {
            if i == b.len() || b[i].is_ascii_digit() != b[i-1].is_ascii_digit()
                || b[i].is_ascii_uppercase() && (b[i-1].is_ascii_lowercase()
                    || b.get(i+1).is_some_and(u8::is_ascii_lowercase)) {
                let word = part[start..i].to_ascii_lowercase();
                result.push(match word.as_str() {
                    "sym" => "symbol".into(),
                    "ptr" => "pointer".into(),
                    "regs" => "registers".into(),
                    "u" if b.get(i).is_some_and(u8::is_ascii_digit) => "uint".into(),
                    "i" if b.get(i).is_some_and(u8::is_ascii_digit) => "int".into(),
                    _ => word,
                });
                start = i;
            }
        }
    }
    result
}

#[derive(Default)]
struct Candidates(Vec<(i32, String)>);
impl Candidates {
    fn add(&mut self, score: i32, name: String) {
        let item = (-score, name);
        let at = self.0.partition_point(|v| *v < item);
        if at < 3 {
            self.0.insert(at, item);
            self.0.truncate(3);
        }
    }
    fn hint(self) -> String {
        if self.0.is_empty() {return String::new()}
        format!(" Similar members: {}.", self.0.into_iter().map(|(_,s)|s).collect::<Vec<_>>().join(", "))
    }
}

fn similarity(query: &[String], name: &str) -> Option<i32> {
    if query.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b,b'_'|b'$')) {return None}
    let parts = words(name);
    if parts == query {return Some(100)}
    let mut shared = 0;
    let mut specific = false;
    for (i,word) in parts.iter().enumerate() {
        if query.contains(word) && !parts[..i].contains(word) {
            shared += 1;
            specific |= !matches!(word.as_str(), "get"|"set"|"read"|"write"|"find"|"to"|"of"|"at"|"is"|"on"|"with"|"by"|"all"|"from")
                && !word.as_bytes()[0].is_ascii_digit();
        }
    }
    // A shared verb or bit width alone is weak evidence.
    if !specific {return None}
    if query.iter().any(|w|w.as_bytes()[0].is_ascii_digit() && !parts.contains(w)) {return None}
    // Scale token overlap below an exact match. Reserve room for signature
    // compatibility and a preference for the receiver already in use.
    Some(80 * 2 * shared / (query.len() + parts.len()) as i32)
}

pub(super) fn fields(fields: &Fields, key: &str) -> String {
    let query = words(key);
    if query.is_empty() {return String::new()}
    let mut best = Candidates::default();
    for name in fields.keys() {
        if let Some(score) = similarity(&query,name) { best.add(score,name.clone()); }
    }
    best.hint()
}

impl Checker<'_> {
    fn match_args(&self, ty: &Ty, args: &[Ty]) -> Option<i32> {
        match ty {
            Ty::Overloads(variants) => variants.iter().filter_map(|v|self.match_args(v,args)).max(),
            Ty::Fn(sig) => {
                if args.len() < sig.required {return None}
                let mut score = 0;
                for (i, got) in args.iter().enumerate() {
                    let want = sig.args.get(i).or(sig.rest.as_ref())?;
                    if matches!(got,Ty::Unknown|Ty::Any|Ty::Error|Ty::Gap) || matches!(want,Ty::Any|Ty::Unknown|Ty::Gap) {continue}
                    if i >= sig.required && i < sig.args.len() && *got == Ty::Undefined {continue}
                    if !self.accepts(got,want,0) {return None}
                    score += if got.wide() == *want { 6 } else { 3 };
                }
                Some(score.min(18))
            }
            _ => None,
        }
    }

    pub(super) fn suggest_method(&self, receiver: &Ty, key: &str, args: &[Ty]) -> String {
        let query = words(key);
        if query.is_empty() {return String::new()}
        let mut best = Candidates::default();
        let mut consider = |prefix:&str, fields:&Fields| {
            for (name,ty) in fields {
                let Some(score) = similarity(&query,name) else {continue};
                // Never infer a destructive action from a shared noun like "signal".
                if ["kill", "detach", "write", "remove", "inject", "deliver", "discard", "danger", "resume"]
                    .iter().any(|verb| name.starts_with(verb) && !key.starts_with(verb)) {continue}
                let local = if prefix.is_empty() { 8 } else { 0 };
                let ty = self.resolve(ty);
                if let Some(fit) = self.match_args(&ty,args) {
                    best.add(score + fit + local, format!("{prefix}{name}"));
                } else if prefix.is_empty() && args.is_empty() && query[0]=="get"
                    && !matches!(ty,Ty::Fn(_)|Ty::Overloads(_)) {
                    best.add(score + local,format!("{name} (property)"));
                }
            }
        };
        if let Some(fields) = self.shape(receiver,0) { consider("", &fields); }
        // Only the debugger's well-known entry points share a search space.
        // A user's object or C layout must not pick up unrelated globals.
        let owner = receiver.label();
        if matches!(owner.as_str(),"Debugger"|"TypeSystem"|"MemoryView"|"Thread"|"ControlledThread"|"PausedThread"|"Format") {
            for (name,path) in [("Debugger","dbg."),("TypeSystem","m."),("MemoryView","dbg.memory."),
                                ("Thread","dbg.thread(tid)."),("Format","fmt.")] {
                if owner==name || name=="Thread" && owner.ends_with("Thread") {continue}
                if let Some((fields,_)) = self.api.interfaces.get(name) {consider(path,fields);}
            }
            for name in ["sleep","createCompletion","setTimeout","clearTimeout","queueMicrotask"] {
                if let Some(ty) = self.api.globals.get(name) && let Some(score) = similarity(&query,name)
                    && let Some(fit) = self.match_args(ty,args) {
                    best.add(score+fit,name.into());
                }
            }
        }
        best.hint()
    }
}
