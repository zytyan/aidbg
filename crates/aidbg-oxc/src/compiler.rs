use crate::{check::Checker, types::Contract};
use aidbg_model::{CompileDiagnostic, Range, TypeOrigin, TypeTsDef};
use oxc_allocator::Allocator;
use oxc_ast::{AstKind, ast::*};
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Query = (TypeOrigin, String, String);
type Module = (String, String, String);

#[derive(Default)]
pub struct Report {
    pub diagnostics: Vec<CompileDiagnostic>,
    pub skipped: Vec<String>,
    skipped_at: Vec<Span>,
    pub erased: Option<String>,
    pub declarations:String,
}
impl Report {
    pub fn error(&mut self, src: &str, span: Span, code: &str, message: impl Into<String>) {
        if self.diagnostics.len() >= 32 {
            return;
        }
        let position = |offset: u32| {
            let s = &src[..offset as usize];
            let mut line = 1;
            let mut column = 1;
            let mut cr = false;
            for c in s.chars() {
                match c {
                    '\n' if cr => (),
                    '\r' | '\n' | '\u{2028}' | '\u{2029}' => {
                        line += 1;
                        column = 1;
                    }
                    _ => column += c.len_utf16() as u32,
                }
                cr = c == '\r';
            }
            (s.encode_utf16().count() as u32, line, column)
        };
        let (start, line, column) = position(span.start);
        let (end, end_line, end_column) = position(span.end);
        self.diagnostics.push(CompileDiagnostic {
            code: code.into(),
            message: message.into(),
            source: if code.bytes().all(|n|n.is_ascii_digit()){"typescript"}else{"aidbg"}.into(),
            severity: "error".into(),
            file: Some("/aidbg/script.ts".into()),
            range: Some(Range {
                start,
                end,
                line,
                column,
                end_line,
                end_column,
            }),
        });
    }
    pub(crate) fn skip(&mut self, span:Span, reason: &str) {
        if !self.skipped.iter().any(|s| s == reason) {
            self.skipped_at.push(span);
            self.skipped.push(reason.into())
        }
    }
}

pub struct Compiler {
    api: Contract,
}
impl Compiler {
    pub fn new(declarations: &str) -> Result<Self> {
        let mut api = Contract::default();
        // The RPC contract nests non-exported symbol declarations in an ambient module.
        // Oxc rejects the redundant declare modifier there.
        if let Some((body, globals)) = declarations.split_once("\n}\ninterface AidbgGlobals") {
            let body = body.replace("\ndeclare const ", "\nconst ");
            api.parse(&format!("{body}\n}}\ninterface AidbgGlobals{globals}"))?;
        } else {
            api.parse(declarations)?;
        }
        api.parse(include_str!("builtins.d.ts"))?;
        Ok(Self { api })
    }
    pub fn check(
        &self,
        src: &str,
        lookup: impl FnOnce(&[Query]) -> Result<Vec<Option<TypeTsDef>>>,
    ) -> Result<Report> {
        self.check_module(src,"",0,lookup)
    }
    fn check_module(&self,src:&str,globals:&str,id:u64,lookup: impl FnOnce(&[Query]) -> Result<Vec<Option<TypeTsDef>>>) -> Result<Report>{
        let arena = Allocator::default();
        let parsed = Parser::new(&arena, src, SourceType::ts().with_module(true)).parse();
        let mut out = Report::default();
        macro_rules! syntax_errors {
            ($diagnostics:expr) => {
                if !$diagnostics.is_empty() {
                    for err in &$diagnostics {
                        let span = err
                            .labels
                            .first()
                            .map(|l| Span::new(l.offset() as u32, (l.offset() + l.len()) as u32))
                            .unwrap_or_default();
                        out.error(src, span, "syntax", err.to_string());
                    }
                    return Ok(out);
                }
            };
        }
        syntax_errors!(parsed.diagnostics);
        let program = parsed.program;
        let built = SemanticBuilder::new_compiler()
            .with_build_nodes(true)
            .with_check_syntax_error(true)
            .build(&program);
        syntax_errors!(built.diagnostics);
        let sem = built.semantic;
        let mut masks = Vec::new();
        let mut queries: Vec<Query> = Vec::new();
        let mut calls = std::collections::HashMap::new();
        let mut expressions=std::collections::HashMap::new();
        let mut local = Contract::default();
        if !globals.trim().is_empty(){local.parse(globals)?;}
        for comment in &program.comments {
            let content=comment.content_span().source_text(src).trim_start_matches(['/', '*',' ','\t']);
            if ["@ts-ignore","@ts-expect-error","@ts-nocheck"].iter().any(|v|content.starts_with(v)){
                out.error(src,comment.span,"CHECK_SUPPRESSION","Remove the suppression comment and fix the reported call. This script must pass checks before execution.");
            }
        }
        let mentions=|method:&str|sem.nodes().iter().any(|node|match node.kind() {
            AstKind::IdentifierName(n)=>n.name==method,
            AstKind::StringLiteral(l)=>l.value==method,
            _=>false,
        });
        let dynamic_dwarf=mentions("attachDwarf");
        let dynamic_btf=mentions("attachBtf");
        fn constant<'a>(sem:&oxc_semantic::Semantic<'a>,mut e:&'a Expression<'a>)->Option<String>{
            for _ in 0..16 {
                match e.without_parentheses() {
                    Expression::StringLiteral(l)=>return l.value.as_str().map(str::to_owned),
                    Expression::TemplateLiteral(l) if l.expressions.is_empty()=>return l.quasis.first()?.value.cooked.as_ref()?.as_str().map(str::to_owned),
                    Expression::Identifier(i)=>{
                        let k=sem.scoping().get_reference(i.reference_id.get()?).symbol_id()?;
                        if !sem.scoping().symbol_flags(k).is_const_variable(){return None}
                        let AstKind::VariableDeclarator(d)=sem.nodes().kind(sem.scoping().symbol_declaration(k)) else{return None};
                        e=d.init.as_ref()?;
                    }
                    _=>return None
                }
            }
            None
        }
        for node in sem.nodes().iter() {
            let kind = node.kind();
            let span = kind.span();
            match kind {
                AstKind::BindingIdentifier(b) if matches!(b.name.as_str(),"dbg"|"m"|"$"|"console"|"fmt"|"__aidbgOutput")=>{
                    out.error(src,b.span,"RESERVED_GLOBAL",format!("{} is a reserved debugger global. Rename the local binding and keep the debugger global available.",b.name));
                }
                AstKind::TSTypeAnnotation(_)
                | AstKind::TSTypeParameterInstantiation(_)
                | AstKind::TSTypeParameterDeclaration(_) => masks.push(span),
                AstKind::TSAsExpression(x) => masks.push(Span::new(x.expression.span().end, span.end)),
                AstKind::TSSatisfiesExpression(x) => masks.push(Span::new(x.expression.span().end, span.end)),
                AstKind::TSNonNullExpression(x) => masks.push(Span::new(x.expression.span().end, span.end)),
                AstKind::TSTypeAssertion(x) => masks.push(Span::new(span.start, x.expression.span().start)),
                AstKind::TSInterfaceDeclaration(_) | AstKind::TSTypeAliasDeclaration(_) => {
                    use oxc_ast_visit::Visit;
                    crate::types::Reader {
                        source: src,
                        contract: &mut local,
                    }
                    .enter_node(kind);
                    masks.push(span)
                }
                AstKind::FormalParameter(p) if p.optional => {
                    let start = p.pattern.span().end;
                    let end = p.type_annotation.as_ref().map_or(span.end, |t| t.span.start);
                    masks.push(Span::new(start, end))
                }
                AstKind::ExportDeclaration(e)
                    if matches!(
                        e.declaration,
                        Declaration::TSInterfaceDeclaration(_) | Declaration::TSTypeAliasDeclaration(_)
                    ) =>
                {
                    masks.push(span)
                }
                AstKind::ImportDeclaration(i) => {
                    let specs=i.specifiers.as_ref().map(|v|v.as_slice()).unwrap_or_default();
                    let type_only=|spec:&ImportDeclarationSpecifier<'_>|matches!(spec,ImportDeclarationSpecifier::ImportSpecifier(s) if s.import_kind==ImportOrExportKind::Type);
                    if i.import_kind==ImportOrExportKind::Type || (!specs.is_empty() && specs.iter().all(type_only)) {
                        masks.push(span);
                    } else {
                        // Include the following comma, leaving a legal trailing comma for the final item.
                        for (index,spec) in specs.iter().enumerate().filter(|(_,s)|type_only(s)) {
                            masks.push(Span::new(spec.span().start,specs.get(index+1).map_or(spec.span().end,|n|n.span().start)));
                        }
                    }
                }
                AstKind::ExportNamedDeclaration(e) => {
                    if e.export_kind==ImportOrExportKind::Type {
                        masks.push(span);
                    } else {
                        for (index,spec) in e.specifiers.iter().enumerate().filter(|(_,s)|s.export_kind==ImportOrExportKind::Type) {
                            masks.push(Span::new(spec.span.start,e.specifiers.get(index+1).map_or(spec.span.end,|n|n.span.start)));
                        }
                    }
                }
                AstKind::TSEnumDeclaration(_)
                | AstKind::TSNamespaceDeclaration(_)
                | AstKind::TSImportEqualsDeclaration(_)
                | AstKind::TSExportAssignment(_) => {
                    out.error(src, span, "erase", "This declaration requires runtime transformation");
                    return Ok(out);
                }
                AstKind::CallExpression(call) => {
                    let Expression::StaticMemberExpression(m) = &call.callee else {
                        continue;
                    };
                    if matches!(m.property.name.as_str(),"eval"|"evalAllowTargetCalls"|"gdb")
                        && let Some(arg)=call.arguments.first().and_then(|arg|arg.as_expression())
                        && let Some(value)=constant(&sem,arg){
                        expressions.insert(arg.span(),value);
                    }
                    let Expression::Identifier(receiver) = &m.object else {
                        continue;
                    };
                    if receiver.name != "m"
                        || receiver
                            .reference_id
                            .get()
                            .is_some_and(|r| sem.scoping().get_reference(r).symbol_id().is_some())
                    {
                        continue;
                    }
                    let origin = match m.property.name.as_str() {
                        "fromDwarf" => TypeOrigin::Dwarf,
                        "fromBtf" => TypeOrigin::Btf,
                        _ => continue,
                    };
                    if (origin==TypeOrigin::Dwarf && dynamic_dwarf)||(origin==TypeOrigin::Btf && dynamic_btf){continue}
                    let [arg]=&call.arguments[..] else{continue};
                    let Some(name)=arg.as_expression().and_then(|e|constant(&sem,e)) else{continue};
                    let index = queries
                        .iter()
                        .position(|(o, n, _)| *o == origin && n == &name)
                        .unwrap_or_else(|| {
                            let i = queries.len();
                            queries.push((origin, name, format!("__aidbg_oxc_{id}_{i}")));
                            i
                        });
                    calls.insert(call.span.end, index);
                }
                _ => {}
            }
        }
        let mut targets = vec![];
        if !queries.is_empty() {
            let answers = lookup(&queries)?;
            if answers.len() != queries.len() {
                return Err("incorrect type response count".into());
            }
            let mut defs = String::new();
            for (i, answer) in answers.into_iter().enumerate() {
                let Some(answer) = answer else {
                    targets.push(None);
                    continue;
                };
                let name = format!("__aidbg_result_{id}_{i}");
                defs.push_str(&answer.definitions);
                defs.push_str(&format!("\ntype {name} = {};\n", answer.ty));
                targets.push(Some(crate::types::Ty::name(&name)));
            }
            if !defs.is_empty() {
                local.parse(&defs)?
            }
        }
        let mut checker = Checker::new(src, &self.api, &mut local, sem.scoping(), sem.nodes(), &mut out);
        checker.script=id;
        checker.expressions=expressions;
        for (end, i) in calls {
            if let Some(t) = &targets[i] {
                checker.targets.insert(end, t.clone());
            }
        }
        checker.program(&program);
        out.erased = Some(erase(src, masks));
        Ok(out)
    }

    /// Compile a single request against the current server-owned export snapshot.
    pub fn session_compile(
        &mut self,
        src: &str,
        globals: &str,
        id: u64,
        lookup: impl FnOnce(&[Query]) -> Result<Vec<Option<TypeTsDef>>>,
    ) -> Result<(Vec<CompileDiagnostic>, Option<Module>)> {
        let mut result = self.check_module(src,globals,id,lookup)?;
        // A missing member after an unresolved expression is a consequence of
        // the original error. Preserve every independent unsupported construct.
        let locations = std::mem::take(&mut result.skipped_at);
        for (span,reason) in locations.into_iter().zip(std::mem::take(&mut result.skipped)) {
            if reason=="unresolved member" && !result.diagnostics.is_empty() { continue; }
            result.error(src,span,"unsupported",crate::check::hints::unsupported(&reason));
        }
        result.diagnostics.sort_by_key(|d| d.range.map(|r|r.start));
        let module = if result.diagnostics.is_empty() {
            result.erased.map(|js| (js, result.declarations, r#"{"version":3,"mappings":"","x_aidbg_identity":true}"#.into()))
        } else {
            None
        };
        Ok((result.diagnostics, module))
    }
}

// Oxc spans use byte offsets. JavaScript source locations use UTF-16 columns.
fn erase(src: &str, mut spans: Vec<Span>) -> String {
    spans.sort_unstable_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut js = String::with_capacity(src.len());
    let mut cursor = 0;
    for s in spans {
        if s.end <= cursor {
            continue;
        }
        let start = cursor.max(s.start);
        js.push_str(&src[cursor as usize..start as usize]);
        for c in src[start as usize..s.end as usize].chars() {
            match c {
                '\r' | '\n' | '\u{2028}' | '\u{2029}' => js.push(c),
                _ => js.extend(std::iter::repeat_n(' ', c.len_utf16())),
            }
        }
        cursor = s.end;
    }
    js.push_str(&src[cursor as usize..]);
    js
}
