use crate::{check::Checker, types::Contract};
use aidbg_model::{CompileDiagnostic, Range, TypeOrigin, TypeTsDef};
use oxc_allocator::Allocator;
use oxc_ast::{AstKind, ast::*};
use oxc_parser::Parser;
use oxc_semantic::SemanticBuilder;
use oxc_span::{GetSpan, SourceType, Span};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Query = (TypeOrigin, String, String);

/// The index identifies the original declaration or lookup in the batch.
#[derive(Debug)]
pub struct TypeQueryError(pub usize, pub String);

impl std::fmt::Display for TypeQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.1)
    }
}
impl std::error::Error for TypeQueryError {}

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
            AstKind::StaticMemberExpression(m) => m.property.name==method && matches!(&m.object,Expression::Identifier(i) if i.name=="dbg"),
            AstKind::ComputedMemberExpression(m) => matches!(&m.object,Expression::Identifier(i) if i.name=="dbg")
                && constant(&sem,&m.expression).as_deref()==Some(method),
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
        // Declarations are module directives. Only unconditional top-level
        // statements can publish types to future submissions.
        let top:std::collections::HashSet<_>=program.body.iter().filter_map(|stmt|match stmt{
            Statement::ExpressionStatement(e)=>Some(e.expression.span()),_=>None
        }).collect();
        let mut sites=Vec::new();
        let mut direct=std::collections::HashMap::new();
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
                AstKind::StaticMemberExpression(_) | AstKind::ComputedMemberExpression(_) => {
                    let (obj,name)=match kind {
                        AstKind::StaticMemberExpression(v)=>(&v.object,Some(v.property.name.to_string())),
                        AstKind::ComputedMemberExpression(v)=>(&v.object,constant(&sem,&v.expression)),
                        _=>unreachable!()
                    };
                    if !matches!(obj,Expression::Identifier(i) if i.name=="m" && !i.reference_id.get().is_some_and(|r|sem.scoping().get_reference(r).symbol_id().is_some())){continue}
                    let Some(name)=name else{
                        out.error(src,span,"TYPE_NAME","For a dynamic type name use const T = await m.resolve(name).");
                        continue
                    };
                    let called = matches!(sem.nodes().parent_kind(node.id()), AstKind::CallExpression(c) if c.callee.span()==span);
                    if name=="cdef" && (!called || !matches!(kind,AstKind::StaticMemberExpression(_))) {
                        out.error(src,span,"CDEF","Use m.cdef directly at module top level.");
                        continue
                    }
                    if self.api.member(&crate::types::Ty::name("TypeSystem"),&name,0).is_some(){continue}
                    // A descriptor is accessed as m.Name or m.Name.at(...).
                    // Keep method calls on the usual diagnostic path (e.g. m.sym).
                    if called {
                        if matches!(name.as_str(),"class"|"struct"|"union"|"template"|"self"|"lazy"|"anonymous"|"function"){
                            out.error(src,span,"CDEF","Use a top-level C declaration, e.g. m.cdef(`struct Point { int x, y; };`); then m.Point.at(address).");
                        }
                        continue
                    }
                    let i=queries.iter().position(|(o,n,_)| *o==TypeOrigin::Auto && n==&name).unwrap_or_else(||{
                        sites.push(span);
                        let i=queries.len();queries.push((TypeOrigin::Auto,name,format!("__aidbg_oxc_{id}_{i}")));i
                    });
                    direct.insert(span.end,(i,span));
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
                    let type_system = matches!(&m.object, Expression::Identifier(receiver)
                        if receiver.name == "m" && !receiver.reference_id.get()
                            .is_some_and(|r| sem.scoping().get_reference(r).symbol_id().is_some()));
                    if !type_system && m.property.name != "function"
                    {
                        continue;
                    }
                    if m.property.name=="cdef" {
                        if !top.contains(&span) || call.optional || m.optional {
                            out.error(src,span,"CDEF","Place m.cdef(\"...\") at module top level.");
                        } else if let [arg]=&call.arguments[..] && let Some(text)=arg.as_expression().and_then(|e|constant(&sem,e)) {
                            sites.push(span);
                            queries.push((TypeOrigin::Cdef,text,String::new()));
                            masks.push(span);
                        } else {out.error(src,span,"CDEF","Use a literal string or a constant template without substitutions in m.cdef.");}
                        continue
                    }
                    let origin = match m.property.name.as_str() {
                        "function" if !dynamic_dwarf => TypeOrigin::Function,
                        "globalVar" if !dynamic_dwarf => TypeOrigin::Global,
                        "fromDwarf" => TypeOrigin::Dwarf,
                        "fromBtf" => TypeOrigin::Btf,
                        _ => continue,
                    };
                    if (origin==TypeOrigin::Dwarf && dynamic_dwarf)||(origin==TypeOrigin::Btf && dynamic_btf) {
                        out.error(src,span,"TYPE_NAME","After attaching debug information, use await m.resolve(name) or submit a new script for a fixed type.");
                        continue
                    }
                    let [arg]=&call.arguments[..] else{continue};
                    let Some(name)=arg.as_expression().and_then(|e|constant(&sem,e)) else {
                        if matches!(origin, TypeOrigin::Global | TypeOrigin::Function) { continue }
                        out.error(src,span,"TYPE_NAME","For a dynamic type name use const T = await m.resolve(name).");
                        continue
                    };
                    let index = queries
                        .iter()
                        .position(|(o, n, _)| *o == origin && n == &name)
                        .unwrap_or_else(|| {
                            let i = queries.len();
                            sites.push(span);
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
            let answers = match lookup(&queries) {
                Ok(answers) => answers,
                Err(e) => {
                    let Some(TypeQueryError(i, message)) = e.downcast_ref::<TypeQueryError>() else { return Err(e) };
                    let Some(&span) = sites.get(*i) else { return Err(e) };
                    let code = if queries[*i].0 == TypeOrigin::Cdef { "CDEF" } else { "TYPE_NAME" };
                    out.error(src, span, code, message);
                    return Ok(out)
                }
            };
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
        for (end,(i,span)) in direct {
            if targets[i].is_none() {
                out.error(src,span,"TYPE_NAME",format!("Cannot resolve type {:?}. Use await m.findTypes(name), m.fromDwarf(\"module!Type\") or m.cdef.",queries[i].1));
            } else {calls.insert(end,i);}
        }
        let mut checker = Checker::new(src, &self.api, &mut local, sem.scoping(), sem.nodes(), &mut out);
        checker.script=id;
        checker.expressions=expressions;
        for (end, i) in calls {
            if let Some(t) = &targets[i] {
                let result = if matches!(queries[i].0, TypeOrigin::Global | TypeOrigin::Function) {
                    use crate::types::Ty;
                    Ty::of("Promise", checker.value_of(t))
                } else { t.clone() };
                checker.targets.insert(end, result);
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
