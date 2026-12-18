use oxc_allocator::Allocator;
use oxc_ast::{AstKind, ast::*};
use oxc_ast_visit::{Visit, walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::collections::BTreeMap;

pub type Fields = BTreeMap<String, Ty>;

#[derive(Debug, Clone, PartialEq)]
pub enum Ty {
    Any,
    Unknown,
    Gap,
    Error,
    Void,
    Null,
    Undefined,
    Number,
    BigInt,
    String,
    Bool,
    Literal(String),
    Named(String, Vec<Ty>),
    Object(Fields),
    Union(Vec<Ty>),
    Intersection(Vec<Ty>),
    Fn(Box<Signature>),
    Overloads(Vec<Ty>),
}
#[derive(Debug, Clone, PartialEq)]
pub struct Signature {
    pub args: Vec<Ty>,
    pub required: usize,
    pub rest: Option<Ty>,
    pub result: Ty,
}

impl Ty {
    pub fn name(name: &str) -> Self {
        Self::Named(name.into(), vec![])
    }
    pub fn of(name: &str, item: Ty) -> Self {
        Self::Named(name.into(), vec![item])
    }
    pub fn function(args: Vec<Ty>, result: Ty) -> Self {
        Self::Fn(Box::new(Signature {
            required: args.len(),
            args,
            rest: None,
            result,
        }))
    }
    pub fn union(types: impl IntoIterator<Item = Ty>) -> Self {
        let mut out = vec![];
        for ty in types {
            if ty == Self::Any {
                return Self::Any;
            }
            if let Self::Union(ts) = ty {
                out.extend(ts)
            } else if !out.contains(&ty) {
                out.push(ty)
            }
        }
        if out.len() == 1 {
            out.pop().unwrap()
        } else {
            Self::Union(out)
        }
    }
    pub fn items(&self) -> &[Ty] {
        if let Self::Union(ts) = self {
            ts
        } else {
            std::slice::from_ref(self)
        }
    }
    pub fn nullable(&self) -> bool {
        matches!(self, Self::Null | Self::Undefined)
    }
    pub fn present(&self) -> Self {
        Self::union(self.items().iter().filter(|t| !t.nullable()).cloned())
    }
    pub fn awaited(self) -> Self {
        match self {
            Self::Named(n, mut a) if n == "Promise" => a.pop().unwrap_or(Self::Unknown).awaited(),
            Self::Union(ts) => Self::union(ts.into_iter().map(Self::awaited)),
            t => t,
        }
    }
    pub fn wide(&self) -> Self {
        match self {
            Self::Literal(s) if s.starts_with('"') => Self::String,
            Self::Literal(s) if s=="true" || s=="false" => Self::Bool,
            Self::Literal(_) => Self::Number,
            _ => self.clone(),
        }
    }
    pub fn label(&self) -> String {
        match self {
            Self::Named(n, _) | Self::Literal(n) => n.clone(),
            Self::Bool=>"boolean".into(),
            Self::Object(_) => "object".into(),
            Self::Fn(_) | Self::Overloads(_) => "function".into(),
            Self::Union(ts) => ts.iter().map(Self::label).collect::<Vec<_>>().join(" | "),
            Self::Intersection(ts) => ts.iter().map(Self::label).collect::<Vec<_>>().join(" & "),
            t => format!("{t:?}").to_lowercase(),
        }
    }
    pub fn substitute(&self, vars: &Fields) -> Self {
        match self {
            Self::Named(n, a) if a.is_empty() && vars.contains_key(n) => vars[n].clone(),
            Self::Named(n, a) => Self::Named(n.clone(), a.iter().map(|t| t.substitute(vars)).collect()),
            Self::Union(ts) => Self::union(ts.iter().map(|t| t.substitute(vars))),
            Self::Intersection(ts) => Self::Intersection(ts.iter().map(|t| t.substitute(vars)).collect()),
            Self::Object(fields) => Self::Object(fields.iter().map(|(k,v)|(k.clone(),v.substitute(vars))).collect()),
            Self::Overloads(arms) => Self::Overloads(arms.iter().map(|v|v.substitute(vars)).collect()),
            Self::Fn(f) => Self::Fn(Box::new(Signature {
                args: f.args.iter().map(|t| t.substitute(vars)).collect(),
                required: f.required,
                rest: f.rest.as_ref().map(|t| t.substitute(vars)),
                result: f.result.substitute(vars),
            })),
            _ => self.clone(),
        }
    }
}

#[derive(Default)]
pub struct Contract {
    pub globals: Fields,
    pub params: BTreeMap<String,Vec<String>>,
    pub readonly: std::collections::BTreeSet<(String,String)>,
    pub aliases: Fields,
    pub modules: Fields,
    pub interfaces: BTreeMap<String, (Fields, Vec<Ty>)>,
}

pub struct Reader<'s> {
    pub source: &'s str,
    pub contract: &'s mut Contract,
}

impl Contract {
    pub fn parse(&mut self, source: &str) -> Result<(), String> {
        let alloc = Allocator::default();
        let output = Parser::new(&alloc, source, SourceType::d_ts()).parse();
        if let Some(err) = output.diagnostics.first() {
            return Err(err.to_string());
        }
        Reader { source, contract: self }.visit_program(&output.program);
        if let Some((globals,_))=self.interfaces.get_mut("AidbgGlobals") {
            for (k,ty) in globals {
                if let Ty::Named(marker,args)=ty && marker=="__session" && let Some(name)=args.first()
                    && let Some(Ty::Object(exports))=self.modules.get(&name.label()) {
                    *ty=exports.get(k).cloned().unwrap_or(Ty::Unknown);
                }
            }
        }
        Ok(())
    }
    pub fn arguments(&self, name:&str, args:&[Ty]) -> Fields {
        self.params.get(name).into_iter().flatten().cloned().zip(args.iter().cloned()).collect()
    }
    pub fn resolve(&self, ty:&Ty) -> Ty {
        let mut t=ty.clone();
        let mut visited=std::collections::HashSet::new();
        while let Ty::Named(n,a)=&t {
            let Some(next)=self.aliases.get(n) else {break};
            if !visited.insert(n.clone()) || visited.len()>32 { break; }
            let vars=self.arguments(n,a);
            t=if vars.is_empty(){next.clone()}else{next.substitute(&vars)};
        }
        t
    }
    pub fn read_only(&self,t:&Ty,key:&str,depth:usize)->bool{
        if depth>16 {return false}
        match t {
            Ty::Named(name,_)=>self.readonly.contains(&(name.clone(),key.into())) ||
                self.interfaces.get(name).is_some_and(|(_,bases)|bases.iter().any(|b|self.read_only(b,key,depth+1))),
            Ty::Intersection(parts)|Ty::Union(parts)=>parts.iter().any(|p|self.read_only(p,key,depth+1)),
            _=>false,
        }
    }
    pub fn member(&self, t: &Ty, key: &str, depth: usize) -> Option<Ty> {
        if depth > 24 {
            return Some(Ty::Gap);
        }
        let inherited = |t:&Ty| self.member(t, key, depth + 1);
        match &self.resolve(t) {
            Ty::Named(n,args) if matches!(n.as_str(),"Pick"|"Omit"|"Readonly"|"Partial"|"Required")=>{
                if let Some(keys)=args.get(1) && keys.items().iter().any(|k|k.label()==format!("{key:?}")) != (n=="Pick") {return None;}
                inherited(args.first()?)
            }
            Ty::Named(n, args) => {
                let (fields, bases) = self.interfaces.get(n)?;
                let vars=self.arguments(n,args);
                fields.get(key).map(|ty|ty.substitute(&vars)).or_else(|| bases.iter().find_map(|b|inherited(&b.substitute(&vars))))
            }
            Ty::Object(fields) => fields.get(key).cloned(),
            Ty::Intersection(parts) => parts.iter().find_map(inherited),
            _ => None,
        }
    }
}

pub fn annotation(src: &str, a: Option<&TSTypeAnnotation<'_>>) -> Ty {
    a.map(|v| read_type(src, &v.type_annotation)).unwrap_or(Ty::Gap)
}
pub(crate) fn signature(src: &str, p: &FormalParameters<'_>, ret: Option<&TSTypeAnnotation<'_>>) -> Ty {
    let args = p
        .items
        .iter()
        .map(|v| annotation(src, v.type_annotation.as_deref()))
        .collect();
    let required = p
        .items
        .iter()
        .filter(|v| !v.optional && v.initializer.is_none())
        .count();
    let rest = p
        .rest
        .as_ref()
        .map(|r| match annotation(src, r.type_annotation.as_deref()) {
            Ty::Named(n, mut a) if n == "Array" => a.pop().unwrap_or(Ty::Unknown),
            other => other,
        });
    Ty::Fn(Box::new(Signature {
        args,
        required,
        rest,
        result: annotation(src, ret),
    }))
}
fn fields(src: &str, members: &[TSSignature<'_>]) -> Fields {
    let mut out = Fields::new();
    for member in members {
        let (key, optional, t) = match member {
            TSSignature::TSMethodSignature(m) => {
                (&m.key, m.optional, signature(src, &m.params, m.return_type.as_deref()))
            }
            TSSignature::TSPropertySignature(p) => {
                (&p.key, p.optional, annotation(src, p.type_annotation.as_deref()))
            }
            _ => continue,
        };
        if let Some(name) = key.static_name() {
            let name=name.display().to_string();
            if let Some(prev)=out.get_mut(&name) {
                if matches!(&t,Ty::Fn(_)) {
                    match prev {
                        Ty::Overloads(arms)=>arms.push(t),
                        _=> *prev=Ty::Overloads(vec![prev.clone(),t]),
                    }
                }
                continue;
            }
            out.entry(name)
                .or_insert_with(|| if optional { Ty::union([t, Ty::Undefined]) } else { t });
        }
    }
    out
}
pub fn read_type(src: &str, t: &TSType<'_>) -> Ty {
    use TSType::*;
    let read = |t| read_type(src, t);
    let named = |name: &str, args: Option<&TSTypeParameterInstantiation<'_>>| {
        let args = args
            .map(|a| a.params.iter().map(|p| read_type(src, p)).collect())
            .unwrap_or_default();
        Ty::Named(name.into(), args)
    };
    match t {
        TSAnyKeyword(_) => Ty::Any,
        TSUnknownKeyword(_) => Ty::Unknown,
        TSNullKeyword(_) => Ty::Null,
        TSUndefinedKeyword(_) => Ty::Undefined,
        TSNumberKeyword(_) => Ty::Number,
        TSBigIntKeyword(_) => Ty::BigInt,
        TSStringKeyword(_) => Ty::String,
        TSBooleanKeyword(_) => Ty::Bool,
        TSVoidKeyword(_) => Ty::Void,
        TSObjectKeyword(_) => Ty::name("object"),
        TSUnionType(u) => Ty::union(u.types.iter().map(read)),
        TSIntersectionType(i) => Ty::Intersection(i.types.iter().map(read).collect()),
        TSTupleType(t) => Ty::Named(
            "Tuple".into(),
            t.element_types
                .iter()
                .map(|e| e.as_ts_type().map(read).unwrap_or(Ty::Gap))
                .collect(),
        ),
        TSArrayType(a) => Ty::of("Array", read(&a.element_type)),
        TSIndexedAccessType(a) => {
            if let TSType::TSParenthesizedType(p)=&a.object_type && let TSType::TSTypeQuery(query)=&p.type_annotation
                && let TSTypeQueryExprName::TSImportType(module)=&query.expr_name {
                Ty::of("__session",Ty::name(module.source.value.as_str().unwrap_or_default()))
            } else {Ty::Named("__index".into(),vec![read(&a.object_type),read(&a.index_type)])}
        }
        TSTypeQuery(q)=>Ty::of("__typeof",Ty::name(q.expr_name.span().source_text(src))),
        TSTypeLiteral(o) => Ty::Object(fields(src, &o.members)),
        TSFunctionType(f) => signature(src, &f.params, Some(&f.return_type)),
        TSTypeReference(r) => named(r.type_name.span().source_text(src), r.type_arguments.as_deref()),
        TSImportType(r) if r.source.value == "aidbg" => r
            .qualifier
            .as_ref()
            .map(|q| named(q.span().source_text(src), r.type_arguments.as_deref()))
            .unwrap_or(Ty::Gap),
        TSParenthesizedType(p) => read(&p.type_annotation),
        TSTypeOperatorType(op) => read(&op.type_annotation),
        TSLiteralType(l) => Ty::Literal(match &l.literal {
            TSLiteral::StringLiteral(s)=>serde_json::to_string(&s.value.as_str().unwrap_or_default()).unwrap(),
            _=>l.span.source_text(src).to_string()
        }),
        _ => Ty::Gap,
    }
}
impl<'a> Visit<'a> for Reader<'_> {
    fn visit_ts_external_module_declaration(&mut self, n: &TSExternalModuleDeclaration<'a>) {
        if n.id.value == "aidbg" {
            walk::walk_ts_external_module_declaration(self, n)
        } else if let Some(name) = n.id.value.as_str() {
            let mut module = Contract::default();
            let mut reader = Reader {
                source: self.source,
                contract: &mut module,
            };
            walk::walk_ts_external_module_declaration(&mut reader, n);
            self.contract
                .modules
                .insert(name.to_owned(), Ty::Object(module.globals));
            self.contract.params.extend(module.params);
            self.contract.readonly.extend(module.readonly);
            self.contract.interfaces.extend(module.interfaces);
            self.contract.aliases.extend(module.aliases);
        }
    }
    // Type.* and Value.* are modeled as descriptor and value capabilities by the checker.
    fn visit_ts_namespace_declaration(&mut self, _: &TSNamespaceDeclaration<'a>) {}
    fn enter_node(&mut self, node: AstKind<'a>) {
        let src = self.source;
        match node {
            AstKind::TSInterfaceDeclaration(i) => {
                if let Some(params)=&i.type_parameters {
                    self.contract.params.insert(i.id.name.to_string(),params.params.iter().map(|p|p.name.name.to_string()).collect());
                }
                for m in &i.body.body {
                    if let TSSignature::TSPropertySignature(p)=m && p.readonly && let Some(k)=p.key.static_name(){
                        self.contract.readonly.insert((i.id.name.to_string(),k.display().to_string()));
                    }
                }
                let (members, bases) = self.contract.interfaces.entry(i.id.name.to_string()).or_default();
                members.extend(fields(src, &i.body.body));
                bases.extend(i.extends.iter().map(|b| Ty::Named(b.type_name.span().source_text(src).to_string(),b.type_arguments.iter().flat_map(|a|a.params.iter()).map(|p|read_type(src,p)).collect())));
            }
            AstKind::TSTypeAliasDeclaration(a) => {
                if let Some(params)=&a.type_parameters {
                    self.contract.params.insert(a.id.name.to_string(),params.params.iter().map(|p|p.name.name.to_string()).collect());
                }
                self.contract
                    .aliases
                    .insert(a.id.name.to_string(), read_type(src, &a.type_annotation));
            }
            AstKind::ExportNamedDeclaration(e)=>{
                for spec in &e.specifiers {
                    if let Some(ty)=self.contract.globals.get(&spec.local.name().to_string()).cloned() {
                        self.contract.globals.insert(spec.exported.name().to_string(),ty);
                    }
                }
            }
            AstKind::VariableDeclarator(d) => {
                if let Some(name) = d.id.get_identifier_name() {
                    self.contract
                        .globals
                        .entry(name.to_string())
                        .or_insert_with(|| annotation(src, d.type_annotation.as_deref()));
                }
            }
            AstKind::Function(f) => {
                if let Some(id) = &f.id {
                    let new = signature(src, &f.params, f.return_type.as_deref());
                    self.contract
                        .globals
                        .entry(id.name.to_string())
                        .and_modify(|old| match old {
                            Ty::Overloads(all) => all.push(new.clone()),
                            _ => *old = Ty::Overloads(vec![old.clone(), new.clone()]),
                        })
                        .or_insert(new);
                }
            }
            _ => {}
        }
    }
}
