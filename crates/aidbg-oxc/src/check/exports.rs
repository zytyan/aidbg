use super::*;
use std::collections::BTreeSet;

// Emit only the reachable graph. Referenced descriptors may point back to a
// parent, or belong to a previous module that is about to be replaced.
struct Declarations<'a> {
    contract:&'a Contract,
    pending:BTreeSet<String>,
    script:u64,
}

impl Declarations<'_> {
    fn alias(&self,name:&str)->String{format!("__Module{}_{}",self.script,name)}
    fn render(&mut self,t:&Ty)->String{
        match t {
            Ty::Named(n,args)=>{
                let name=if self.contract.aliases.contains_key(n)||self.contract.interfaces.contains_key(n) {
                    self.pending.insert(n.clone());self.alias(n)
                }else{n.clone()};
                if args.is_empty(){name}else{
                    format!("{name}<{}>",args.iter().map(|v|self.render(v)).collect::<Vec<_>>().join(","))
                }
            }
            Ty::Object(fields)=>format!("{{{}}}",fields.iter().map(|(k,v)|
                format!("{}:{};",serde_json::to_string(k).unwrap(),self.render(v))).collect::<String>()),
            Ty::Fn(f)=>{
                let mut parts=f.args.iter().enumerate().map(|(i,t)|format!("x{i}{}:{}",if i>=f.required{"?"}else{""},self.render(t))).collect::<Vec<_>>();
                if let Some(item)=&f.rest{parts.push(format!("...rest:Array<{}>",self.render(item)))}
                format!("(({})=>{})",parts.join(","),self.render(&f.result))
            }
            Ty::Union(v)|Ty::Intersection(v)|Ty::Overloads(v)=>{
                if v.is_empty(){return "never".into()}
                let op=if matches!(t,Ty::Union(_)){" | "}else{" & "};
                format!("({})",v.iter().map(|a|self.render(a)).collect::<Vec<_>>().join(op))
            }
            Ty::Error|Ty::Gap=>"unknown".into(),
            _=>t.label()
        }
    }
}

impl Checker<'_> {
    pub(super) fn exports(&self,p:&Program<'_>)->String{
        let mut names=Fields::new();
        let mut add=|id:Option<SymbolId>,key:&str|{
            if let Some(t)=id.and_then(|id|self.env.types.get(&id)){names.insert(key.to_owned(),t.clone());}
        };
        for s in &p.body {
            match s {
                Statement::ExportDeclaration(e)=>match &e.declaration {
                    Declaration::VariableDeclaration(d)=>for v in &d.declarations {
                        for id in v.id.get_binding_identifiers(){add(id.symbol_id.get(),id.name.as_str());}
                    }
                    Declaration::FunctionDeclaration(f)=>if let Some(id)=&f.id{add(id.symbol_id.get(),id.name.as_str());}
                    _=>{}
                }
                Statement::ExportNamedDeclaration(e) if e.export_kind==ImportOrExportKind::Value=>for spec in &e.specifiers {
                    if spec.export_kind==ImportOrExportKind::Value && let ModuleExportName::IdentifierReference(id)=&spec.local{
                        add(self.symbol(id),spec.exported.name().as_ref());
                    }
                }
                _=>{}
            }
        }
        if let Some(ty)=&self.default_export{names.insert("default".into(),ty.clone());}
        let mut emitter=Declarations{contract:self.local,pending:BTreeSet::new(),script:self.script};
        let mut declarations=String::new();
        for (i,(key,t)) in names.iter().enumerate(){
            let value=emitter.render(t);
            let name=format!("__export{i}");
            declarations.push_str(&format!("const {name}: {value}; export {{ {name} as {} }};\n",serde_json::to_string(key).unwrap()));
        }
        let mut emitted=BTreeSet::new();
        while let Some(key)=emitter.pending.pop_first(){
            if !emitted.insert(key.clone()){continue}
            let params=self.local.params.get(&key).filter(|v|!v.is_empty()).map(|v|format!("<{}>",v.join(","))).unwrap_or_default();
            let ty=if let Some(t)=self.local.aliases.get(&key){t.clone()}else{
                Ty::Object(self.shape(&Ty::name(&key),0).unwrap_or_default())
            };
            let value=emitter.render(&ty);
            declarations.push_str(&format!("type {}{params} = {value};\n",emitter.alias(&key)));
        }
        declarations
    }
}
