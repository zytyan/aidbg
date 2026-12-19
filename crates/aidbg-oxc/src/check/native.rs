// C descriptors are kept as a graph. Recursive links are named references, never
// eagerly expanded. No synthetic TypeScript is appended to the user's module.
use super::*;
use Ty::*;

pub(super) fn method(args:Vec<Ty>,required:usize,result:Ty)->Ty{
    Ty::Fn(Box::new(Signature{args,required,rest:None,result}))
}

impl Checker<'_>{
    pub(super) fn value_of(&self,descriptor:&Ty)->Ty{
        match self.resolve(descriptor) {
            Named(n,args) if n=="Type.Base" && args.first().is_some_and(|t|!matches!(t,Unknown|Gap))=>args[0].clone(),
            Any=>Unknown,
            _=>Ty::of("Value.At",descriptor.clone())
        }
    }
    pub(super) fn descriptor(&self,value:&Ty)->Option<Ty>{
        let Named(n,args)=value else{return None};
        let arg=args.first().cloned().unwrap_or(Unknown);
        Some(match n.as_str(){
            "Value.At"=>self.resolve(&arg),
            "Value.Pointer"|"Value.Array"=>Ty::of(&n.replace("Value.","Type."),Ty::of("Type.Base",arg)),
            "Value.Base"|"Value.Scalar"|"Value.Bitfield"|"Value.Enum"|"Value.Aggregate"|"Value.TerminatedPointer"=>Named(n.replace("Value.","Type."),args.clone()),
            _=>return None,
        })
    }
    pub(super) fn scalar(desc:&Ty)->Option<Ty>{
        let Named(kind,args)=desc else{return None};
        match kind.as_str(){
            "Type.Pointer"|"Type.TerminatedPointer"=>Some(BigInt),
            "Type.Char"=>Some(Number),
            "Type.Integer"|"Type.EndianInteger"|"Type.EndianScalar"|"Type.Scalar"|"Type.Bitfield"|"Type.Enum"|"Type.EndianEnum"=>args.first().cloned(),
            _=>None
        }
    }
    pub(super) fn plain_pointer_format(options: &Ty) -> Ty {
        match options {
            Undefined => BigInt,
            Object(fields) => match fields.get("pointer") {
                None | Some(Undefined) => BigInt,
                Some(Literal(s)) if s == r#""string""# => String,
                Some(Literal(s)) if s == r#""bigint""# => BigInt,
                _ => Ty::union([BigInt, String]),
            },
            _ => Ty::union([BigInt, String]),
        }
    }

    // Mirror presentValue in value_format.js. Ordinary pointers are leaves,
    // even for recursive records. Bound expansion of length-bearing cycles
    // and shared subgraphs independently of the number of array elements.
    pub(super) fn plain_value(&self, descriptor:&Ty, pointer:&Ty, depth:usize, budget:&mut usize) -> Ty {
        if depth >= 24 || *budget == 0 { return Any; }
        *budget -= 1;
        let desc = self.resolve(descriptor);
        let Named(kind, args) = &desc else { return Any };
        let Some(item) = args.first() else { return Self::scalar(&desc).unwrap_or(Any) };
        let child = |d:&Ty, budget:&mut usize| self.plain_value(d,pointer,depth+1,budget);
        match kind.as_str() {
            "Type.Aggregate" => {
                let Object(fields) = item else { return Any };
                if fields.len() > *budget { return Any; }
                Object(fields.iter().map(|(name, field)| (name.clone(),child(field,budget))).collect())
            }
            "Type.Array" => Ty::of("Array", child(item,budget)),
            "Type.Pointer" | "Type.TerminatedPointer" => {
                let value = if kind == "Type.Pointer" && args.get(1) == Some(&Number) {
                    Ty::of("Array",child(item,budget))
                } else if matches!(self.resolve(item),Named(n,_) if n=="Type.Char") {
                    String
                } else if kind == "Type.TerminatedPointer" {
                    // The terminator is excluded. Plain pointer elements are
                    // addresses here, not a second implicit string dereference.
                    let element = self.resolve(item);
                    let content = match &element {
                        Named(n,_) if n=="Type.Pointer" => pointer.clone(),
                        Named(n,_) if n=="Type.TerminatedPointer" => child(item,budget).present(),
                        _ => Self::scalar(&element).unwrap_or(Any),
                    };
                    Ty::of("Array",content)
                } else {
                    pointer.clone()
                };
                Ty::union([value, Null])
            }
            "Type.Base" => match item {
                Named(n,_) if n == "Value.Fn" => BigInt,
                _ => self.descriptor(item).map_or(Any,|d| child(&d,budget)),
            },
            "Type.Scalar" if args.get(1) == Some(&Bool) => Bool,
            _ => Self::scalar(&desc).unwrap_or(Any),
        }
    }

    fn write_type(desc:&Ty)->Option<Ty>{
        let t=Self::scalar(desc)?;
        if let Named(kind,args)=desc && kind.ends_with("Enum") && let Some(keys)=args.get(1){return Some(Ty::union([t,keys.clone()]))}
        Some(t)
    }
    pub(super) fn native_property(&mut self,t:&Ty,key:&str,span:Span,site:hints::Site<'_>)->Option<Ty>{
        let Named(name,args)=t else{return None};
        let item=args.first().cloned().unwrap_or(Unknown);
        let bytes=Ty::name("Uint8Array");
        if name.starts_with("Type.") {
            let value=self.value_of(t);
            let scalar=Self::scalar(t);
            let pointer=matches!(name.as_str(),"Type.Pointer"|"Type.TerminatedPointer");
            return Some(match key {
                "at"=>method(vec![BigInt,Number],1,value),
                "withFormatter"=>Ty::function(vec![Ty::function(vec![value],String)],t.clone()),
                "fromField"=>method(vec![String,BigInt,Number],2,value),
                "offsetOf"=>Ty::function(vec![String],Number),
                "layout"=>Ty::function(vec![],String),
                "$readBytes"=>Ty::function(vec![BigInt],bytes),
                "$writeBytes"=>Ty::function(vec![BigInt,bytes],Void),
                "value" if scalar.is_some() && name!="Type.Bitfield"=>Ty::function(vec![Self::write_type(t)?],value),
                "align" if name!="Type.Base"=>Ty::function(vec![Number],t.clone()),
                "pack" if name=="Type.Aggregate"=>Ty::function(vec![Number],t.clone()),
                "be"|"le" if name.starts_with("Type.Endian")=>Ty::function(vec![],t.clone()),
                "pointee" if pointer=>Ty::function(vec![],item),
                "element" if name=="Type.Array"=>Ty::function(vec![],item),
                "nullTerminate" if name=="Type.Pointer"=>{
                    let content=if item.label()=="Type.Char" {String}else{Ty::of("Array",Self::scalar(&self.resolve(&item)).unwrap_or(Unknown))};
                    method(vec![Number],0,Named("Type.TerminatedPointer".into(),vec![item,content.clone(),content]))
                },
                "bitfield" if name.ends_with("Integer")=>Ty::function(vec![Number],Ty::of("Type.Bitfield",item)),
                "$size"|"$align"=>Ty::union([Number,Undefined]),
                _=>return None
            })
        }
        let desc=self.descriptor(t)?;
        let Named(kind,params)=&desc else{return None};
        let inner=params.first().cloned().unwrap_or(Unknown);
        let pointer=matches!(kind.as_str(),"Type.Pointer"|"Type.TerminatedPointer");
        let indexed=pointer || kind=="Type.Array";
        let bitfield=kind=="Type.Bitfield";
        let has_storage=!bitfield && kind!="Type.Base";
        let read=Self::scalar(&desc);
        if kind=="Type.Aggregate" && let Object(members)=&inner && let Some(member)=members.get(key){
            return Some(self.value_of(member))
        }
        Some(match key {
            "$type"=>desc,
            "$size"|"$tid"=>Ty::union([Number,Undefined]),
            "$format"=>method(vec![Ty::name("ValueFormatOptions")],0,String),
            "$dumpString"|"$toJson"=>Ty::function(vec![],String),
            "$toJS"=>method(vec![Ty::name("ValueToJSOptions")],0,Ty::name("PlainValue")),
            "$address" if has_storage=>Ty::function(vec![],BigInt),
            "$readBytes" if has_storage=>Ty::function(vec![],bytes),
            "$writeBytes" if has_storage=>Ty::function(vec![bytes],Void),
            "$read" if read.is_some()=>Ty::function(vec![],read?),
            "$write" if read.is_some()=>Ty::function(vec![Self::write_type(&desc)?],Void),
            "$length" if indexed=>Ty::union([Number,Undefined]),
            "$deref" if kind=="Type.TerminatedPointer"=>Ty::function(vec![],params.get(1)?.clone()),
            "$writeContents" if kind=="Type.TerminatedPointer"=>Ty::function(vec![params.get(2)?.clone()],Object(Fields::from([
                ("writtenBytes".into(),Number),("previousBytes".into(),Number),("warning".into(),Ty::union([String,Undefined]))]))),
            "$deref" if pointer=>Ty::function(vec![],self.value_of(&inner)),
            "$atUnchecked" if indexed=>Ty::function(vec![Number],self.value_of(&inner)),
            key if indexed && (key=="[]" || key.parse::<usize>().is_ok())=>self.value_of(&inner),
            "$index"|"index" if indexed => {
                let field=site.field();
                self.err(span,"2339",format!("No member '{key}'. Use {field}[i] to access a C array or pointer element. Read scalar elements with {field}[i].$read()."))
            }
            _ if kind=="Type.Base" && name=="Value.At"=>self.skip(span,"target type unavailable"),
            _ if kind=="Type.Aggregate" && let Object(fields)=&inner => {
                let field=site.path.unwrap_or("value");
                self.err(span,"2339",format!("Unknown C field '{key}'.{} Inspect the layout with fmt.pType({field}). Read scalar fields with .$read().",suggest::fields(fields,key)))
            }
            _ if read.is_some()=> {
                let field=site.field();
                let hint=if pointer {format!("Use {field}.$read() for the address or {field}.$deref() for the pointee.")}
                    else {format!("Use {field}.$read() to read a {}.",read?.label())};
                self.err(span,"2339",format!("No scalar member '{key}'. {hint}"))
            }
            _=>return None
        })
    }

    pub(super) fn callable(&self,t:&Ty)->Option<Ty>{
        let Named(n,a)=t else{return None};
        if n!="Value.Fn" {return None}
        let Named(_,types)=self.resolve(a.first()?) else{return None};
        let args=types.iter().map(|desc|{
            let value=self.value_of(desc);
            if let Some(t)=Self::scalar(&self.resolve(desc)){Ty::union([t,value])}else{value}
        }).collect::<Vec<_>>();
        let rest=a.get(2).filter(|x|x.label()=="true").map(|_|Ty::name("Value.Base"));
        Some(Ty::Fn(Box::new(Signature{required:args.len(),args,rest,result:Ty::of("Promise",self.value_of(a.get(1)?))})))
    }

    pub(super) fn check_write(&mut self,base:&Ty,key:&str,want:&Ty,got:&Ty,op:&str,span:Span){
        let readonly=|c:&Contract|c.read_only(base,key,0);
        if readonly(self.api)||readonly(self.local)||base.label()=="AidbgGlobals"||base.label()=="Readonly" {
            self.err(span,"2540",format!("Cannot assign to read-only property '{key}'"));
            return
        }
        if self.descriptor(base).is_some() && key!="$tid" {
            if key.starts_with('$') || op!="=" {
                self.err(span,"VALUE_ASSIGNMENT","Use simple field assignment or explicit $read() and $write() on writable C values");
                return
            }
            if let Some(desc)=self.descriptor(want) && (Self::write_type(&desc).is_some_and(|w|self.accepts(got,&w,0)) ||
                    self.descriptor(got).is_some_and(|source|source==desc) || *got==Any) {return}
            let expected = self.descriptor(want).as_ref().and_then(Self::write_type)
                .map(|t|format!("Expected {} or a matching C value",hints::describe(&t)))
                .unwrap_or_else(||"Expected a matching C value".to_owned());
            self.err(span,"VALUE_ASSIGNMENT",format!("{expected}, got {}. Use .$read() for inspection. Simple field assignment writes target memory immediately.",hints::describe(got)));
            return
        }
        if !self.accepts(got,want,0) {self.err(span,"2322","Incompatible property assignment");}
    }
}

impl Checker<'_>{
    pub(super) fn check_descriptor(&mut self,t:&Ty,span:Span){
        if !self.accepts(t,&Ty::name("Type.Base"),0) && !t.label().starts_with("__Param") {
            self.err(span,"2345","Expected a C type descriptor");
        }
    }
    fn aggregate(&mut self,c:&CallExpression<'_>,binding:Option<SymbolId>,class:bool)->Ty{
        let alias=format!("__Layout{}_{}",self.script,c.span.start);
        let params=self.template_vars.clone();
        let reference=Named(alias.clone(),params.iter().map(|p|Ty::name(p)).collect());
        self.local.params.insert(alias.clone(),params);
        if let Some(k)=binding {self.env.types.insert(k,reference.clone());}
        self.layouts.push(reference.clone());
        let mut members=Fields::new();
        if let Argument::ObjectExpression(obj)=&c.arguments[0] {
            // Index member names before checking length callbacks, including forward references.
            for p in &obj.properties {
                if let ObjectPropertyKind::ObjectProperty(p)=p && let Some(k)=p.key.static_name() {
                    // A later scalar can still supply the length of an earlier pointer.
                    // Read the signature only. The expression is checked once, in source order.
                    let descriptor=match &p.value {
                        Expression::CallExpression(c) if c.arguments.is_empty()
                            && let Expression::StaticMemberExpression(m)=&c.callee
                            && let Expression::Identifier(id)=&m.object && id.name=="m" && self.symbol(id).is_none()
                            && let Some(Ty::Fn(f))=self.api.member(&Ty::name("TypeSystem"),m.property.name.as_str(),0)
                            && Self::scalar(&f.result).is_some()=>f.result,
                        Expression::Identifier(id) if let Some(t)=self.symbol(id).and_then(|k|self.env.types.get(&k))=>t.clone(),
                        _=>Ty::of("Type.Base",Unknown)
                    };
                    members.insert(k.display().to_string(),descriptor);
                }
            }
            self.local.aliases.insert(alias.clone(),Ty::of("Type.Aggregate",Object(members)));
            for p in &obj.properties {
                let mut updates=Fields::new();
                match p {
                    ObjectPropertyKind::MethodProperty(_)=>self.out.skip(p.span(),"C field method"),
                    ObjectPropertyKind::ObjectProperty(p)=>{
                        let field=self.expr(&p.value);
                        self.check_descriptor(&field,p.span);
                        if let Some(key)=p.key.static_name(){
                            updates.insert(key.display().to_string(),field);
                        } else {self.out.skip(p.span,"computed C field");}
                    }
                    ObjectPropertyKind::SpreadProperty(p)=>match self.expr(&p.argument) {
                        Object(fields)=>updates.extend(fields),
                        _=>self.out.skip(p.span,"unresolved C field spread")
                    }
                }
                if let Some(Named(_,args))=self.local.aliases.get_mut(&alias) && let Some(Object(fields))=args.first_mut() {
                    fields.extend(updates);
                }
            }
        } else {
            let ty=self.expr(c.arguments[0].as_expression().unwrap());
            if let Some(fields)=self.shape(&ty,0) {
                for field in fields.values(){self.check_descriptor(field,c.span)}
                self.local.aliases.insert(alias,Ty::of("Type.Aggregate",Object(fields)));
            }
            else {self.err(c.span,"2345","Expected a C field map");}
        }
        self.layouts.pop();
        if let Some(opts)=c.arguments.get(1).and_then(Argument::as_expression){
            let ty=self.expr(opts);
            let mut expected=Ty::name("AggregateOptions");
            if class {expected=Ty::Intersection(vec![expected,Object(Fields::from([("name".into(),Ty::union([String,Undefined]))]))])}
            if ty!=Undefined && !self.fits_argument(&ty,&expected,opts){self.err(opts.span(),"2345","Invalid C aggregate options");}
        }
        reference
    }

    pub(super) fn native_call(&mut self,base:&Ty,key:&str,c:&CallExpression<'_>,binding:Option<SymbolId>)->Option<Ty>{
        let Named(name,params)=self.resolve(base) else{return None};
        let args=&c.arguments;
        let arg=|i:usize|args.get(i).and_then(Argument::as_expression);
        if args.iter().any(|a|a.as_expression().is_none()){return None}
        if name=="TypeSystem" {
            match key {
                "struct"|"class"|"union" if (1..=2).contains(&args.len())=>return Some(self.aggregate(c,binding,key=="class")),
                "self" if args.is_empty()=>return Some(self.layouts.last().cloned().unwrap_or_else(||self.err(c.span,"RECURSIVE_TYPE","m.self() requires an enclosing aggregate"))),
                "lazy" if args.len()==1=>{
                    let getter=self.expr(arg(0)?);
                    let Ty::Fn(f)=getter else{return Some(self.err(c.span,"2345","Expected a descriptor getter"))};
                    self.check_descriptor(&f.result,c.span);
                    return Some(f.result)
                }
                "template" if args.len()==1 && let Expression::ArrowFunctionExpression(f)=arg(0)?=>{
                    let names=(0..f.params.items.len()).map(|i|format!("__Param{}_{}",c.span.start,i)).collect::<Vec<_>>();
                    let hint=Signature{args:names.iter().map(|n|Ty::name(n)).collect(),required:names.len(),rest:None,result:Unknown};
                    let old=std::mem::replace(&mut self.template_vars,names);
                    let factory=self.arrow(f,Some(&hint));
                    self.template_vars=old;
                    return Some(Object(Fields::from([("of".into(),factory),("layout".into(),Ty::function(vec![],String))])))
                }
                "pointer"|"array" if (1..=2).contains(&args.len())=>{
                    let element=self.expr(arg(0)?);
                    self.check_descriptor(&element,args[0].span());
                    let mut bounded = false;
                    if let Some(e)=arg(1){
                        let ctx=self.layouts.iter().map(|layout|self.value_of(layout)).reduce(|parent,current|{
                            Ty::Intersection(vec![current,Object(Fields::from([("$parent".into(),parent)]))])
                        }).unwrap_or(Any);
                        let hint=Signature{args:vec![ctx],required:1,rest:None,result:Unknown};
                        let len=match e {
                            Expression::ArrowFunctionExpression(f)=>self.arrow(f,Some(&hint)),
                            Expression::FunctionExpression(f)=>self.regular_function(f,Some(&hint)),
                            _=>self.expr(e)
                        };
                        let ty=if let Ty::Fn(f)=len {f.result}else{len};
                        bounded = ty != Undefined;
                        if !matches!(ty,Number|BigInt|Any|Error|Gap|Undefined) && self.descriptor(&ty).and_then(|d|Self::scalar(&d)).is_none() {
                            self.err(e.span(),"2345","Length must be an integer or a callback returning an integer value");
                        }
                    }
                    // Internal second argument records a length, including zero.
                    if key=="pointer" && bounded { return Some(Named("Type.Pointer".into(),vec![element,Number])); }
                    return Some(Ty::of(if key=="pointer"{"Type.Pointer"}else{"Type.Array"},element))
                }
                "function" if args.len()==1 && let Expression::ObjectExpression(sig)=arg(0)?=>{
                    let mut types=None;
                    let mut result=None;
                    let mut variadic=Ty::Literal("false".into());
                    for field in &sig.properties {
                        if let ObjectPropertyKind::ObjectProperty(p)=field && let Some(k)=p.key.static_name(){
                            match k.as_str(){
                                Some("args") if let Expression::ArrayExpression(a)=&p.value=>{
                                    let mut items=vec![];
                                    for v in &a.elements {
                                        if let Some(e)=v.as_expression(){let ty=self.expr(e);self.check_descriptor(&ty,e.span());items.push(ty);}
                                        else {self.out.skip(v.span(),"C argument spread")}
                                    }
                                    types=Some(Named("Tuple".into(),items))
                                }
                                Some("returns")=>{let t=self.expr(&p.value);self.check_descriptor(&t,p.span);result=Some(t)}
                                Some("variadic")=>variadic=self.expr(&p.value),
                                _=>{self.err(p.span,"2345","Invalid function signature");}
                            }
                        } else {self.out.skip(field.span(),"C signature spread");}
                    }
                    return Some(match (types,result){
                        (Some(a),Some(r)) if variadic.wide()==Bool=>Ty::of("Type.Base",Named("Value.Fn".into(),vec![a,r,variadic])),
                        _=>self.err(c.span,"2345","Expected {args: [...], returns: type, variadic?: boolean}")
                    })
                }
                "anonymous" if args.len()==1=>{
                    let ty=self.expr(arg(0)?);
                    return Some(match self.resolve(&ty) {
                        Named(n,a) if n=="Type.Aggregate"=>a.first().cloned().unwrap_or(Unknown),
                        Named(n,_) if n=="Type.Bitfield"=>Object(Fields::new()),
                        _=>self.err(c.span,"2345","Expected an aggregate or bitfield")
                    })
                }
                _=>{}
            }
        }
        if matches!(name.as_str(),"Type.Integer"|"Type.EndianInteger") && key=="enum" && args.len()==1 {
            let value=self.expr(arg(0)?);
            let Object(items)=value else{return Some(self.err(c.span,"2345","Expected an enum map"))};
            let scalar=params.first()?.clone();
            if items.values().any(|v|!self.accepts(v,&scalar,0)){self.err(c.span,"2345","Enum value does not match its scalar");}
            return Some(Named(if name=="Type.EndianInteger"{"Type.EndianEnum"}else{"Type.Enum"}.into(),vec![scalar,Ty::union(items.keys().map(|k|Literal(format!("{k:?}"))))]))
        }
        if name=="Type.Aggregate" && key=="field" && args.len()==1 {
            let k=self.expr(arg(0)?);
            let Object(fields)=params.first()? else{return Some(Unknown)};
            return Some(if let Ty::Literal(l)=k {
                fields.get(l.trim_matches('"')).cloned().unwrap_or_else(||self.err(c.span,"2339","Unknown C field"))
            } else {Ty::of("Type.Base",Unknown)})
        }
        if (name=="Type.Aggregate" && key=="refine" && args.len()==1) || (name=="TypeSystem" && key=="refineType" && args.len()==3) {
            let original=if key=="refineType"{
                let o=self.expr(arg(0)?);
                let identity=self.expr(arg(1)?);
                if !self.accepts(&identity,&Ty::name("DwarfIdentity"),0) {self.err(c.span,"2345","Expected a DWARF identity");}
                o
            } else {base.clone()};
            let replacements=self.expr(arg(args.len()-1)?);
            if let Named(kind,a)=self.resolve(&original) && kind=="Type.Aggregate" && let Some(Object(mut fields))=a.first().cloned() && let Object(updates)=replacements{
                for (k,v) in updates {
                    self.check_descriptor(&v,c.span);
                    if fields.insert(k.clone(),v).is_none(){self.err(c.span,"2339",format!("Unknown field {k}"));}
                }
                return Some(Ty::of("Type.Aggregate",Object(fields)))
            }
            return Some(self.err(c.span,"2345","Expected an aggregate and replacement fields"))
        }
        if name.starts_with("Value.") && key=="$asType" && args.len()==1 {
            let ty=self.expr(arg(0)?);self.check_descriptor(&ty,c.span);
            return Some(self.value_of(&ty))
        }
        None
    }
}
