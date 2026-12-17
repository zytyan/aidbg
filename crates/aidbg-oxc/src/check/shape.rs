use super::*;
impl Checker<'_> {
    pub(super) fn shape(&self,t:&Ty,depth:usize)->Option<Fields>{
        if depth>16 {return None}
        let mut out=Fields::new();
        match self.resolve(t) {
            Ty::Object(o)=>return Some(o),
            Ty::Intersection(parts)=>for p in parts {
                if let Some(fields)=self.shape(&p,depth+1) {out.extend(fields);}
            },
            Ty::Named(n,args) if matches!(n.as_str(),"Pick"|"Omit"|"Partial"|"Readonly"|"Required")=>{
                out=self.shape(args.first()?,depth+1)?;
                if let Some(choices)=args.get(1) {
                    out.retain(|k,_|choices.items().iter().any(|v|v.label()==format!("{k:?}"))==(n=="Pick"));
                }
                if n=="Partial" {for v in out.values_mut(){*v=Ty::union([v.clone(),Ty::Undefined])}}
            }
            Ty::Named(n,args)=>{
                let contract=if self.local.interfaces.contains_key(&n){&*self.local}else{self.api};
                let (fields,bases)=contract.interfaces.get(&n)?;
                let vars=contract.arguments(&n,&args);
                for base in bases {
                    if let Some(fields)=self.shape(&base.substitute(&vars),depth+1){out.extend(fields);}
                }
                out.extend(fields.iter().map(|(k,v)|(k.clone(),v.substitute(&vars))));
            }
            _=>return None
        }
        Some(out)
    }

    pub(super) fn fits_argument(&self,got:&Ty,want:&Ty,e:&Expression<'_>)->bool{
        if self.accepts(got,want,0) {return true}
        // A bound options object may have additional fields. Fresh literals are checked strictly.
        if matches!(e,Expression::Identifier(_)) && let Ty::Object(fields)=got {
            return self.resolve(want).items().iter().any(|w|self.shape(w,0).is_some_and(|shape|{
                fields.keys().any(|k|shape.contains_key(k)) &&
                shape.iter().all(|(k,v)|fields.get(k).map_or_else(||v.items().contains(&Ty::Undefined),|f|self.accepts(f,v,0)))
            }));
        }
        false
    }

    pub(super) fn infer(template:&Ty,actual:&Ty,vars:&mut Fields) {
        match (template,actual) {
            (Ty::Named(n,a),_) if a.is_empty() && matches!(n.as_str(),"T"|"U"|"V"|"F"|"R"|"K")=>{
                vars.entry(n.clone()).or_insert_with(||actual.clone());
            }
            (Ty::Named(n,a),Ty::Named(m,b)) if n==m || n=="PromiseLike" && m=="Promise"=>{
                for (t,x) in a.iter().zip(b){Self::infer(t,x,vars)}
            }
            (Ty::Fn(a),Ty::Fn(b))=>Self::infer(&a.result,&b.result,vars),
            (Ty::Union(options),_)=>for arm in options { Self::infer(arm,actual,vars); },
            _=>{}
        }
    }

    pub(super) fn refine_member(&mut self, m:&StaticMemberExpression<'_>, remove:Option<Ty>) {
        if let Expression::Identifier(id)=&m.object && let Some(k)=self.symbol(id)
            && let Some(base)=self.env.types.get(&k) {
            let base=base.present();
            let key=m.property.name.as_str();
            if let Some(t)=self.api.member(&base,key,0).or_else(||self.local.member(&base,key,0)) {
                let value=if let Some(nil)=remove {Ty::union(t.items().iter().filter(|v|**v!=nil).cloned())}else{t.present()};
                let field=Ty::Object(Fields::from([(key.into(),value)]));
                self.env.types.insert(k,Ty::Intersection(vec![field,base]));
            } else {self.env.types.insert(k,base);}
        }
    }
}
