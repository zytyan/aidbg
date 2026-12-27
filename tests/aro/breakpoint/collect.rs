        if key=="evalC" && (declares("Thread") || declares("Debugger")) {
            let Some(arg)=c.arguments.first().and_then(Argument::as_expression) else{return};
            let mut choices=Vec::new();
            if self.choices(arg,self.env.arch.or(self.session_arch),0,&mut choices).is_none() {
                self.err(arg.span(),"C_NOT_PRECOMPILED","Use static C and pass runtime values in args.");
                return;
            }
            let keys=match c.arguments.get(1).and_then(Argument::as_expression) {
                None=>Some(vec![]),
                Some(Expression::ObjectExpression(o))=>o.properties.iter().map(|property|{
                    let ObjectPropertyKind::ObjectProperty(p)=property else{return None};
                    p.key.static_name().map(|k|k.display().to_string())
                }).collect::<Option<Vec<_>>>(),
                _=>None,
            };
            let sites=choices.into_iter().map(|v|(v.span,v.text.to_owned(),keys.clone())).collect::<Vec<_>>();
            self.out.eval_c.extend(sites);
            return;
        }
