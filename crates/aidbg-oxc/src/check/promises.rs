use super::*;

impl Checker<'_> {
    // Follow only the value being consumed. Awaiting f(p) or an array itself
    // says nothing about p. Promise combinators consume one level of elements.
    pub(super) fn handle_promise(&mut self, expr: &Expression<'_>, elements: bool) {
        if self.depth != 0 || self.pending.is_empty() { return; }
        for span in self.promise_spans(expr, elements) { self.pending.remove(&span); }
    }

    // Aliases share the original array. A spread copies only the elements
    // present at initialization, not values pushed into the source later.
    pub(super) fn bind_promise_array(&mut self, key: SymbolId, init: &Expression<'_>) {
        if self.depth != 0 { return; }
        if matches!(init.get_inner_expression(), Expression::ArrayExpression(_)) {
            let spans = self.promise_spans(init, true);
            self.array_promises.insert(key, spans.into_iter().collect());
            self.array_owners.insert(key, key);
        } else if let Some(owner) = self.promise_array(init) {
            self.array_owners.insert(key, owner);
        }
    }

    fn promise_array(&self, expr: &Expression<'_>) -> Option<SymbolId> {
        let Expression::Identifier(id) = expr.get_inner_expression() else { return None };
        self.array_owners.get(&self.symbol(id)?).copied()
    }

    // After a destructive edit, a later Promise.all cannot prove that it
    // consumed earlier elements. Keep those obligations in pending.
    pub(super) fn invalidate_promise_array(&mut self, expr: &Expression<'_>) {
        if self.depth == 0 && let Some(owner) = self.promise_array(expr) {
            self.array_promises.remove(&owner);
        }
    }

    pub(super) fn track_array_promises(&mut self, call: &CallExpression<'_>) {
        if self.depth != 0 || self.pending.is_empty() { return; }
        let Expression::StaticMemberExpression(m) = &call.callee else { return };
        let Some(key) = self.promise_array(&m.object) else { return };
        match m.property.name.as_str() {
            "push" | "unshift" => {
                for arg in &call.arguments {
                    let spans = if let Argument::SpreadElement(spread) = arg {
                        self.promise_spans(&spread.argument, true)
                    } else if let Some(value) = arg.as_expression() {
                        self.promise_spans(value, false)
                    } else { continue };
                    self.array_promises.entry(key).or_default().extend(spans);
                }
            }
            "pop" | "shift" | "splice" | "fill" | "copyWithin" => self.invalidate_promise_array(&m.object),
            _ => {}
        }
    }

    fn promise_spans(&self, expr: &Expression<'_>, elements: bool) -> Vec<Span> {
        let mut spans = Vec::new();
        let mut work = vec![(expr, elements)];
        let mut visited = HashSet::new();
        while let Some((expr, elements)) = work.pop() {
            let expr = expr.get_inner_expression();
            match expr {
                Expression::Identifier(id) => {
                    let Some(k) = self.symbol(id) else { continue };
                    if !visited.insert((k, elements)) || self.scope.symbol_is_mutated(k) { continue; }
                    if elements && let Some(owner) = self.array_owners.get(&k) {
                        if let Some(values) = self.array_promises.get(owner) { spans.extend(values); }
                        continue;
                    }
                    if let oxc_ast::AstKind::VariableDeclarator(d) = self.nodes.kind(self.scope.symbol_declaration(k))
                        && d.id.get_binding_identifier().is_some()
                        && let Some(init) = &d.init
                    {
                        work.push((init, elements));
                    }
                }
                Expression::ArrayExpression(array) if elements => {
                    for item in &array.elements {
                        if let ArrayExpressionElement::SpreadElement(s) = item {
                            work.push((&s.argument, true));
                        } else if let Some(e) = item.as_expression() {
                            work.push((e, false));
                        }
                    }
                }
                _ if !elements && self.pending.contains(&expr.span()) => spans.push(expr.span()),
                _ => {}
            }
        }
        spans
    }

    pub(super) fn controlled_callback(sig: &Signature) -> bool {
        match sig.args.first() {
            Some(Ty::Named(name, args)) if name == "Array" =>
                matches!(args.first(), Some(Ty::Named(n, _)) if n == "ControlledThread"),
            Some(Ty::Named(name, _)) => matches!(name.as_str(),
                "PausedThread" | "BreakpointHit" | "WatchpointHit" | "SignalHit" | "SyscallCaught"),
            _ => false,
        }
    }

    pub(super) fn wait_in_callback(&mut self, span: Span) {
        self.err(span, "SCRIPT_WAIT_IN_CALLBACK",
            "Timers and waits cannot run inside a pause or hit callback. Await the step directly, e.g. await thread.finish(). For a one-shot probe, wait outside with await point.waitHit(1000).");
    }

    pub(super) fn promise_inputs(&mut self, call: &CallExpression<'_>, method: &str, vars: &mut Fields) {
        let input = call.arguments.first().and_then(Argument::as_expression);
        let param = match method {
            "then" | "catch" | "finally" => {
                if let Expression::StaticMemberExpression(m) = &call.callee {
                    self.handle_promise(&m.object, false);
                }
                "U"
            }
            "resolve" => {
                if let Some(value) = input { self.handle_promise(value, false); }
                else { vars.insert("T".into(), Ty::Void); }
                "T"
            }
            "all" | "allSettled" | "any" | "race" => {
                if let Some(array) = input { self.handle_promise(array, true); }
                "T"
            }
            _ => return,
        };
        if let Some(t) = vars.get_mut(param) {
            *t = std::mem::replace(t, Ty::Unknown).awaited();
        }
    }

    // Evaluate the input only once, including signal decisions in its elements.
    pub(super) fn array_type(&mut self, array: &ArrayExpression<'_>, capture_positions: bool) -> (Ty, Option<Vec<Ty>>) {
        let mut items = Vec::new();
        let mut spread = false;
        for elem in &array.elements {
            if let Some(x) = elem.as_expression() {
                items.push(self.expr(x).wide());
            } else if let ArrayExpressionElement::SpreadElement(e) = elem {
                spread = true;
                let array = self.expr(&e.argument);
                items.push(self.element(&array,e.span));
            } else { items.push(Ty::Undefined); }
        }
        if capture_positions && !spread && items.iter().any(|t| t != &items[0]) {
            return (Ty::of("Array", Ty::union(items.iter().cloned())), Some(items));
        }
        let item = if items.is_empty() { Ty::Any } else { Ty::union(items) };
        (Ty::of("Array", item), None)
    }
}
