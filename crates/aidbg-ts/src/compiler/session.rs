use super::*;
type CompileOutput = (Vec<Diagnostic>, Option<(String, String, String)>);

use aidbg_model::{TypeOrigin, TypeTsDef};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

const API: &str = "import(\"aidbg\")";

struct Edit {
    start: usize,
    end: usize,
    text: String,
}

struct Source {
    text: String,
    positions: Vec<u32>,
}

impl Source {
    fn new(text: &str) -> Self {
        Self {
            text: text.into(),
            positions: (0..=text.encode_utf16().count() as u32).collect(),
        }
    }

    fn edit(&self, mut edits: Vec<Edit>) -> Self {
        edits.sort_by_key(|edit| (edit.start, edit.end));
        let mut result = Self {
            text: String::new(),
            positions: Vec::new(),
        };
        let mut previous = 0;
        let mut units = 0;
        for edit in edits {
            if edit.start < previous {
                continue;
            }
            let kept = &self.text[previous..edit.start];
            result.text.push_str(kept);
            let len = kept.encode_utf16().count();
            result
                .positions
                .extend_from_slice(&self.positions[units..units + len]);
            units += len;
            result.text.push_str(&edit.text);
            result.positions.extend(std::iter::repeat_n(
                self.positions[units],
                edit.text.encode_utf16().count(),
            ));
            units += self.text[edit.start..edit.end].encode_utf16().count();
            previous = edit.end;
        }
        result.text.push_str(&self.text[previous..]);
        result.positions.extend_from_slice(&self.positions[units..]);
        result
    }

    fn map_diagnostics(&self, source: &str, diagnostics: &mut [Diagnostic]) {
        let mut lines = vec![0];
        let mut index = 0;
        for character in source.chars() {
            index += character.len_utf16() as u32;
            if character == '\n' {
                lines.push(index);
            }
        }
        for diagnostic in diagnostics {
            if diagnostic.file.as_deref() != Some(INPUT) {
                continue;
            }
            let Some(range) = &mut diagnostic.range else {
                continue;
            };
            let original = |offset| {
                let offset = self
                    .positions
                    .get(offset as usize)
                    .copied()
                    .unwrap_or(index)
                    .min(index);
                let line = lines.partition_point(|&start| start <= offset);
                (offset, line as u32, offset - lines[line - 1] + 1)
            };
            (range.start, range.line, range.column) = original(range.start);
            (range.end, range.end_line, range.end_column) = original(range.end);
        }
    }
}

fn bounds(file: P<SourceFile>, node: P<Node>) -> Option<(usize, usize)> {
    Some((
        skip_trivia(file.text(), node.pos().source_offset()?) as usize,
        node.end().source_offset()? as usize,
    ))
}

fn insert(edits: &mut Vec<Edit>, at: usize, text: impl Into<String>) {
    edits.push(Edit {
        start: at,
        end: at,
        text: text.into(),
    });
}

fn nodes(file: P<SourceFile>) -> Vec<P<Node>> {
    let mut stack = vec![file.as_node()];
    let mut result = Vec::new();
    while let Some(node) = stack.pop() {
        result.push(node);
        let first = stack.len();
        node.for_each_child(&mut |child| {
            stack.push(child);
            false
        });
        stack[first..].reverse();
    }
    result
}

fn at_top_level(mut node: P<Node>) -> bool {
    while let Some(parent) = node.parent() {
        if tsrs_ast::is_function_like_kind(parent.kind()) {
            return false;
        }
        node = parent;
    }
    true
}

fn directive(file: P<SourceFile>, name: &str) -> bool {
    file.statements
        .nodes()
        .iter()
        .copied()
        .take_while(|node| {
            node.kind() == SyntaxKind::ExpressionStatement
                && node.as_expression_statement().expression.kind() == SyntaxKind::StringLiteral
        })
        .any(|node| string_text(node.as_expression_statement().expression) == name)
}

fn promise_handled(node: P<Node>) -> bool {
    let mut node = node;
    while let Some(parent) = node.parent() {
        match parent.kind() {
            SyntaxKind::AwaitExpression => return true,
            SyntaxKind::ParenthesizedExpression
            | SyntaxKind::AsExpression
            | SyntaxKind::NonNullExpression
            | SyntaxKind::SatisfiesExpression => node = parent,
            SyntaxKind::PropertyAccessExpression => {
                let access = parent.as_property_access_expression();
                return access.expression == node
                    && key(access.name) == Some("then")
                    && parent.parent().is_some_and(|call| {
                        call.kind() == SyntaxKind::CallExpression
                            && call.as_call_expression().expression == parent
                    });
            }
            _ => return false,
        }
    }
    false
}

fn method(node: P<Node>) -> Option<(&'static str, P<Node>)> {
    if node.kind() != SyntaxKind::CallExpression {
        return None;
    }
    let expression = node.as_call_expression().expression;
    if expression.kind() != SyntaxKind::PropertyAccessExpression {
        return None;
    }
    let property = expression.as_property_access_expression();
    if property.expression.kind() != SyntaxKind::Identifier
        || property.expression.as_identifier().text() != "m"
    {
        return None;
    }
    Some((property.name.as_identifier().text(), property.name))
}

fn key(node: P<Node>) -> Option<&'static str> {
    match node.kind() {
        SyntaxKind::Identifier => Some(node.as_identifier().text()),
        SyntaxKind::StringLiteral => Some(string_text(node)),
        _ => None,
    }
}

fn aggregate_parent(mut node: P<Node>) -> Option<P<Node>> {
    while let Some(parent) = node.parent() {
        if method(parent).is_some_and(|(name, _)| matches!(name, "struct" | "union" | "class")) {
            return Some(parent);
        }
        node = parent;
    }
    None
}

fn record(
    file: P<SourceFile>,
    node: P<Node>,
    code: &str,
    message: impl Into<String>,
) -> Diagnostic {
    let (start, end) = bounds(file, node).unwrap_or_default();
    Diagnostic {
        source: "aidbg".into(),
        code: code.into(),
        severity: "error".into(),
        message: message.into(),
        file: Some(INPUT.into()),
        range: Some(range(file, start as u32, end as u32)),
    }
}

type Span = (usize, usize);

struct Layouts {
    file: P<SourceFile>,
    dwarf: BTreeMap<Span, String>,
    aggregates: BTreeMap<Span, String>,
    variables: BTreeMap<usize, String>,
    symbols: BTreeMap<usize, usize>,
}

impl Layouts {
    fn aggregate(&self, node: P<Node>) -> Option<&str> {
        self.aggregates
            .get(&bounds(self.file, node)?)
            .map(String::as_str)
    }

    fn template_params(mut node: P<Node>) -> Vec<&'static str> {
        while let Some(parent) = node.parent() {
            if node.kind() == SyntaxKind::ArrowFunction
                && method(parent).is_some_and(|(name, _)| name == "template")
            {
                return node
                    .as_arrow_function()
                    .parameters()
                    .map(|params| {
                        params
                            .nodes()
                            .iter()
                            .filter_map(|p| key(p.as_parameter_declaration().name()))
                            .collect()
                    })
                    .unwrap_or_default();
            }
            node = parent;
        }
        Vec::new()
    }

    fn aggregate_instance(&self, node: P<Node>) -> Option<String> {
        let alias = self.aggregate(node)?;
        let params = Self::template_params(node);
        if params.is_empty() {
            return Some(alias.to_owned());
        }
        let args: Vec<_> = (0..params.len())
            .map(|i| format!("__AidbgArg{i}"))
            .collect();
        Some(format!("{alias}<{}>", args.join(", ")))
    }

    fn ty(&self, node: P<Node>, depth: usize) -> Option<String> {
        if depth > 32 {
            return None;
        }
        if let Some(ty) = self.dwarf.get(&bounds(self.file, node)?) {
            return Some(ty.clone());
        }
        if let Some(ty) = self.aggregate_instance(node) {
            return Some(ty);
        }
        if node.kind() == SyntaxKind::Identifier {
            let name = node.as_identifier().text();
            if let Some(index) = Self::template_params(node).iter().position(|n| *n == name) {
                return Some(format!("__AidbgArg{index}"));
            }
            return Some(
                self.symbols
                    .get(&node.addr())
                    .and_then(|symbol| self.variables.get(symbol))
                    .cloned()
                    .unwrap_or_else(|| format!("typeof {name}")),
            );
        }
        if node.kind() == SyntaxKind::ParenthesizedExpression {
            return self.ty(node.as_parenthesized_expression().expression(), depth + 1);
        }
        if node.kind() == SyntaxKind::CallExpression && method(node).is_none() {
            let callee = node.as_call_expression().expression;
            if callee.kind() != SyntaxKind::PropertyAccessExpression {
                return None;
            }
            let access = callee.as_property_access_expression();
            let key = key(access.name)?;
            let base = self.ty(access.expression, depth + 1)?;
            return match key {
                "be" | "le" | "align" | "pack" | "refine" => Some(base),
                "bitfield" | "enum" | "nullTerminate" => {
                    Some(format!("ReturnType<({base})[\"{key}\"]>"))
                }
                _ => None,
            };
        }
        let (name, _) = method(node)?;
        let args = node.as_call_expression().arguments.nodes();
        Some(match name {
            "void" => format!("{API}.Type.Base<void>"),
            "char" | "cStr" | "opaque" | "u64" | "i64" | "u8" | "i8" | "u16" | "i16" | "u32"
            | "i32" => format!("ReturnType<{API}.TypeSystem[\"{name}\"]>"),
            "f32" | "f64" => {
                format!("{API}.Type.Scalar<number>")
            }
            "self" => self.aggregate_instance(aggregate_parent(node)?)?,
            "array" | "pointer" => {
                let element = self.ty(*args.first()?, depth + 1)?;
                let kind = if name == "array" { "Array" } else { "Pointer" };
                format!("{API}.Type.{kind}<{element}>")
            }
            "lazy" => {
                let getter = *args.first()?;
                if getter.kind() != SyntaxKind::ArrowFunction {
                    return None;
                }
                self.ty(getter.as_arrow_function().body()?, depth + 1)?
            }
            _ => return None,
        })
    }

    fn aliases(&self, nodes: &[P<Node>], edits: &[Edit]) -> String {
        let mut aliases = BTreeMap::new();
        for &node in nodes {
            let Some(alias) = self.aggregate(node) else {
                continue;
            };
            let args = node.as_call_expression().arguments.nodes();
            let Some(fields) = args
                .first()
                .filter(|fields| fields.kind() == SyntaxKind::ObjectLiteralExpression)
            else {
                continue;
            };
            let mut members = String::new();
            let mut spreads = String::new();
            for &field in fields.as_object_literal_expression().properties.nodes() {
                let (key, descriptor) = match field.kind() {
                    SyntaxKind::SpreadAssignment => {
                        let expr = field.as_spread_assignment().expression;
                        if method(expr).is_some_and(|m| m.0 == "anonymous")
                            && let Some(arg) = expr.as_call_expression().arguments.nodes().first()
                            && let Some(ty) = self.ty(*arg, 0)
                        {
                            let _ = write!(
                                spreads,
                                " & ({ty} extends {API}.Type.Aggregate<infer F> ? F : {{}})"
                            );
                        }
                        continue;
                    }
                    SyntaxKind::PropertyAssignment => {
                        let property = field.as_property_assignment();
                        (key(property.name()), property.initializer())
                    }
                    SyntaxKind::ShorthandPropertyAssignment => {
                        let name = field.as_shorthand_property_assignment().name();
                        (key(name), name)
                    }
                    _ => continue,
                };
                if let Some(key) = key {
                    let key = serde_json::to_string(key).unwrap();
                    let ty = self
                        .ty(descriptor, 0)
                        .unwrap_or_else(|| format!("{API}.Type.Base<unknown>"));
                    let _ = write!(members, "{key}: {ty}; ");
                }
            }
            let parameters = Self::template_params(node);
            let generics = if parameters.is_empty() {
                String::new()
            } else {
                let declarations: Vec<_> = (0..parameters.len())
                    .map(|i| format!("__AidbgArg{i} extends {API}.Type.Base<unknown>"))
                    .collect();
                format!("<{}>", declarations.join(", "))
            };
            aliases.insert(
                alias,
                format!(
                    "type {alias}{generics} = {API}.Type.Aggregate<{{ {members} }}{spreads}>;\n"
                ),
            );
        }
        let mut output = String::new();
        let mut used = BTreeSet::new();
        for edit in edits {
            for &alias in aliases.keys() {
                if edit
                    .text
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|key| key == alias)
                {
                    used.insert(alias);
                }
            }
        }
        let mut seen = BTreeSet::new();
        while let Some(alias) = used.pop_first() {
            if !seen.insert(alias) {
                continue;
            }
            let definition = &aliases[alias];
            output.push_str(definition);
            for token in definition.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                if let Some((&name, _)) = aliases.get_key_value(token)
                    && !seen.contains(name)
                {
                    used.insert(name);
                }
            }
        }
        output
    }

    fn context(&self, node: P<Node>, depth: usize) -> Option<String> {
        if depth > 16 {
            return None;
        }
        let aggregate = aggregate_parent(node)?;
        let alias = self.aggregate_instance(aggregate)?;
        let mut text = format!("{API}.Infer<{alias}>");
        if let Some(parent) = self.context(aggregate, depth + 1) {
            let _ = write!(text, " & {{ readonly $parent: {parent} }}");
        }
        Some(text)
    }
}

impl Compiler {
    pub fn session_compile(
        &mut self,
        source: &str,
        globals: &str,
        id: u64,
        lookup: impl Fn(TypeOrigin, &str, &str) -> aidbg_model::Result<TypeTsDef>,
    ) -> Result<CompileOutput> {
        let base = Source::new(source);
        let input = base.edit(vec![Edit {
            start: source.len(),
            end: source.len(),
            text: "\nexport {};\n".into(),
        }]);
        let (context_edits, mut diagnostics) =
            self.context_edits(&input.text, globals, id, lookup)?;
        if diagnostics.iter().any(Diagnostic::is_error) {
            input.map_diagnostics(source, &mut diagnostics);
            return Ok((diagnostics, None));
        }
        let contextual = input.edit(context_edits);
        let (assignment_edits, mut policy) = self.assignment_edits(&contextual.text, globals)?;
        contextual.map_diagnostics(source, &mut policy);
        let checked = contextual.edit(assignment_edits);
        let mut diagnostics = self.check_with_globals(&checked.text, globals)?;
        checked.map_diagnostics(source, &mut diagnostics);
        diagnostics.extend(policy);
        if diagnostics.iter().any(Diagnostic::is_error) {
            return Ok((diagnostics, None));
        }
        let declarations = self.emit_declarations()?;
        self.load(&input.text, globals)?;
        let js = self.emit()?;
        Ok((
            diagnostics,
            Some((js, declarations, self.emit_source_map()?)),
        ))
    }

    fn context_edits(
        &mut self,
        source: &str,
        globals: &str,
        id: u64,
        lookup: impl Fn(TypeOrigin, &str, &str) -> aidbg_model::Result<TypeTsDef>,
    ) -> Result<(Vec<Edit>, Vec<Diagnostic>)> {
        let snapshot_id = self.load(source, globals)?;
        let snapshot = self.session.snapshot_data(snapshot_id)?;
        let program = snapshot.get_program(&ID(self.project.clone()))?;
        let file = program
            .get_source_file(INPUT)
            .ok_or_else(|| error("script AST unavailable"))?;
        let context = Context::background();
        let mut checker = program.get_type_checker_for_file_exclusive(&context, file);
        let nodes = nodes(file);
        // Conservatively include method references and literal bracket access.
        let mentions = |name: &str| {
            nodes.iter().any(|n| {
                (n.kind() == SyntaxKind::Identifier && n.as_identifier().text() == name)
                    || (n.kind() == SyntaxKind::StringLiteral && string_text(*n) == name)
            })
        };
        let dynamic_btf = mentions("attachBtf");
        let dynamic_dwarf = mentions("attachDwarf");
        let mut layouts = Layouts {
            file,
            dwarf: BTreeMap::new(),
            aggregates: BTreeMap::new(),
            variables: BTreeMap::new(),
            symbols: BTreeMap::new(),
        };
        let mut edits = Vec::new();
        let mut errors = Vec::new();
        let mut aliases = String::new();
        for &node in &nodes {
            if node.kind() == SyntaxKind::Identifier
                && let Some(symbol) = checker.get_symbol_at_location_exported(node)
            {
                layouts.symbols.insert(node.addr(), symbol.addr());
            }
        }
        let mut graphs = BTreeMap::<(&str, &str), Option<String>>::new();
        for &node in &nodes {
            let Some((name, _)) = method(node) else {
                continue;
            };
            let Some(span) = bounds(file, node) else {
                continue;
            };
            let call = node.as_call_expression();
            if matches!(name, "struct" | "union" | "class")
                && call
                    .arguments
                    .nodes()
                    .first()
                    .is_some_and(|arg| arg.kind() == SyntaxKind::ObjectLiteralExpression)
            {
                let alias = format!("__AidbgLayout{id}_{}", span.0);
                layouts.aggregates.insert(span, alias.clone());
                if let Some(declaration) = node
                    .parent()
                    .filter(|node| node.kind() == SyntaxKind::VariableDeclaration)
                    && let Some(symbol) = checker.get_symbol_at_location_exported(
                        declaration.as_variable_declaration().name(),
                    )
                {
                    layouts.variables.insert(symbol.addr(), alias);
                }
            }
            let method = name;
            if (method == "fromBtf" && dynamic_btf)
                || (method == "fromDwarf" && dynamic_dwarf)
                || !matches!(method, "fromDwarf" | "fromBtf")
            {
                continue;
            }
            let Some(arg) = call.arguments.nodes().first().copied() else {
                continue;
            };
            let name = constant_string(arg, &mut |node| {
                checker.get_symbol_at_location_exported(node)
            })
            .map(string_text);
            let Some(name) = name else {
                continue;
            };
            if let std::collections::btree_map::Entry::Vacant(e) = graphs.entry((method, name)) {
                match lookup(
                    if method == "fromBtf" {
                        TypeOrigin::Btf
                    } else {
                        TypeOrigin::Dwarf
                    },
                    name,
                    &format!("__AidbgDwarf{id}_{}", span.0),
                ) {
                    Ok(graph) => {
                        let TypeTsDef {
                            ty,
                            definitions: defs,
                        } = graph;
                        aliases.push_str(&defs);
                        e.insert(Some(ty));
                    }
                    Err(_) => {
                        e.insert(None);
                    }
                }
            }
            let Some(ty) = &graphs[&(method, name)] else {
                continue;
            };
            layouts.dwarf.insert(span, ty.clone());
            insert(&mut edits, span.0, "(");
            insert(&mut edits, span.1, format!(" as {ty})"));
        }
        let mut annotated = BTreeSet::new();
        for &node in &nodes {
            let Some((method, method_name)) = method(node) else {
                continue;
            };
            let call = node.as_call_expression();
            match method {
                "template" => {
                    let Some(&callback) = call.arguments.nodes().first() else {
                        continue;
                    };
                    if callback.kind() != SyntaxKind::ArrowFunction {
                        continue;
                    }
                    let arrow = callback.as_arrow_function();
                    let Some(params) = arrow.parameters() else {
                        continue;
                    };
                    let mut generics = Vec::new();
                    let mut annotations = Vec::new();
                    for (index, &param) in params.nodes().iter().enumerate() {
                        let param = param.as_parameter_declaration();
                        if param.type_().is_some() || param.name().kind() != SyntaxKind::Identifier
                        {
                            break;
                        }
                        let Some((start, end)) = bounds(file, param.name()) else {
                            break;
                        };
                        let name = format!("__AidbgArg{index}");
                        generics.push(format!("{name} extends {API}.Type.Base<unknown>"));
                        annotations.push((start, end, name));
                    }
                    if annotations.len() != params.nodes().len() || annotations.is_empty() {
                        continue;
                    }
                    let Some((begin, _)) = bounds(file, callback) else {
                        continue;
                    };
                    let implicit = !file.text()[begin..annotations[0].0].contains('(');
                    insert(
                        &mut edits,
                        begin,
                        format!(
                            "<{}>{}",
                            generics.join(", "),
                            if implicit { "(" } else { "" }
                        ),
                    );
                    for (_, end, name) in annotations {
                        insert(
                            &mut edits,
                            end,
                            format!(": {name}{}", if implicit { ")" } else { "" }),
                        );
                    }
                }
                "self" => {
                    if let Some((start, end)) = bounds(file, node) {
                        if let Some(ty) = layouts.ty(node, 0) {
                            insert(&mut edits, start, "(");
                            insert(&mut edits, end, format!(" as unknown as {ty})"));
                        } else {
                            errors.push(record(
                                file,
                                node,
                                "RECURSIVE_TYPE",
                                "self() requires an enclosing aggregate",
                            ));
                        }
                    }
                }
                "lazy" if call.type_arguments().is_none() => {
                    if let Some(ty) = layouts.ty(node, 0)
                        && let Some((_, end)) = bounds(file, method_name)
                    {
                        insert(&mut edits, end, format!("<{ty}>"));
                        if let Some(getter) = call
                            .arguments
                            .nodes()
                            .first()
                            .filter(|getter| getter.kind() == SyntaxKind::ArrowFunction)
                            && let Some(body) = getter
                                .as_arrow_function()
                                .body()
                                .filter(|body| body.kind() == SyntaxKind::Identifier)
                            && let Some(decl) = checker
                                .get_symbol_at_location_exported(body)
                                .and_then(|symbol| symbol.value_declaration())
                            && decl.kind() == SyntaxKind::VariableDeclaration
                            && let decl = decl.as_variable_declaration()
                            && decl.type_().is_none()
                            && let Some(alias) =
                                decl.initializer().and_then(|node| layouts.aggregate(node))
                            && let Some((_, end)) = bounds(file, decl.name())
                            && annotated.insert(end)
                        {
                            insert(&mut edits, end, format!(": {alias}"));
                        }
                    }
                }
                "array" | "pointer" => {
                    let Some(callback) = call.arguments.nodes().get(1) else {
                        continue;
                    };
                    let Some(ty) = layouts.context(node, 0) else {
                        continue;
                    };
                    let params = match callback.kind() {
                        SyntaxKind::ArrowFunction => callback.as_arrow_function().parameters(),
                        SyntaxKind::FunctionExpression => {
                            callback.as_function_expression().parameters()
                        }
                        _ => None,
                    };
                    if let Some(&parameter) = params.and_then(|params| params.nodes().first())
                        && parameter.as_parameter_declaration().type_.get().is_none()
                        && let Some((start, end)) = bounds(file, parameter)
                    {
                        let implicit = callback.kind() == SyntaxKind::ArrowFunction
                            && bounds(file, *callback)
                                .is_some_and(|(begin, _)| !file.text()[begin..start].contains('('));
                        if implicit {
                            insert(&mut edits, start, "(");
                        }
                        insert(
                            &mut edits,
                            end,
                            format!(": {ty}{}", if implicit { ")" } else { "" }),
                        );
                    }
                }
                _ => {}
            }
        }
        aliases.push_str(&layouts.aliases(&nodes, &edits));
        if !aliases.is_empty() {
            insert(&mut edits, source.len(), format!("\n{aliases}\n"));
        }
        Ok((edits, errors))
    }

    fn assignment_edits(
        &mut self,
        source: &str,
        globals: &str,
    ) -> Result<(Vec<Edit>, Vec<Diagnostic>)> {
        let id = self.load(source, globals)?;
        let snapshot = self.session.snapshot_data(id)?;
        let program = snapshot.get_program(&ID(self.project.clone()))?;
        let file = program
            .get_source_file(INPUT)
            .ok_or_else(|| error("script AST unavailable"))?;
        let context = Context::background();
        let mut checker = program.get_type_checker_for_file_exclusive(&context, file);
        let mut edits = Vec::new();
        let mut diagnostics = Vec::new();
        let all_nodes = nodes(file);
        let top: Vec<_> = all_nodes
            .iter()
            .copied()
            .filter(|&node| at_top_level(node))
            .collect();
        if !directive(file, "I know this is a no-op script")
            && !top.iter().any(|node| match node.kind() {
                SyntaxKind::PropertyAccessExpression
                | SyntaxKind::ElementAccessExpression
                | SyntaxKind::CallExpression
                | SyntaxKind::NewExpression
                | SyntaxKind::TaggedTemplateExpression
                | SyntaxKind::ThrowStatement
                | SyntaxKind::DeleteExpression => true,
                SyntaxKind::BinaryExpression => tsrs_ast::is_assignment_operator(
                    node.as_binary_expression().operator_token.kind(),
                ),
                SyntaxKind::PrefixUnaryExpression => matches!(
                    node.as_prefix_unary_expression().operator,
                    SyntaxKind::PlusPlusToken | SyntaxKind::MinusMinusToken
                ),
                SyntaxKind::PostfixUnaryExpression => true,
                _ => false,
            })
        {
            diagnostics.push(record(file, file.as_node(), "SCRIPT_NO_OP",
                "Script has no top-level operation. Use the \"I know this is a no-op script\" directive to allow it."));
        }
        if !directive(file, "I intentionally allow unawaited Promises") {
            let handled = top
                .iter()
                .copied()
                .filter(|node| node.kind() == SyntaxKind::Identifier && promise_handled(*node))
                .filter_map(|node| checker.get_symbol_at_location_exported(node))
                .collect::<Vec<_>>();
            for node in top
                .iter()
                .copied()
                .filter(|node| node.kind() == SyntaxKind::CallExpression)
            {
                if promise_handled(node) || {
                    let callee = node.as_call_expression().expression;
                    callee.kind() == SyntaxKind::PropertyAccessExpression && {
                        let access = callee.as_property_access_expression();
                        key(access.name) == Some("then") && {
                            let ty = checker.get_type_at_location(access.expression);
                            checker.get_promised_type_of_promise(ty).is_some()
                        }
                    }
                } {
                    continue;
                }
                let ty = checker.get_type_at_location(node);
                if checker.get_promised_type_of_promise(ty).is_none() {
                    continue;
                }
                let mut initializer = node;
                while let Some(parent) = initializer.parent().filter(|parent| {
                    matches!(
                        parent.kind(),
                        SyntaxKind::ParenthesizedExpression
                            | SyntaxKind::AsExpression
                            | SyntaxKind::NonNullExpression
                            | SyntaxKind::SatisfiesExpression
                    )
                }) {
                    initializer = parent;
                }
                let assigned_and_handled = initializer
                    .parent()
                    .filter(|parent| parent.kind() == SyntaxKind::VariableDeclaration)
                    .and_then(|parent| {
                        checker.get_symbol_at_location_exported(
                            parent.as_variable_declaration().name(),
                        )
                    })
                    .is_some_and(|symbol| handled.contains(&symbol));
                if !assigned_and_handled {
                    diagnostics.push(record(file, node, "SCRIPT_UNAWAITED_PROMISE",
                        "Handle this top-level Promise with await or .then(), or declare \"I intentionally allow unawaited Promises\"."));
                }
            }
        }
        for node in all_nodes {
            let kind = node.kind();
            if kind != SyntaxKind::BinaryExpression {
                continue;
            }
            let binary = node.as_binary_expression();
            if !tsrs_ast::is_assignment_operator(binary.operator_token.kind()) {
                continue;
            }
            let left = binary.left;
            let (object, property) = match left.kind() {
                SyntaxKind::PropertyAccessExpression => {
                    let property = left.as_property_access_expression();
                    (property.expression, key(property.name))
                }
                SyntaxKind::ElementAccessExpression => {
                    let property = left.as_element_access_expression();
                    (
                        property.expression,
                        if property.argument_expression.kind() == SyntaxKind::StringLiteral {
                            key(property.argument_expression)
                        } else {
                            None
                        },
                    )
                }
                _ => continue,
            };
            if property.is_some_and(|key| key.starts_with('$')) {
                continue;
            }
            let receiver = checker.get_type_at_location(object);
            if checker
                .get_property_of_type_exported(receiver, "$type")
                .is_none()
                || checker
                    .get_property_of_type_exported(receiver, "$dumpString")
                    .is_none()
            {
                continue;
            }
            let ty = checker.get_type_at_location(left);
            if checker.get_property_of_type_exported(ty, "$type").is_none() {
                continue;
            }
            if binary.operator_token.kind() != SyntaxKind::EqualsToken {
                diagnostics.push(record(
                    file,
                    binary.operator_token,
                    "VALUE_ASSIGNMENT",
                    "C Values require simple assignment or explicit $read/$write",
                ));
                continue;
            }
            let Some((start, end)) = bounds(file, node) else {
                continue;
            };
            let Some((op_start, op_end)) = bounds(file, binary.operator_token) else {
                continue;
            };
            insert(&mut edits, start, "__aidbgAssign(");
            edits.push(Edit {
                start: op_start,
                end: op_end,
                text: ",".into(),
            });
            insert(&mut edits, end, ")");
        }
        if !edits.is_empty() {
            insert(
                &mut edits,
                source.len(),
                format!("\ndeclare const __aidbgAssign: typeof {API}.__assign;\n"),
            );
        }
        Ok((edits, diagnostics))
    }
}

#[test]
fn type_queries_cache_by_origin_and_skip_dynamic_sources() {
    use std::cell::RefCell;
    let mut c = Compiler::new("declare const m:any; declare const dbg:any;").unwrap();
    let seen = RefCell::new(Vec::new());
    let lookup = |origin, name: &str, prefix: &str| {
        seen.borrow_mut().push((origin, prefix.to_owned()));
        if name == "missing" {
            return Err(aidbg_model::ModelError::new(
                aidbg_model::ErrorKind::Ambiguous,
                "ambiguous",
            ));
        }
        Ok(TypeTsDef {
            ty: prefix.to_owned(),
            definitions: format!("type {prefix} = number;"),
        })
    };
    let (_,errors)=c.context_edits("m.fromDwarf('T');m.fromBtf('T');m.fromDwarf('T');try {m.fromDwarf('missing');m.fromDwarf('missing')} catch {}", "",1,lookup).unwrap();
    assert!(errors.is_empty());
    assert_eq!(seen.borrow().len(), 3);
    assert_ne!(seen.borrow()[0].1, seen.borrow()[1].1);
    seen.borrow_mut().clear();
    c.context_edits(
        "dbg['attachBtf']('b');m.fromBtf('T');m.fromDwarf('T');",
        "",
        2,
        lookup,
    )
    .unwrap();
    assert_eq!(seen.borrow().len(), 1);
    assert_eq!(seen.borrow()[0].0, TypeOrigin::Dwarf);
}
