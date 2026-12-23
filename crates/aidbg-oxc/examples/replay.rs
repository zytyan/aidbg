//! Read local JSONL over stdin. Emit decisions and JavaScript syntax status without execution.
use aidbg_model::{TypeOrigin, TypeTsDef};
use aidbg_oxc::compiler::Compiler;
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;
use serde_json::{Value, json};
use std::io::{self, BufRead};

#[path = "../../aidbg-protocol/src/script_types.rs"]
mod script_types;

fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let layouts: Value = match std::env::args().nth(1) {
        Some(path) => serde_json::from_slice(&std::fs::read(path)?)?,
        None => Value::Null,
    };
    let c = Compiler::new(&format!(
        "{}\n{}",
        script_types::declarations(),
        script_types::NODE_DECLARATIONS
    ))?;
    for line in io::stdin().lock().lines() {
        let row: Value = serde_json::from_str(&line?)?;
        let src = row["src"].as_str().ok_or("missing src")?;
        let result = c.check(src, |queries| {
            Ok(queries
                .iter()
                .map(|(origin, name, _)| {
                    if !matches!(origin, TypeOrigin::Dwarf | TypeOrigin::Auto) {
                        return None;
                    }
                    let fields = layouts.get(name)?.as_object()?;
                    let mut members = String::new();
                    for (key, ty) in fields {
                        let desc = match ty.as_str()? {
                            "pointer" => "Type.Pointer<Type.Base<unknown>>",
                            "number" => "Type.Scalar<number>",
                            "bigint" => "Type.Scalar<bigint>",
                            _ => "Type.Base<unknown>",
                        };
                        members.push_str(&format!("{}:{desc};", json!(key)));
                    }
                    Some(TypeTsDef {
                        ty: format!("Type.Aggregate<{{{members}}}>"),
                        definitions: String::new(),
                    })
                })
                .collect())
        })?;
        let valid = result.erased.as_ref().is_some_and(|js| {
            let arena = Allocator::default();
            Parser::new(&arena, js, SourceType::mjs())
                .parse()
                .diagnostics
                .is_empty()
        });
        println!(
            "{}",
            json!({"id":row["id"],"ok":result.diagnostics.is_empty(),"valid":valid,
            "skipped":result.skipped,"errors":result.diagnostics})
        );
    }
    Ok(())
}
