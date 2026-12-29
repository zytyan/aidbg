//! Aro ships as Zig sources. Apply the debugger hooks to a private copy, never
//! to the installed toolchain. A changed parser requires an explicit review.
use sha2::{Digest, Sha256};
use std::{env, fs, path::Path, process::Command};

fn copy(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let out = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy(&entry.path(), &out);
        } else if entry.path().extension().is_some_and(|s| s == "zig") {
            fs::copy(entry.path(), out).unwrap();
        }
    }
}

fn source(dir: &Path, file: &str, hash: &str) -> String {
    let text = fs::read_to_string(dir.join(file)).unwrap();
    let actual = Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(actual, hash, "{file} changed, expected Zig 0.15.2");
    text
}

fn edit(s: &mut String, old: &str, new: &str) {
    assert_eq!(s.matches(old).count(), 1, "Aro hook moved: {old}");
    *s = s.replace(old, new);
}

// Restrict all preprocessor file lookups, including probes, to virtual headers.
fn replace_body(s: &mut String, name: &str, body: &str) {
    let f = s.find(&format!("pub fn {name}(")).unwrap();
    let start = f + s[f..].find(" {\n").unwrap()+3;
    let end = start + s[start..].find("\n}").unwrap();
    s.replace_range(start..end, body);
}

fn patch(root: &Path) {
    let dir = &root.join("aro");
    // UZi/UWi (e.g. bswap32/64) must preserve the unsigned prefix when
    // choosing a native width. The pinned frontend overwrites it with int.
    let mut builtins=source(dir,"Builtins.zig","4d9a30ec9f699a7c67c1724a171fee05d04eda47b261cf2fb33ecf7c33781377");
    for width in [32,64] {
        edit(&mut builtins,&format!("builder.specifier = specForSize(comp, {width});"),
            &format!("builder.combine(undefined, specForSize(comp, {width}), 0) catch unreachable;"));
    }
    fs::write(dir.join("Builtins.zig"),builtins).unwrap();
    let mut syms = source(dir, "SymbolStack.zig", "25da0a117baa39178bc7165bd713268f2fc832f4ef147e8dc2a7dab6554345df");
    edit(&mut syms,"fn lookup(s: *SymbolStack,","pub fn lookup(s: *SymbolStack,");
    edit(&mut syms,
        "const prev = s.lookup(name, .vars) orelse s.lookup(name, .tags) orelse return null;",
        r#"if (@import("inject.zig").qualified(name_tok)) return @import("inject.zig").lookup(p, name_tok, .typedef);
    const prev = s.lookup(name, .vars) orelse s.lookup(name, .tags) orelse
        return if (no_type_yet) null else @import("inject.zig").lookup(p, name_tok, .typedef);"#);
    // Aro already resolves a struct tag as a type for error recovery. Keep
    // that resolution (including ordinary-name shadowing) as a C extension.
    edit(&mut syms, "            try p.errStr(.must_use_struct, name_tok, p.tokSlice(name_tok));\n", "");
    edit(&mut syms,
        "const prev = (if (next_tok_id == .semicolon) s.get(name, .tags) else s.lookup(name, .tags)) orelse return null;",
        r#"const prev = (if (next_tok_id == .semicolon) s.get(name, .tags) else s.lookup(name, .tags)) orelse
        return if (next_tok_id == .semicolon or kind == .keyword_enum) null else
            @import("inject.zig").lookup(p, name_tok, if (kind == .keyword_struct) .@"struct" else .@"union");"#);
    fs::write(dir.join("SymbolStack.zig"), syms).unwrap();
    let mut parser = source(dir,"Parser.zig","fa07f30f9677fb46b00759672c443002538dea3eb21e3a211ceb991245cd2829");
    // extern T a[] names the array itself. Let the expression parser apply
    // array-to-pointer conversion at each use, just as for a sized array.
    edit(&mut parser, ".incomplete_array => {\n                init_d.d.ty.decayArray();\n                break :incomplete;\n            },",
        ".incomplete_array => break :incomplete,");
    edit(&mut parser, "if (record_ty.hasField(field_name)) return;",
        r#"if (record_ty.hasField(field_name)) return;
    if (try @import("inject.zig").field(p, record_ty, field_name_tok)) return;"#);
    // After an object declarator, let the normal C initializer consume the
    // braces with or without '='. Never consume a function definition here.
    edit(&mut parser, "if (p.eatToken(.equal)) |eq| init: {",
        r#"const direct_list = p.tok_ids[p.tok_i] == .l_brace and
        decl_spec.storage_class != .typedef and decl_spec.storage_class != .@"extern" and
        !init_d.d.ty.isFunc() and !c23_auto and !auto_type;
    const initializer_tok = if (direct_list) p.tok_i else p.eatToken(.equal);
    if (initializer_tok) |eq| init: {"#);
    edit(&mut parser, "init_d.initializer = init_list_expr;",
        "init_d.initializer = init_list_expr;\n        try init_list_expr.saveValue(p);");
    edit(&mut parser,"_ = try p.initializerItem(&il, init_ty);",
        r#"if (try @import("inject.zig").initializer(p, init_ty)) |view| {
        _ = try p.initializerItem(&il, view);
        const value = try p.convertInitList(il, view);
        return .{ .ty = init_ty, .node = value };
    }
    _ = try p.initializerItem(&il, init_ty);"#);
    // Aro only retains selected folded values. Preserve both operands of a
    // comma expression so a folded RHS cannot erase a call or a volatile LHS.
    edit(&mut parser, "lhs.val = rhs.val;\n        lhs.ty = rhs.ty;\n        try lhs.bin(p, .comma_expr, rhs, comma);",
        r#"if (!p.in_macro) {
            try lhs.saveValue(p);
            try rhs.saveValue(p);
        }
        lhs.val = rhs.val;
        lhs.ty = rhs.ty;
        try lhs.bin(p, .comma_expr, rhs, comma);"#);
    // A numeric pointer constant is the address, never the loaded value.
    // Preserve cv-qualifiers until the subsequent lvalue conversion.
    edit(&mut parser,"operand.ty.qual = .{};\n            try operand.un(p, .deref_expr, tok);",
        "if (!p.in_macro) try operand.saveValue(p);\n            operand.val = .{};\n            try operand.un(p, .deref_expr, tok);");
    // Unary operators can discard the unfolded floating operand.
    edit(&mut parser, ".tag = .float_literal, .ty = ty, .data = undefined, .loc = @enumFromInt(tok_i) }),\n        .val = val,\n    };",
        ".tag = .float_literal, .ty = ty, .data = undefined, .loc = @enumFromInt(tok_i) }),\n        .val = val,\n    };\n    if (!p.in_macro) try p.value_map.put(res.node, val);");
    // Do not parse a compound literal's type twice. Type names may contain
    // a record definition and the first parse already installed its tag.
    edit(&mut parser,"// Compound literal; handled in unExpr\n            p.tok_i = l_paren;\n            break :cast_expr;",
        r#"var res = try p.compoundLiteralTail(l_paren, .compound_literal_expr, ty);
            while (true) {
                const suffix = try p.suffixExpr(res);
                if (suffix.empty(p)) break;
                res = suffix;
            }
            return res;"#);
    edit(&mut parser,"if (ty.isFunc()) {\n        try p.err(.func_init);",
        r#"return p.compoundLiteralTail(l_paren, tag, ty);
}

fn compoundLiteralTail(p: *Parser, l_paren: TokenIndex, tag: Tree.Tag, ty: Type) Error!Result {
    if (ty.isFunc()) {
        try p.err(.func_init);"#);
    edit(&mut parser,"if (d.constexpr) |_| {\n        // TODO error if not constexpr\n    }\n    try init_list_expr.un(p, tag, l_paren);",
        "try init_list_expr.saveValue(p);\n    try init_list_expr.un(p, tag, l_paren);");
    edit(&mut parser, "if (sym.val.is(.int, p.comp)) {",
        r#"try @import("inject.zig").refs.put(p.gpa, name_tok, sym.tok);
                if (sym.val.is(.int, p.comp)) {"#);
    edit(&mut parser, "if (try p.parseOrNextDecl(decl)) continue;\n        if (p.eatToken(.keyword_extension))",
        r#"if (try @import("inject.zig").repeatType(&p)) continue;
        const before = p.tok_i;
        const count = p.decl_buf.items.len;
        if (try p.parseOrNextDecl(decl)) {
            if (p.decl_buf.items.len > count)
                try @import("inject.zig").ranges.put(p.gpa, p.decl_buf.items[p.decl_buf.items.len-1], .{before, p.tok_i});
            continue;
        }
        if (p.eatToken(.keyword_extension))"#);
    edit(&mut parser, "fn decl(p: *Parser) Error!bool {\n    _ = try p.pragma();",
        "fn decl(p: *Parser) Error!bool {\n    _ = try p.pragma();\n    if (try p.debugLocal()) return true;");
    edit(&mut parser, "fn stmt(p: *Parser) Error!NodeIndex {",
        "fn stmt(p: *Parser) Error!NodeIndex {\n    if (try p.debugBlock()) |node| return node;");
    edit(&mut parser, "fn primaryExpr(p: *Parser) Error!Result {",
        "fn primaryExpr(p: *Parser) Error!Result {\n    if (p.tok_ids[p.tok_i] == .identifier and std.mem.eql(u8,p.tokSlice(p.tok_i),\"aidbg_run_in_target\")) return p.debugTargetCall();");
    // Keep ordinary argument checking, then parse each read-only operand in
    // the lexical environment of the call, while Aro still has its symbols.
    edit(&mut parser, "fn callExpr(p: *Parser, lhs: Result) Error!Result {",
        "fn callExpr(p: *Parser, lhs: Result) Error!Result {\n    if (debugger.query_pos != null) return debugger.invalid(p,.query_write);");
    edit(&mut parser, "return call_expr.finish(p, ty, list_buf_top, arg_count);",
        r#"const result = try call_expr.finish(p, ty, list_buf_top, arg_count);
    if (arg_count == 1 and !p.in_macro and lhs.node != .none) {
        if (p.getNode(lhs.node,.decl_ref_expr)) |ref| {
            const tok = p.nodes.items(.data)[@intFromEnum(ref)].decl_ref;
            if (std.mem.eql(u8,p.tokSlice(tok),"aidbg_gdb"))
                try p.debugGdb(tok,result.node,p.list_buf.items[list_buf_top+1]);
        }
    }
    return result;"#);
    // Only an otherwise unbound value can refer to a DWARF enumerator.
    // Never replace tokens in a declaration, field, macro or function call.
    let implicit_call = "if (p.tok_ids[p.tok_i] == .l_paren and !p.comp.langopts.standard.atLeast(.c23)) {";
    edit(&mut parser, implicit_call, &format!(r#"if (!p.in_macro and p.tok_ids[p.tok_i] != .l_paren) {{
                if (debugger.query_pos != null) {{
                    if (try debugger.queryName(p,name_tok)) |ty| {{
                        const node = try p.addNode(.{{ .tag = .decl_ref_expr, .ty = ty,
                            .data = .{{ .decl_ref = name_tok }}, .loc = @enumFromInt(name_tok) }});
                        return .{{ .node = node, .ty = ty }};
                    }}
                }}
                if (try debugger.enumerator(p, name_tok)) |item| {{
                    const node = try p.addNode(.{{ .tag = .enumeration_ref, .ty = item.ty,
                        .data = .{{ .decl_ref = name_tok }}, .loc = @enumFromInt(name_tok) }});
                    try p.value_map.put(node, item.val);
                    return .{{ .node = node, .ty = item.ty, .val = item.val }};
                }}
            }}
            {implicit_call}"#));
    // Do not discard a constant sizeof when an enclosing expression isn't folded.
    edit(&mut parser, "try res.un(p, .sizeof_expr, tok);",
        "try res.un(p, .sizeof_expr, tok);\n            if (!p.in_macro and res.val.opt_ref != .none) try p.value_map.put(res.node, res.val);");
    // Like 0UL, 0s is a complete zero followed by a suffix. Aro would
    // otherwise consume the only digit as an octal prefix.
    edit(&mut parser, "const prefix = NumberPrefix.fromString(buf);",
        "const prefix: NumberPrefix = if (buf[0] == '0' and debugUnits.has(buf[1..])) .decimal else NumberPrefix.fromString(buf);");
    edit(&mut parser, "const is_float = (exponent.len > 0 or frac.len > 0);",
        "const is_float = (exponent.len > 0 or frac.len > 0);\n    if (!is_float) { if (debugUnits.get(suffix_str)) |scale| return p.debugDuration(prefix, int_part, scale, tok_i); }");
    parser.push_str(include_str!("aro/control.zig.inc"));
    fs::write(dir.join("Parser.zig"), parser).unwrap();
    for [file, hash, marker] in [
        ["Type.zig","04206cbe6a694282a6270fede89ab9e7a95e94f92cd1a4ceafe0606f701b324e",
         "pub fn alignof(ty: Type, comp: *const Compilation) u29 {"],
        ["record_layout.zig","f6cb01ef7cb7371b508733a0efe2138533705418356e0f4fb6faa464bc1cb518",
         "fn computeLayout(ty: Type, comp: *const Compilation) TypeLayout {"]
    ] {
        let mut text = source(dir,file,hash);
        edit(&mut text,marker,&format!("{marker}\n    if (ty.getRecord()) |rec| @import(\"inject.zig\").alignment(rec, comp.gpa);"));
        fs::write(dir.join(file),text).unwrap();
    }
    let mut comp = source(dir,"Compilation.zig","633fd17645f3cb33acfc1bb2201c2efb39ba71ff81452b34ec11e7fa41efebb0");
    replace_body(&mut comp,"hasInclude",r#"    _ = comp; _ = includer_token_source; _ = include_type;
    return which == .first and @import("inject.zig").header(filename) != null;"#);
    replace_body(&mut comp,"findEmbed",r#"    _ = comp; _ = filename; _ = includer_token_source; _ = include_type; _ = limit;
    return null;"#);
    replace_body(&mut comp,"findInclude",r#"    _ = includer_token; _ = include_type;
    if (which != .first) return null;
    const text = @import("inject.zig").header(filename) orelse return null;
    return comp.addSourceFromBuffer(filename, text) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };"#);
    fs::write(dir.join("Compilation.zig"),comp).unwrap();
    let mut diagnostics = fs::read_to_string(dir.join("Diagnostics.zig")).unwrap();
    edit(&mut diagnostics, "const MsgWriter = struct {", "pub const MsgWriter = struct {");
    fs::write(dir.join("Diagnostics.zig"),diagnostics).unwrap();
    fs::copy("aro/inject.zig",dir.join("inject.zig")).unwrap();
    fs::copy("aro/headers.zig",dir.join("headers.zig")).unwrap();
    // Use the exact same ABI numbers as the event decoder. Never include
    // syscall headers from the machine running the cross compiler.
    let mut syscalls=String::from("#ifndef __AIDBG_SYSCALL_H\n#define __AIDBG_SYSCALL_H\n");
    for arch in ["aarch64","x86_64"]{
        let path=format!("../aidbg-engine/src/script/session/syscalls-{arch}.tsv");
        println!("cargo:rerun-if-changed={path}");
        syscalls.push_str(&format!("#ifdef __{arch}__\n"));
        for line in fs::read_to_string(path).unwrap().lines().filter(|l|!l.starts_with('#')){
            let mut fields=line.split('\t');
            let nr=fields.next().unwrap().parse::<u32>().unwrap();
            let name=fields.next().unwrap();
            syscalls.push_str(&format!("#define SYS_{name} {nr}\n"));
        }
        syscalls.push_str("#endif\n");
    }
    syscalls.push_str("#endif\n");
    fs::write(dir.join("syscall.h"),syscalls).unwrap();
    let main = root.join("aro.zig");
    let mut text = fs::read_to_string(&main).unwrap();
    text.push_str("\npub const inject = @import(\"aro/inject.zig\");\n");
    fs::write(main,text).unwrap();
}

fn main() {
    println!("cargo:rerun-if-env-changed=ZIG");
    println!("cargo:rerun-if-env-changed=ZIG_LIB_DIR");
    println!("cargo:rerun-if-changed=aro");
    let zig = env::var_os("ZIG").unwrap_or_else(|| "zig".into());
    let info = Command::new(&zig).arg("env").output().expect("aidbg-server needs Zig 0.15.2 on PATH");
    let info = String::from_utf8(info.stdout).unwrap();
    let field = |key: &str| info.lines().find(|l| l.trim().starts_with(key)).and_then(|l|l.split('"').nth(1));
    assert_eq!(field(".version ="), Some("0.15.2"), "aidbg-server requires Zig 0.15.2");
    let source = Path::new(field(".lib_dir =").unwrap()).join("compiler/aro");
    println!("cargo:rerun-if-changed={}", source.display());
    let out = env::var_os("OUT_DIR").unwrap();
    let out = Path::new(&out);
    let aro = out.join("aro");
    copy(&source, &aro);
    patch(&aro);
    let target = format!("{}-linux-{}", env::var("CARGO_CFG_TARGET_ARCH").unwrap(), env::var("CARGO_CFG_TARGET_ENV").unwrap());
    let mut command = Command::new(zig);
    if env::var_os("ZIG_GLOBAL_CACHE_DIR").is_none() {
        command.env("ZIG_GLOBAL_CACHE_DIR",out.join("global"));
    }
    let status = command.args(["build-lib","-O","ReleaseSafe","-fstrip","-fPIC","-fcompiler-rt","-lc","-target",&target,
                 "--dep","aro","-Mroot=aro/translate.zig"])
        .arg(format!("-Maro={}",aro.join("aro.zig").display()))
        .arg(format!("-femit-bin={}",out.join("libaidbg_aro.a").display()))
        .arg("--cache-dir").arg(out.join("zig-cache")).status().unwrap();
    assert!(status.success(),"Aro compiler build failed");
    println!("cargo:rustc-link-search=native={}",out.display());
    println!("cargo:rustc-link-lib=static=aidbg_aro");
}
