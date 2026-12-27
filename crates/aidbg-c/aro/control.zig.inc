
// Embedded into the pinned parser by build.rs. These are statements and a
// declaration. Only wait and breakpoint blocks introduce a loop.
const debugger = @import("inject.zig");

fn debugOperand(p: *Parser, args: *std.ArrayList(NodeIndex), reason: debugger.Failure) Error!void {
    var arg = try p.assignExpr();
    try arg.expect(p);
    try arg.lvalConversion(p);
    if (!arg.ty.isInt()) return debugger.invalid(p, reason);
    try arg.saveValue(p);
    try args.append(p.gpa, arg.node);
}

fn debugBlock(p: *Parser) Error!?NodeIndex {
    if (p.tok_ids[p.tok_i] != .identifier) return null;
    const start = p.tok_i;
    const name = p.tokSlice(start);
    const waiting = std.mem.eql(u8, name, "aidbg_wait");
    if (waiting or std.mem.eql(u8, name, "aidbg_breakpoint")) return try p.debugProbe(waiting);
    const member = std.mem.eql(u8, name, "aidbg_thread");
    if (!member and !std.mem.eql(u8, name, "aidbg_pause")) return null;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p, .control);
    var kind: debugger.Scope = .member;
    var args: std.ArrayList(NodeIndex) = .empty;
    if (!member) {
        if (p.tok_ids[p.tok_i] != .identifier) return debugger.invalid(p, .control);
        const scope = p.tokSlice(p.tok_i);
        kind = if (std.mem.eql(u8, scope, "one")) .pause_one
            else if (std.mem.eql(u8, scope, "some")) .pause_some
            else if (std.mem.eql(u8, scope, "all")) .pause_all
            else return debugger.invalid(p, .control);
        p.tok_i += 1;
        if (kind != .pause_all) {
            if (p.eatToken(.l_paren) == null or p.tok_ids[p.tok_i] == .r_paren)
                return debugger.invalid(p, .control);
            while (true) {
                try p.debugOperand(&args, .control);
                if (kind == .pause_one or p.eatToken(.comma) == null) break;
            }
            if (p.eatToken(.r_paren) == null) return debugger.invalid(p, .control);
        }
        if (p.eatToken(.comma) == null) return debugger.invalid(p, .control);
    }
    try p.debugOperand(&args, .control);
    return try p.debugBody(start, .{ .kind = kind }, &args, .control);
}

fn debugBody(p: *Parser, start: u32, block: debugger.Block, args: *std.ArrayList(NodeIndex), reason: debugger.Failure) Error!NodeIndex {
    if (p.eatToken(.r_paren) == null or p.tok_ids[p.tok_i] != .l_brace)
        return debugger.invalid(p, reason);
    // Only the entry body has a known DWARF frame. Save both parser contexts
    // across the compound statement, including syntax errors and nested loops.
    const previous_site = debugger.site;
    const was_loop = p.in_loop;
    debugger.site = block.entry;
    // Parse even a misplaced entry as a loop body. The enclosing statement
    // check can then point to the missing timeout instead of blaming break.
    if (reason == .probe) p.in_loop = true;
    defer {
        debugger.site = previous_site;
        p.in_loop = was_loop;
    }
    try args.append(p.gpa, (try p.compoundStmt(false, null)) orelse return debugger.invalid(p, reason));
    const node = try p.addNode(.{
        .tag = .compound_stmt,
        .data = .{ .range = try p.addList(args.items) },
        .loc = @enumFromInt(start),
    });
    try debugger.blocks.put(p.gpa, node, block);
    return node;
}

fn debugLocal(p: *Parser) Error!bool {
    if (p.tok_ids[p.tok_i] != .identifier or !std.mem.eql(u8, p.tokSlice(p.tok_i), "target_local")) return false;
    if (p.func.ty == null or p.tok_ids[p.tok_i+1] != .identifier or p.tok_ids[p.tok_i+2] != .semicolon)
        return debugger.invalid(p, .local);
    const tok = p.tok_i+1;
    const ty = try debugger.frameType(p, tok);
    const node = try p.addNode(.{
        .tag = .@"var", .ty = ty, .data = .{ .decl = .{ .name = tok, .node = .none } },
        .loc = @enumFromInt(tok),
    });
    try p.syms.defineSymbol(p, try StrInt.intern(p.comp, p.tokSlice(tok)), ty, tok, node, .{}, false);
    try p.decl_buf.append(node);
    p.tok_i += 3;
    return true;
}

fn debugProbe(p: *Parser, waiting: bool) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p, .probe);
    var args: std.ArrayList(NodeIndex) = .empty;
    var block = debugger.Block{ .kind = .bp_group };
    if (!waiting) {
        const tok = p.eatToken(.string_literal) orelse return debugger.invalid(p, .probe);
        const literal = p.tokSlice(tok);
        if (literal.len <= 2 or literal.len > 1026 or literal[0] != '"' or
            std.mem.indexOfScalar(u8, literal, '\\') != null) return debugger.invalid(p, .probe);
        block.entry = literal[1 .. literal.len - 1];
        block.kind = if (p.eatToken(.comma) != null) .bp_single else .bp_site;
    }
    if (block.kind != .bp_site) try p.debugOperand(&args, .probe);
    return p.debugBody(start, block, &args, .probe);
}
