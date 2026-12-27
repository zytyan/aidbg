
// Embedded into the pinned parser by build.rs. These are statements and a
// declaration, not macros. In particular they don't create an else or loop.
const debugger = @import("inject.zig");

fn debugOperand(p: *Parser, args: *std.ArrayList(NodeIndex)) Error!void {
    var arg = try p.assignExpr();
    try arg.expect(p);
    try arg.lvalConversion(p);
    if (!arg.ty.isInt()) return debugger.invalid(p, .control);
    try arg.saveValue(p);
    try args.append(p.gpa, arg.node);
}

fn debugBlock(p: *Parser) Error!?NodeIndex {
    if (p.tok_ids[p.tok_i] != .identifier) return null;
    const start = p.tok_i;
    const name = p.tokSlice(start);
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
                try p.debugOperand(&args);
                if (kind == .pause_one or p.eatToken(.comma) == null) break;
            }
            if (p.eatToken(.r_paren) == null) return debugger.invalid(p, .control);
        }
        if (p.eatToken(.comma) == null) return debugger.invalid(p, .control);
    }
    try p.debugOperand(&args);
    if (p.eatToken(.r_paren) == null or p.tok_ids[p.tok_i] != .l_brace)
        return debugger.invalid(p, .control);
    try args.append(p.gpa, (try p.compoundStmt(false, null)) orelse return debugger.invalid(p, .control));
    const node = try p.addNode(.{
        .tag = .compound_stmt,
        .data = .{ .range = try p.addList(args.items) },
        .loc = @enumFromInt(start),
    });
    try debugger.blocks.put(p.gpa, node, kind);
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
