
// Embedded into the pinned parser by build.rs. These are statements and a
// declaration. Event blocks and bounded iterators introduce a loop.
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
    if (waiting or std.mem.eql(u8,name,"aidbg_breakpoint") or std.mem.eql(u8,name,"aidbg_software_breakpoint")
        or std.mem.eql(u8,name,"aidbg_watchpoint") or std.mem.eql(u8,name,"target_signal")
        or std.mem.eql(u8,name,"aidbg_catch_syscall") or std.mem.eql(u8,name,"aidbg_return"))
        return try p.debugProbe(name,waiting);
    if (std.mem.eql(u8,name,"aidbg_iter")) return try p.debugIter();
    if (std.mem.eql(u8,name,"aidbg_frame")) return try p.debugFrame();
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
    const previous_frame = debugger.selected_frame;
    const was_loop = p.in_loop;
    if (reason != .iter) {
        debugger.site = block.entry;
        debugger.selected_frame = reason == .frame;
    }
    // Parse even a misplaced entry as a loop body. The enclosing statement
    // check can then point to the missing timeout instead of blaming break.
    if (reason == .probe or reason == .iter) p.in_loop = true;
    defer {
        debugger.site = previous_site;
        debugger.selected_frame = previous_frame;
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

fn debugSiteName(p: *Parser) ?[]const u8 {
    if (p.tok_ids[p.tok_i] != .string_literal) return null;
    const literal = p.tokSlice(p.tok_i);
    if (literal.len <= 2 or literal.len > 1026 or literal[0] != '"' or
        std.mem.indexOfScalar(u8, literal, '\\') != null) return null;
    return literal[1 .. literal.len - 1];
}

fn debugAddress(p: *Parser, args: *std.ArrayList(NodeIndex)) Error!void {
    var arg = try p.assignExpr();
    try arg.expect(p);
    try arg.lvalConversion(p);
    if (!arg.ty.isInt() and !arg.ty.isPtr()) return debugger.invalid(p, .probe);
    try arg.saveValue(p);
    try args.append(p.gpa, arg.node);
}

fn debugProbe(p: *Parser, op: []const u8, waiting: bool) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p, .probe);
    var args: std.ArrayList(NodeIndex) = .empty;
    var block = debugger.Block{ .kind = .bp_group, .op = op };
    if (!waiting) {
        if (std.mem.eql(u8,op,"target_signal") or std.mem.eql(u8,op,"aidbg_catch_syscall")) {
            try p.debugOperand(&args, .probe);
            if (std.mem.eql(u8,op,"aidbg_catch_syscall")) {
                if (p.eatToken(.comma) == null) return debugger.invalid(p, .probe);
                try p.debugOperand(&args, .probe);
            }
        } else if (std.mem.eql(u8,op,"aidbg_watchpoint")) {
            try p.debugAddress(&args);
            for (0..2) |_| {
                if (p.eatToken(.comma) == null) return debugger.invalid(p, .probe);
                try p.debugOperand(&args, .probe);
            }
        } else {
            // A single literal can narrow DWARF lookup while parsing the body.
            // Other expressions are evaluated once when entering the group.
            if (p.debugSiteName()) |site| {
                const next = p.tok_ids[p.tok_i+1];
                if ((next == .comma or next == .r_paren) and !std.mem.eql(u8,op,"aidbg_return"))
                    block.entry = site;
            }
            try p.debugAddress(&args);
        }
        block.kind = if (p.eatToken(.comma) != null) .bp_single else .bp_site;
    }
    if (block.kind != .bp_site) try p.debugOperand(&args, .probe);
    return p.debugBody(start, block, &args, .probe);
}

fn debugFrame(p:*Parser) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p,.frame);
    var args: std.ArrayList(NodeIndex) = .empty;
    try p.debugOperand(&args,.frame);
    var block = debugger.Block{ .kind = .select_frame };
    if (p.eatToken(.comma) != null) {
        block.entry = p.debugSiteName() orelse return debugger.invalid(p,.frame);
        p.tok_i += 1;
    }
    return p.debugBody(start,block,&args,.frame);
}

fn debugIter(p:*Parser) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p,.iter);
    const item = (try p.eatIdentifier()) orelse return debugger.invalid(p,.iter);
    const sep = (try p.eatIdentifier()) orelse return debugger.invalid(p,.iter);
    const source = (try p.eatIdentifier()) orelse return debugger.invalid(p,.iter);
    if (!std.mem.eql(u8,p.tokSlice(sep),"in") or p.eatToken(.l_paren) == null) return debugger.invalid(p,.iter);
    const frames = std.mem.eql(u8,p.tokSlice(source),"aidbg_frames");
    if (!frames and !std.mem.eql(u8,p.tokSlice(source),"aidbg_threads")) return debugger.invalid(p,.iter);
    var args: std.ArrayList(NodeIndex) = .empty;
    if (frames) try p.debugOperand(&args,.iter);
    if (p.eatToken(.r_paren) == null) return debugger.invalid(p,.iter);
    const name = if (frames) "aidbg_frame_info" else "aidbg_thread_info";
    const sym = p.syms.lookup(try StrInt.intern(p.comp,name),.vars) orelse return debugger.invalid(p,.iter);
    if (sym.kind != .typedef or !sym.ty.isRecord()) return debugger.invalid(p,.iter);
    var ty = sym.ty;
    ty.qual.@"const" = true;
    try p.syms.pushScope(p);
    defer p.syms.popScope();
    const node = try p.addNode(.{
        .tag = .@"var", .ty = ty, .data = .{ .decl = .{ .name = item, .node = .none } },
        .loc = @enumFromInt(item),
    });
    try p.syms.defineSymbol(p, try StrInt.intern(p.comp,p.tokSlice(item)),ty,item,node,.{},false);
    try args.append(p.gpa,node);
    return p.debugBody(start,.{ .kind=if (frames) .iter_frames else .iter_threads },&args,.iter);
}
