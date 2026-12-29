
// Embedded into the pinned parser by build.rs. These are statements and a
// declaration. Event blocks and bounded iterators introduce a loop.
const debugger = @import("inject.zig");

// Let Aro check the original call, including its prototype, conversions and
// return type. Only the outer call is marked. Its arguments keep normal C
// evaluation (including short circuiting and unevaluated sizeof operands).
fn debugTargetCall(p: *Parser) Error!Result {
    if (debugger.query_pos != null) return debugger.invalid(p,.query_write);
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null or p.tok_ids[p.tok_i] == .r_paren)
        return debugger.invalid(p, .target_call);
    var res = try p.assignExpr();
    try res.expect(p);
    if (p.eatToken(.r_paren) == null) return debugger.invalid(p, .target_call);
    var node = res.node;
    while (p.nodes.items(.tag)[@intFromEnum(node)] == .paren_expr)
        node = p.nodes.items(.data)[@intFromEnum(node)].un;
    switch (p.nodes.items(.tag)[@intFromEnum(node)]) {
        .call_expr, .call_expr_one => {},
        else => return debugger.invalid(p, .target_call),
    }
    if (debugger.target_calls.contains(node)) return debugger.invalid(p, .target_call);
    try debugger.target_calls.put(p.gpa, node, {});
    return res;
}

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
    if (std.mem.eql(u8,name,"aidbg_listen")) return try p.debugListen();
    if (std.mem.eql(u8,name,"aidbg_breakpoint") or std.mem.eql(u8,name,"aidbg_timeout")
        or std.mem.eql(u8,name,"aidbg_software_breakpoint") or std.mem.eql(u8,name,"aidbg_wait"))
        return debugger.invalid(p,.probe);
    if (debugEvent(name)) return try p.debugProbe(name,false);
    if (std.mem.eql(u8,name,"aidbg_foreach")) return try p.debugIter();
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
    // Like for, foreach takes one C statement. Stop scopes still require braces.
    if (p.eatToken(.r_paren) == null or (reason != .iter and p.tok_ids[p.tok_i] != .l_brace))
        return debugger.invalid(p, reason);
    // Preserve the enclosing frame and loop across nested statements and errors.
    const previous_site = debugger.site;
    const previous_frame = debugger.selected_frame;
    const had_frame = debugger.has_frame;
    const was_loop = p.in_loop;
    if (reason != .iter) {
        debugger.site = block.entry;
        debugger.selected_frame = reason == .frame;
        debugger.has_frame = switch (block.kind) {
            .pause_one, .member, .select_frame, .bp_single, .bp_site => true,
            else => false,
        };
    }
    if (reason == .probe or reason == .iter) p.in_loop = true;
    defer {
        debugger.site = previous_site;
        debugger.selected_frame = previous_frame;
        debugger.has_frame = had_frame;
        p.in_loop = was_loop;
    }
    try args.append(p.gpa, try p.stmt());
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

fn debugEvent(name: []const u8) bool {
    return std.mem.eql(u8,name,"aidbg_watchpoint") or std.mem.eql(u8,name,"target_signal")
        or std.mem.eql(u8,name,"aidbg_catch_syscall") or std.mem.eql(u8,name,"aidbg_return");
}

// Only direct arms are legal. Parse their bodies as ordinary C blocks, so
// break/continue, declarations and nested loops keep their C meaning.
fn debugListen(p: *Parser) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    var block = debugger.Block{ .kind = .bp_group };
    if (p.eatToken(.l_paren) != null) {
        if (p.tok_ids[p.tok_i] != .identifier or !std.mem.eql(u8,p.tokSlice(p.tok_i),"once"))
            return debugger.invalid(p,.probe);
        block.op = "once";
        p.tok_i += 1;
        if (p.eatToken(.r_paren) == null) return debugger.invalid(p,.probe);
    }
    if (p.eatToken(.l_brace) == null) return debugger.invalid(p,.probe);
    var arms: std.ArrayList(NodeIndex) = .empty;
    var timeout = false;
    while (p.eatToken(.r_brace) == null) {
        if (p.eatToken(.semicolon) != null) continue;
        if (p.tok_ids[p.tok_i] != .identifier) return debugger.invalid(p,.probe);
        const op = p.tokSlice(p.tok_i);
        if (std.mem.eql(u8,op,"aidbg_timeout")) {
            if (timeout) return debugger.invalid(p,.timeout);
            timeout = true;
        } else if (!std.mem.eql(u8,op,"aidbg_breakpoint") and !debugEvent(op))
            return debugger.invalid(p,.probe);
        try arms.append(p.gpa, try p.debugProbe(op,true));
    }
    if (arms.items.len <= @intFromBool(timeout)) return debugger.invalid(p,.probe);
    const node = try p.addNode(.{
        .tag = .compound_stmt, .data = .{ .range = try p.addList(arms.items) }, .loc = @enumFromInt(start),
    });
    try debugger.blocks.put(p.gpa,node,block);
    return node;
}

fn debugOptions(p: *Parser, block: *debugger.Block, args: *std.ArrayList(NodeIndex)) Error!void {
    var kind = false;
    while (p.eatToken(.comma) != null) {
        if (p.tok_ids[p.tok_i] != .identifier) return debugger.invalid(p,.options);
        const option = p.tokSlice(p.tok_i);
        p.tok_i += 1;
        if (std.mem.eql(u8,option,"tid")) {
            if (args.items.len != 1 or p.eatToken(.l_paren) == null or p.tok_ids[p.tok_i] == .r_paren)
                return debugger.invalid(p,.options);
            while (true) {
                try p.debugOperand(args,.options);
                if (p.eatToken(.comma) == null) break;
            }
            if (p.eatToken(.r_paren) == null) return debugger.invalid(p,.options);
        } else if (!kind and (std.mem.eql(u8,option,"hardware") or std.mem.eql(u8,option,"software"))) {
            kind = true;
            if (std.mem.eql(u8,option,"software")) block.op = "software";
        } else return debugger.invalid(p,.options);
    }
}

fn debugProbe(p: *Parser, op: []const u8, grouped: bool) Error!NodeIndex {
    const start = p.tok_i;
    p.tok_i += 1;
    if (p.eatToken(.l_paren) == null) return debugger.invalid(p,.probe);
    var args: std.ArrayList(NodeIndex) = .empty;
    var block = debugger.Block{ .kind = if (grouped) .bp_site else .bp_single, .op = op };
    if (std.mem.eql(u8,op,"aidbg_timeout")) {
        block.kind = .bp_timeout;
        try p.debugOperand(&args,.timeout);
    } else if (std.mem.eql(u8,op,"target_signal") or std.mem.eql(u8,op,"aidbg_catch_syscall")) {
        try p.debugOperand(&args,.probe);
        if (std.mem.eql(u8,op,"aidbg_catch_syscall")) {
            if (p.eatToken(.comma) == null) return debugger.invalid(p,.probe);
            try p.debugOperand(&args,.probe);
        }
    } else if (std.mem.eql(u8,op,"aidbg_watchpoint")) {
        try p.debugAddress(&args);
        for (0..2) |_| {
            if (p.eatToken(.comma) == null) return debugger.invalid(p,.probe);
            try p.debugOperand(&args,.probe);
        }
    } else {
        const entry = std.mem.eql(u8,op,"aidbg_breakpoint");
        if (p.debugSiteName()) |site| {
            const next = p.tok_ids[p.tok_i+1];
            if (entry and (next == .comma or next == .r_paren)) block.entry = site;
        }
        try p.debugAddress(&args);
        if (entry) try p.debugOptions(&block,&args);
    }
    if (!grouped) {
        if (p.eatToken(.comma) == null) return debugger.invalid(p,.probe);
        try p.debugOperand(&args,.probe);
    }
    return p.debugBody(start,block,&args,.probe);
}

const debugUnits = std.StaticStringMap(u64).initComptime(.{
    .{"ns",1}, .{"us",1_000}, .{"ms",1_000_000}, .{"s",1_000_000_000},
    .{"min",60_000_000_000}, .{"h",3_600_000_000_000},
});

// Reuse Aro's integer parser (base, separators and overflow diagnostics).
// LP64 uint64_t is unsigned long, including in constant expressions.
fn debugDuration(p: *Parser, prefix: NumberPrefix, digits: []const u8, scale: u64, tok: TokenIndex) Error!Result {
    var res = try p.parseInt(prefix,digits,.UL,tok);
    const value = res.val.toInt(u64,p.comp) orelse return debugger.invalid(p,.duration);
    const ns = std.math.mul(u64,value,scale) catch return debugger.invalid(p,.duration);
    res.val = try Value.int(ns,p.comp);
    if (!p.in_macro) try p.value_map.put(res.node,res.val);
    return res;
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

fn debugGdb(p:*Parser, tok:u32, call:NodeIndex, arg:NodeIndex) Error!void {
    debugger.query_pos = p.pp.tokens.get(tok).loc.byte_offset;
    debugger.query_names = .empty;
    defer debugger.query_pos = null;
    var index = arg;
    while (true) {
        const n = p.nodes.get(@intFromEnum(index));
        switch (n.tag) {
            .implicit_cast => index = n.data.cast.operand,
            .paren_expr => index = n.data.un,
            .string_literal_expr => break,
            else => return debugger.invalid(p,.query_literal),
        }
    }
    const literal = p.value_map.get(index) orelse return debugger.invalid(p,.query_literal);
    if (!literal.is(.bytes,p.comp)) return debugger.invalid(p,.query_literal);
    const bytes = p.comp.interner.get(literal.ref()).bytes;
    if (bytes.len == 0 or bytes[bytes.len-1] != 0) return debugger.invalid(p,.query_literal);
    var offsets = std.mem.zeroes([16]debugger.QueryRange);
    const ranges = try debugger.operands(bytes[0..bytes.len-1],&offsets);
    if (ranges.len == 0) return;
    const args = try p.arena.alloc(debugger.Query,ranges.len);
    const site = debugger.site;
    const selected = debugger.selected_frame;
    defer {
        debugger.site = site;
        debugger.selected_frame = selected;
    }
    var frame:u32 = 0;
    for (ranges,args) |range,*item| {
        if (range.frame != frame) {
            frame = range.frame;
            debugger.query_names = .empty;
            debugger.site = if (frame == 0) site else "";
            debugger.selected_frame = selected or frame != 0;
        }
        item.* = p.debugQueryExpr(bytes[range.start..range.end],range.formatted != 0) catch |failure| switch (failure) {
            error.ParsingFailed => return debugger.invalid(p,.query_expr),
            else => return failure,
        };
    }
    try debugger.query_operands.put(p.gpa,call,args);
}

// Keep the original EOF and give each operand its own EOF. Its tokens are
// never preprocessed as source, and no declaration escapes into the caller.
fn debugQueryExpr(p:*Parser,text:[]const u8,formatted:bool) Error!debugger.Query {
    const start:TokenIndex = @intCast(p.pp.tokens.len);
    const label = try std.fmt.allocPrint(p.arena,"<aidbg_gdb:{d}>",.{start});
    const src = p.comp.addSourceFromBuffer(label,text) catch |failure| switch (failure) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return debugger.invalid(p,.query_expr),
    };
    try debugger.query_sources.put(p.gpa,src.id,debugger.query_pos.?);
    var lexer = Tokenizer{ .buf=src.buf, .source=src.id, .langopts=p.comp.langopts };
    const saved = p.tok_i;
    defer p.tok_i = saved;
    defer p.tok_ids = p.pp.tokens.items(.id);
    while (true) {
        var t = lexer.nextNoWS();
        t.id.simplifyMacroKeyword();
        switch (t.id) {
            .equal, .plus_plus, .minus_minus, .plus_equal, .minus_equal, .asterisk_equal, .slash_equal,
            .percent_equal, .pipe_equal, .ampersand_equal, .caret_equal, .angle_bracket_angle_bracket_left_equal,
            .angle_bracket_angle_bracket_right_equal, .l_brace, .r_brace, .semicolon => return debugger.invalid(p,.query_write),
            .nl => continue,
            else => {},
        }
        try p.pp.addToken(.{ .id=t.id, .loc=.{ .id=t.source, .byte_offset=t.start, .line=t.line } });
        if (t.id == .eof) break;
    }
    p.tok_ids = p.pp.tokens.items(.id);
    p.tok_i = start;
    var values:std.ArrayList(NodeIndex) = .empty;
    while (true) {
        const tok = p.tok_i;
        var value = try p.assignExpr();
        try value.expect(p);
        if (formatted) {
            // The same default argument promotions as an ordinary printf.
            try value.lvalConversion(p);
            if (value.ty.isInt()) try value.intCast(p,value.ty.integerPromotion(p.comp),tok);
            if (value.ty.is(.float)) try value.floatCast(p,.{ .specifier=.double });
        } else {
            var budget:usize = 128;
            try debugger.queryLayout(p,value.ty,0,&budget);
        }
        try value.saveValue(p);
        try values.append(p.arena,value.node);
        if (!formatted or p.eatToken(.comma) == null) break;
    }
    if (p.tok_ids[p.tok_i] != .eof) return debugger.invalid(p,.query_expr);
    return .{ .values=values.items, .formatted=formatted };
}
