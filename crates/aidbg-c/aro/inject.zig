//! Hooks in the private Aro copy. Rust owns the type snapshot. Only numeric
//! handles and by-value facts cross back to Zig, never a pointer into a graph.
const std = @import("std");
const Parser = @import("Parser.zig");
const Symbols = @import("SymbolStack.zig");
const Str = @import("StringInterner.zig");
const Type = @import("Type.zig");
const Tree = @import("Tree.zig");
const PP = @import("Preprocessor.zig");
const Error = @import("Compilation.zig").Error;
const eq = std.mem.eql;
pub const header = @import("headers.zig").get;
pub const output = @import("headers.zig").output;

const Pending = struct {
    id: u32,
    fields: std.ArrayList(Type.Record.Field) = .empty,
    initializer: ?*Type.Record = null,
    batch: ?bool = null,
};
pub threadlocal var refs: std.AutoHashMapUnmanaged(u32, u32) = .empty;
pub threadlocal var ranges: std.AutoHashMapUnmanaged(Tree.NodeIndex, [2]u32) = .empty;
threadlocal var types: std.AutoHashMapUnmanaged(u32, Type) = .empty;
threadlocal var records: std.AutoHashMapUnmanaged(*const Type.Record, Pending) = .empty;
threadlocal var names: std.StringHashMapUnmanaged(?u32) = .empty;
threadlocal var cpp: std.AutoHashMapUnmanaged(u32, []const u8) = .empty;
pub threadlocal var bindings: std.AutoHashMapUnmanaged(u32, []const u8) = .empty;
pub const Scope = enum { pause_one, pause_some, pause_all, member };
pub threadlocal var blocks: std.AutoHashMapUnmanaged(Tree.NodeIndex, Scope) = .empty;
pub threadlocal var locals: std.AutoHashMapUnmanaged(u32, u64) = .empty;
pub threadlocal var site: []const u8 = "";
pub threadlocal var failure: ?enum { local, control } = null;
pub threadlocal var bad_offset: u32 = 0;
pub threadlocal var failed_alignment = false;
pub threadlocal var failed_initializer = false;
threadlocal var context: ?*anyopaque = null;
threadlocal var previous: std.StringHashMapUnmanaged(void) = .empty;
threadlocal var current_source: @import("Source.zig").Id = .generated;

pub fn reset(ctx: ?*anyopaque) void {
    refs = .empty;
    ranges = .empty;
    types = .empty;
    records = .empty;
    names = .empty;
    cpp = .empty;
    bindings = .empty;
    blocks = .empty;
    locals = .empty;
    site = "";
    failure = null;
    bad_offset = 0;
    failed_alignment = false;
    failed_initializer = false;
    context = ctx;
    previous = .empty;
}

// Anonymous records normally get a new identity at each definition. Replaying
// *exactly* the same expanded file-scope type in another request refers to
// the declaration already parsed in the session prelude. Everything else,
// including a changed field or qualifier, goes through normal C diagnostics.
pub fn declarations(alloc: std.mem.Allocator, source: @import("Source.zig").Id, prelude: []const u8) !void {
    current_source = source;
    var lines = std.mem.tokenizeScalar(u8, prelude, '\n');
    while (lines.next()) |line| try previous.put(alloc, line, {});
}

pub fn repeatType(p: *Parser) !bool {
    if (previous.count() == 0 or p.pp.tokens.items(.loc)[p.tok_i].id != current_source) return false;
    switch (p.tok_ids[p.tok_i]) {
        .keyword_typedef, .keyword_struct, .keyword_union, .keyword_enum => {},
        else => return false,
    }
    var buf: std.ArrayList(u8) = .empty;
    var braces: usize = 0;
    var i = p.tok_i;
    while (i < p.tok_ids.len) : (i += 1) {
        if (buf.items.len != 0) try buf.append(p.gpa, ' ');
        try buf.appendSlice(p.gpa, declSpelling(i,p.tokSlice(i)));
        switch (p.tok_ids[i]) {
            .l_brace => braces += 1,
            .r_brace => braces -|= 1,
            .semicolon => if (braces == 0) {
                if (!previous.contains(buf.items)) return false;
                p.tok_i = i + 1;
                return true;
            },
            .eof => break,
            else => {},
        }
    }
    return false;
}

const Fact = extern struct {
    id: u32 = 0, kind: u32 = 0, flags: u32 = 0, size: u32 = 0,
    alignment: u32 = 0, bits: u32 = 0, offset: u64 = 0,
};
extern fn aidbg_type_query(ctx: *anyopaque, op: u32, id: u32, name: [*]const u8, len: usize, fact: *Fact) u32;
extern fn aidbg_initializer_names(ctx: *anyopaque, id: u32, out: [*]u8, len: usize) u32;
fn query(op: u32, id: u32, name: []const u8) Error!?Fact {
    var f = Fact{};
    return switch (aidbg_type_query(context.?, op, id, name.ptr, name.len, &f)) {
        0 => null,
        1 => f,
        else => error.FatalError,
    };
}

pub fn invalid(p: *Parser, reason: @TypeOf(failure)) error{FatalError} {
    failure = reason;
    bad_offset = p.pp.tokens.get(p.tok_i).loc.byte_offset;
    return error.FatalError;
}

// An exact positive condition narrows the type search. Actual event matching
// uses the typed AST and the worker still validates each variable at its PC.
pub fn enterBranch(p: *Parser, start: u32, end: u32) void {
    if (end != start+5 or p.tok_ids[start] != .identifier or !eq(u8,p.tokSlice(start),"aidbg_hit") or
        p.tok_ids[start+1] != .l_paren or p.tok_ids[start+2] != .string_literal or
        p.tok_ids[start+3] != .r_paren) return;
    const literal = p.tokSlice(start+2);
    if (literal.len >= 2 and literal[0] == '"' and std.mem.indexOfScalar(u8,literal,'\\') == null)
        site = literal[1..literal.len-1];
}

pub fn frameType(p: *Parser, tok: u32) Error!Type {
    const ids = p.tok_ids;
    var first = tok-1;
    while (first >= 3 and ids[first-3] == .identifier and ids[first-2] == .identifier and
        ids[first-1] == .semicolon and eq(u8,p.tokSlice(first-3),"target_local")) first -= 3;
    var names_buf: std.ArrayList(u8) = .empty;
    try names_buf.appendSlice(p.gpa,site);
    try names_buf.append(p.gpa,0);
    try names_buf.appendSlice(p.gpa,p.tokSlice(tok));
    // Only immediately consecutive declarations share a lexical intersection.
    var i = first;
    while (i+2 < ids.len and ids[i] == .identifier and ids[i+1] == .identifier and
        ids[i+2] == .semicolon and eq(u8,p.tokSlice(i),"target_local")) : (i+=3) {
        if (i+1 == tok) continue;
        try names_buf.append(p.gpa,0);
        try names_buf.appendSlice(p.gpa,p.tokSlice(i+1));
    }
    bad_offset = p.pp.tokens.get(tok).loc.byte_offset;
    const fact = try query(8,bad_offset,names_buf.items) orelse return error.FatalError;
    var ty = try resolve(p,fact.id,0,"");
    ty.qual.@"const" = true;
    try locals.put(p.gpa,tok,fact.offset);
    return ty;
}

pub fn qualified(tok: u32) bool {
    return cpp.contains(tok);
}
pub fn declSpelling(tok: u32, token: []const u8) []const u8 {
    return cpp.get(tok) orelse token;
}
pub fn injected(rec: *const Type.Record) bool {
    return records.contains(rec);
}
pub fn mayBatch(rec: *const Type.Record) ?bool {
    const pending = records.getPtr(rec) orelse return null;
    if (pending.batch) |answer| return answer;
    const fact = (query(7,pending.id,"") catch null) orelse return false;
    pending.batch = fact.flags == 1;
    return pending.batch;
}
fn validAlign(n: u32) bool {
    return n <= 1 << 26 and std.math.isPowerOfTwo(n);
}
// A member access or sizeof need not require a complete record alignment.
pub fn alignment(record: *const Type.Record, _: std.mem.Allocator) void {
    if (record.type_layout.field_alignment_bits != 0) return;
    const rec = records.get(record) orelse return;
    const reply = query(6, rec.id, "") catch null;
    const n = if (reply) |f| f.alignment else 0;
    if (!validAlign(n)) failed_alignment = true;
    const bits = if (validAlign(n)) n * 8 else 8;
    @constCast(record).type_layout.field_alignment_bits = bits;
    @constCast(record).type_layout.pointer_alignment_bits = bits;
}

fn resolve(p: *Parser, id: u32, depth: u8, name: []const u8) Error!Type {
    if (types.get(id)) |ty| return ty;
    if (depth > 48) return error.FatalError;
    const f = try query(4,id,"") orelse return error.FatalError;
    var ty: Type = undefined;
    switch (f.kind) {
        1, 2 => {
            if (f.alignment != 0 and !validAlign(f.alignment)) return error.FatalError;
            const tag = if (name.len != 0) name else try std.fmt.allocPrint(p.gpa, "__aidbg_record_{d}", .{id});
            const rec = try Type.Record.create(p.arena, try Str.intern(p.comp, tag));
            rec.type_layout = .{
                .size_bits = @as(u64, f.size) * 8,
                .field_alignment_bits = f.alignment * 8,
                .pointer_alignment_bits = f.alignment * 8,
                .required_alignment_bits = 8,
            };
            rec.fields = &.{};
            ty = .{ .specifier = if (f.kind == 1) .@"struct" else .@"union", .data = .{ .record = rec } };
            try records.put(p.gpa,rec,.{ .id = id });
        },
        3 => {
            const child = try p.arena.create(Type);
            child.* = try resolve(p,f.id,depth+1,"");
            ty = .{ .specifier = .pointer, .data = .{ .sub_type = child } };
        },
        4 => {
            const arr = try p.arena.create(Type.Array);
            arr.* = .{ .len = f.size, .elem = try resolve(p,f.id,depth+1,"") };
            ty = .{ .specifier = .array, .data = .{ .array = arr } };
        },
        5 => ty = try resolve(p,f.id,depth+1,name),
        // Only classify the pointee for inspecting its address. Indirect
        // calls are rejected in the compiler, even after an explicit cast.
        6 => {
            const func = try p.arena.create(Type.Func);
            func.params = &.{};
            func.return_type = .{ .specifier = .void };
            ty = .{ .specifier = .old_style_func, .data = .{ .func = func } };
        },
        else => {
            const scalars = [_]Type.Specifier{ .void, .bool, .char, .schar, .uchar, .short, .ushort, .int, .uint, .long, .ulong, .long_long, .ulong_long, .float, .double };
            if (f.kind < 10 or f.kind-10 >= scalars.len) return error.FatalError;
            ty = .{ .specifier = scalars[f.kind-10] };
        },
    }
    if (f.flags & 1 != 0) ty.qual.@"const" = true;
    if (f.flags & 2 != 0) ty.qual.@"volatile" = true;
    if (f.flags & 4 != 0) ty.qual.atomic = true;
    try types.put(p.gpa,id,ty);
    return ty;
}

pub fn lookup(p: *Parser, tok: u32, kind: Symbols.Kind) Error!?Symbols.Symbol {
    const spelling = p.tokSlice(tok);
    const full = cpp.get(tok);
    const name = full orelse spelling;
    const op: u32 = if (full != null) 3 else switch (kind) {
        .typedef => 0, .@"struct" => 1, .@"union" => 2, else => return null,
    };
    const key = try std.fmt.allocPrint(p.gpa,"{d} {s}",.{op,name});
    const cached = try names.getOrPut(p.gpa,key);
    bad_offset = p.pp.tokens.get(tok).loc.byte_offset;
    if (!cached.found_existing)
        cached.value_ptr.* = if (try query(op,0,name)) |f| f.id else null;
    const id = cached.value_ptr.* orelse {
        if (full != null) return error.FatalError;
        // Match the parser's bare struct names, keeping real typedefs first.
        if (kind == .typedef) return lookup(p, tok, .@"struct");
        return null;
    };
    return .{ .name = try Str.intern(p.comp, spelling), .ty = try resolve(p,id,0,name), .tok = tok, .kind = kind, .val = .{} };
}

fn member(p: *Parser, record: *const Type.Record, tok: u32, name: []const u8, f: Fact) Error!Type.Record.Field {
    const ty = try resolve(p,f.id,0,"");
    const width: u64 = if (f.bits != 0) f.bits else ty.bitSizeof(p.comp) orelse return error.FatalError;
    const total = record.type_layout.size_bits;
    if (f.offset > total or width > total - f.offset) return error.FatalError;
    return .{
        .name = try Str.intern(p.comp,name), .name_tok = tok, .ty = ty,
        .bit_width = if (f.bits == 0) null else f.bits,
        .layout = .{ .offset_bits = f.offset, .size_bits = width },
    };
}

pub fn field(p: *Parser, record: *const Type.Record, tok: u32) Error!bool {
    const info = records.get(record) orelse return false;
    bad_offset = p.pp.tokens.get(tok).loc.byte_offset;
    const name = p.tokSlice(tok);
    const f = try query(5,info.id,name) orelse return false;
    if (record.fields.len >= 8192) return error.FatalError;
    const item = try member(p,record,tok,name,f);
    // Appending preserves indices of expressions already parsed. resolve may
    // grow records, so take the mutable entry only after resolving the type.
    const fields = &records.getPtr(record).?.fields;
    try fields.append(p.arena,item);
    @constCast(record).fields = fields.items;
    return true;
}

// An earlier expression may have requested the last field first. Never
// reorder that table: already parsed member expressions hold indices into it.
// Give brace conversion its own ordered view, cached for this translation unit.
pub fn initializer(p: *Parser, ty: Type) Error!?Type {
    const record = ty.getRecord() orelse return null;
    const info = records.get(record) orelse return null;
    const tok = p.tok_i;
    bad_offset = p.pp.tokens.get(tok).loc.byte_offset;
    var view = ty.canonicalize(.standard);
    if (info.initializer) |ready| {
        view.data.record = ready;
        return view;
    }
    errdefer failed_initializer = true;
    if (!ty.is(.@"struct")) return error.FatalError;
    const buf = try p.arena.alloc(u8,16384);
    const n = aidbg_initializer_names(context.?,info.id,buf.ptr,buf.len);
    if (n == 0 or n > buf.len) return error.FatalError;
    var labels = std.mem.tokenizeScalar(u8,buf[0..n],0);
    var fields: std.ArrayList(Type.Record.Field) = .empty;
    var end: u64 = 0;
    while (labels.next()) |label| {
        const f = try query(5,info.id,label) orelse return error.FatalError;
        const item = try member(p,record,tok,label,f);
        if (!item.ty.isScalar() or item.ty.qual.atomic or item.layout.offset_bits < end)
            return error.FatalError;
        end = item.layout.offset_bits + item.layout.size_bits;
        try fields.append(p.arena,item);
    }
    const copy = try p.arena.create(Type.Record);
    copy.* = record.*;
    copy.fields = fields.items;
    records.getPtr(record).?.initializer = copy;
    view.data.record = copy;
    return view;
}

fn text(pp: *PP, i: usize) []const u8 {
    const tok = pp.tokens.get(i);
    return tok.id.lexeme() orelse pp.comp.locSlice(tok.loc);
}

fn joined(pp: *PP, start: usize, end: usize) ![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    for (start..end) |i| try buf.appendSlice(pp.gpa, text(pp, i));
    return buf.items;
}

fn bad(pp: *PP, i: usize) error{InvalidExtension} {
    const loc = pp.tokens.get(i).loc;
    bad_offset = loc.byte_offset;
    return error.InvalidExtension;
}

fn scopeLen(pp: *PP, i: usize, limit: usize) usize {
    if (i >= limit) return 0;
    const ids = pp.tokens.items(.id);
    if (ids[i] == .colon_colon) return 1;
    if (ids[i] == .colon and i+1 < limit and ids[i+1] == .colon) return 2;
    return 0;
}

fn badType(pp: *PP, i: usize) error{InvalidQualifiedType} {
    bad_offset = pp.tokens.get(i).loc.byte_offset;
    return error.InvalidQualifiedType;
}

// A qualified name denotes a type already present in the target. Consume
// exactly the type, leaving qualifiers, declarators, casts and sizeof to C.
fn qualifiedEnd(pp: *PP, start: usize, limit: usize) !?usize {
    const ids = pp.tokens.items(.id);
    if (start >= limit or ids[start] != .identifier) return null;
    var i = start+1;
    while (true) {
        const scope = scopeLen(pp,i,limit);
        if (scope == 0) break;
        i += scope;
        if (i >= limit or ids[i] != .identifier) return badType(pp,start);
        i += 1;
        if (i < limit and ids[i] == .angle_bracket_left) {
            var depth: usize = 1;
            i += 1;
            while (depth != 0) : (i += 1) {
                if (i >= limit) return badType(pp,start);
                switch (ids[i]) {
                    .angle_bracket_left => depth += 1,
                    .angle_bracket_right => depth -= 1,
                    .angle_bracket_angle_bracket_right => {
                        if (depth < 2) return badType(pp,i);
                        depth -= 2;
                    },
                    .semicolon, .l_brace, .r_brace, .eof => return badType(pp,start),
                    else => {},
                }
            }
        }
    }
    return if (i == start+1) null else i;
}

// Work on expanded tokens, preserving source locations for diagnostics.
// Record a qualified type at its first token for SymbolStack. Explicit
// linkage and @module+RVA apply only to their own extern declaration.
pub fn extensions(pp: *PP) !void {
    const ids = pp.tokens.items(.id);
    if (ids.len > 65536) return error.TokenLimit;
    var nesting: usize = 0;
    for (ids) |id| switch (id) {
        .l_paren, .l_bracket, .l_brace => {
            nesting += 1;
            if (nesting > 256) return error.NestingLimit;
        },
        .r_paren, .r_bracket, .r_brace => nesting -|= 1,
        else => {},
    };
    const keep = try pp.gpa.alloc(bool, ids.len);
    @memset(keep, true);
    var i: usize = 0;
    var out: u32 = 0;
    var locations: std.StringHashMapUnmanaged([]const u8) = .empty;
    while (i < ids.len) : (i += 1) {
        if (!keep[i]) continue;
        defer out += 1;
        if (ids[i] == .identifier and i+1 < ids.len and keep[i+1]) {
            if (try qualifiedEnd(pp,i,ids.len)) |stop| {
                try cpp.put(pp.gpa,out,try joined(pp,i,stop));
                @memset(keep[i+1..stop],false);
            }
        }
        if (ids[i] != .keyword_extern) continue;
        var start = i + 1;
        // Pasting a single C-linkage prototype from a C++ header is
        // equivalent to the same C declaration. Preserve the extern token.
        if (start < ids.len and ids[start] == .string_literal and eq(u8, text(pp, start), "\"C\"")) {
            keep[start] = false;
            start += 1;
        }
        var end = start;
        while (end < ids.len and ids[end] != .semicolon and ids[end] != .eof) : (end += 1) {}
        var at = start;
        while (at < end and !eq(u8, text(pp, at), "@")) : (at += 1) {}
        const explicit_cpp = start < at and ids[start] == .string_literal and eq(u8, text(pp, start), "\"C++\"");
        if (!explicit_cpp and at == end) continue;
        var begin = start + @as(usize,@intFromBool(explicit_cpp));
        while (begin < at and (ids[begin] == .keyword_const or ids[begin] == .keyword_volatile)) begin += 1;
        const cpp_end = try qualifiedEnd(pp,begin,at);
        if (explicit_cpp and cpp_end == null) return bad(pp,start);
        if (at < start + 2 or end >= ids.len or ids[end] != .semicolon) return bad(pp, i);
        // Keep array dimensions in the C declaration. Record the binding
        // against the name token, including for a multidimensional array.
        var tail = at;
        while (tail > start and ids[tail - 1] == .r_bracket) {
            tail -= 1;
            while (tail > start and ids[tail - 1] != .l_bracket) tail -= 1;
            if (tail <= start) return bad(pp,i);
            tail -= 1;
        }
        if (tail < start+2 or ids[tail-1] != .identifier) return bad(pp,i);
        const ident = tail-1;
        for (ids[(cpp_end orelse start)..at]) |id| {
            if (id == .comma or id == .equal or id == .l_paren) return bad(pp, i);
        }
        if (cpp_end) |type_end| {
            var stop = ident;
            while (stop > begin and (ids[stop-1] == .asterisk or ids[stop-1] == .keyword_const or ids[stop-1] == .keyword_volatile)) stop -= 1;
            if (stop != type_end) return bad(pp, start);
            const name = try joined(pp, begin, stop);
            try cpp.put(pp.gpa, out + 1 + @as(u32,@intCast(begin-start)) - @as(u32,@intFromBool(explicit_cpp)), name);
            if (explicit_cpp) keep[start] = false;
            @memset(keep[begin+1 .. stop], false);
        }
        if (at != end) {
            const binding = try joined(pp, at + 1, end);
            const plus = std.mem.indexOfScalar(u8, binding, '+') orelse return bad(pp, at);
            if (plus == 0 or !std.mem.startsWith(u8, binding[plus + 1 ..], "0x")) return bad(pp, at);
            for (binding[0..plus]) |ch| if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "_.-", ch) == null) return bad(pp, at);
            _ = std.fmt.parseInt(u64, binding[plus + 1 ..], 0) catch return bad(pp, at);
            const loc = try locations.getOrPut(pp.gpa, text(pp, ident));
            if (loc.found_existing and !eq(u8, loc.value_ptr.*, binding)) return bad(pp, at);
            loc.value_ptr.* = binding;
            var name_tok = out;
            for (keep[i .. ident]) |k| name_tok += @intFromBool(k);
            try bindings.put(pp.gpa, name_tok, binding);
            @memset(keep[at..end], false);
        }
    }
    var len: u32 = 0;
    var expansion: usize = 0;
    var kept_expansions: usize = 0;
    const indices = pp.expansion_entries.items(.idx);
    const locs = pp.expansion_entries.items(.locs);
    for (keep, 0..) |k, idx| {
        if (expansion < indices.len and indices[expansion] == idx) {
            // A macro can spell an entire qualified type or an RVA. Keep
            // expansion locations only for tokens that reach the parser.
            if (k) {
                indices[kept_expansions] = len;
                locs[kept_expansions] = locs[expansion];
                kept_expansions += 1;
            } else {
                Tree.TokenWithExpansionLocs.free(locs[expansion], pp.gpa);
            }
            expansion += 1;
        }
        if (k) {
            pp.tokens.set(len, pp.tokens.get(idx));
            len += 1;
        }
    }
    pp.tokens.len = len;
    pp.expansion_entries.len = kept_expansions;
}
