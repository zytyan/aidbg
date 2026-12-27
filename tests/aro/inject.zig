// Imported inside a private copy of aro. One active translation unit per thread.
// Strings lent to Aro's interner and appended member lists live for the whole parse.
const std = @import("std");
const Parser = @import("Parser.zig");
const Symbols = @import("SymbolStack.zig");
const Str = @import("StringInterner.zig");
const Type = @import("Type.zig");
const Tree = @import("Tree.zig");
const PP = @import("Preprocessor.zig");
const Error = @import("Compilation.zig").Error;
const eq = std.mem.eql;

threadlocal var types: std.AutoHashMapUnmanaged(u32, Type) = .empty;
const Pending = struct { id: u32, fields: std.ArrayList(Type.Record.Field) = .empty };
threadlocal var records: std.AutoHashMapUnmanaged(*const Type.Record, Pending) = .empty;
threadlocal var names: std.StringHashMapUnmanaged(?u32) = .empty;
threadlocal var cpp: std.AutoHashMapUnmanaged(u32, []const u8) = .empty;
pub threadlocal var bindings: std.AutoHashMapUnmanaged(u32, []const u8) = .empty;

pub const Reply = extern struct {
    key: [*]const u8, key_len: usize, value: [*]const u8, value_len: usize,
};
threadlocal var replies: ?[]const Reply = null;
pub threadlocal var failed_alignment = false;

// Reset all references before dropping the arena or returning to the caller.
pub fn reset(table: ?[]const Reply) void {
    types = .empty;
    records = .empty;
    names = .empty;
    cpp = .empty;
    bindings = .empty;
    replies = table;
    failed_alignment = false;
}

pub fn qualifiedType(tok: u32) bool {
    return cpp.contains(tok);
}

pub fn receive(alloc: std.mem.Allocator, limit: usize) ![]const u8 {
    const file = std.fs.File.stdin();
    var prefix: [4]u8 = undefined;
    if (try file.readAll(&prefix) != 4) return error.NoInput;
    const n = std.mem.readInt(u32, &prefix, .little);
    if (n > limit) return error.InputLimit;
    const buf = try alloc.alloc(u8, n);
    if (try file.readAll(buf) != n) return error.NoInput;
    return buf;
}

fn query(alloc: std.mem.Allocator, comptime fmt: []const u8, args: anytype) Error![]const u8 {
    if (replies) |table| {
        const key = try std.fmt.allocPrint(alloc, fmt, args);
        for (table) |r| {
            if (eq(u8, key, r.key[0..r.key_len])) return r.value[0..r.value_len];
        }
        return "-";
    }
    const req = try std.fmt.allocPrint(alloc, "? " ++ fmt ++ "\n", args);
    std.fs.File.stdout().writeAll(req) catch return error.FatalError;
    const answer = receive(alloc, 4096) catch return error.FatalError;
    if (eq(u8, answer, "!")) return error.FatalError;
    return answer;
}

// Some compilers omit DW_AT_alignment. Never build a full graph merely to
// answer sizeof. Both Aro layout paths must resolve this before using it.
fn getAlignment(alloc: std.mem.Allocator, id: u32) Error!u32 {
    const n = try num(u32, try query(alloc, "align {d}", .{id}));
    if (n == 0 or n > 1 << 26 or !std.math.isPowerOfTwo(n)) return error.FatalError;
    return n;
}

pub fn alignment(record: *const Type.Record, alloc: std.mem.Allocator) void {
    if (record.type_layout.field_alignment_bits != 0) return;
    const rec = records.get(record) orelse return;
    const n = getAlignment(alloc, rec.id) catch fallback: {
        failed_alignment = true;
        break :fallback 1; // Keep parsing, then reject this translation unit.
    };
    @constCast(record).type_layout.field_alignment_bits = n * 8;
    @constCast(record).type_layout.pointer_alignment_bits = n * 8;
}

fn num(comptime T: type, raw: ?[]const u8) Error!T {
    return std.fmt.parseInt(T, raw orelse return error.FatalError, 10) catch error.FatalError;
}

fn resolve(p: *Parser, id: u32, depth: u8) Error!Type {
    if (types.get(id)) |ty| return ty;
    if (depth > 16) return error.FatalError;
    var parts = std.mem.tokenizeScalar(u8, try query(p.gpa, "shape {d}", .{id}), ' ');
    const kind = parts.next() orelse return error.FatalError;
    var ty: Type = undefined;
    if (eq(u8, kind, "struct") or eq(u8, kind, "union")) {
        const size = try num(u32, parts.next());
        const n = try num(u32, parts.next());
        if (n > 1 << 26 or (n != 0 and !std.math.isPowerOfTwo(n))) return error.FatalError;
        const rec = try Type.Record.create(p.arena, try Str.intern(p.comp, parts.rest()));
        rec.type_layout = .{
            .size_bits = @as(u64, size) * 8,
            .field_alignment_bits = n * 8,
            .pointer_alignment_bits = n * 8,
            .required_alignment_bits = 8,
        };
        rec.fields = &.{};
        ty = .{ .specifier = if (kind[0] == 's') .@"struct" else .@"union", .data = .{ .record = rec } };
        try records.put(p.gpa, rec, .{ .id = id });
    } else if (eq(u8, kind, "ptr")) {
        const child = try p.arena.create(Type);
        child.* = try resolve(p, try num(u32, parts.next()), depth + 1);
        ty = .{ .specifier = .pointer, .data = .{ .sub_type = child } };
    } else {
        inline for (.{ "int", "uint", "char", "uchar", "ulong" }) |s| {
            if (eq(u8, kind, s)) {
                ty = .{ .specifier = @field(Type.Specifier, s) };
                try types.put(p.gpa, id, ty);
                return ty;
            }
        }
        return error.FatalError;
    }
    try types.put(p.gpa, id, ty);
    return ty;
}

// Called only after ordinary C scope lookup misses. Do not install a typedef
// in the current block: an actual local declaration must still be able to hide it.
pub fn lookup(p: *Parser, tok: u32, kind: Symbols.Kind) Error!?Symbols.Symbol {
    const spelling = p.tokSlice(tok);
    const qualified = cpp.get(tok);
    const key = try std.fmt.allocPrint(p.gpa, "{s} {s}", .{
        if (qualified != null) "cpp" else @tagName(kind), qualified orelse spelling,
    });
    const cached = try names.getOrPut(p.gpa, key);
    if (!cached.found_existing) {
        const reply = try query(p.gpa, "name {s}", .{key});
        cached.value_ptr.* = if (eq(u8, reply, "-")) null else try num(u32, reply);
    }
    const id = cached.value_ptr.* orelse {
        if (qualified) |name| {
            const loc = p.pp.tokens.get(tok).loc;
            const src = p.comp.getSource(loc.id);
            const pos = src.lineCol(loc);
            std.debug.print("{s}:{d}:{d}: unknown C++ type '{s}'\n", .{ src.path, pos.line_no, pos.col, name });
            return error.FatalError;
        }
        return null;
    };
    return .{ .name = try Str.intern(p.comp, spelling), .ty = try resolve(p, id, 0), .tok = tok, .kind = kind, .val = .{} };
}

// Append only. Member expression nodes already constructed by Aro store indices.
pub fn field(p: *Parser, record: *const Type.Record, tok: u32) Error!bool {
    const info = records.get(record) orelse return false;
    const spelling = p.tokSlice(tok);
    const reply = try query(p.gpa, "field {d} {s}", .{ info.id, spelling });
    if (eq(u8, reply, "-")) return false;
    var parts = std.mem.tokenizeScalar(u8, reply, ' ');
    const ty = try resolve(p, try num(u32, parts.next()), 0);
    const offset = try num(u64, parts.next());
    const bits = try num(u32, parts.next());
    const width = if (bits != 0) bits else ty.bitSizeof(p.comp) orelse return error.FatalError;
    const total = record.type_layout.size_bits;
    if (offset > total or width > total - offset or record.fields.len >= 1024) return error.FatalError;
    // resolve() can grow the record map, so obtain a mutable entry only now.
    const fields = &records.getPtr(record).?.fields;
    try fields.append(p.arena, .{
        .name = try Str.intern(p.comp, spelling),
        .name_tok = tok,
        .ty = ty,
        .bit_width = if (bits == 0) null else bits,
        .layout = .{ .offset_bits = offset, .size_bits = width },
    });
    @constCast(record).fields = fields.items;
    return true;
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
    const src = pp.comp.getSource(loc.id);
    const pos = src.lineCol(loc);
    std.debug.print("{s}:{d}:{d}: invalid debugger declaration\n", .{ src.path, pos.line_no, pos.col });
    return error.InvalidExtension;
}

// Work on expanded tokens, preserving original locations for diagnostics. MVP
// grammar: one extern object, optional C++ type spelling, optional module+RVA.
pub fn extensions(pp: *PP) !void {
    const ids = pp.tokens.items(.id);
    if (ids.len > 65536) return error.TokenLimit;
    var nesting: usize = 0;
    for (ids) |id| switch (id) {
        .l_paren, .l_bracket, .l_brace => {
            nesting += 1;
            if (nesting > 128) return error.NestingLimit;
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
        if (ids[i] != .keyword_extern) continue;
        const start = i + 1;
        var end = start;
        while (end < ids.len and ids[end] != .semicolon and ids[end] != .eof) : (end += 1) {}
        var at = start;
        while (at < end and !eq(u8, text(pp, at), "@")) : (at += 1) {}
        const is_cpp = start < at and ids[start] == .string_literal and eq(u8, text(pp, start), "\"C++\"");
        if (!is_cpp and at == end) continue;
        if (at < start + 2 or ids[at - 1] != .identifier or end >= ids.len or ids[end] != .semicolon) return bad(pp, i);
        for (ids[start..at]) |id| if (id == .comma or id == .equal or id == .l_paren) return bad(pp, i);
        if (is_cpp) {
            var stop = at - 1;
            while (stop > start + 1 and ids[stop - 1] == .asterisk) stop -= 1;
            if (stop <= start + 1 or ids[start + 1] != .identifier) return bad(pp, start);
            const name = try joined(pp, start + 1, stop);
            if (std.mem.indexOf(u8, name, "::") == null) return bad(pp, start);
            try cpp.put(pp.gpa, out + 1, name);
            keep[start] = false;
            @memset(keep[start + 2 .. stop], false);
        }
        if (at != end) {
            const binding = try joined(pp, at + 1, end);
            const plus = std.mem.indexOfScalar(u8, binding, '+') orelse return bad(pp, at);
            if (plus == 0 or !std.mem.startsWith(u8, binding[plus + 1 ..], "0x")) return bad(pp, at);
            for (binding[0..plus]) |ch| if (!std.ascii.isAlphanumeric(ch) and std.mem.indexOfScalar(u8, "_.-", ch) == null) return bad(pp, at);
            _ = std.fmt.parseInt(u64, binding[plus + 1 ..], 0) catch return bad(pp, at);
            const loc = try locations.getOrPut(pp.gpa, text(pp, at - 1));
            if (loc.found_existing and !eq(u8, loc.value_ptr.*, binding)) return bad(pp, at);
            loc.value_ptr.* = binding;
            var name_tok = out;
            for (keep[i .. at - 1]) |k| name_tok += @intFromBool(k);
            try bindings.put(pp.gpa, name_tok, binding);
            @memset(keep[at..end], false);
        }
    }
    var len: u32 = 0;
    var expansion: usize = 0;
    const indices = pp.expansion_entries.items(.idx);
    for (keep, 0..) |k, idx| {
        if (expansion < indices.len and indices[expansion] == idx) {
            if (!k) return bad(pp, idx);
            indices[expansion] = len;
            expansion += 1;
        }
        if (k) {
            pp.tokens.set(len, pp.tokens.get(idx));
            len += 1;
        }
    }
    pp.tokens.len = len;
}
