const std = @import("std");
const aro = @import("aro");
const Tree = aro.Tree;
const Index = Tree.NodeIndex;
const bridge = aro.inject;
extern fn restrict_compiler() c_int;

// Typed stack IR for the fixture subset. Keep designators
// as addresses until a value is needed, including implicit pointer loads for ->.
const Lower = struct {
    tree: *Tree,
    embedded: bool,
    output: std.ArrayList(u8) = .empty,
    locals: std.ArrayList(struct { spelling: []const u8, key: []const u8 }) = .empty,
    in_function: bool = false,

    fn lookup(self: *Lower, tok: u32) []const u8 {
        const spelling = self.tree.tokSlice(tok);
        var n = self.locals.items.len;
        while (n > 0) {
            n -= 1;
            const local = self.locals.items[n];
            if (std.mem.eql(u8, spelling, local.spelling)) return local.key;
        }
        return spelling;
    }

    fn emit(self: *Lower, comptime fmt: []const u8, args: anytype) !void {
        try self.output.print(self.tree.comp.gpa, fmt ++ "\n", args);
        if (self.output.items.len > 65536) return error.OutputLimit;
    }

    fn unsupported(self: *Lower, index: Index) error{UnsupportedIR} {
        const tree = self.tree;
        if (tree.nodeTok(index)) |tok| {
            const loc = tree.tokens.items(.loc)[tok];
            const src = tree.comp.getSource(loc.id);
            const pos = src.lineCol(loc);
            std.debug.print("{s}:{d}:{d}: ", .{ src.path, pos.line_no, pos.col });
        }
        std.debug.print("unsupported IR node {s}\n", .{@tagName(tree.nodes.items(.tag)[@intFromEnum(index)])});
        return error.UnsupportedIR;
    }

    // Only support discarded update results. The fixture interpreter accepts
    // stores to declared local counters only, never to the captured image.
    fn statement(self: *Lower, i: Index) anyerror!void {
        if (i == .none) return;
        const node = self.tree.nodes.get(@intFromEnum(i));
        if (self.embedded and (node.tag == .call_expr or node.tag == .call_expr_one)) {
            try self.lower(i);
            return self.emit("discard", .{});
        }
        const assign = self.embedded and node.tag == .assign_expr;
        const update = node.tag == .add_assign_expr or assign;
        if (!update and node.tag != .pre_inc_expr and node.tag != .post_inc_expr)
            return self.lower(i);
        const lhs = self.tree.nodes.get(@intFromEnum(if (update) node.data.bin.lhs else node.data.un));
        if (lhs.tag != .decl_ref_expr or !(lhs.ty.is(.uint) or (self.embedded and lhs.ty.is(.int)))) return self.unsupported(i);
        if (update) try self.lower(node.data.bin.rhs) else try self.emit("const 1", .{});
        if (assign) return self.emit("set {s}", .{self.lookup(lhs.data.decl_ref)});
        try self.emit("inc32 {s}", .{self.lookup(lhs.data.decl_ref)});
    }

    fn lower(self: *Lower, i: Index) anyerror!void {
        if (i == .none) return;
        const t = self.tree;
        const node = t.nodes.get(@intFromEnum(i));
        const data = node.data;
        const ty = node.ty;
        // Aro often attaches sizeof's folded value to the enclosing cast.
        if (t.value_map.get(i)) |v| {
            if (ty.isInt()) {
                try self.emit("const {d}", .{v.toInt(u64, t.comp) orelse return self.unsupported(i)});
                return;
            }
        }
        switch (node.tag) {
            .static_assert, .typedef, .fn_proto, .struct_forward_decl, .union_forward_decl, .struct_decl, .struct_decl_two => {},
            .extern_var => {
                const name = t.tokSlice(data.decl.name);
                if (self.embedded) {
                    if ((ty.is(.uint) or ty.is(.int)) and !ty.qual.atomic and data.decl.node == .none) {
                        return self.emit("object extern {s} {s} {s}", .{ name, if (ty.is(.int)) "i32" else "u32", bridge.bindings.get(data.decl.name) orelse "-" });
                    }
                    if (!ty.isArray()) return self.unsupported(i);
                    const elem = ty.elemType();
                    if (ty.qual.atomic or elem.qual.atomic) return self.unsupported(i);
                    try self.emit("array {s} {d} {d}", .{ name, ty.sizeof(t.comp) orelse return self.unsupported(i),
                        @intFromBool(ty.qual.@"volatile" or elem.qual.@"volatile") });
                }
                if (bridge.bindings.get(data.decl.name)) |location| {
                    try self.emit("bind {s} {s}", .{ name, location });
                }
            },
            .fn_def => {
                if (self.embedded and std.mem.eql(u8, t.tokSlice(data.decl.name), "main") and
                    (!ty.returnType().is(.int) or ty.params().len != 0)) return error.BadEntry;
                try self.emit("fn {s}", .{t.tokSlice(data.decl.name)});
                self.in_function = true;
                defer self.in_function = false;
                try self.lower(data.decl.node);
            },
            .compound_stmt_two, .compound_stmt => {
                const mark = self.locals.items.len;
                defer self.locals.shrinkRetainingCapacity(mark);
                if (self.embedded) try self.emit("scope", .{});
                for (t.childNodes(i)) |child| try self.statement(child);
                if (self.embedded) try self.emit("end_scope", .{});
            },
            .for_decl_stmt => {
                const loop = data.forDecl(t);
                if (loop.cond == .none) return self.unsupported(i);
                const mark = self.locals.items.len;
                defer self.locals.shrinkRetainingCapacity(mark);
                if (self.embedded) try self.emit("scope", .{});
                for (loop.decls) |init| try self.lower(init);
                try self.emit("label start{d}", .{@intFromEnum(i)});
                try self.lower(loop.cond);
                try self.emit("jz end{d}", .{@intFromEnum(i)});
                try self.statement(loop.body);
                try self.statement(loop.incr);
                try self.emit("jump start{d}", .{@intFromEnum(i)});
                try self.emit("label end{d}", .{@intFromEnum(i)});
                if (self.embedded) try self.emit("end_scope", .{});
            },
            .if_then_stmt => {
                try self.lower(data.bin.lhs);
                try self.emit("jz end{d}", .{@intFromEnum(i)});
                try self.statement(data.bin.rhs);
                try self.emit("label end{d}", .{@intFromEnum(i)});
            },
            .less_than_expr => {
                if (!t.nodes.items(.ty)[@intFromEnum(data.bin.lhs)].is(.uint)) return self.unsupported(i);
                try self.lower(data.bin.lhs);
                try self.lower(data.bin.rhs);
                try self.emit("ltu", .{});
            },
            .@"var", .static_var => {
                const spelling = t.tokSlice(data.decl.name);
                var name = spelling;
                if (self.embedded and self.in_function) {
                    name = try std.fmt.allocPrint(t.comp.gpa, "{s}${d}", .{ spelling, data.decl.name });
                    try self.locals.append(t.comp.gpa, .{ .spelling = spelling, .key = name });
                }
                if (self.embedded and (!self.in_function or node.tag == .static_var)) {
                    if (!(ty.is(.uint) or ty.is(.int)) or ty.qual.atomic) return self.unsupported(i);
                    var initial: u32 = 0;
                    if (data.decl.node != .none) {
                        const v = t.value_map.get(data.decl.node) orelse return self.unsupported(i);
                        initial = if (ty.is(.int)) @bitCast(v.toInt(i32, t.comp) orelse return self.unsupported(i)) else v.toInt(u32, t.comp) orelse return self.unsupported(i);
                    }
                    const kind: []const u8 = if (self.in_function) "private" else if (node.tag == .static_var) "internal" else "global";
                    return self.emit("object {s} {s} {s} {d}", .{ kind, name, if (ty.is(.int)) "i32" else "u32", initial });
                }
                if (node.tag == .static_var) return self.unsupported(i);
                try self.emit("local {s} {d} {d}", .{ name, ty.sizeof(t.comp) orelse return self.unsupported(i), ty.alignof(t.comp) });
                if (data.decl.node != .none) {
                    try self.lower(data.decl.node);
                    try self.emit("init {s}", .{name});
                }
            },
            .return_stmt => {
                try self.lower(data.un);
                try self.emit("ret", .{});
            },
            .addr_of_expr => {
                if (!self.embedded) return self.lower(data.un);
                const obj = t.nodes.get(@intFromEnum(data.un));
                if (obj.tag != .decl_ref_expr or !obj.ty.is(.uint)) return self.unsupported(i);
                try self.emit("take {s}", .{self.lookup(obj.data.decl_ref)});
            },
            .paren_expr, .deref_expr => try self.lower(data.un),
            .decl_ref_expr => try self.emit("addr {s}", .{self.lookup(data.decl_ref)}),
            .array_access_expr, .add_expr => {
                try self.lower(data.bin.lhs);
                try self.lower(data.bin.rhs);
                if (node.tag == .array_access_expr) {
                    try self.emit("index {d}", .{ty.sizeof(t.comp) orelse return self.unsupported(i)});
                } else if (ty.isInt()) {
                    try self.emit("add {d}", .{ty.bitSizeof(t.comp).?});
                } else return self.unsupported(i);
            },
            .member_access_expr, .member_access_ptr_expr => {
                const base = data.member.lhs;
                try self.lower(base);
                const lhs = t.nodes.items(.ty)[@intFromEnum(base)];
                if (node.tag == .member_access_ptr_expr and lhs.isPtr() and t.isLval(base))
                    try self.emit("read {d} 0", .{lhs.sizeof(t.comp).?});
                const rec = (if (lhs.isPtr()) lhs.elemType() else lhs).getRecord() orelse return self.unsupported(i);
                const field = rec.fields[data.member.index];
                try self.emit("field {d} {d}", .{ field.layout.offset_bits, field.bit_width orelse 0 });
            },
            .implicit_cast, .explicit_cast => {
                try self.lower(data.cast.operand);
                switch (data.cast.kind) {
                    .array_to_pointer, .function_to_pointer, .no_op => {},
                    .int_to_pointer => if (self.embedded) try self.emit("pointer", .{}) else return self.unsupported(i),
                    .lval_to_rval => {
                        if (!ty.isPtr() and !ty.isInt()) return self.unsupported(i);
                        const from = t.nodes.items(.ty)[@intFromEnum(data.cast.operand)];
                        if (self.embedded and from.qual.atomic) return self.unsupported(i);
                        if (self.embedded and from.qual.@"volatile")
                            try self.emit("volatile_read {d} {d}", .{ ty.sizeof(t.comp).?, @intFromBool(ty.isInt() and !ty.isUnsignedInt(t.comp)) })
                        else
                            try self.emit("read {d} {d}", .{ ty.sizeof(t.comp).?, @intFromBool(ty.isInt() and !ty.isUnsignedInt(t.comp)) });
                    },
                    .int_cast => try self.emit("cast {d} {d}", .{ ty.bitSizeof(t.comp).?, @intFromBool(!ty.isUnsignedInt(t.comp)) }),
                    else => return self.unsupported(i),
                }
            },
            .call_expr, .call_expr_one => {
                const children = t.childNodes(i);
                if (self.embedded and children.len == 2) {
                    const callee = self.stripConversions(children[0]);
                    const ref = t.nodes.get(@intFromEnum(callee));
                    if (ref.tag == .decl_ref_expr and std.mem.eql(u8, t.tokSlice(ref.data.decl_ref), "aidbg_arg")) {
                        const arg = self.stripConversions(children[1]);
                        if (t.nodes.items(.tag)[@intFromEnum(arg)] != .string_literal_expr) return error.ExpectedString;
                        const literal = t.value_map.get(arg) orelse return error.ExpectedString;
                        const bytes = t.comp.interner.get(literal.ref()).bytes;
                        if (bytes.len < 2 or bytes[bytes.len - 1] != 0) return error.InvalidKey;
                        const name = bytes[0 .. bytes.len - 1];
                        // Keys in this test's text IR are single ASCII tokens.
                        for (name) |c| if (!(std.ascii.isAlphanumeric(c) or c == '_')) return error.InvalidKey;
                        return self.emit("input {s}", .{name});
                    }
                }
                for (children) |arg| try self.lower(arg);
                try self.emit("call_target {d}", .{children.len - 1});
            },
            else => return self.unsupported(i),
        }
    }

    fn stripConversions(self: *Lower, start: Index) Index {
        var i = start;
        while (true) {
            const node = self.tree.nodes.get(@intFromEnum(i));
            i = switch (node.tag) {
                .implicit_cast => node.data.cast.operand,
                .paren_expr => node.data.un,
                else => return i,
            };
        }
    }
};

fn run() !void {
    if (restrict_compiler() != 0) return error.SandboxUnavailable;
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const input = try bridge.receive(alloc, 32768);
    try std.fs.File.stdout().writeAll(try translate(alloc, input, false));
}

pub fn translate(alloc: std.mem.Allocator, input: []const u8, comptime embedded: bool) ![]const u8 {
    var comp = aro.Compilation.init(alloc, std.fs.cwd());
    defer comp.deinit();
    try comp.addDefaultPragmaHandlers();
    comp.langopts.setEmulatedCompiler(aro.target_util.systemCompiler(comp.target));
    const builtins = try comp.generateBuiltinMacros(.include_system_defines);
    const source = try comp.addSourceFromBuffer("probe.c", input);
    var pp = try aro.Preprocessor.initDefault(&comp);
    defer pp.deinit();
    defer aro.Diagnostics.render(&comp, .no_color);
    try pp.preprocessSources(&.{ source, builtins });
    try bridge.extensions(&pp);
    var tree = try pp.parse();
    defer tree.deinit();
    aro.Diagnostics.render(&comp, .no_color);
    if (comp.diagnostics.errors > 0) return error.InvalidSource;
    var ir = Lower{ .tree = &tree, .embedded = embedded };
    for (tree.root_decls) |root| try ir.lower(root);
    if (bridge.failed_alignment) return error.MissingAlignment;
    return ir.output.items;
}

pub fn main() void {
    run() catch |err| {
        std.debug.print("{s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
}
