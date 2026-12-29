//! Lower Aro nodes into a typed tree in postorder. The sink copies each record
//! synchronously. No arena, token, diagnostics or DWARF pointer escapes parse().
const std = @import("std");
const aro = @import("aro");
const inject = aro.inject;
const Type = aro.Type;
const Tree = aro.Tree;
const Index = Tree.NodeIndex;
const Allocator = std.mem.Allocator;
const eq = std.mem.eql;

const Bytes = extern struct {
    data: [*]const u8, len: usize,
    fn of(value: []const u8) Bytes {
        return .{ .data = value.ptr, .len = value.len };
    }
};
const Ty = extern struct {
    kind: u32 = 0, size: u32 = 0, alignment: u32 = 0, stride: u32 = 0, flags: u32 = 0,
};
const Wire = extern struct {
    tag: Bytes, text: Bytes = Bytes.of(""), detail: Bytes = Bytes.of(""),
    ty: Ty = .{}, pos: u32 = 0, key: u32 = 0, bits: u32 = 0, value: u64 = 0,
    children: ?[*]const u32 = null, count: usize = 0,
};
extern fn aidbg_c_node(ctx: *anyopaque, wire: *const Wire) u32;
extern fn aidbg_c_error(ctx: *anyopaque, pos: u32, msg: Bytes) void;

const Lower = struct {
    ctx: *anyopaque,
    tree: *const Tree,
    alloc: Allocator,
    mapper: aro.TypeMapper,
    source: aro.Source.Id,
    depth: usize = 0,

    fn fail(self: *Lower, pos: u32, reason: []const u8) error{Unsupported} {
        aidbg_c_error(self.ctx,pos, Bytes.of(reason));
        return error.Unsupported;
    }
    fn push(self: *Lower, node: Wire, kids: []const u32) !u32 {
        var wire = node;
        wire.children = kids.ptr;
        wire.count = kids.len;
        const id = aidbg_c_node(self.ctx,&wire);
        if (id == 0) return error.NodeLimit;
        return id;
    }
    fn size(self: *const Lower, t: Type) u32 {
        if (t.is(.void) or t.is(.invalid) or t.isFunc()) return 0;
        return std.math.cast(u32,t.sizeof(self.tree.comp) orelse 0) orelse 0;
    }
    fn qualifiers(ty: Type, depth: u8) u32 {
        if (depth > 32) return 64;
        var flags: u32 = if (ty.qual.@"volatile") 1 else 0;
        if (ty.qual.@"const") flags |= 2;
        if (ty.qual.atomic) flags |= 4;
        if (ty.isArray()) flags |= qualifiers(ty.elemType(),depth+1);
        if (ty.getRecord()) |rec| {
            if (!rec.isIncomplete()) for (rec.fields) |field| {
                if ((qualifiers(field.ty,depth+1) & (1|4|64)) != 0) {
                    flags |= 64;
                    break;
                }
            };
        }
        return flags;
    }
    // Only externally-backed arrays need this extra query. Follow embedded
    // records, never pointees. A lazily injected record's fields are partial.
    fn mayBatch(ty: Type, depth: u8) bool {
        if (depth > 32 or ty.qual.@"volatile" or ty.qual.atomic) return false;
        if (ty.isArray()) return mayBatch(ty.elemType(),depth+1);
        if (ty.getRecord()) |rec| {
            if (inject.mayBatch(rec)) |ok| return ok;
            if (rec.isIncomplete()) return false;
            for (rec.fields) |field| if (!mayBatch(field.ty,depth+1)) return false;
        }
        return true;
    }
    fn describe(self: *const Lower, t: Type, layout: bool) Ty {
        const ty = t.canonicalize(.preserve_quals);
        if (ty.is(.void) or ty.is(.invalid)) return .{};
        var out = Ty{ .size = self.size(ty), .flags = qualifiers(ty,0) };
        out.kind = if (ty.is(.bool)) 1 else if (ty.isInt())
            (if (ty.isUnsignedInt(self.tree.comp)) @as(u32,3) else 2)
        else if (ty.isFloat()) 4 else if (ty.isPtr()) 5 else if (ty.isArray()) 6 else if (ty.isRecord()) 7 else if (ty.isFunc()) 8 else 9;
        if (layout and out.size != 0) out.alignment = t.alignof(self.tree.comp);
        if (out.kind == 5 or out.kind == 6) {
            const elem = ty.elemType();
            out.stride = self.size(elem);
            if (elem.isFunc()) out.flags |= 8;
            if (elem.is(.char) or elem.is(.schar) or elem.is(.uchar)) out.flags |= 16;
            if (elem.is(.void)) out.flags |= 32;
            if (elem.qual.@"volatile") out.flags |= 128;
        }
        return out;
    }
    fn spelling(self: *Lower, t: Type, name: []const u8) !Bytes {
        var w: std.ArrayList(u8) = .empty;
        try t.printNamed(name,self.mapper,self.tree.comp.langopts,w.writer(self.alloc));
        return Bytes.of(w.items);
    }
    fn posOf(self: *const Lower, i: Index) u32 {
        const loc = self.tree.tokens.items(.loc)[self.tree.nodeTok(i) orelse return 0];
        return if (loc.id == self.source) loc.byte_offset else inject.query_sources.get(loc.id) orelse 0;
    }

    // The first child is the expression. Subsequent children describe its
    // fields (or one array element), never a second evaluation of the base.
    fn queryFields(self:*Lower,ty:Type,pos:u32,kids:*std.ArrayList(u32)) anyerror!void {
        if (ty.isArray()) {
            const elem = ty.elemType();
            var nested:std.ArrayList(u32) = .empty;
            try self.queryFields(elem,pos,&nested);
            try kids.append(self.alloc,try self.push(.{ .tag=Bytes.of("gdb_field"), .ty=self.describe(elem,false), .pos=pos },nested.items));
        } else if (ty.getRecord()) |rec| {
            for (inject.queryRecord(rec).fields) |field| {
                if (field.name == .empty) continue;
                var nested:std.ArrayList(u32) = .empty;
                try self.queryFields(field.ty,pos,&nested);
                try kids.append(self.alloc,try self.push(.{ .tag=Bytes.of("gdb_field"), .pos=pos, .ty=self.describe(field.ty,false),
                    .text=Bytes.of(self.mapper.lookup(field.name)), .value=field.layout.offset_bits,
                    .bits=field.bit_width orelse 0 },nested.items));
            }
        }
    }

    fn initField(self: *Lower, pos: u32, rec: *const Type.Record, index: usize, child: Index) !u32 {
        if (inject.injected(rec)) return self.fail(pos,"declare the complete struct in C before using a positional initializer");
        if (index >= rec.fields.len) return self.fail(pos,"initializer outside record");
        const f = rec.fields[index];
        return self.push(.{ .tag=Bytes.of("init_field"), .pos=pos, .ty=self.describe(f.ty,false),
            .value=f.layout.offset_bits, .bits=f.bit_width orelse 0 }, &.{try self.lower(child)});
    }

    // Folded expressions still participate in static site discovery. Preserve
    // only their call nodes, never evaluate an unselected operand or sizeof.
    fn foldedCalls(self: *Lower, i: Index, calls: *std.ArrayList(u32), depth: u16) anyerror!void {
        if (i == .none) return;
        if (depth >= 512) return error.ExpressionLimit;
        const n = self.tree.nodes.get(@intFromEnum(i));
        const d = n.data;
        switch (n.tag) {
            .call_expr, .call_expr_one => if (!self.tree.value_map.contains(i)) {
                try calls.append(self.alloc,try self.lower(i));
            },
            .paren_expr, .negate_expr, .plus_expr, .bit_not_expr, .bool_not_expr =>
                try self.foldedCalls(d.un,calls,depth+1),
            .explicit_cast, .implicit_cast => try self.foldedCalls(d.cast.operand,calls,depth+1),
            .cond_expr => {
                try self.foldedCalls(d.if3.cond,calls,depth+1);
                try self.foldedCalls(self.tree.data[d.if3.body],calls,depth+1);
                try self.foldedCalls(self.tree.data[d.if3.body+1],calls,depth+1);
            },
            .less_than_expr, .less_than_equal_expr, .greater_than_expr, .greater_than_equal_expr,
            .equal_expr, .not_equal_expr, .bool_and_expr, .bool_or_expr, .comma_expr,
            .bit_or_expr, .bit_xor_expr, .bit_and_expr, .shl_expr, .shr_expr, .add_expr, .sub_expr,
            .mul_expr, .div_expr, .mod_expr => {
                try self.foldedCalls(d.bin.lhs,calls,depth+1);
                try self.foldedCalls(d.bin.rhs,calls,depth+1);
            },
            else => {},
        }
    }
    fn folded(self: *Lower, node: Wire, i: Index) anyerror!u32 {
        var calls: std.ArrayList(u32) = .empty;
        try self.foldedCalls(i,&calls,0);
        return self.push(node,calls.items);
    }
    fn lower(self: *Lower, i: Index) anyerror!u32 {
        if (i == .none) return 0;
        if (self.depth >= 512) return error.ExpressionLimit;
        self.depth += 1;
        defer self.depth -= 1;
        const t = self.tree;
        const comp = t.comp;
        const n = t.nodes.get(@intFromEnum(i));
        const data = n.data;
        const ty = n.ty;
        const pos = self.posOf(i);
        inject.bad_offset = pos;
        var node = Wire{ .tag=Bytes.of(@tagName(n.tag)), .ty=self.describe(ty,false), .pos=pos };
        if (t.value_map.get(i)) |v| {
            // Keep side effects and lvalue conversions explicit. Aro's saved
            // arithmetic constants include enum, sizeof and _Alignof results.
            if (ty.isInt() and v.is(.int,comp) and n.tag != .decl_ref_expr) {
                node.tag = Bytes.of("constant");
                node.value = v.toInt(u64,comp) orelse if (v.toInt(i64,comp)) |s| @bitCast(s) else return self.fail(pos,"integer constant exceeds 64 bits");
                return self.folded(node,i);
            }
            if (ty.isFloat() and (v.is(.float,comp) or v.is(.int,comp))) {
                if (node.ty.size != 4 and node.ty.size != 8)
                    return self.fail(pos,"C_UNSUPPORTED: only float and double are supported");
                node.tag = Bytes.of("constant");
                node.value = if (node.ty.size == 4) @as(u32,@bitCast(v.toFloat(f32,comp))) else @bitCast(v.toFloat(f64,comp));
                return self.folded(node,i);
            }
        }
        switch (n.tag) {
            .static_assert, .typedef, .struct_decl_two, .struct_decl, .union_decl_two, .union_decl, .enum_decl,
            .enum_decl_two, .struct_forward_decl, .union_forward_decl, .enum_forward_decl => return 0,
            .fn_proto, .inline_fn_proto, .static_fn_proto, .inline_static_fn_proto,
            .fn_def, .inline_fn_def, .static_fn_def, .inline_static_fn_def => {
                const name = t.tokSlice(data.decl.name);
                node.key = data.decl.name;
                node.text = Bytes.of(name);
                node.ty = self.describe(ty.returnType(),false);
                node.detail = try self.spelling(ty,name);
                if (ty.is(.var_args_func)) node.bits |= 1;
                if (ty.is(.old_style_func)) node.bits |= 2;
                if (n.tag == .static_fn_def or n.tag == .inline_static_fn_def or n.tag == .static_fn_proto or n.tag == .inline_static_fn_proto) node.bits |= 4;
                const body = switch (n.tag) {
                    .fn_def, .inline_fn_def, .static_fn_def, .inline_static_fn_def => data.decl.node,
                    else => Index.none,
                };
                node.tag = Bytes.of(if (body == .none) "prototype" else "function");
                if (eq(u8,name,"main") and body != .none and (!ty.returnType().is(.int) or ty.params().len != 0 or node.bits & 1 != 0))
                    return self.fail(pos,"C_MAIN_SIGNATURE: use int main(void)");
                var kids: std.ArrayList(u32) = .empty;
                for (ty.params()) |param| {
                    const ident = if (param.name == .empty) "" else self.mapper.lookup(param.name);
                    try kids.append(self.alloc,try self.push(.{
                        .tag=Bytes.of("param"), .pos=pos, .key=param.name_tok, .text=Bytes.of(ident),
                        .ty=self.describe(param.ty,true), .detail=try self.spelling(param.ty,""),
                    },&.{}));
                }
                if (body != .none) try kids.append(self.alloc,try self.lower(body));
                return self.push(node,kids.items);
            },
            .@"var", .extern_var, .static_var, .implicit_static_var => {
                node.key = data.decl.name;
                node.text = Bytes.of(t.tokSlice(data.decl.name));
                if (inject.locals.get(data.decl.name)) |handle| {
                    node.tag = Bytes.of("target_local");
                    node.value = handle;
                    return self.push(node,&.{});
                }
                node.ty = self.describe(ty,n.tag != .extern_var);
                if (n.tag == .extern_var and ty.isArray() and !mayBatch(ty,0)) node.ty.flags |= 64;
                node.detail = try self.spelling(ty,"");
                if (inject.bindings.get(data.decl.name)) |location| {
                    const bind = try self.push(.{ .tag=Bytes.of("binding"), .pos=pos, .text=Bytes.of(location) },&.{});
                    return self.push(node,&.{bind});
                }
                if (data.decl.node != .none) return self.push(node,&.{try self.lower(data.decl.node)});
            },
            .return_stmt, .forever_stmt, .default_stmt, .addr_of_expr, .deref_expr,
            .plus_expr, .negate_expr, .bit_not_expr, .bool_not_expr, .pre_inc_expr, .pre_dec_expr,
            .post_inc_expr, .post_dec_expr, .compound_literal_expr => {
                if (n.tag == .compound_literal_expr) node.ty = self.describe(ty,true);
                return self.push(node,&.{try self.lower(data.un)});
            },
            .implicit_return => node.value = @intFromBool(data.return_zero),
            .continue_stmt, .break_stmt, .null_stmt, .default_init_expr => {},
            .array_filler_expr => node.value = data.int,
            .decl_ref_expr => {
                node.key = inject.refs.get(data.decl_ref) orelse data.decl_ref;
                node.text = Bytes.of(t.tokSlice(data.decl_ref));
                if (inject.query_refs.get(data.decl_ref)) |binding| {
                    if (binding.reg) {
                        node.tag = Bytes.of("gdb_register");
                    } else if (binding.key) |key| {
                        node.tag = Bytes.of("gdb_local");
                        node.value = key;
                    } else {
                        node.tag = Bytes.of("extern_var");
                        node.detail = try self.spelling(ty,"");
                        if (ty.isArray() and !mayBatch(ty,0)) node.ty.flags |= 64;
                    }
                }
                if (ty.is(.var_args_func)) node.bits |= 1;
                if (ty.is(.old_style_func)) node.bits |= 2;
            },
            .string_literal_expr => {
                const v = t.value_map.get(i) orelse return self.fail(pos,"missing string literal");
                if (!v.is(.bytes,comp) or node.ty.stride != 1) return self.fail(pos,"only ordinary byte strings are supported");
                node.text = Bytes.of(comp.interner.get(v.ref()).bytes);
            },
            .paren_expr, .generic_association_expr, .generic_default_expr => return self.lower(data.un),
            .generic_expr_one, .generic_expr => return self.lower(t.childNodes(i)[1]),
            .array_access_expr, .less_than_expr, .less_than_equal_expr, .greater_than_expr, .greater_than_equal_expr,
            .equal_expr, .not_equal_expr, .bool_and_expr, .bool_or_expr, .comma_expr,
            .assign_expr, .mul_assign_expr, .div_assign_expr, .mod_assign_expr, .add_assign_expr, .sub_assign_expr,
            .shl_assign_expr, .shr_assign_expr, .bit_and_assign_expr, .bit_xor_assign_expr, .bit_or_assign_expr,
            .bit_or_expr, .bit_xor_expr, .bit_and_expr, .shl_expr, .shr_expr, .add_expr, .sub_expr,
            .mul_expr, .div_expr, .mod_expr, .if_then_stmt, .switch_stmt, .case_stmt, .while_stmt, .do_while_stmt =>
                return self.push(node,&.{try self.lower(data.bin.lhs),try self.lower(data.bin.rhs)}),
            .cond_expr, .if_then_else_stmt => {
                const k = data.if3.body;
                return self.push(node,&.{try self.lower(data.if3.cond),try self.lower(t.data[k]),try self.lower(t.data[k+1])});
            },
            .for_stmt => {
                const loop = data.forStmt(t);
                node.tag = Bytes.of("for");
                return self.push(node,&.{try self.lower(loop.init),try self.lower(loop.cond),try self.lower(loop.incr),try self.lower(loop.body)});
            },
            .for_decl_stmt => {
                const loop = data.forDecl(t);
                node.tag = Bytes.of("for");
                var kids: std.ArrayList(u32) = .empty;
                for (loop.decls) |decl| try kids.append(self.alloc,try self.lower(decl));
                try kids.append(self.alloc,try self.lower(loop.cond));
                try kids.append(self.alloc,try self.lower(loop.incr));
                try kids.append(self.alloc,try self.lower(loop.body));
                return self.push(node,kids.items);
            },
            .compound_stmt_two, .compound_stmt, .call_expr, .call_expr_one,
            .array_init_expr_two, .array_init_expr, .struct_init_expr_two, .struct_init_expr => {
                node.tag = Bytes.of(switch (n.tag) {
                    .compound_stmt_two, .compound_stmt => "block",
                    .call_expr, .call_expr_one => if (inject.target_calls.contains(i)) "target_call" else "call",
                    else => "init",
                });
                if (inject.blocks.get(i)) |block| {
                    node.tag = Bytes.of(@tagName(block.kind));
                    node.text = Bytes.of(block.entry);
                    node.detail = Bytes.of(block.op);
                }
                const rec = if (n.tag == .struct_init_expr or n.tag == .struct_init_expr_two) ty.getRecord() else null;
                var kids: std.ArrayList(u32) = .empty;
                for (t.childNodes(i),0..) |child,j| {
                    const id = if (rec) |r| try self.initField(pos,r,j,child) else try self.lower(child);
                    if (id != 0) try kids.append(self.alloc,id);
                }
                if (inject.query_operands.get(i)) |operands| for (operands) |query| {
                    const operand = query.values[0];
                    const result_ty = t.nodes.items(.ty)[@intFromEnum(operand)];
                    const at = self.posOf(operand);
                    var values:std.ArrayList(u32) = .empty;
                    for (query.values) |arg| try values.append(self.alloc,try self.lower(arg));
                    if (!query.formatted) try self.queryFields(result_ty,at,&values);
                    try kids.append(self.alloc,try self.push(.{ .tag=Bytes.of(if (query.formatted) "gdb_printf" else "gdb_value"), .pos=at,
                        .ty=self.describe(result_ty,false) },values.items));
                };
                return self.push(node,kids.items);
            },
            .union_init_expr => {
                node.tag = Bytes.of("init");
                return self.push(node,&.{try self.initField(pos,ty.getRecord().?,data.union_init.field_index,data.union_init.node)});
            },
            .member_access_expr, .member_access_ptr_expr => {
                const lhs = t.nodes.items(.ty)[@intFromEnum(data.member.lhs)];
                const rec = (if (lhs.isPtr()) lhs.elemType() else lhs).getRecord() orelse return self.fail(pos,"record type missing");
                const f = rec.fields[data.member.index];
                node.value = f.layout.offset_bits;
                node.bits = f.bit_width orelse 0;
                node.ty.flags |= qualifiers(f.ty,0);
                if (n.tag == .member_access_ptr_expr and lhs.elemType().qual.@"volatile") node.ty.flags |= 1;
                if (n.tag == .member_access_expr and lhs.qual.@"volatile") node.ty.flags |= 1;
                return self.push(node,&.{try self.lower(data.member.lhs)});
            },
            .implicit_cast, .explicit_cast => {
                node.tag = Bytes.of(switch (data.cast.kind) {
                    .array_to_pointer => "decay",
                    .lval_to_rval => "read",
                    .function_to_pointer => "function_address",
                    .null_to_pointer => "constant",
                    else => "convert",
                });
                if (data.cast.kind != .null_to_pointer) return self.push(node,&.{try self.lower(data.cast.operand)});
            },
            .builtin_call_expr_one, .builtin_call_expr => {
                const name = t.tokSlice(if (n.tag == .builtin_call_expr_one) data.decl.name else @intFromEnum(t.data[data.range.start]));
                if (std.mem.eql(u8, name, "__builtin_return_address") or std.mem.eql(u8, name, "__builtin_frame_address"))
                    return self.fail(pos,"C_UNSUPPORTED: for the caller use aidbg_bt(3); inside the matching hit. Use aidbg_reg(\"pc\") for the current PC and aidbg_foreach(f in aidbg_frames(2)) for caller PC and SP. In a write observation use aidbg_watch_info()->pc.");
                // Builtins have a token instead of a callee expression. Keep
                // them distinct from user declarations and target symbols.
                node.tag = Bytes.of("builtin");
                node.text = Bytes.of(name);
                if (n.tag == .builtin_call_expr_one) {
                    if (data.decl.node == .none) return self.push(node,&.{});
                    return self.push(node,&.{try self.lower(data.decl.node)});
                }
                var args: std.ArrayList(u32) = .empty;
                for (t.data[data.range.start + 1 .. data.range.end]) |arg|
                    try args.append(self.alloc,try self.lower(arg));
                return self.push(node,args.items);
            },
            else => return self.fail(pos,try std.fmt.allocPrint(self.alloc,"C_UNSUPPORTED: {s}",.{@tagName(n.tag)})),
        }
        return self.push(node,&.{});
    }

    fn root(self: *Lower, i: Index) !void {
        const t = self.tree;
        const n = t.nodes.get(@intFromEnum(i));
        const range = inject.ranges.get(i);
        if (range) |r| {
            const loc = t.tokens.items(.loc)[r[0]];
            if (loc.id != self.source and loc.id != .generated) return;
        } else if (t.nodeTok(i)) |tok| {
            const loc = t.tokens.items(.loc)[tok];
            if (loc.id != self.source and loc.id != .generated) return;
        }
        const id = try self.lower(i);
        // Export expanded declarations only. Macro state never crosses units.
        var decl: std.ArrayList(u8) = .empty;
        switch (n.tag) {
            .typedef, .struct_decl, .struct_decl_two, .union_decl, .union_decl_two,
            .enum_decl, .enum_decl_two, .struct_forward_decl, .union_forward_decl,
            .enum_forward_decl, .fn_proto, .inline_fn_proto => if (range) |r| {
                for (r[0]..r[1]) |tok| {
                    try decl.appendSlice(self.alloc,inject.declSpelling(@intCast(tok),t.tokSlice(@intCast(tok))));
                    try decl.append(self.alloc,' ');
                }
            },
            else => {},
        }
        if (id != 0 or decl.items.len != 0)
            _ = try self.push(.{ .tag=Bytes.of("root"), .pos=self.posOf(i), .text=Bytes.of(decl.items) }, &.{id});
    }
};

fn errors(ctx: *anyopaque, comp: *aro.Compilation, src: aro.Source.Id) bool {
    var pos: u32 = 0;
    var found = false;
    for (comp.diagnostics.list.items) |msg| {
        if (msg.kind == .@"error" or msg.kind == .@"fatal error") {
            found = true;
            if (msg.loc.id == src) {
                pos = msg.loc.byte_offset;
                break;
            }
            if (inject.query_sources.get(msg.loc.id)) |call| {
                pos = call;
                break;
            }
        }
    }
    if (!found) return false;
    var buf: [8192]u8 = undefined;
    var writer = std.io.Writer.fixed(&buf);
    var m = aro.Diagnostics.MsgWriter{ .writer=&writer, .config=.no_color };
    aro.Diagnostics.renderMessages(comp,&m);
    aidbg_c_error(ctx,pos,Bytes.of(writer.buffered()));
    return true;
}

fn parse(alloc: Allocator, ctx: *anyopaque, src: []const u8, prelude: []const u8, arm64: bool) !void {
    var comp = aro.Compilation.init(alloc,std.fs.cwd());
    defer comp.deinit();
    if (arm64 != (comp.target.cpu.arch == .aarch64)) {
        // Both supported ABIs are LP64. Use the target's plain-char signedness,
        // predefined architecture macros, record layout and alignment rules.
        const query: std.Target.Query = .{ .cpu_arch=if (arm64) .aarch64 else .x86_64, .os_tag=.linux, .abi=.musl };
        comp.target = try std.zig.system.resolveTargetQuery(query);
    }
    try comp.addDefaultPragmaHandlers();
    comp.langopts.setEmulatedCompiler(aro.target_util.systemCompiler(comp.target));
    // Implicit conversions at a native boundary can truncate an address
    // or let a callee write an object wider than the caller allocated.
    comp.diagnostics.options.@"implicit-int" = .@"error";
    comp.diagnostics.options.@"int-conversion" = .@"error";
    comp.diagnostics.options.@"incompatible-pointer-types" = .@"error";
    comp.diagnostics.options.@"incompatible-pointer-types-discards-qualifiers" = .@"error";
    const builtins = try comp.generateBuiltinMacros(.include_system_defines);
    const source = try comp.addSourceFromBuffer("eval.c",src);
    const stdio = try comp.addSourceFromBuffer("<output>",inject.output ++ "#include <stddef.h>\n");
    const env = try comp.addSourceFromBuffer("<session>",prelude);
    var pp = try aro.Preprocessor.initDefault(&comp);
    defer pp.deinit();
    errdefer _ = errors(ctx,&comp,source.id);
    try pp.preprocessSources(&.{source,builtins,stdio,env});
    try inject.extensions(&pp);
    try inject.declarations(alloc,source.id,prelude);
    var tree = try pp.parse();
    defer tree.deinit();
    if (errors(ctx,&comp,source.id)) return error.InvalidSource;
    if (inject.failed_alignment) return error.MissingAlignment;
    const mapper = try comp.string_interner.getFastTypeMapper(alloc);
    defer mapper.deinit(alloc);
    var lower = Lower{ .ctx=ctx, .tree=&tree, .alloc=alloc, .mapper=mapper, .source=source.id };
    for (tree.root_decls) |i| try lower.root(i);
    if (inject.failed_alignment) return error.MissingAlignment;
}

export fn aidbg_c_parse(ctx: *anyopaque, src: Bytes, prelude: Bytes, arm64: bool) bool {
    const pages = std.heap.page_allocator;
    // Reserve the limit as virtual space. Allocator.alloc/free fill the
    // entire slice with undefined bytes in ReleaseSafe. Only the individual
    // allocations made by the checked fixed buffer should touch pages.
    const limit = 48*1024*1024;
    const data = pages.rawAlloc(limit, .@"1", @returnAddress()) orelse return false;
    const backing = data[0..limit];
    defer pages.rawFree(backing, .@"1", @returnAddress());
    var scratch = std.heap.FixedBufferAllocator.init(backing);
    inject.reset(ctx);
    defer inject.reset(null);
    parse(scratch.allocator(),ctx,src.data[0..src.len],prelude.data[0..prelude.len],arm64) catch |err| {
        const detail = if (inject.failure) |reason| switch (reason) {
            .query_literal => "C_GDB: Use one string literal, e.g. aidbg_gdb(\"p item->id; p/x $pc\").",
            .query_write => "C_GDB: Queries are read-only. Use p item->id without calls, assignments or increments.",
            .query_expr => "C_GDB: Use a read-only C expression such as p item->id or p/x $pc. For a large record, select a field.",
            .target_call => "C_TARGET_CALL: use aidbg_run_in_target(function(args)) with one direct call and a fixed C prototype.",
            .local => "C_LOCAL_DECL: Inside a stopped frame write target_local name; without a type, initializer or frame number.",
            .probe => "C_CONTROL: Inside main use aidbg_listen(once) { aidbg_breakpoint(\"work\") { ... } } or aidbg_listen { aidbg_breakpoint(pc, software) { ... } aidbg_timeout(2s) { break; } }. Put shared variables before aidbg_listen.",
            .options => "C_CONTROL: Use aidbg_breakpoint(\"work\", tid(t1, t2), hardware). Choose hardware or software once, and at most one nonempty tid(...). Put the timeout in aidbg_timeout(2s) { break; }.",
            .timeout => "C_CONTROL: Use at most one aidbg_timeout(2s) { break; } inside aidbg_listen. The expression is an integer number of nanoseconds.",
            .duration => "Duration literal overflows uint64_t nanoseconds. Use a smaller integer with ns, us, ms, s, min or h.",
            .iter => "C_CONTROL: Include <aidbg.h>. Use aidbg_foreach(t in aidbg_threads()) printf(\"%d\\n\", t.tid); or, in a stopped thread, aidbg_foreach(f in aidbg_frames(8)) { ... }.",
            .frame => "C_CONTROL: Choose a stopped frame with aidbg_frame(1) { ... } or aidbg_frame(1, \"caller\") { target_local name; ... }.",
            .control => "C_CONTROL: Use aidbg_pause(one(tid), 50) { ... }, aidbg_pause(some(a, b), 50) { ... } or aidbg_pause(all, 50) { ... }. Choose a member with aidbg_thread(tid) { ... }.",
        } else if (inject.failed_initializer)
            "C_UNSUPPORTED: for this initializer declare the full struct in C first or set the fields by name. Debug types support ordered, named scalar fields."
            else @errorName(err);
        aidbg_c_error(ctx,inject.bad_offset,Bytes.of(detail));
        return false;
    };
    return true;
}
