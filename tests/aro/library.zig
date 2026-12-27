// The only in-process entry point. All input and output storage belongs to Rust.
const std = @import("std");
const bridge = @import("aro").inject;
const translate = @import("main.zig").translate;

export fn aro_translate(src: [*]const u8, len: usize, table: [*]const bridge.Reply, count: usize, out: [*]u8, capacity: usize) usize {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    bridge.reset(table[0..count]);
    defer bridge.reset(null);
    const text = translate(arena.allocator(), src[0..len], true) catch |err| {
        std.debug.print("Aro: {s}\n", .{@errorName(err)});
        return 0;
    };
    if (text.len > capacity) return 0;
    @memcpy(out[0..text.len], text);
    return text.len;
}
