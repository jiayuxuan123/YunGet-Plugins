const std = @import("std");

// Simple bump/reset arena inside freestanding WASM linear memory (no WASI needed).
var heap: [512 * 1024]u8 align(16) = undefined;
var heap_offset: usize = 0;

const manifest_json =
    \\{"id":"wasm.filename-sanitizer","version":"1.0.0","abiVersion":1,"capabilities":[],"operations":["sanitizeFilename","detectVolumeGroup"]}
;

fn packPtrLen(ptr: usize, len: usize) i64 {
    return (@as(i64, @intCast(ptr)) << 32) | @as(i64, @intCast(len));
}

fn allocBytes(size: usize) []u8 {
    if (size == 0) return heap[0..0];
    const aligned = (heap_offset + 7) & ~@as(usize, 7);
    if (aligned + size > heap.len) {
        heap_offset = 0;
        if (size > heap.len) return heap[0..0];
        heap_offset = size;
        return heap[0..size];
    }
    heap_offset = aligned + size;
    return heap[aligned .. aligned + size];
}

export fn yg_abi_version() i32 {
    return 1;
}

export fn yg_alloc(size: i32) i32 {
    if (size <= 0) return 0;
    const buf = allocBytes(@intCast(size));
    if (buf.len == 0) return 0;
    return @intCast(@intFromPtr(buf.ptr));
}

export fn yg_free(ptr: i32, size: i32) void {
    _ = ptr;
    _ = size;
    // Arena reset is handled implicitly when memory wraps or per-invocation.
}

export fn yg_manifest() i64 {
    return packPtrLen(@intFromPtr(manifest_json.ptr), manifest_json.len);
}

fn extractJsonString(json: []const u8, key: []const u8, out: []u8) ?[]const u8 {
    var needle_buf: [64]u8 = undefined;
    if (key.len + 2 > needle_buf.len) return null;
    needle_buf[0] = '"';
    @memcpy(needle_buf[1 .. 1 + key.len], key);
    needle_buf[1 + key.len] = '"';
    const needle = needle_buf[0 .. key.len + 2];

    const key_pos = std.mem.indexOf(u8, json, needle) orelse return null;
    var i = key_pos + needle.len;
    while (i < json.len and (json[i] == ' ' or json[i] == '\t' or json[i] == '\r' or json[i] == '\n')) : (i += 1) {}
    if (i >= json.len or json[i] != ':') return null;
    i += 1;
    while (i < json.len and (json[i] == ' ' or json[i] == '\t' or json[i] == '\r' or json[i] == '\n')) : (i += 1) {}
    if (i >= json.len or json[i] != '"') return null;
    i += 1;

    var o: usize = 0;
    while (i < json.len and json[i] != '"') : (i += 1) {
        var ch = json[i];
        if (ch == '\\' and i + 1 < json.len) {
            i += 1;
            const esc = json[i];
            ch = switch (esc) {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                '"' => '"',
                '\\' => '\\',
                '/' => '/',
                else => esc,
            };
        }
        if (o >= out.len) break;
        out[o] = ch;
        o += 1;
    }
    return out[0..o];
}

fn appendJsonEscaped(out: []u8, pos: *usize, s: []const u8) void {
    for (s) |ch| {
        if (pos.* + 2 >= out.len) break;
        if (ch == '"' or ch == '\\') {
            out[pos.*] = '\\';
            out[pos.* + 1] = ch;
            pos.* += 2;
        } else if (ch >= 0x20) {
            out[pos.*] = ch;
            pos.* += 1;
        }
    }
}

fn appendStr(out: []u8, pos: *usize, s: []const u8) void {
    for (s) |ch| {
        if (pos.* >= out.len) break;
        out[pos.*] = ch;
        pos.* += 1;
    }
}

fn appendUint(out: []u8, pos: *usize, val: u32) void {
    var tmp: [16]u8 = undefined;
    var n = val;
    var i: usize = 0;
    if (n == 0) {
        appendStr(out, pos, "0");
        return;
    }
    while (n > 0) : (n /= 10) {
        tmp[i] = @intCast('0' + (n % 10));
        i += 1;
    }
    while (i > 0) {
        i -= 1;
        if (pos.* < out.len) {
            out[pos.*] = tmp[i];
            pos.* += 1;
        }
    }
}

fn eqIgnoreCase(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    for (a, b) |ca, cb| {
        const la = if (ca >= 'A' and ca <= 'Z') ca + 32 else ca;
        const lb = if (cb >= 'A' and cb <= 'Z') cb + 32 else cb;
        if (la != lb) return false;
    }
    return true;
}

fn isReservedWindowsStem(stem: []const u8) bool {
    const names = [_][]const u8{
        "con",  "prn",  "aux",  "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    };
    for (names) |n| {
        if (eqIgnoreCase(stem, n)) return true;
    }
    return false;
}

fn isIllegalFilenameChar(ch: u8) bool {
    return ch < 0x20 or ch == '<' or ch == '>' or ch == ':' or ch == '"' or
        ch == '/' or ch == '\\' or ch == '|' or ch == '?' or ch == '*';
}

fn handleSanitize(req: []const u8) []const u8 {
    var name_buf: [2048]u8 = undefined;
    const raw = extractJsonString(req, "name", &name_buf) orelse {
        return "{\"ok\":false,\"error\":\"missing name\"}";
    };

    var cleaned: [2048]u8 = undefined;
    var c_len: usize = 0;
    var prev_space = false;
    for (raw) |ch| {
        const mapped: u8 = if (isIllegalFilenameChar(ch)) '_' else ch;
        if (mapped == ' ') {
            if (prev_space) continue;
            prev_space = true;
        } else {
            prev_space = false;
        }
        if (c_len < cleaned.len) {
            cleaned[c_len] = mapped;
            c_len += 1;
        }
    }
    // Trim leading spaces and trailing dots/spaces.
    var start: usize = 0;
    while (start < c_len and cleaned[start] == ' ') : (start += 1) {}
    var end: usize = c_len;
    while (end > start and (cleaned[end - 1] == ' ' or cleaned[end - 1] == '.')) : (end -= 1) {}

    var final_buf: [2060]u8 = undefined;
    var final_len: usize = 0;
    if (start >= end) {
        const fallback = "unnamed";
        @memcpy(final_buf[0..fallback.len], fallback);
        final_len = fallback.len;
    } else {
        const trimmed = cleaned[start..end];
        const dot_pos = std.mem.indexOfScalar(u8, trimmed, '.');
        const stem = if (dot_pos) |dp| trimmed[0..dp] else trimmed;
        if (isReservedWindowsStem(stem)) {
            final_buf[0] = '_';
            @memcpy(final_buf[1 .. 1 + trimmed.len], trimmed);
            final_len = 1 + trimmed.len;
        } else {
            @memcpy(final_buf[0..trimmed.len], trimmed);
            final_len = trimmed.len;
        }
    }
    const sanitized = final_buf[0..final_len];
    const changed = !std.mem.eql(u8, raw, sanitized);

    const out = allocBytes(4096);
    var p: usize = 0;
    appendStr(out, &p, "{\"ok\":true,\"sanitized\":\"");
    appendJsonEscaped(out, &p, sanitized);
    appendStr(out, &p, "\",\"changed\":");
    appendStr(out, &p, if (changed) "true}" else "false}");
    return out[0..p];
}

fn parseDigits(s: []const u8) ?u32 {
    if (s.len == 0) return null;
    var v: u32 = 0;
    for (s) |ch| {
        if (ch < '0' or ch > '9') return null;
        v = v * 10 + (ch - '0');
    }
    return v;
}

fn endsWithIgnoreCase(s: []const u8, suffix: []const u8) bool {
    if (s.len < suffix.len) return false;
    return eqIgnoreCase(s[s.len - suffix.len ..], suffix);
}

fn handleDetectVolume(req: []const u8) []const u8 {
    var name_buf: [2048]u8 = undefined;
    const name = extractJsonString(req, "name", &name_buf) orelse {
        return "{\"ok\":false,\"error\":\"missing name\"}";
    };

    var is_multi = false;
    var base: []const u8 = name;
    var part_idx: u32 = 0;
    var fmt: []const u8 = "";

    // Pattern 1: .partNN.rar
    if (endsWithIgnoreCase(name, ".rar")) {
        const stem = name[0 .. name.len - 4];
        if (std.mem.lastIndexOf(u8, stem, ".")) |dot| {
            const seg = stem[dot + 1 ..];
            if (seg.len > 4 and eqIgnoreCase(seg[0..4], "part")) {
                if (parseDigits(seg[4..])) |idx| {
                    is_multi = true;
                    base = stem[0..dot];
                    part_idx = idx;
                    fmt = "rar_part";
                }
            }
        }
    }

    // Pattern 2: .7z.NNN / .zip.NNN
    if (!is_multi and name.len > 4) {
        if (std.mem.lastIndexOfScalar(u8, name, '.')) |last_dot| {
            const tail = name[last_dot + 1 ..];
            if (tail.len == 3) {
                if (parseDigits(tail)) |idx| {
                    const prefix = name[0..last_dot];
                    if (endsWithIgnoreCase(prefix, ".7z")) {
                        is_multi = true;
                        base = prefix[0 .. prefix.len - 3];
                        part_idx = idx;
                        fmt = "7z_split";
                    } else if (endsWithIgnoreCase(prefix, ".zip")) {
                        is_multi = true;
                        base = prefix[0 .. prefix.len - 4];
                        part_idx = idx;
                        fmt = "zip_split";
                    }
                }
            }
        }
    }

    // Pattern 3: .zNN / .rNN
    if (!is_multi and name.len > 4 and name[name.len - 4] == '.') {
        const ext = name[name.len - 3 ..];
        if ((ext[0] == 'z' or ext[0] == 'Z')) {
            if (parseDigits(ext[1..])) |idx| {
                is_multi = true;
                base = name[0 .. name.len - 4];
                part_idx = idx;
                fmt = "zip_vol";
            }
        } else if ((ext[0] == 'r' or ext[0] == 'R')) {
            if (parseDigits(ext[1..])) |idx| {
                is_multi = true;
                base = name[0 .. name.len - 4];
                part_idx = idx + 1;
                fmt = "rar_old";
            }
        }
    }

    const out = allocBytes(4096);
    var p: usize = 0;
    appendStr(out, &p, "{\"ok\":true,\"isMultiVolume\":");
    appendStr(out, &p, if (is_multi) "true" else "false");
    appendStr(out, &p, ",\"baseName\":\"");
    appendJsonEscaped(out, &p, base);
    appendStr(out, &p, "\",\"partIndex\":");
    appendUint(out, &p, part_idx);
    appendStr(out, &p, ",\"format\":\"");
    appendJsonEscaped(out, &p, fmt);
    appendStr(out, &p, "\"}");
    return out[0..p];
}

export fn yg_invoke(op_ptr: i32, op_len: i32, req_ptr: i32, req_len: i32) i64 {
    const op_slice: [*]const u8 = @ptrFromInt(@as(usize, @intCast(op_ptr)));
    const op = op_slice[0..@intCast(op_len)];
    const req_slice: [*]const u8 = @ptrFromInt(@as(usize, @intCast(req_ptr)));
    const req = req_slice[0..@intCast(req_len)];

    const resp = if (std.mem.eql(u8, op, "sanitizeFilename"))
        handleSanitize(req)
    else if (std.mem.eql(u8, op, "detectVolumeGroup"))
        handleDetectVolume(req)
    else
        "{\"ok\":false,\"error\":\"unknown_operation\"}";

    return packPtrLen(@intFromPtr(resp.ptr), resp.len);
}
