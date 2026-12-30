const std = @import("std");

// Optional host import mediated strictly by CapabilityGranter.
extern "env" fn yg_host_call(req_ptr: i32, req_len: i32, resp_ptr: i32, resp_cap: i32) i32;

var heap: [512 * 1024]u8 align(16) = undefined;
var heap_offset: usize = 0;

const manifest_json =
    \\{"id":"wasm.link-fingerprint","version":"1.0.0","abiVersion":1,"capabilities":["http"],"operations":["normalizeUrl","fingerprint","hostProbe"]}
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

fn appendStr(out: []u8, pos: *usize, s: []const u8) void {
    for (s) |ch| {
        if (pos.* >= out.len) break;
        out[pos.*] = ch;
        pos.* += 1;
    }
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

fn toLowerAscii(ch: u8) u8 {
    return if (ch >= 'A' and ch <= 'Z') ch + 32 else ch;
}

fn isTrackingParam(pair: []const u8) bool {
    const eq = std.mem.indexOfScalar(u8, pair, '=');
    const key = if (eq) |e| pair[0..e] else pair;
    if (key.len == 0) return true;
    var low: [64]u8 = undefined;
    if (key.len > low.len) return false;
    for (key, 0..) |ch, idx| low[idx] = toLowerAscii(ch);
    const k = low[0..key.len];
    if (std.mem.startsWith(u8, k, "utm_")) return true;
    if (std.mem.eql(u8, k, "spm")) return true;
    if (std.mem.eql(u8, k, "from")) return true;
    if (std.mem.eql(u8, k, "fbclid")) return true;
    if (std.mem.eql(u8, k, "gclid")) return true;
    return false;
}

const NormResult = struct {
    normalized: []const u8,
    host: []const u8,
};

fn normalize(raw: []const u8, out_url: []u8, out_host: []u8) NormResult {
    var s = std.mem.trim(u8, raw, " \t\r\n");
    if (std.mem.indexOfScalar(u8, s, '#')) |hash_pos| {
        s = s[0..hash_pos];
    }

    var p: usize = 0;
    var hp: usize = 0;

    var rest = s;
    if (std.mem.indexOf(u8, s, "://")) |scheme_end| {
        for (s[0..scheme_end]) |ch| {
            if (p < out_url.len) {
                out_url[p] = toLowerAscii(ch);
                p += 1;
            }
        }
        appendStr(out_url, &p, "://");
        rest = s[scheme_end + 3 ..];
    }

    const q_pos = std.mem.indexOfScalar(u8, rest, '?');
    const before_q = if (q_pos) |qp| rest[0..qp] else rest;
    const query = if (q_pos) |qp| rest[qp + 1 ..] else "";

    const slash_pos = std.mem.indexOfScalar(u8, before_q, '/');
    const host_raw = if (slash_pos) |sp| before_q[0..sp] else before_q;
    const path = if (slash_pos) |sp| before_q[sp..] else "";

    for (host_raw) |ch| {
        const lc = toLowerAscii(ch);
        if (p < out_url.len) {
            out_url[p] = lc;
            p += 1;
        }
        if (hp < out_host.len) {
            out_host[hp] = lc;
            hp += 1;
        }
    }
    appendStr(out_url, &p, path);

    if (query.len > 0) {
        var first = true;
        var it = std.mem.splitScalar(u8, query, '&');
        while (it.next()) |pair| {
            if (isTrackingParam(pair)) continue;
            if (first) {
                appendStr(out_url, &p, "?");
                first = false;
            } else {
                appendStr(out_url, &p, "&");
            }
            appendStr(out_url, &p, pair);
        }
    }

    return .{ .normalized = out_url[0..p], .host = out_host[0..hp] };
}

fn handleNormalize(req: []const u8) []const u8 {
    var url_in: [2048]u8 = undefined;
    const raw = extractJsonString(req, "url", &url_in) orelse {
        return "{\"ok\":false,\"error\":\"missing url\"}";
    };
    var norm_buf: [2048]u8 = undefined;
    var host_buf: [512]u8 = undefined;
    const res = normalize(raw, &norm_buf, &host_buf);

    const out = allocBytes(4096);
    var p: usize = 0;
    appendStr(out, &p, "{\"ok\":true,\"normalized\":\"");
    appendJsonEscaped(out, &p, res.normalized);
    appendStr(out, &p, "\",\"host\":\"");
    appendJsonEscaped(out, &p, res.host);
    appendStr(out, &p, "\"}");
    return out[0..p];
}

const hex_chars = "0123456789abcdef";

fn handleFingerprint(req: []const u8) []const u8 {
    var url_in: [2048]u8 = undefined;
    const raw = extractJsonString(req, "url", &url_in) orelse {
        return "{\"ok\":false,\"error\":\"missing url\"}";
    };
    var norm_buf: [2048]u8 = undefined;
    var host_buf: [512]u8 = undefined;
    const res = normalize(raw, &norm_buf, &host_buf);

    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(res.normalized, &digest, .{});
    var hex: [64]u8 = undefined;
    for (digest, 0..) |b, i| {
        hex[i * 2] = hex_chars[b >> 4];
        hex[i * 2 + 1] = hex_chars[b & 0x0f];
    }

    const out = allocBytes(4096);
    var p: usize = 0;
    appendStr(out, &p, "{\"ok\":true,\"normalized\":\"");
    appendJsonEscaped(out, &p, res.normalized);
    appendStr(out, &p, "\",\"sha256\":\"");
    appendStr(out, &p, &hex);
    appendStr(out, &p, "\"}");
    return out[0..p];
}

fn handleHostProbe(req: []const u8) []const u8 {
    var url_in: [2048]u8 = undefined;
    const raw = extractJsonString(req, "url", &url_in) orelse {
        return "{\"ok\":false,\"error\":\"missing url\"}";
    };

    var host_req: [2304]u8 = undefined;
    var rp: usize = 0;
    appendStr(&host_req, &rp, "{\"cap\":\"http\",\"url\":\"");
    appendJsonEscaped(&host_req, &rp, raw);
    appendStr(&host_req, &rp, "\"}");

    var resp_buf: [1024]u8 = undefined;
    const n = yg_host_call(
        @intCast(@intFromPtr(&host_req)),
        @intCast(rp),
        @intCast(@intFromPtr(&resp_buf)),
        @intCast(resp_buf.len),
    );
    if (n < 0) {
        return "{\"ok\":false,\"error\":\"capability_denied\"}";
    }
    const resp = resp_buf[0..@intCast(n)];
    const out = allocBytes(2048);
    var p: usize = 0;
    appendStr(out, &p, "{\"ok\":true,\"hostResult\":\"");
    appendJsonEscaped(out, &p, resp);
    appendStr(out, &p, "\"}");
    return out[0..p];
}

export fn yg_invoke(op_ptr: i32, op_len: i32, req_ptr: i32, req_len: i32) i64 {
    const op_slice: [*]const u8 = @ptrFromInt(@as(usize, @intCast(op_ptr)));
    const op = op_slice[0..@intCast(op_len)];
    const req_slice: [*]const u8 = @ptrFromInt(@as(usize, @intCast(req_ptr)));
    const req = req_slice[0..@intCast(req_len)];

    const resp = if (std.mem.eql(u8, op, "normalizeUrl"))
        handleNormalize(req)
    else if (std.mem.eql(u8, op, "fingerprint"))
        handleFingerprint(req)
    else if (std.mem.eql(u8, op, "hostProbe"))
        handleHostProbe(req)
    else
        "{\"ok\":false,\"error\":\"unknown_operation\"}";

    return packPtrLen(@intFromPtr(resp.ptr), resp.len);
}
