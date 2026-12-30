plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.pan115', name: '115网盘', version: '2.1.1', author: 'YunGet' });

var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
var PAN115_BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 115Browser/36.0.1';
var RE_SHARE = /115(?:cdn|rc)?\.com\/s\/([A-Za-z0-9]+)/i;
var RE_CMD = /115(?:cdn|rc)?\.com\/(sw[A-Za-z0-9]{8,})-([A-Za-z0-9]{4,8})/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

var PAN115_KEY_TABLE = [
  0xf0, 0xe5, 0x69, 0xae, 0xbf, 0xdc, 0xbf, 0x8a,
  0x1a, 0x45, 0xe8, 0xbe, 0x7d, 0xa6, 0x73, 0xb8,
  0xde, 0x8f, 0xe7, 0xc4, 0x45, 0xda, 0x86, 0xc4,
  0x9b, 0x64, 0x8b, 0x14, 0x6a, 0xb4, 0xf1, 0xaa,
  0x38, 0x01, 0x35, 0x9e, 0x26, 0x69, 0x2c, 0x86,
  0x00, 0x6b, 0x4f, 0xa5, 0x36, 0x34, 0x62, 0xa6,
  0x2a, 0x96, 0x68, 0x18, 0xf2, 0x4a, 0xfd, 0xbd,
  0x6b, 0x97, 0x8f, 0x4d, 0x8f, 0x89, 0x13, 0xb7,
  0x6c, 0x8e, 0x93, 0xed, 0x0e, 0x0d, 0x48, 0x3e,
  0xd7, 0x2f, 0x88, 0xd8, 0xfe, 0xfe, 0x7e, 0x86,
  0x50, 0x95, 0x4f, 0xd1, 0xeb, 0x83, 0x26, 0x34,
  0xdb, 0x66, 0x7b, 0x9c, 0x7e, 0x9d, 0x7a, 0x81,
  0x32, 0xea, 0xb6, 0x33, 0xde, 0x3a, 0xa9, 0x59,
  0x34, 0x66, 0x3b, 0xaa, 0xba, 0x81, 0x60, 0x48,
  0xb9, 0xd5, 0x81, 0x9c, 0xf8, 0x6c, 0x84, 0x77,
  0xff, 0x54, 0x78, 0x26, 0x5f, 0xbe, 0xe8, 0x1e,
  0x36, 0x9f, 0x34, 0x80, 0x5c, 0x45, 0x2c, 0x9b,
  0x76, 0xd5, 0x1b, 0x8f, 0xcc, 0xc3, 0xb8, 0xf5
];

var PAN115_LONG_KEY = [
  0x78, 0x06, 0xad, 0x4c, 0x33, 0x86, 0x5d, 0x18, 0x4c, 0x01, 0x3f, 0x46
];

var PAN115_MOD_HEX =
  '8686980c0f5a24c4b9d43020cd2c22703ff3f450756529058b1cf88f09b86021' +
  '36477198a6e2683149659bd122c33592fdb5ad47944ad1ea4d36c6b172aad633' +
  '8c3bb6ac6227502d010993ac967d1aef00f0c8e038de2e4d3bc2ec368af2e9f1' +
  '0a6f1eda4f7262f136420c07c331b871bf139f74f3010e3c4fe57df3afb71683';

var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

var STORAGE_KEY = 'provider.pan115.panel';
var panelState = {
  preferChromeEndpoint: false
};

function loadPanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.get === 'function') {
      var saved = host.storage.get(STORAGE_KEY);
      if (saved && typeof saved === 'object') {
        if (saved.preferChromeEndpoint !== undefined) panelState.preferChromeEndpoint = Boolean(saved.preferChromeEndpoint);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        preferChromeEndpoint: panelState.preferChromeEndpoint
      });
    }
  } catch (e) {}
}

loadPanelState();

function hasPermission(name) {
  try {
    if (!host || typeof host.capabilities !== 'function') return false;
    var caps = host.capabilities();
    if (!caps) return false;
    var list = caps.granted || caps.permissions || [];
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === name) return true;
    }
  } catch (e) {}
  return false;
}

function readInput(input) {
  if (input && input.input !== undefined) return String(input.input);
  if (input && input.url !== undefined) return String(input.url);
  if (typeof input === 'string') return input;
  return '';
}

function sanitizeFileName(name) {
  var last = String(name === undefined || name === null ? '' : name)
    .split('/')
    .pop()
    .split('\\')
    .pop();
  var forbidden = '<>:"|?*/\\';
  var cleaned = '';
  for (var i = 0; i < last.length; i++) {
    var ch = last.charAt(i);
    var code = last.charCodeAt(i);
    if (code < 32 || code === 127) continue;
    if (forbidden.indexOf(ch) >= 0) continue;
    cleaned += ch;
  }
  cleaned = cleaned.replace(/^[.\s]+/, '').replace(/[.\s]+$/, '');
  cleaned = cleaned.replace(/\.\./g, '_');
  if (cleaned === '') return 'pan115_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

function bytesFromUtf8(str) {
  var enc = encodeURIComponent(String(str));
  var out = [];
  for (var i = 0; i < enc.length; i++) {
    if (enc.charAt(i) === '%') {
      out.push(parseInt(enc.substr(i + 1, 2), 16));
      i += 2;
    } else {
      out.push(enc.charCodeAt(i));
    }
  }
  return out;
}

function utf8FromBytes(bytes) {
  var s = '';
  for (var i = 0; i < bytes.length; i++) {
    var hex = (bytes[i] & 255).toString(16);
    if (hex.length < 2) hex = '0' + hex;
    s += '%' + hex;
  }
  try { return decodeURIComponent(s); } catch (e) {
    var raw = '';
    for (var j = 0; j < bytes.length; j++) raw += String.fromCharCode(bytes[j] & 255);
    return raw;
  }
}

function bytesToB64(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i] & 255;
    var has1 = i + 1 < bytes.length;
    var has2 = i + 2 < bytes.length;
    var b1 = has1 ? (bytes[i + 1] & 255) : 0;
    var b2 = has2 ? (bytes[i + 2] & 255) : 0;
    out += B64_CHARS.charAt(b0 >> 2);
    out += B64_CHARS.charAt(((b0 & 3) << 4) | (b1 >> 4));
    out += has1 ? B64_CHARS.charAt(((b1 & 15) << 2) | (b2 >> 6)) : '=';
    out += has2 ? B64_CHARS.charAt(b2 & 63) : '=';
  }
  return out;
}

function b64ToBytes(b64) {
  var clean = String(b64 || '').replace(/\s+/g, '');
  var out = [];
  var i = 0;
  while (i < clean.length) {
    var c1 = B64_CHARS.indexOf(clean.charAt(i++));
    var c2 = B64_CHARS.indexOf(clean.charAt(i++));
    var ch3 = clean.charAt(i++);
    var ch4 = clean.charAt(i++);
    var c3 = ch3 === '=' ? -1 : B64_CHARS.indexOf(ch3);
    var c4 = ch4 === '=' ? -1 : B64_CHARS.indexOf(ch4);
    if (c1 < 0 || c2 < 0) break;
    out.push(((c1 << 2) | (c2 >> 4)) & 255);
    if (c3 >= 0) out.push((((c2 & 15) << 4) | (c3 >> 2)) & 255);
    if (c4 >= 0) out.push((((c3 & 3) << 6) | c4) & 255);
  }
  return out;
}

function hexToBytes(hex) {
  var out = [];
  for (var i = 0; i < hex.length; i += 2) {
    out.push(parseInt(hex.substr(i, 2), 16));
  }
  return out;
}

// Pure ES5 unsigned big-integer (base 2^12 = 4096) for RSA-1024 e=0x10001
var BI_BASE = 4096;
var BI_MASK = 4095;

function biTrim(a) {
  var i = a.length - 1;
  while (i > 0 && a[i] === 0) i--;
  return a.slice(0, i + 1);
}

function biFromBytes(bytes) {
  var bits = [];
  var i;
  for (i = bytes.length - 1; i >= 0; i--) {
    var b = bytes[i] & 255;
    bits.push(b);
  }
  var limbs = [];
  var acc = 0;
  var accBits = 0;
  for (i = 0; i < bits.length; i++) {
    acc |= bits[i] << accBits;
    accBits += 8;
    while (accBits >= 12) {
      limbs.push(acc & BI_MASK);
      acc = acc >>> 12;
      accBits -= 12;
    }
  }
  if (acc > 0 || limbs.length === 0) limbs.push(acc);
  return biTrim(limbs);
}

function biToFixed128Bytes(a) {
  var bytes = [];
  var acc = 0;
  var accBits = 0;
  for (var i = 0; i < a.length; i++) {
    acc |= a[i] << accBits;
    accBits += 12;
    while (accBits >= 8) {
      bytes.push(acc & 255);
      acc = acc >>> 8;
      accBits -= 8;
    }
  }
  if (acc > 0) bytes.push(acc & 255);
  var out = [];
  for (var k = 0; k < 128; k++) out[k] = 0;
  var copyLen = bytes.length < 128 ? bytes.length : 128;
  for (var j = 0; j < copyLen; j++) {
    out[127 - j] = bytes[j];
  }
  return out;
}

function biCmp(a, b) {
  var la = a.length;
  var lb = b.length;
  if (la !== lb) return la > lb ? 1 : -1;
  for (var i = la - 1; i >= 0; i--) {
    if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
  }
  return 0;
}

function biSub(a, b) {
  var out = [];
  var borrow = 0;
  for (var i = 0; i < a.length; i++) {
    var d = a[i] - (i < b.length ? b[i] : 0) - borrow;
    if (d < 0) { d += BI_BASE; borrow = 1; } else { borrow = 0; }
    out.push(d);
  }
  return biTrim(out);
}

function biMul(a, b) {
  var out = [];
  var i;
  for (i = 0; i < a.length + b.length; i++) out[i] = 0;
  for (i = 0; i < a.length; i++) {
    if (a[i] === 0) continue;
    var carry = 0;
    for (var j = 0; j < b.length; j++) {
      var cur = out[i + j] + a[i] * b[j] + carry;
      out[i + j] = cur & BI_MASK;
      carry = Math.floor(cur / BI_BASE);
    }
    if (carry > 0) out[i + b.length] += carry;
  }
  return biTrim(out);
}

function biShiftLeft1(a) {
  var out = [];
  var carry = 0;
  for (var i = 0; i < a.length; i++) {
    var cur = (a[i] << 1) | carry;
    out.push(cur & BI_MASK);
    carry = cur >>> 12;
  }
  if (carry > 0) out.push(carry);
  return out;
}

function biMod(a, m) {
  var r = [0];
  for (var i = a.length - 1; i >= 0; i--) {
    var limb = a[i];
    for (var bit = 11; bit >= 0; bit--) {
      r = biShiftLeft1(r);
      if ((limb >>> bit) & 1) r[0] |= 1;
      if (biCmp(r, m) >= 0) r = biSub(r, m);
    }
  }
  return r;
}

var PAN115_MOD_BI = biFromBytes(hexToBytes(PAN115_MOD_HEX));

function pan115RsaTransform(block128) {
  var base = biMod(biFromBytes(block128), PAN115_MOD_BI);
  var cur = base.slice();
  for (var i = 0; i < 16; i++) {
    cur = biMod(biMul(cur, cur), PAN115_MOD_BI);
  }
  var res = biMod(biMul(cur, base), PAN115_MOD_BI);
  return biToFixed128Bytes(res);
}

function pan115DeriveKey(seed, size) {
  var out = [];
  for (var i = 0; i < size; i++) {
    var left = PAN115_KEY_TABLE[size * i];
    var right = PAN115_KEY_TABLE[size * (size - 1 - i)];
    out.push(((seed[i % seed.length] + left) & 255) ^ right);
  }
  return out;
}

function pan115XorTransform(data, key) {
  var offset = data.length % 4;
  var i;
  for (i = 0; i < offset; i++) data[i] ^= key[i % key.length];
  for (i = offset; i < data.length; i++) data[i] ^= key[(i - offset) % key.length];
}

function randomNonZeroBytes(count) {
  var out = [];
  while (out.length < count) {
    var raw = b64ToBytes(host.crypto.randomBytes(count + 16).base64);
    for (var i = 0; i < raw.length && out.length < count; i++) {
      if (raw[i] !== 0) out.push(raw[i]);
    }
  }
  return out;
}

function pan115Encode(payloadStr, key16) {
  var body = bytesFromUtf8(payloadStr);
  pan115XorTransform(body, pan115DeriveKey(key16, 4));
  body.reverse();
  pan115XorTransform(body, PAN115_LONG_KEY);
  var plain = key16.concat(body);
  var outBytes = [];
  for (var off = 0; off < plain.length; off += 117) {
    var end = off + 117;
    if (end > plain.length) end = plain.length;
    var chunk = plain.slice(off, end);
    var block = [];
    for (var z = 0; z < 128; z++) block[z] = 0;
    block[0] = 0x00;
    block[1] = 0x02;
    var sep = 128 - chunk.length - 1;
    var pad = randomNonZeroBytes(sep - 2);
    for (var p = 0; p < pad.length; p++) block[2 + p] = pad[p];
    block[sep] = 0x00;
    for (var c = 0; c < chunk.length; c++) block[sep + 1 + c] = chunk[c];
    var enc = pan115RsaTransform(block);
    for (var e = 0; e < enc.length; e++) outBytes.push(enc[e]);
  }
  return bytesToB64(outBytes);
}

function pan115Decode(b64Str, key16) {
  var raw = b64ToBytes(b64Str);
  var decrypted = [];
  for (var off = 0; off < raw.length; off += 128) {
    var end = off + 128;
    if (end > raw.length) end = raw.length;
    var plain = pan115RsaTransform(raw.slice(off, end));
    var start = -1;
    for (var i = 2; i < plain.length; i++) {
      if (plain[i] === 0x00) { start = i + 1; break; }
    }
    if (start < 1 || start >= plain.length) {
      throw new Error('115 RSA 响应缺少分隔符');
    }
    for (var j = start; j < plain.length; j++) decrypted.push(plain[j]);
  }
  if (decrypted.length <= 16) throw new Error('115 下载响应长度异常');
  var salt = decrypted.slice(0, 16);
  var body = decrypted.slice(16);
  pan115XorTransform(body, pan115DeriveKey(salt, 12));
  body.reverse();
  pan115XorTransform(body, pan115DeriveKey(key16, 4));
  return utf8FromBytes(body);
}

function parseCookieMap(cookieHeader) {
  var out = {};
  var parts = String(cookieHeader || '').split(';');
  for (var i = 0; i < parts.length; i++) {
    var kv = parts[i].trim();
    var eq = kv.indexOf('=');
    if (eq <= 0) continue;
    var k = kv.slice(0, eq).trim().toLowerCase();
    var v = kv.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function hasPlausibleCookie(cookieHeader) {
  var m = parseCookieMap(cookieHeader);
  return (m['uid'] || '').length >= 4 && (m['cid'] || '').length >= 8 && (m['seid'] || '').length >= 8;
}

function resolveCookie(args) {
  if (args && args.cookie) return String(args.cookie).trim();
  if (args && args.token) return String(args.token).trim();
  if (args && args.secret) return String(args.secret).trim();
  if (!hasPermission('account')) return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || '').trim();
  } catch (e) {
    return '';
  }
}

function getSetCookies(resp) {
  if (!resp) return [];
  if (resp.headersList) {
    for (var k in resp.headersList) {
      if (k.toLowerCase() === 'set-cookie' && resp.headersList[k]) return resp.headersList[k];
    }
  }
  if (resp.headers) {
    for (var hk in resp.headers) {
      if (hk.toLowerCase() === 'set-cookie' && resp.headers[hk]) return [String(resp.headers[hk])];
    }
  }
  return [];
}

function isAllowedHttps(url) {
  return typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://';
}

function extractShareInfo(text, manualPwd) {
  var raw = String(text || '').trim();
  var cm = RE_CMD.exec(raw);
  if (cm) {
    return { shareId: cm[1], password: cm[2], rawUrl: 'https://115.com/s/' + cm[1] };
  }
  var m = RE_SHARE.exec(raw);
  if (!m) return null;
  var pwd = manualPwd ? String(manualPwd).trim() : '';
  if (!pwd) {
    var mp = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (mp) pwd = mp[1];
  }
  return { shareId: m[1], password: pwd, rawUrl: 'https://115cdn.com/s/' + m[1] };
}

function httpJson(opts) {
  var resp = host.http.request({
    url: opts.url,
    method: opts.method || 'GET',
    headers: opts.headers || {},
    body: opts.body,
    as: 'text',
    timeoutMillis: opts.timeoutMillis || 15000,
    maxBytes: opts.maxBytes || 2097152
  });
  var data = null;
  if (resp && typeof resp.body === 'string' && resp.body.length > 0) {
    try { data = JSON.parse(resp.body); } catch (e) { data = null; }
  }
  return { resp: resp, data: data };
}

function resolveShare(args) {
  args = args || {};
  var pwdArg = args.password || args.passcode || args.pwd || args.receiveCode || '';
  var info = extractShareInfo(args.url || args.shareId || '', pwdArg);
  if (!info && args.shareId) {
    info = { shareId: String(args.shareId).trim(), password: String(pwdArg).trim(), rawUrl: 'https://115cdn.com/s/' + String(args.shareId).trim() };
  }
  if (!info) throw new Error('未识别到有效的 115 网盘分享链接');
  var cookie = resolveCookie(args);
  var cid = args.parentId ? String(args.parentId) : '0';
  var u = 'https://webapi.115.com/share/snap?share_code=' + encodeURIComponent(info.shareId) +
    '&receive_code=' + encodeURIComponent(info.password) +
    '&offset=0&limit=100&asc=0&cid=' + encodeURIComponent(cid) + '&format=json';
  var h = { 'User-Agent': DESKTOP_UA, 'Referer': 'https://115cdn.com/s/' + info.shareId };
  if (cookie) h['Cookie'] = cookie;
  var r = httpJson({ url: u, method: 'GET', headers: h });
  var res = r.data || {};
  if (!res.state) {
    throw new Error('115 分享解析失败：' + (res.error || '请核对分享链接或提取码'));
  }
  var d = res.data || {};
  var list = d.list || [];
  var userId = d.userinfo && d.userinfo.user_id !== undefined ? String(d.userinfo.user_id) : '';
  var title = d.shareinfo && d.shareinfo.share_title ? String(d.shareinfo.share_title) : '';
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    var fid = f.fid !== undefined && f.fid !== null ? String(f.fid) : '';
    var isDir = !fid || fid === '0';
    if (isDir) fid = String(f.cid || '');
    items.push({
      id: fid,
      name: sanitizeFileName(f.n || ''),
      size: Number(f.s || 0),
      isDir: isDir,
      platform: 'pan115',
      fidToken: String(f.pc || ''),
      shareId: info.shareId,
      shareToken: info.password,
      userId: userId,
      parentId: cid
    });
  }
  return { title: title, shareId: info.shareId, shareToken: info.password, items: items };
}

function getDownloadUrl(args) {
  args = args || {};
  var item = args.item || args;
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('下载 115 网盘文件请先登录 115 账号');
  var shareId = String(item.shareId || '').trim();
  var pickCode = String(item.fidToken || item.pickCode || '').trim();
  var fileId = String(item.id || item.fileId || '').trim();
  var key16 = b64ToBytes(host.crypto.randomBytes(16).base64).slice(0, 16);
  var ts = String(Math.floor(new Date().getTime() / 1000));

  var useChrome = (!shareId || panelState.preferChromeEndpoint) && pickCode;
  var endpoint = useChrome
    ? 'https://proapi.115.com/app/chrome/downurl?t=' + ts
    : 'https://proapi.115.com/app/share/downurl?t=' + ts;
  var referer = useChrome ? 'https://115.com/' : 'https://115cdn.com/s/' + shareId;
  var payload = useChrome
    ? JSON.stringify({ pickcode: pickCode })
    : JSON.stringify({ share_code: shareId, receive_code: String(item.shareToken || ''), file_id: fileId });

  var encData = pan115Encode(payload, key16);
  var r = httpJson({
    url: endpoint,
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'Referer': referer,
      'User-Agent': PAN115_BROWSER_UA
    },
    body: 'data=' + encodeURIComponent(encData)
  });
  var res = r.data || {};
  if (!res.state || !res.data) {
    throw new Error('115 取链失败：' + (res.msg || '未返回加密数据'));
  }
  var plainText = pan115Decode(res.data, key16);
  var info = JSON.parse(plainText);
  var dl = '';
  if (useChrome) {
    for (var k in info) {
      if (Object.prototype.hasOwnProperty.call(info, k) && info[k] && info[k].url && info[k].url.url) {
        dl = String(info[k].url.url);
        break;
      }
    }
  } else {
    dl = (info.url && info.url.url) || info.file_url_302 || info.file_url || '';
  }
  if (!isAllowedHttps(dl)) throw new Error('115 未返回有效的 HTTPS 下载地址');

  var setCookies = getSetCookies(r.resp);
  var cdnPairs = [];
  for (var c = 0; c < setCookies.length; c++) {
    var pair = String(setCookies[c] || '').split(';')[0].trim();
    if (!pair) continue;
    if (useChrome || pair.toLowerCase().indexOf('acw_tc') === 0) cdnPairs.push(pair);
  }
  var hdrs = { 'User-Agent': PAN115_BROWSER_UA, 'Referer': referer };
  if (cdnPairs.length > 0) hdrs['Cookie'] = cdnPairs.join('; ');
  return { url: dl, headers: hdrs, size: Number(item.size || 0) };
}

function verifyAccount(args) {
  var cookie = resolveCookie(args || {});
  if (!hasPlausibleCookie(cookie)) {
    var missingMsg = '缺少有效的 UID / CID / SEID 登录凭证';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: missingMsg, reason: missingMsg };
  }
  var r = httpJson({
    url: 'https://my.115.com/?ct=ajax&ac=nav',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': 'https://115.com/', 'User-Agent': DESKTOP_UA }
  });
  var out = r.data || {};
  if (!out.state || !out.data || out.data.user_id === undefined || out.data.user_id === null) {
    var failMsg = '115 登录态校验未通过';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
  }
  var usedBytes = 0;
  var totalBytes = 0;
  try {
    var q = fetchQuota({ cookie: cookie });
    usedBytes = q.usedBytes;
    totalBytes = q.totalBytes;
  } catch (e) {}
  return {
    ok: true,
    valid: true,
    nickname: String(out.data.user_name || '').trim() || '115 网盘账号',
    usedBytes: usedBytes,
    totalBytes: totalBytes,
    error: ''
  };
}

function fetchQuota(args) {
  var cookie = resolveCookie(args || {});
  if (!cookie) throw new Error('未登录 115 网盘');
  var r = httpJson({
    url: 'https://webapi.115.com/files/index_info?count_space_nums=1',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': 'https://115.com/', 'User-Agent': DESKTOP_UA }
  });
  var sp = (r.data && r.data.data && r.data.data.space_info) || {};
  return {
    usedBytes: Number((sp.all_use && sp.all_use.size) || 0),
    totalBytes: Number((sp.all_total && sp.all_total.size) || 0)
  };
}

function listDir(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录 pan115 后再浏览或搜索文件');
  var cid = String(args.dirId || args.parentId || '0').trim() || '0';
  var kw = String(args.keyword || '').trim().toLowerCase();
  var u = 'https://webapi.115.com/files?aid=1&cid=' + encodeURIComponent(cid) +
    '&o=user_ptime&asc=0&offset=0&show_dir=1&limit=100&format=json';
  var r = httpJson({
    url: u,
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': 'https://115.com/', 'User-Agent': DESKTOP_UA }
  });
  var pr = r.data || {};
  if (!pr.state) {
    throw new Error('115 文件列表加载失败：' + (pr.error || 'unknown'));
  }
  var list = pr.data || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    var name = String(f.n || '');
    if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
    var fid = f.fid !== undefined && f.fid !== null ? String(f.fid) : '';
    var isDir = !fid || fid === '0';
    if (isDir) fid = f.cid !== undefined && f.cid !== null ? String(f.cid) : '';
    items.push({
      id: fid,
      name: name,
      size: Number(f.s || 0),
      isDir: isDir,
      modTime: String(f.te || f.t || ''),
      path: '',
      platform: 'pan115',
      fidToken: String(f.pc || ''),
      parentId: cid
    });
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 115 网盘');
  var pid = String(args.parentId || args.dirId || '0').trim() || '0';
  var name = String(args.name || '').trim();
  if (!name) throw new Error('目录名称不能为空');
  var body = 'pid=' + encodeURIComponent(pid) + '&cname=' + encodeURIComponent(name);
  var r = httpJson({
    url: 'https://webapi.115.com/files/add',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'Referer': 'https://115.com/',
      'User-Agent': DESKTOP_UA
    },
    body: body
  });
  var pr = r.data || {};
  if (!pr.state) {
    throw new Error('115 新建目录失败：' + (pr.error || 'unknown'));
  }
  var cid = pr.cid !== undefined ? String(pr.cid) : ((pr.data && pr.data.cid) ? String(pr.data.cid) : '');
  return { ok: true, id: cid, name: name };
}

function renameItem(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 115 网盘');
  var id = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!id) throw new Error('115 文件缺少 id');
  if (!newName) throw new Error('新名称不能为空');
  var body = encodeURIComponent('files_new_name[' + id + ']') + '=' + encodeURIComponent(newName);
  var r = httpJson({
    url: 'https://webapi.115.com/files/batch_rename',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'Referer': 'https://115.com/',
      'User-Agent': DESKTOP_UA
    },
    body: body
  });
  var pr = r.data || {};
  if (!pr.state) {
    throw new Error('115 重命名失败：' + (pr.error || 'unknown'));
  }
  return { ok: true };
}

function moveItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 115 网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) throw new Error('请先选择要移动的文件或文件夹');
  var dest = String(args.targetDirId || args.parentId || '0').trim() || '0';
  var parts = ['pid=' + encodeURIComponent(dest)];
  for (var i = 0; i < ids.length; i++) {
    parts.push(encodeURIComponent('fid[' + i + ']') + '=' + encodeURIComponent(String(ids[i])));
  }
  var r = httpJson({
    url: 'https://webapi.115.com/files/move',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'Referer': 'https://115.com/',
      'User-Agent': DESKTOP_UA
    },
    body: parts.join('&')
  });
  var pr = r.data || {};
  if (!pr.state) {
    throw new Error('115 移动失败：' + (pr.error || 'unknown'));
  }
  return { ok: true };
}

function deleteItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 115 网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) return { ok: true };
  var parts = [];
  for (var i = 0; i < ids.length; i++) {
    parts.push(encodeURIComponent('fid[' + i + ']') + '=' + encodeURIComponent(String(ids[i])));
  }
  httpJson({
    url: 'https://webapi.115.com/rb/delete',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'Referer': 'https://115.com/',
      'User-Agent': DESKTOP_UA
    },
    body: parts.join('&')
  });
  return { ok: true };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var fidToken = String(ctx.fidToken || ctx.pickCode || ref.fidToken || ref.pickCode || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ctx.shareToken || ref.password || ref.pwd || ref.shareToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid && !fidToken && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var cookie = resolveCookie({ accountId: accountId, cookie: ctx.cookie, secret: ctx.secret, token: ctx.token });
  if (!cookie) {
    throw new Error('115 网盘续链需要登录 Cookie，请先登录账号');
  }
  var targetItem = {
    id: fid,
    fileId: fid,
    fidToken: fidToken,
    shareId: shareId,
    shareToken: pwd,
    name: name,
    size: Number(ctx.size || ref.size || 0)
  };
  if ((shareUrl || shareId) && !fid) {
    var targetShare = shareUrl || ('https://115cdn.com/s/' + shareId);
    var shareRes = resolveShare({ url: targetShare, password: pwd, cookie: cookie });
    var items = (shareRes && shareRes.items) || [];
    var matched = null;
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && ((name && items[i].name === name) || items.length === 1)) {
        matched = items[i];
        break;
      }
    }
    if (!matched) {
      throw new Error('分享中未找到目标文件，无法自动续链');
    }
    targetItem = matched;
  }
  var fresh = getDownloadUrl({
    item: targetItem,
    cookie: cookie,
    accountId: accountId
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: name || targetItem.name || '',
    size: Number(fresh.size || ctx.size || ref.size || 0),
    headers: fresh.headers || {},
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'pan115',
  name: '115网盘',
  matchPatterns: [
    'https://115.com/s/*',
    'https://115cdn.com/s/*',
    'https://115rc.com/s/*',
    'https://115.com/sw*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'commandShare', 'rsaDownload', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['webLogin', 'cookie'],
    webLoginUrl: 'https://115.com/',
    credentialLabel: '115 Cookie（需包含 UID / CID / SEID）'
  },
  resolveShare: resolveShare,
  getDownloadUrl: getDownloadUrl,
  getDownloadLink: getDownloadUrl,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  createFolder: createFolder,
  renameItem: renameItem,
  moveItems: moveItems,
  deleteItems: deleteItems
});

plugin.registerParser({
  priority: 50,
  parse: function (input) {
    var info = extractShareInfo(readInput(input), '');
    if (!info) return null;
    try {
      var res = resolveShare({ url: info.rawUrl, password: info.password });
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (it.isDir) continue;
        var dl = getDownloadUrl({ item: it });
        var digest = host.crypto.digest('SHA-256', 'pan115:' + it.id + ':' + info.shareId);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          stableKey: 'pan115-' + digest.hex.slice(0, 16),
          tags: { provider: 'pan115', plugin: 'provider.pan115' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.warn('pan115 parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.pan115.panel',
    slot: 'settings',
    title: '115网盘选项',
    render: function () {
      return [
        { key: 'h_115', kind: 'heading', props: { text: '115 下载策略' } },
        { key: 'kv_115_ver', kind: 'kv', props: { label: '加密协议', value: 'ABI v2 / RSA1024-XOR' } },
        { key: 'sw_chrome', kind: 'switch', props: { label: '优先使用电脑端 chrome/downurl', checked: panelState.preferChromeEndpoint, actionId: 'toggle_chrome' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_chrome') {
        panelState.preferChromeEndpoint = val !== undefined ? Boolean(val) : !panelState.preferChromeEndpoint;
        savePanelState();
        return { preferChromeEndpoint: panelState.preferChromeEndpoint };
      }
      return null;
    }
  });
}
