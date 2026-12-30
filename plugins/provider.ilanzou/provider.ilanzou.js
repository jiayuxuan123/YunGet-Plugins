plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.ilanzou', name: '蓝奏优享', version: '2.0.0', author: 'YunGet' });

var APIX_BASE = 'https://apix.ilanzou.com';
var APIS_BASE = 'https://apis.ilanzou.com';
var SITE_ORIGIN = 'https://www.ilanzou.com';
var SITE_REFERER = 'https://www.ilanzou.com/';
var AES_KEY_STR = 'lanZouY-disk-app';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36';
var RE_ILANZOU = /(?:^|[/.])ilanzou\.(?:com|net|org|cn)\/s\/([A-Za-z0-9_-]+)/i;

var STORAGE_KEY = 'provider.ilanzou.panel';
var panelState = {
  followRedirectManually: true
};

function hasPermission(name) {
  try {
    if (!host) return false;
    if (typeof host.hasCapability === 'function') return Boolean(host.hasCapability(name));
    if (typeof host.capabilities !== 'function') return false;
    var caps = host.capabilities();
    if (!caps) return false;
    var list = caps.granted || caps.permissions || [];
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === String(name).toLowerCase()) return true;
    }
  } catch (e) {}
  return false;
}

function loadPanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.get === 'function') {
      var saved = host.storage.get(STORAGE_KEY);
      if (saved && typeof saved === 'object') {
        if (saved.followRedirectManually !== undefined) panelState.followRedirectManually = Boolean(saved.followRedirectManually);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        followRedirectManually: panelState.followRedirectManually
      });
    }
  } catch (e) {}
}

loadPanelState();

function nowMs() {
  try {
    if (host && host.time && typeof host.time.now === 'function') return Number(host.time.now());
  } catch (e) {}
  return new Date().getTime();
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
  if (cleaned === '') return 'ilanzou_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

// =========================================================================
// 纯 JS AES-128-ECB + PKCS7（Hex 输出/输入，Key=lanZouY-disk-app）
// =========================================================================
var AES_SBOX = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
];
var AES_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

function aesXtime(a) {
  return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
}

function aesMul(a, b) {
  var r = 0;
  var x = a & 0xff;
  var y = b & 0xff;
  for (var i = 0; i < 8; i++) {
    if (y & 1) r ^= x;
    x = aesXtime(x);
    y >>= 1;
  }
  return r & 0xff;
}

function aesExpandKey128(keyBytes) {
  var w = new Array(176);
  for (var i = 0; i < 16; i++) w[i] = keyBytes[i] & 0xff;
  var t = [0, 0, 0, 0];
  for (var pos = 16; pos < 176; pos += 4) {
    t[0] = w[pos - 4]; t[1] = w[pos - 3]; t[2] = w[pos - 2]; t[3] = w[pos - 1];
    if (pos % 16 === 0) {
      var tmp = t[0];
      t[0] = AES_SBOX[t[1]] ^ AES_RCON[(pos / 16) - 1];
      t[1] = AES_SBOX[t[2]];
      t[2] = AES_SBOX[t[3]];
      t[3] = AES_SBOX[tmp];
    }
    w[pos] = w[pos - 16] ^ t[0];
    w[pos + 1] = w[pos - 15] ^ t[1];
    w[pos + 2] = w[pos - 14] ^ t[2];
    w[pos + 3] = w[pos - 13] ^ t[3];
  }
  return w;
}

function aesAddRoundKey(s, rk, off) {
  for (var i = 0; i < 16; i++) s[i] ^= rk[off + i];
}

function aesShiftRows(s) {
  var t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
  t = s[2]; s[2] = s[10]; s[10] = t;
  t = s[6]; s[6] = s[14]; s[14] = t;
  t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
}

function aesMixColumns(s) {
  for (var c = 0; c < 4; c++) {
    var i = c * 4;
    var a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
    s[i] = aesMul(a0, 2) ^ aesMul(a1, 3) ^ a2 ^ a3;
    s[i + 1] = a0 ^ aesMul(a1, 2) ^ aesMul(a2, 3) ^ a3;
    s[i + 2] = a0 ^ a1 ^ aesMul(a2, 2) ^ aesMul(a3, 3);
    s[i + 3] = aesMul(a0, 3) ^ a1 ^ a2 ^ aesMul(a3, 2);
  }
}

function aesEncryptBlock(block, rk) {
  var s = block.slice(0, 16);
  aesAddRoundKey(s, rk, 0);
  for (var r = 1; r < 10; r++) {
    for (var i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];
    aesShiftRows(s);
    aesMixColumns(s);
    aesAddRoundKey(s, rk, r * 16);
  }
  for (var j = 0; j < 16; j++) s[j] = AES_SBOX[s[j]];
  aesShiftRows(s);
  aesAddRoundKey(s, rk, 160);
  return s;
}

function strToUtf8Bytes(str) {
  var s = String(str === undefined || str === null ? '' : str);
  var out = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length) {
      var c2 = s.charCodeAt(++i);
      var cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
      out.push(
        0xf0 | (cp >> 18),
        0x80 | ((cp >> 12) & 0x3f),
        0x80 | ((cp >> 6) & 0x3f),
        0x80 | (cp & 0x3f)
      );
    } else {
      out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
    }
  }
  return out;
}

function bytesToHex(bytes) {
  var hex = '0123456789abcdef';
  var out = '';
  for (var i = 0; i < bytes.length; i++) {
    var v = bytes[i] & 0xff;
    out += hex.charAt(v >> 4) + hex.charAt(v & 0x0f);
  }
  return out;
}

function pkcs7Pad(bytes, blockSize) {
  var pad = blockSize - (bytes.length % blockSize);
  var out = bytes.slice(0);
  for (var i = 0; i < pad; i++) out.push(pad);
  return out;
}

var ILANZOU_ROUND_KEY = aesExpandKey128(strToUtf8Bytes(AES_KEY_STR));

function ilanzouEncrypt(plain) {
  var data = pkcs7Pad(strToUtf8Bytes(plain), 16);
  var out = [];
  for (var i = 0; i < data.length; i += 16) {
    var enc = aesEncryptBlock(data.slice(i, i + 16), ILANZOU_ROUND_KEY);
    for (var j = 0; j < 16; j++) out.push(enc[j]);
  }
  return bytesToHex(out);
}

function md5Hex(s) {
  return host.crypto.digest('MD5', String(s)).hex.toLowerCase();
}

function getHeader(resp, name) {
  if (!resp || !resp.headers) return '';
  var lower = String(name).toLowerCase();
  for (var k in resp.headers) {
    if (Object.prototype.hasOwnProperty.call(resp.headers, k) && k.toLowerCase() === lower) {
      var v = resp.headers[k];
      return Object.prototype.toString.call(v) === '[object Array]' ? String(v[0] || '') : String(v || '');
    }
  }
  return '';
}

function resolveCred(args) {
  args = args || {};
  var raw = String(args.token || args.appToken || args.cookie || args.secret || '').trim();
  if (!raw && hasPermission('account') && host.account && typeof host.account.getActive === 'function') {
    try {
      var active = host.account.getActive();
      if (active && active.id) {
        raw = String(
          host.account.getSecret(active.id, 'appToken') ||
          host.account.getSecret(active.id, 'token') ||
          host.account.getSecret(active.id, 'cookie') ||
          host.account.getSecret(active.id, 'secret') || ''
        ).trim();
      }
    } catch (e) {}
  }
  var trimmed = raw.replace(/^Bearer\s+/i, '').trim();
  if (!trimmed) return { appToken: '', uuid: '' };
  if (trimmed.charAt(0) === '{') {
    try {
      var obj = JSON.parse(trimmed);
      var tok = String(obj.appToken || obj.token || obj.accessToken || '').trim();
      if (tok) {
        var uid = String(obj.uuid || '').trim();
        if (!uid) uid = md5Hex(tok).slice(0, 16);
        return { appToken: tok, uuid: uid };
      }
    } catch (e) {}
  }
  return { appToken: trimmed, uuid: md5Hex(trimmed).slice(0, 16) };
}

function httpJson(opts) {
  var resp = host.http.request({
    url: opts.url,
    method: opts.method || 'GET',
    headers: opts.headers || { 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER },
    body: opts.body,
    followRedirects: opts.followRedirects !== false,
    timeoutMillis: opts.timeoutMillis || 15000,
    maxBytes: opts.maxBytes || 2097152,
    as: 'text'
  });
  var data = {};
  if (resp && resp.body) {
    try { data = JSON.parse(String(resp.body)); } catch (e) {}
  }
  return { resp: resp, data: data };
}

function listShareItems(shareId, uuid, folderId) {
  var uid = uuid || md5Hex(String(nowMs()) + ':' + shareId).slice(0, 16);
  var ts = ilanzouEncrypt(String(nowMs()));
  var limit = folderId ? '100' : '60';
  var u = APIX_BASE + '/unproved/share/list?uuid=' + encodeURIComponent(uid) +
    '&devType=6&devCode=' + encodeURIComponent(uid) +
    '&devModel=Chrome&devVersion=125&appVersion=&timestamp=' + encodeURIComponent(ts) +
    '&extra=2&shareId=' + encodeURIComponent(shareId) +
    (folderId ? ('&folderId=' + encodeURIComponent(String(folderId).replace(/^d:/, ''))) : '') +
    '&offset=1&limit=' + limit;
  var r = httpJson({
    url: u,
    method: 'GET',
    headers: {
      'User-Agent': DESKTOP_UA,
      'Referer': SITE_ORIGIN + '/s/' + shareId,
      'Origin': SITE_ORIGIN
    }
  });
  var res = r.data || {};
  if (Number(res.code) !== 200) {
    throw new Error('蓝奏优享解析失败（' + (res.code !== undefined ? res.code : (r.resp ? r.resp.status : 0)) + '）：' + (res.msg || ''));
  }
  var rows = res.list || [];
  var items = [];
  var parentId = folderId ? ('d:' + String(folderId).replace(/^d:/, '')) : '';
  for (var i = 0; i < rows.length; i++) {
    var row = rows[i];
    if (!row) continue;
    var isDir = Number(row.fileType) === 2;
    var id = isDir ? ('d:' + String(row.folderId || '')) : ('f:' + String(row.fileId || ''));
    var name = isDir ? String(row.folderName || '') : String(row.fileName || '');
    if (!name) continue;
    var size = 0;
    if (!isDir && row.fileSize !== undefined && row.fileSize !== null) {
      var kb = parseFloat(String(row.fileSize));
      if (!isNaN(kb) && kb >= 0) size = Math.round(kb * 1024);
    }
    items.push({
      id: id,
      name: sanitizeFileName(name),
      size: size,
      isDir: isDir,
      platform: 'ilanzou',
      shareId: shareId,
      shareToken: uid,
      parentId: parentId
    });
  }
  return { items: items, shareToken: uid };
}

function resolveShare(args) {
  args = args || {};
  var raw = readInput(args);
  var m = RE_ILANZOU.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到蓝奏优享分享链接');
  var shareId = m[1];
  var folderId = String(args.folderId || args.dirId || '').replace(/^d:/, '');
  var listed = listShareItems(shareId, String(args.shareToken || ''), folderId);
  return {
    title: shareId,
    shareId: shareId,
    shareToken: listed.shareToken,
    isDir: listed.items.length > 1 || (listed.items.length === 1 && listed.items[0].isDir),
    items: listed.items
  };
}

function expandRedirect(startUrl, headers) {
  var cur = startUrl;
  for (var hop = 0; hop < 6; hop++) {
    var resp = host.http.request({
      url: cur,
      method: 'GET',
      headers: headers,
      followRedirects: false,
      timeoutMillis: 15000,
      maxBytes: 4096,
      as: 'none'
    });
    if (!resp) break;
    if (resp.status >= 300 && resp.status < 400) {
      var loc = getHeader(resp, 'location');
      if (!loc) break;
      if (/^https?:\/\//i.test(loc)) {
        cur = loc;
        continue;
      }
      var om = /^(https?:\/\/[^/]+)/i.exec(cur);
      if (om) {
        cur = loc.charAt(0) === '/' ? (om[1] + loc) : (om[1] + '/' + loc);
        continue;
      }
    }
    if (resp.finalUrl && /^https?:\/\//i.test(String(resp.finalUrl))) {
      cur = String(resp.finalUrl);
    }
    break;
  }
  return cur;
}

function getDownloadLink(args) {
  args = args || {};
  var item = args.item && typeof args.item === 'object' ? args.item : args;
  var rawId = String(item.id || item.fileId || item.fid || args.id || args.fileId || '').replace(/^[fd]:/, '');
  if (!rawId) throw new Error('蓝奏优享缺少文件 id');
  var shareId = String(item.shareId || args.shareId || '');
  var shareToken = String(item.shareToken || args.shareToken || '') || md5Hex(String(nowMs())).slice(0, 16);
  var now = nowMs();
  var dlId = ilanzouEncrypt(rawId + '|');
  var ts = ilanzouEncrypt(String(now));
  var auth = ilanzouEncrypt(rawId + '|' + String(now));
  var u = APIX_BASE + '/unproved/file/redirect?downloadId=' + encodeURIComponent(dlId) +
    '&enable=1&devType=6&uuid=' + encodeURIComponent(shareToken) +
    '&timestamp=' + encodeURIComponent(ts) +
    '&auth=' + encodeURIComponent(auth) +
    '&shareId=' + encodeURIComponent(shareId);
  var headers = { 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER };
  var finalUrl = u;
  if (panelState.followRedirectManually) {
    finalUrl = expandRedirect(u, headers);
  } else {
    var resp = host.http.request({
      url: u,
      method: 'GET',
      headers: headers,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 4096,
      as: 'none'
    });
    if (resp && resp.finalUrl && /^https?:\/\//i.test(String(resp.finalUrl))) {
      finalUrl = String(resp.finalUrl);
    } else if (resp && resp.status >= 300 && resp.status < 400) {
      var loc = getHeader(resp, 'location');
      if (loc && /^https?:\/\//i.test(loc)) finalUrl = loc;
    }
  }
  return {
    url: finalUrl,
    fileName: sanitizeFileName(item.name || args.name || ''),
    headers: headers
  };
}

function verifyAccount(args) {
  try {
    var cred = resolveCred(args);
    if (!cred.appToken) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写蓝奏优享 appToken 或 { appToken, uuid } JSON' };
    }
    var ts = ilanzouEncrypt(String(nowMs()));
    var encToken = encodeURIComponent(cred.appToken).replace(/%3A/gi, ':');
    var u = APIS_BASE + '/proved/user/account/map?uuid=' + encodeURIComponent(cred.uuid) +
      '&devType=6&devCode=' + encodeURIComponent(cred.uuid) +
      '&devModel=chrome&devVersion=125&appVersion=&timestamp=' + encodeURIComponent(ts) +
      '&appToken=' + encToken + '&extra=2';
    var r = httpJson({
      url: u,
      method: 'GET',
      headers: {
        'User-Agent': DESKTOP_UA,
        'Origin': SITE_ORIGIN,
        'Referer': SITE_REFERER,
        'Accept': 'application/json, text/plain, */*'
      }
    });
    if (!r.resp || r.resp.status < 200 || r.resp.status >= 300) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '蓝奏优享验证失败（HTTP ' + (r.resp ? r.resp.status : 0) + '）' };
    }
    var root = r.data || {};
    if (Number(root.code) !== 200) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '蓝奏优享登录态无效（code=' + (root.code !== undefined ? root.code : 0) + '）' };
    }
    var m = (root.map && typeof root.map === 'object' && Object.keys(root.map).length > 0)
      ? root.map
      : ((root.data && typeof root.data === 'object') ? root.data : {});
    var uid = String(m.userId || '').trim();
    if (!uid || uid === '0') {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '蓝奏优享账号信息无效' };
    }
    var nick = String(m.nickName || m.nickname || m.userName || m.account || '蓝奏优享账号').trim();
    var usedBytes = Number(m.usedSpace || m.useSpace || m.usedSize || m.usedCapacity || 0) || 0;
    var totalBytes = Number(m.totalSpace || m.maxSpace || m.allSpace || m.totalCapacity || 0) || 0;
    return {
      ok: true,
      nickname: nick || '蓝奏优享账号',
      usedBytes: usedBytes,
      totalBytes: totalBytes,
      error: ''
    };
  } catch (e) {
    return {
      ok: false,
      nickname: '',
      usedBytes: 0,
      totalBytes: 0,
      error: e && e.message ? e.message : String(e)
    };
  }
}

function listDir(args) {
  args = args || {};
  if (args.shareId) {
    var folderId = String(args.dirId || args.folderId || args.parentId || '').replace(/^d:/, '');
    var listed = listShareItems(String(args.shareId), String(args.shareToken || ''), folderId);
    return { items: listed.items };
  }
  throw new Error('蓝奏优享当前仅支持分享链接及子目录浏览，请通过分享链接解析');
}

function moveItems(args) {
  args = args || {};
  var cred = resolveCred(args);
  if (!cred.appToken) throw new Error('请先登录蓝奏优享');
  var rawIds = args.ids || args.fileIds || [];
  var ids = [];
  for (var i = 0; i < rawIds.length; i++) {
    var cid = String(rawIds[i] || '').replace(/^[fd]:/, '').trim();
    if (cid) ids.push(cid);
  }
  if (ids.length === 0) throw new Error('蓝奏优享移动缺少文件 id');
  var dest = String(args.destId || args.targetDirId || args.targetId || args.folderId || '-1').replace(/^d:/, '').trim();
  if (!dest) dest = '-1';
  var ts = ilanzouEncrypt(String(nowMs()));
  var u = APIS_BASE + '/proved/file/folder/move?uuid=' + encodeURIComponent(cred.uuid) +
    '&devType=6&devCode=' + encodeURIComponent(cred.uuid) +
    '&devModel=chrome&devVersion=125&appVersion=&appToken=' + encodeURIComponent(cred.appToken) +
    '&timestamp=' + encodeURIComponent(ts) + '&extra=2';
  var r = httpJson({
    url: u,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': DESKTOP_UA,
      'Origin': SITE_ORIGIN,
      'Referer': SITE_REFERER
    },
    body: JSON.stringify({
      fileIds: ids.join(','),
      folderId: dest
    })
  });
  if (!r.resp || r.resp.status >= 300) {
    throw new Error('蓝奏优享移动失败（HTTP ' + (r.resp ? r.resp.status : 0) + '）');
  }
  if (r.data && r.data.code !== undefined && Number(r.data.code) !== 200) {
    throw new Error('蓝奏优享移动失败（code=' + r.data.code + '）：' + (r.data.msg || ''));
  }
  return { ok: true };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var shareToken = String(ctx.shareToken || ref.shareToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if (!shareId && shareUrl) {
    var m = RE_ILANZOU.exec(shareUrl);
    if (m && m[1]) shareId = m[1];
  }
  if (!fid && (shareUrl || shareId)) {
    var targetUrl = shareUrl || (SITE_ORIGIN + '/s/' + shareId);
    var shareRes = resolveShare({ url: targetUrl });
    var items = (shareRes && shareRes.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && (!name || items[i].name === name || items.length === 1)) {
        fid = String(items[i].id || '');
        if (!shareToken) shareToken = String(items[i].shareToken || shareRes.shareToken || '');
        if (!name) name = String(items[i].name || '');
        break;
      }
    }
  }
  if (!fid || !shareId) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadLink({
    item: {
      id: fid,
      fileId: fid,
      shareId: shareId,
      shareToken: shareToken,
      name: name
    }
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: fresh.fileName || name,
    size: Number(ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'ilanzou',
  name: '蓝奏优享',
  matchPatterns: [
    'https://*.ilanzou.com/s/*',
    'https://ilanzou.com/s/*',
    'https://*.ilanzou.net/s/*',
    'https://*.ilanzou.org/s/*',
    'https://*.ilanzou.cn/s/*'
  ],
  capabilities: ['share', 'account', 'verifyAccount', 'moveItems', 'aesEcb', 'refresh_link'],
  loginSpec: {
    methods: ['token', 'webLogin'],
    webLoginUrl: 'https://www.ilanzou.com/',
    credentialLabel: '蓝奏优享 appToken 或 { appToken, uuid } JSON'
  },
  resolveShare: resolveShare,
  getDownloadLink: getDownloadLink,
  getDownloadUrl: getDownloadLink,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  listDir: listDir,
  moveItems: moveItems
});

plugin.registerParser({
  priority: 55,
  parse: function (input) {
    var raw = readInput(input);
    var m = RE_ILANZOU.exec(raw);
    if (!m || !m[1]) return null;
    try {
      var res = resolveShare({ url: SITE_ORIGIN + '/s/' + m[1] });
      var out = [];
      var maxInline = 12;
      for (var i = 0; i < res.items.length && out.length < maxInline; i++) {
        var it = res.items[i];
        if (it.isDir) continue;
        var dl = getDownloadLink({ item: it });
        var digest = host.crypto.digest('SHA-256', 'ilanzou:' + it.id + ':' + m[1]);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          stableKey: 'ilanzou-' + digest.hex.slice(0, 16),
          tags: { provider: 'ilanzou', plugin: 'provider.ilanzou' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      if (host && host.log) host.log.warn('ilanzou parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.ilanzou.panel',
    slot: 'settings',
    title: '蓝奏优享选项',
    render: function () {
      return [
        { key: 'h_ilanzou', kind: 'heading', props: { text: '蓝奏优享下载策略' } },
        { key: 'kv_ilanzou_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / AES-128-ECB' } },
        { key: 'sw_redir', kind: 'switch', props: { fieldId: 'followRedirectManually', actionId: 'toggle_redir', label: '手动逐跳解析 302 Location 直链', checked: panelState.followRedirectManually } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_redir' || id === 'followRedirectManually') {
        panelState.followRedirectManually = val !== undefined ? Boolean(val) : !panelState.followRedirectManually;
        savePanelState();
        return { followRedirectManually: panelState.followRedirectManually };
      }
      return null;
    }
  });
}
