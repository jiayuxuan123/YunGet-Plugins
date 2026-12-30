plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.wopan', name: '联通沃盘', version: '2.0.0', author: 'YunGet' });

var API_ORIGIN = 'https://panservice.mail.wo.cn';
var WOPAN_APP_CID = '1001000021';
var WOPAN_APP_SEC = 'XFmi9GS2hzk98jGX';
var WOPAN_WEB_CID = '1001000035';
var WOPAN_WEB_SEC = 'iELf0UL07o6I8eRK';
var WOPAN_AES_IV = 'wNSOYIB1k1DjY5lA';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

var STORAGE_KEY = 'provider.wopan.panel';
var panelState = {
  autoRefreshToken: true,
  preferV2Download: true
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
        if (saved.autoRefreshToken !== undefined) panelState.autoRefreshToken = Boolean(saved.autoRefreshToken);
        if (saved.preferV2Download !== undefined) panelState.preferV2Download = Boolean(saved.preferV2Download);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        autoRefreshToken: panelState.autoRefreshToken,
        preferV2Download: panelState.preferV2Download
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
  if (cleaned === '') return 'wopan_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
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

function utf8BytesToStr(bytes) {
  var out = '';
  var i = 0;
  while (i < bytes.length) {
    var b1 = bytes[i++] & 0xff;
    if (b1 < 0x80) {
      out += String.fromCharCode(b1);
    } else if ((b1 & 0xe0) === 0xc0 && i < bytes.length) {
      var b2 = bytes[i++] & 0xff;
      out += String.fromCharCode(((b1 & 0x1f) << 6) | (b2 & 0x3f));
    } else if ((b1 & 0xf0) === 0xe0 && i + 1 < bytes.length) {
      var c2 = bytes[i++] & 0xff;
      var c3 = bytes[i++] & 0xff;
      out += String.fromCharCode(((b1 & 0x0f) << 12) | ((c2 & 0x3f) << 6) | (c3 & 0x3f));
    } else if ((b1 & 0xf8) === 0xf0 && i + 2 < bytes.length) {
      var d2 = bytes[i++] & 0xff;
      var d3 = bytes[i++] & 0xff;
      var d4 = bytes[i++] & 0xff;
      var cp = ((b1 & 0x07) << 18) | ((d2 & 0x3f) << 12) | ((d3 & 0x3f) << 6) | (d4 & 0x3f);
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

function bytesToB64(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i += 3) {
    var b0 = bytes[i] & 0xff;
    var has1 = i + 1 < bytes.length;
    var has2 = i + 2 < bytes.length;
    var b1 = has1 ? (bytes[i + 1] & 0xff) : 0;
    var b2 = has2 ? (bytes[i + 2] & 0xff) : 0;
    out += B64_CHARS.charAt(b0 >> 2);
    out += B64_CHARS.charAt(((b0 & 3) << 4) | (b1 >> 4));
    out += has1 ? B64_CHARS.charAt(((b1 & 15) << 2) | (b2 >> 6)) : '=';
    out += has2 ? B64_CHARS.charAt(b2 & 63) : '=';
  }
  return out;
}

function b64ToBytes(b64) {
  var s = String(b64 || '').replace(/[\r\n\s]/g, '');
  var out = [];
  for (var i = 0; i < s.length; i += 4) {
    var c0 = B64_CHARS.indexOf(s.charAt(i));
    var c1 = B64_CHARS.indexOf(s.charAt(i + 1));
    var ch2 = s.charAt(i + 2);
    var ch3 = s.charAt(i + 3);
    var c2 = ch2 === '=' ? -1 : B64_CHARS.indexOf(ch2);
    var c3 = ch3 === '=' ? -1 : B64_CHARS.indexOf(ch3);
    if (c0 < 0 || c1 < 0) break;
    out.push(((c0 << 2) | (c1 >> 4)) & 0xff);
    if (c2 >= 0) out.push((((c1 & 15) << 4) | (c2 >> 2)) & 0xff);
    if (c3 >= 0) out.push((((c2 & 3) << 6) | c3) & 0xff);
  }
  return out;
}

function unwrapCryptoB64(res, fields) {
  if (typeof res === 'string') return res;
  if (res && typeof res === 'object') {
    for (var i = 0; i < fields.length; i++) {
      if (typeof res[fields[i]] === 'string' && res[fields[i]]) return res[fields[i]];
    }
  }
  return '';
}

function wopanAesEncrypt(plainStr, keyStr) {
  var keyB64 = bytesToB64(strToUtf8Bytes(keyStr));
  var ivB64 = bytesToB64(strToUtf8Bytes(WOPAN_AES_IV));
  var dataB64 = bytesToB64(strToUtf8Bytes(plainStr));
  var res = host.crypto.aesCbcEncrypt(keyB64, ivB64, dataB64);
  var out = unwrapCryptoB64(res, ['cipherBase64', 'base64', 'ciphertext', 'data']);
  if (!out) throw new Error('沃盘 AES-CBC 加密失败');
  return out;
}

function wopanAesDecrypt(ctB64, keyStr) {
  var keyB64 = bytesToB64(strToUtf8Bytes(keyStr));
  var ivB64 = bytesToB64(strToUtf8Bytes(WOPAN_AES_IV));
  var res = host.crypto.aesCbcDecrypt(keyB64, ivB64, String(ctB64 || '').trim());
  if (res && typeof res === 'object' && typeof res.text === 'string') {
    return res.text;
  }
  var plainB64 = unwrapCryptoB64(res, ['plainBase64', 'base64', 'plaintext', 'data']);
  if (!plainB64) throw new Error('沃盘 AES-CBC 解密失败');
  return utf8BytesToStr(b64ToBytes(plainB64));
}

function md5Hex(s) {
  return host.crypto.digest('MD5', String(s)).hex.toLowerCase();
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

function parseWopanSession(secret) {
  var trimmed = String(secret || '').trim();
  var sess = { token: '', refreshToken: '', clientId: WOPAN_WEB_CID, cookie: '' };
  if (!trimmed) return sess;
  if (trimmed.charAt(0) === '{') {
    try {
      var m = JSON.parse(trimmed);
      if (m && typeof m === 'object') {
        var tKeys = ['accessToken', 'access_token', 'psToken', 'wo_token', 'token'];
        for (var i = 0; i < tKeys.length; i++) {
          if (typeof m[tKeys[i]] === 'string' && m[tKeys[i]].trim()) {
            sess.token = m[tKeys[i]].trim();
            break;
          }
        }
        var rKeys = ['refreshToken', 'refresh_token'];
        for (var j = 0; j < rKeys.length; j++) {
          if (typeof m[rKeys[j]] === 'string' && m[rKeys[j]].trim()) {
            sess.refreshToken = m[rKeys[j]].trim();
            break;
          }
        }
        if (typeof m.clientId === 'string' && m.clientId.trim()) {
          sess.clientId = m.clientId.trim();
        }
        if (typeof m.cookie === 'string') {
          sess.cookie = m.cookie.trim();
        }
        if (!sess.token && sess.cookie) {
          var cm = parseCookieMap(sess.cookie);
          var cKeys = ['accesstoken', 'pstoken', 'wo_token', 'token'];
          for (var c = 0; c < cKeys.length; c++) {
            if ((cm[cKeys[c]] || '').length >= 12) {
              sess.token = cm[cKeys[c]];
              break;
            }
          }
        }
        return sess;
      }
    } catch (e) {}
  }
  if (trimmed.indexOf('=') >= 0 && (trimmed.indexOf(';') >= 0 || trimmed.toLowerCase().indexOf('token=') >= 0)) {
    sess.cookie = trimmed;
    var cm2 = parseCookieMap(trimmed);
    var cKeys2 = ['accesstoken', 'pstoken', 'wo_token', 'token'];
    for (var d = 0; d < cKeys2.length; d++) {
      if ((cm2[cKeys2[d]] || '').length >= 12) {
        sess.token = cm2[cKeys2[d]];
        break;
      }
    }
    return sess;
  }
  sess.token = trimmed;
  return sess;
}

function resolveSecret(args) {
  args = args || {};
  var raw = String(args.secret || args.token || args.cookie || '').trim();
  if (!raw && hasPermission('account') && host.account && typeof host.account.getActive === 'function') {
    try {
      var active = host.account.getActive();
      if (active && active.id) {
        raw = String(
          host.account.getSecret(active.id, 'session') ||
          host.account.getSecret(active.id, 'token') ||
          host.account.getSecret(active.id, 'accessToken') ||
          host.account.getSecret(active.id, 'cookie') ||
          host.account.getSecret(active.id, 'secret') || ''
        ).trim();
      }
    } catch (e) {}
  }
  return raw;
}

function wopanCall(channel, key, param, secret) {
  var sess = parseWopanSession(secret);
  var sec = sess.clientId === WOPAN_WEB_CID ? WOPAN_WEB_SEC : WOPAN_APP_SEC;

  function doCall(curAt) {
    var aesKey = sec;
    if (channel !== 'api-user') {
      if (!curAt || curAt.length < 16) {
        return { data: null, unauth: true, err: '联通沃盘 accessToken 长度不足' };
      }
      aesKey = curAt.slice(0, 16);
    }
    var p = {};
    if (param && typeof param === 'object') {
      for (var k in param) {
        if (Object.prototype.hasOwnProperty.call(param, k)) p[k] = param[k];
      }
    }
    if (channel === 'wohome' && key !== 'ClassifyRule') {
      p.clientId = sess.clientId;
    }
    if (key === 'AppQueryUser') {
      p.accessToken = curAt;
    }
    var encParam = wopanAesEncrypt(JSON.stringify(p), aesKey);
    var now = nowMs();
    var seq = 100000 + (now % 89999);
    var sign = md5Hex(key + String(now) + String(seq) + channel);
    var bodyObj = { secret: true, param: encParam };
    if (channel === 'api-user') {
      bodyObj.clientId = sess.clientId;
    }
    var headers = {
      'Content-Type': 'application/json; charset=utf-8',
      'User-Agent': DESKTOP_UA
    };
    if (curAt) headers['Accesstoken'] = curAt;
    if (sess.clientId === WOPAN_WEB_CID) {
      headers['Origin'] = API_ORIGIN;
      headers['Referer'] = API_ORIGIN + '/h5/wocloud_ai/login';
      headers['X-PATH'] = '/h5/wocloud_ai/login';
      headers['X-CM-SERVICE'] = 'PHONE';
      headers['Client-Id'] = WOPAN_WEB_CID;
      headers['X-YP-Client-Id'] = WOPAN_WEB_CID;
      headers['clientId'] = WOPAN_WEB_CID;
      headers['source-type'] = 'woapi';
      headers['X-YP-Open-Version'] = 'v1.0';
      headers['requestTime'] = String(now);
      if (curAt) headers['X-YP-Access-Token'] = curAt;
    } else {
      headers['Origin'] = 'https://pan.wo.cn';
      headers['Referer'] = 'https://pan.wo.cn/';
    }
    var resp = host.http.request({
      url: API_ORIGIN + '/' + channel + '/dispatcher',
      method: 'POST',
      headers: headers,
      body: JSON.stringify({
        header: {
          key: key,
          resTime: now,
          reqSeq: seq,
          channel: channel,
          sign: sign,
          version: ''
        },
        body: bodyObj
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 4194304,
      as: 'text'
    });
    if (!resp) return { data: null, unauth: false, err: '联通沃盘网络请求失败' };
    if (resp.status === 401 || resp.status === 403) {
      return { data: null, unauth: true, err: '联通沃盘登录已过期' };
    }
    var root = null;
    try { root = JSON.parse(String(resp.body || '')); } catch (e) {}
    if (!root || typeof root !== 'object') {
      return { data: null, unauth: false, err: '联通沃盘响应解析失败（HTTP ' + resp.status + '）' };
    }
    var rsp = root.RSP || {};
    if (String(root.STATUS) !== '200' || String(rsp.RSP_CODE) !== '0000') {
      var desc = String(rsp.RSP_DESC || '');
      var low = desc.toLowerCase();
      var unauth = low.indexOf('token') >= 0 || desc.indexOf('登录') >= 0 || desc.indexOf('令牌') >= 0;
      return { data: null, unauth: unauth, err: '联通沃盘请求失败（' + String(rsp.RSP_CODE || '') + ' ' + desc + '）' };
    }
    if (rsp.DATA === undefined || rsp.DATA === null) {
      return { data: {}, unauth: false, err: '' };
    }
    if (typeof rsp.DATA === 'string') {
      if (!rsp.DATA.trim()) return { data: {}, unauth: false, err: '' };
      var plain = wopanAesDecrypt(rsp.DATA, aesKey);
      return { data: JSON.parse(plain), unauth: false, err: '' };
    }
    return { data: rsp.DATA, unauth: false, err: '' };
  }

  var first = doCall(sess.token);
  if (!first.err) return first.data;
  if (first.unauth && panelState.autoRefreshToken && sess.refreshToken && key !== 'AppRefreshToken') {
    try {
      var rdata = wopanCall('api-user', 'AppRefreshToken', {
        refreshToken: sess.refreshToken,
        clientSecret: sec
      }, secret);
      if (rdata && typeof rdata === 'object' && typeof rdata.access_token === 'string' && rdata.access_token.length >= 16) {
        var second = doCall(rdata.access_token);
        if (!second.err) return second.data;
        throw new Error(second.err);
      }
    } catch (e) {}
  }
  throw new Error(first.err);
}

function verifyAccount(args) {
  try {
    var secret = resolveSecret(args);
    if (!secret) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写联通沃盘 accessToken 或会话 JSON' };
    }
    var decoded = wopanCall('api-user', 'AppQueryUser', {}, secret);
    var nick = '联通沃盘账号';
    var usedBytes = 0;
    var totalBytes = 0;
    if (decoded && typeof decoded === 'object') {
      if (typeof decoded.userName === 'string' && decoded.userName.trim()) {
        nick = decoded.userName.trim();
      } else if (typeof decoded.nickName === 'string' && decoded.nickName.trim()) {
        nick = decoded.nickName.trim();
      }
      usedBytes = Number(decoded.usedSize || decoded.usedSpace || 0) || 0;
      totalBytes = Number(decoded.totalSize || decoded.totalSpace || 0) || 0;
    }
    return { ok: true, nickname: nick, usedBytes: usedBytes, totalBytes: totalBytes, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  var res = verifyAccount(args);
  if (!res.ok) throw new Error(res.error);
  return { usedBytes: res.usedBytes, totalBytes: res.totalBytes };
}

function listDir(args) {
  args = args || {};
  var secret = resolveSecret(args);
  if (!secret) throw new Error('请先登录联通沃盘');
  var dirID = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : '0')).trim() || '0';
  var kw = String(args.keyword || '').trim().toLowerCase();
  var items = [];
  var seen = {};
  for (var page = 0; page < 30; page++) {
    var decoded = wopanCall('wohome', 'QueryAllFiles', {
      spaceType: '0',
      parentDirectoryId: dirID,
      pageNum: page,
      pageSize: 100,
      sortRule: 0
    }, secret);
    var arr = (decoded && decoded.files) ? decoded.files : [];
    var added = 0;
    for (var i = 0; i < arr.length; i++) {
      var m = arr[i];
      if (!m || typeof m !== 'object') continue;
      var id = String(m.id || m.fid || '').trim();
      var dlFid = String(m.fid || id).trim();
      var name = String(m.name || '').trim();
      if (!id || !name || seen[id]) continue;
      seen[id] = true;
      added++;
      if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: id,
        name: sanitizeFileName(name),
        size: Number(m.size || 0) || 0,
        isDir: Number(m.type !== undefined ? m.type : 1) === 0,
        platform: 'wopan',
        parentId: dirID,
        fidToken: dlFid
      });
    }
    if (arr.length < 100 || added === 0) break;
  }
  return { items: items };
}

function extractWopanDownloadUrl(v) {
  if (!v) return '';
  if (typeof v === 'object' && !Array.isArray(v)) {
    if (v.list && v.list.length > 0 && v.list[0]) {
      if (v.list[0].downloadUrl) return String(v.list[0].downloadUrl);
      if (v.list[0].url) return String(v.list[0].url);
    }
    if (v.downloadUrl) return String(v.downloadUrl);
    if (v.url) return String(v.url);
  }
  if (Array.isArray(v) && v.length > 0 && v[0]) {
    if (v[0].downloadUrl) return String(v[0].downloadUrl);
    if (v[0].url) return String(v[0].url);
  }
  return '';
}

function getDownloadLink(args) {
  args = args || {};
  var secret = resolveSecret(args);
  if (!secret) throw new Error('请先登录联通沃盘');
  var item = args.item && typeof args.item === 'object' ? args.item : args;
  var dlFid = String(item.fidToken || args.fidToken || item.id || args.id || item.fileId || '').trim();
  if (!dlFid) throw new Error('联通沃盘缺少文件 fid');
  var dl = '';
  if (panelState.preferV2Download) {
    try {
      var v2 = wopanCall('wohome', 'GetDownloadUrlV2', { type: '1', fidList: [dlFid] }, secret);
      dl = extractWopanDownloadUrl(v2);
    } catch (e) {}
  }
  if (!dl) {
    try {
      var v1 = wopanCall('wohome', 'GetDownloadUrl', { spaceType: '0', fidList: [dlFid] }, secret);
      dl = extractWopanDownloadUrl(v1);
    } catch (e) {}
  }
  if (!dl && !panelState.preferV2Download) {
    try {
      var v2fb = wopanCall('wohome', 'GetDownloadUrlV2', { type: '1', fidList: [dlFid] }, secret);
      dl = extractWopanDownloadUrl(v2fb);
    } catch (e) {}
  }
  if (!dl) throw new Error('联通沃盘未返回有效下载地址');
  return {
    url: dl,
    fileName: sanitizeFileName(item.name || args.name || ''),
    headers: {
      'User-Agent': DESKTOP_UA,
      'Referer': 'https://pan.wo.cn/'
    }
  };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var fidToken = String(ctx.fidToken || ref.fidToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid && !fidToken) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadLink({
    item: { id: fid, fidToken: fidToken, name: name },
    token: ctx.token,
    secret: ctx.secret,
    cookie: ctx.cookie,
    accountId: ctx.accountId || ref.accountId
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
    headers: fresh.headers || { 'User-Agent': DESKTOP_UA, 'Referer': 'https://pan.wo.cn/' },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'wopan',
  name: '联通沃盘',
  matchPatterns: [
    'https://pan.wo.cn/*',
    'https://panservice.mail.wo.cn/*'
  ],
  capabilities: ['drive', 'account', 'verifyAccount', 'quota', 'tokenRefresh', 'refresh_link'],
  loginSpec: {
    methods: ['token', 'cookie', 'webLogin'],
    webLoginUrl: 'https://pan.wo.cn/',
    credentialLabel: '联通沃盘 accessToken / 会话 JSON（含 refreshToken）'
  },
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  getDownloadLink: getDownloadLink,
  getDownloadUrl: getDownloadLink,
  onRefreshDownloadLink: onRefreshDownloadLink
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.wopan.panel',
    slot: 'settings',
    title: '联通沃盘选项',
    render: function () {
      return [
        { key: 'h_wopan', kind: 'heading', props: { text: '联通沃盘下载策略' } },
        { key: 'kv_wopan_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / AES-128-CBC' } },
        { key: 'sw_refresh', kind: 'switch', props: { fieldId: 'autoRefreshToken', actionId: 'toggle_refresh', label: '令牌失效时自动调用 AppRefreshToken', checked: panelState.autoRefreshToken } },
        { key: 'sw_v2', kind: 'switch', props: { fieldId: 'preferV2Download', actionId: 'toggle_v2', label: '优先使用 GetDownloadUrlV2 接口', checked: panelState.preferV2Download } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_refresh' || id === 'autoRefreshToken') {
        panelState.autoRefreshToken = val !== undefined ? Boolean(val) : !panelState.autoRefreshToken;
        savePanelState();
        return { autoRefreshToken: panelState.autoRefreshToken };
      }
      if (id === 'toggle_v2' || id === 'preferV2Download') {
        panelState.preferV2Download = val !== undefined ? Boolean(val) : !panelState.preferV2Download;
        savePanelState();
        return { preferV2Download: panelState.preferV2Download };
      }
      return null;
    }
  });
}
