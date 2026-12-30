/*
 * provider.mobile139 - 中国移动云盘（139）跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐 YunGet Go 端 providers_remaining.go：
 *   - 分享协议：AES-128-CBC（key=PVGDwmcvfs1uV3d1，IV 前置）+ mcloud-sign MD5 签名
 *   - 分享接口：share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp/IOutLink/{getOutLinkGeneral,getOutLinkInfoV6,dlFromOutLinkV3}
 *   - 个人盘直链：personal-kd-njs.yun.139.com/hcy/file/getDownloadUrl
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.mobile139', name: '中国移动云盘', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var UA_MOBILE = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
var SHARE_AES_KEY = 'PVGDwmcvfs1uV3d1';
var DEVICE_INFO = '||3|12.27.0|||||chrome 150.0.0.0|360X444|zh-cn|||';
var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

var RE_C139 = /(?:yun|caiyun|mcloud)\.139\.com\/(?:(?:shareweb|sharewap|link)\/(?:.*?\/)?[wm]\/i(?:\/|\?)|[wm]\/i(?:\/|\?)|w\/)([A-Za-z0-9_-]+)/i;
var RE_C139_LINKID = /(?:yun|caiyun|mcloud)\.139\.com\/[^?\s]*[?&]linkID=([A-Za-z0-9_-]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|passwd)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

function readText(input) {
  if (input && typeof input === 'object') {
    if (input.url !== undefined) return String(input.url);
    if (input.input !== undefined) return String(input.input);
  }
  return typeof input === 'string' ? input : '';
}

function sanitizeFileName(name) {
  var last = String(name === undefined || name === null ? '' : name)
    .split('/').pop()
    .split('\\').pop();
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
  if (cleaned.length <= 120) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 120 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 120);
}

function hasCapability(name) {
  try {
    if (typeof host.capabilities !== 'function') return false;
    var caps = host.capabilities();
    var list = (caps && caps.granted) || [];
    var target = String(name).toLowerCase();
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === target) return true;
    }
  } catch (e) {}
  return false;
}

function getActiveCookie() {
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || host.account.getSecret(active.id, 'token') || '');
  } catch (e) {
    return '';
  }
}

function extractLinkId(text) {
  var m = RE_C139.exec(text) || RE_C139_LINKID.exec(text);
  return m && m[1] ? m[1] : '';
}

function extractPassword(text, explicit) {
  if (explicit && String(explicit).trim()) return String(explicit).trim();
  var m = RE_PWD_TEXT.exec(text || '') || RE_PWD_URL.exec(text || '');
  return m && m[1] ? m[1] : '';
}

function md5Hex(s) {
  var r = host.crypto.digest('MD5', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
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
  var clean = String(b64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  var out = [];
  for (var i = 0; i < clean.length; i += 4) {
    var c0 = B64_CHARS.indexOf(clean.charAt(i));
    var c1 = B64_CHARS.indexOf(clean.charAt(i + 1));
    var ch2 = clean.charAt(i + 2);
    var ch3 = clean.charAt(i + 3);
    var c2 = ch2 === '=' ? -1 : B64_CHARS.indexOf(ch2);
    var c3 = ch3 === '=' ? -1 : B64_CHARS.indexOf(ch3);
    if (c0 < 0 || c1 < 0) break;
    out.push((c0 << 2) | (c1 >> 4));
    if (c2 >= 0) out.push(((c1 & 15) << 4) | (c2 >> 2));
    if (c3 >= 0) out.push(((c2 & 3) << 6) | c3);
  }
  return out;
}

function strToUtf8Bytes(str) {
  var out = [];
  for (var i = 0; i < str.length; i++) {
    var c = str.charCodeAt(i);
    if (c < 0x80) {
      out.push(c);
    } else if (c < 0x800) {
      out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
      var c2 = str.charCodeAt(++i);
      var cp = 0x10000 + (((c & 0x3ff) << 10) | (c2 & 0x3ff));
      out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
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
    var b0 = bytes[i++];
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
    } else if ((b0 & 0xe0) === 0xc0) {
      var b1 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b0 & 0x1f) << 6) | b1);
    } else if ((b0 & 0xf0) === 0xe0) {
      var e1 = bytes[i++] & 0x3f;
      var e2 = bytes[i++] & 0x3f;
      out += String.fromCharCode(((b0 & 0x0f) << 12) | (e1 << 6) | e2);
    } else {
      var f1 = bytes[i++] & 0x3f;
      var f2 = bytes[i++] & 0x3f;
      var f3 = bytes[i++] & 0x3f;
      var cp = ((b0 & 0x07) << 18) | (f1 << 12) | (f2 << 6) | f3;
      cp -= 0x10000;
      out += String.fromCharCode(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    }
  }
  return out;
}

function pad2(n) {
  return n < 10 ? ('0' + n) : String(n);
}

function calSign(bodyJson, ts, randStr) {
  var enc = encodeURIComponent(bodyJson);
  var bytes = strToUtf8Bytes(enc);
  bytes.sort(function (a, b) { return a - b; });
  var b64 = bytesToB64(bytes);
  return md5Hex(md5Hex(b64) + md5Hex(ts + ':' + randStr)).toUpperCase();
}

function buildSignHeader(bodyJson) {
  var now = new Date(host.time.now());
  var ts = now.getFullYear() + '-' + pad2(now.getMonth() + 1) + '-' + pad2(now.getDate()) + ' ' +
    pad2(now.getHours()) + ':' + pad2(now.getMinutes()) + ':' + pad2(now.getSeconds());
  var pool = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  var randStr = '';
  for (var i = 0; i < 16; i++) {
    randStr += pool.charAt(Math.floor(Math.random() * pool.length));
  }
  return ts + ',' + randStr + ',' + calSign(bodyJson, ts, randStr);
}

function unwrapB64(r, fields) {
  if (typeof r === 'string') return r;
  if (r && typeof r === 'object') {
    for (var i = 0; i < fields.length; i++) {
      if (typeof r[fields[i]] === 'string' && r[fields[i]]) return r[fields[i]];
    }
  }
  return '';
}

function encryptBody(plaintext) {
  var keyB64 = bytesToB64(strToUtf8Bytes(SHARE_AES_KEY));
  var rb = host.crypto.randomBytes(16);
  var ivB64 = unwrapB64(rb, ['base64']);
  var ivBytes = b64ToBytes(ivB64);
  var dataB64 = bytesToB64(strToUtf8Bytes(plaintext));
  var encRes = host.crypto.aesCbcEncrypt(keyB64, ivB64, dataB64);
  var ctB64 = unwrapB64(encRes, ['cipherBase64', 'base64']);
  var ctBytes = b64ToBytes(ctB64);
  var combined = ivBytes.concat(ctBytes);
  return bytesToB64(combined);
}

function decryptBody(b64) {
  var trimmed = String(b64 || '').trim();
  if (trimmed.charAt(0) === '{') return trimmed;
  var raw = b64ToBytes(trimmed);
  if (raw.length < 32 || (raw.length - 16) % 16 !== 0) {
    throw new Error('139 响应密文长度异常');
  }
  var keyB64 = bytesToB64(strToUtf8Bytes(SHARE_AES_KEY));
  var ivB64 = bytesToB64(raw.slice(0, 16));
  var ctB64 = bytesToB64(raw.slice(16));
  var decRes = host.crypto.aesCbcDecrypt(keyB64, ivB64, ctB64);
  if (decRes && typeof decRes === 'object' && typeof decRes.text === 'string') {
    return decRes.text;
  }
  var plainB64 = unwrapB64(decRes, ['plainBase64', 'base64']);
  var plainBytes = b64ToBytes(plainB64);
  return utf8BytesToStr(plainBytes);
}

function postShareApi(url, plainObj, extraHeaders) {
  var plain = JSON.stringify(plainObj);
  var enc = encryptBody(plain);
  var headers = {
    'Content-Type': 'application/json;charset=UTF-8',
    'User-Agent': UA_MOBILE,
    'Origin': 'https://yun.139.com',
    'Referer': 'https://yun.139.com/',
    'Accept': 'application/json, text/plain, */*',
    'hcy-cool-flag': '1',
    'x-deviceinfo': DEVICE_INFO,
    'x-huawei-channelsrc': '10245500',
    'x-mm-source': '0002',
    'mcloud-sign': buildSignHeader(plain)
  };
  if (extraHeaders) {
    for (var k in extraHeaders) {
      if (Object.prototype.hasOwnProperty.call(extraHeaders, k)) headers[k] = extraHeaders[k];
    }
  }
  var resp = host.http.request({
    url: url,
    method: 'POST',
    headers: headers,
    body: enc,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || !resp.body) throw new Error('139 云盘接口无响应');
  var dec = decryptBody(String(resp.body));
  return JSON.parse(dec);
}

function getOutLinkGeneral(linkId) {
  try {
    var res = postShareApi(
      'https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp/IOutLink/getOutLinkGeneral',
      { getOutLinkGeneralReq: { linkID: linkId, isPasswd: 1, account: '' } }
    );
    var arr = res && res.data && res.data.getOutLinkGeneralResp && res.data.getOutLinkGeneralResp.outLinkGeneral;
    if (arr && arr.length > 0) {
      return {
        title: String(arr[0].lkName || '').trim(),
        passwd: String(arr[0].passwd || '').trim()
      };
    }
  } catch (e) {}
  return { title: '', passwd: '' };
}

function extractAuth(cookie) {
  var c = String(cookie || '').trim();
  if (!c) return '';
  if (c.indexOf('Basic ') === 0) return c;
  var m = /(?:^|;\s*)authorization=([^;]+)/i.exec(c);
  if (m && m[1]) {
    try { return decodeURIComponent(m[1]).trim(); } catch (e) { return m[1].trim(); }
  }
  return '';
}

function resolveC139Share(args) {
  var raw = readText(args);
  var linkId = extractLinkId(raw);
  if (!linkId) throw new Error('未识别到中国移动云盘分享链接');
  var passwd = extractPassword(raw, args && (args.password || args.pwd || args.passwd));
  var title = '';
  if (!passwd) {
    var gen = getOutLinkGeneral(linkId);
    title = gen.title;
    if (gen.passwd) passwd = gen.passwd;
  }
  var items = [];
  var begin = 1;
  for (var page = 0; page < 20; page++) {
    var res = postShareApi(
      'https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp/IOutLink/getOutLinkInfoV6',
      {
        getOutLinkInfoReq: {
          account: '',
          linkID: linkId,
          passwd: passwd,
          caSrt: 1,
          coSrt: 1,
          srtDr: 0,
          bNum: begin,
          pCaID: 'root',
          eNum: begin + 199
        }
      },
      { 'x-yun-svc-type': '1' }
    );
    if (res && res.resultCode && String(res.resultCode) !== '0') {
      throw new Error('139 云盘分享解析失败（' + res.resultCode + '）：' + (res.desc || ''));
    }
    var data = (res && res.data) || {};
    var caLst = data.caLst || [];
    for (var i = 0; i < caLst.length; i++) {
      var ca = caLst[i];
      if (!ca || !ca.caID) continue;
      items.push({
        id: String(ca.caID),
        name: sanitizeFileName(ca.caName) || String(ca.caID),
        size: 0,
        isDir: true,
        platform: 'mobile139',
        shareId: linkId,
        shareToken: passwd
      });
    }
    var coLst = data.coLst || [];
    for (var j = 0; j < coLst.length; j++) {
      var co = coLst[j];
      if (!co || !co.coID) continue;
      items.push({
        id: String(co.coID),
        name: sanitizeFileName(co.coName) || String(co.coID),
        size: Number(co.coSize) || 0,
        isDir: Number(co.coType) === 2,
        platform: 'mobile139',
        shareId: linkId,
        shareToken: passwd
      });
    }
    if (coLst.length < 200) break;
    begin += 200;
  }
  return {
    title: sanitizeFileName(title || linkId) || linkId,
    shareId: linkId,
    shareToken: passwd,
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId)) throw new Error('139 云盘缺少文件 id');
  var fileId = String(args.id || args.fileId);
  var cookie = getC139Cookie(args);
  var auth = extractC139Authorization(cookie);

  if (args.shareId) {
    var extra = {};
    if (auth && auth.indexOf('Basic ') === 0) extra['Authorization'] = auth;
    var res = postShareApi(
      'https://share-kd-njs.yun.139.com/yun-share/richlifeApp/devapp/IOutLink/dlFromOutLinkV3',
      {
        dlFromOutLinkReqV3: {
          account: '',
          linkID: String(args.shareId),
          coIDLst: { item: [fileId] },
          commonAccountInfo: { account: '', accountType: 1 }
        }
      },
      extra
    );
    if (res && res.resultCode && String(res.resultCode) !== '0') {
      throw new Error('139 云盘分享取链失败（' + res.resultCode + '）：' + (res.desc || ''));
    }
    var redrUrl = res && res.data && res.data.redrUrl ? String(res.data.redrUrl).trim() : '';
    if (!redrUrl) throw new Error('139 云盘分享未返回有效直链');
    return {
      url: redrUrl,
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: { 'User-Agent': UA_DESKTOP, 'Referer': 'https://yun.139.com/' }
    };
  }

  if (!auth && !cookie) throw new Error('139 云盘个人文件取链需要登录账号');
  var bodyStr = JSON.stringify({ fileId: fileId });
  var pHeaders = buildC139CloudHeaders(bodyStr, cookie);
  var resp = host.http.request({
    url: 'https://personal-kd-njs.yun.139.com/hcy/file/getDownloadUrl',
    method: 'POST',
    headers: pHeaders,
    body: bodyStr,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  var out = JSON.parse(String((resp && resp.body) || '{}'));
  var dObj = (out && out.data) || {};
  var dl = String(dObj.url || dObj.downloadUrl || dObj.cdnUrl || '').trim();
  if (!dl) {
    var errMsg = (out && out.message) ? String(out.message) : ('HTTP ' + (resp ? resp.status : 0));
    throw new Error('139 云盘个人文件取链失败：' + errMsg);
  }
  return {
    url: dl,
    fileName: sanitizeFileName(args.name || args.fileName || ''),
    headers: { 'User-Agent': UA_DESKTOP, 'Referer': 'https://yun.139.com/' }
  };
}

// =========================================================================
// 个人网盘完整管理与账号验证（对齐 baidu_xunlei_helpers.go / login_verify.go /
// providers_remaining.go / drive_ops_complete.go / drive_ops_upload_move_sms.go）
// =========================================================================

function getC139Cookie(args) {
  if (args) {
    if (args.cookie) return String(args.cookie).trim();
    if (args.secret) return String(args.secret).trim();
    if (args.token) return String(args.token).trim();
  }
  return getActiveCookie();
}

function parseCookieMap(header) {
  var out = {};
  var parts = String(header || '').split(';');
  for (var i = 0; i < parts.length; i++) {
    var kv = parts[i].trim();
    if (!kv) continue;
    var eq = kv.indexOf('=');
    if (eq <= 0) continue;
    var k = kv.slice(0, eq).trim().toLowerCase();
    var v = kv.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function b64DecodeAscii(b64) {
  var bytes = b64ToBytes(b64);
  return utf8BytesToStr(bytes);
}

function b64EncodeStr(str) {
  return bytesToB64(strToUtf8Bytes(String(str || '')));
}

function hasPlausibleC139Cookie(cookie) {
  var c = String(cookie || '').trim();
  if (c.indexOf('Basic ') === 0 && c.length >= 16) return true;
  var m = parseCookieMap(c);
  function has(k, minLen) {
    return String(m[k] || '').trim().length >= minLen;
  }
  return has('authorization', 12) ||
    (has('os_sso_sid', 8) && has('rmkey', 4)) ||
    (has('auth_token', 8) && (has('orches-i-account-encrypt', 6) || has('login_usernumber', 6)));
}

function extractC139Authorization(cookie) {
  var trimmed = String(cookie || '').trim();
  if (trimmed.indexOf('Basic ') === 0) return trimmed;
  var cm = parseCookieMap(trimmed);
  if (cm['authorization']) {
    try { return decodeURIComponent(cm['authorization']).trim(); } catch (e) { return cm['authorization'].trim(); }
  }
  if (cm['auth_token']) {
    var acct = '';
    if (cm['orches-i-account-encrypt']) {
      try { acct = b64DecodeAscii(cm['orches-i-account-encrypt']).trim(); } catch (e) {}
    }
    if (!acct) acct = String(cm['login_usernumber'] || '').trim();
    if (acct) {
      return 'Basic ' + b64EncodeStr('pc:' + acct + ':' + cm['auth_token']);
    }
  }
  return trimmed;
}

function buildC139CloudHeaders(bodyStr, cookie) {
  return {
    'Content-Type': 'application/json;charset=UTF-8',
    'Authorization': extractC139Authorization(cookie),
    'mcloud-sign': buildSignHeader(bodyStr),
    'mcloud-version': '7.17.9',
    'mcloud-client': '10701',
    'mcloud-channel': '1000101',
    'mcloud-route': '001',
    'x-yun-module-type': '100',
    'x-yun-channel-source': '10000034',
    'x-yun-app-channel': '10000034',
    'x-huawei-channelSrc': '10000034',
    'x-yun-api-version': 'v1',
    'x-yun-svc-type': '1',
    'x-SvcType': '1',
    'caller': 'web',
    'x-inner-ntwk': '2',
    'CMS-DEVICE': 'default',
    'x-m4c-src': '10002',
    'x-m4c-caller': 'PC',
    'X-Deviceinfo': '||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||',
    'x-yun-client-info': '||9|7.17.9|chrome|116.0.0.0|2cdaf7ada9e353c70eba99092e177991||windows 10||zh-CN|||dW5kZWZpbmVk||',
    'INNER-HCY-ROUTER-HTTPS': '1',
    'X-Requested-With': 'mark.via',
    'User-Agent': UA_DESKTOP
  };
}

function verifyAccount(args) {
  var cookie = getC139Cookie(args);
  if (!hasPlausibleC139Cookie(cookie)) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '中国移动云盘 Cookie 缺少有效的 authorization 或 auth_token' };
  }
  try {
    var bodyStr = JSON.stringify({
      parentFileId: '/',
      pageInfo: { pageSize: 1, pageCursor: null },
      orderBy: 'updated_at',
      orderDirection: 'DESC'
    });
    var resp = host.http.request({
      url: 'https://personal-kd-njs.yun.139.com/hcy/file/list',
      method: 'POST',
      headers: buildC139CloudHeaders(bodyStr, cookie),
      body: bodyStr,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status < 200 || resp.status >= 300) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '移动云盘登录态已失效（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    var cr = JSON.parse(String(resp.body || '{}'));
    if (!cr.success) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: String(cr.message || '移动云盘账号校验失败') };
    }
    return { ok: true, nickname: '中国移动云盘账号', usedBytes: 0, totalBytes: 0, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  return { usedBytes: 0, totalBytes: 0 };
}

function listDir(args) {
  var cookie = getC139Cookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录中国移动云盘后再浏览或搜索文件');
  var pdir = args ? String(args.dirId || args.parentId || args.path || '').trim() : '';
  if (!pdir) pdir = '/';
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var bodyStr = JSON.stringify({
    parentFileId: pdir,
    pageInfo: { pageSize: 100, pageCursor: null },
    orderBy: 'updated_at',
    orderDirection: 'DESC'
  });
  var resp = host.http.request({
    url: 'https://personal-kd-njs.yun.139.com/hcy/file/list',
    method: 'POST',
    headers: buildC139CloudHeaders(bodyStr, cookie),
    body: bodyStr,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || resp.status >= 300) {
    throw new Error('139 个人盘加载失败（HTTP ' + (resp ? resp.status : 0) + '）');
  }
  var cr = JSON.parse(String(resp.body || '{}'));
  if (!cr.success) {
    throw new Error('139 个人盘加载失败：' + (cr.message || ''));
  }
  var list = (cr.data && cr.data.items) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var it = list[i];
    if (!it || !it.fileId) continue;
    var name = String(it.name || it.fileId);
    if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
    items.push({
      id: String(it.fileId),
      name: name,
      size: Number(it.size) || 0,
      isDir: String(it.type) === 'folder',
      modTime: String(it.updatedAt || ''),
      path: '',
      platform: 'mobile139'
    });
  }
  return { items: items };
}

function createFolder(args) {
  return { ok: false, error: '中国移动云盘新建目录暂未支持' };
}

function renameItem(args) {
  var cookie = getC139Cookie(args);
  if (!cookie) return { ok: false, error: '请先登录中国移动云盘账号' };
  var newName = args && (args.newName || args.name) ? String(args.newName || args.name).trim() : '';
  if (!newName) return { ok: false, error: '新名称不能为空' };
  var item = (args && args.item) || args || {};
  var fileId = String(item.id || item.fileId || '').trim();
  if (!fileId) return { ok: false, error: '缺少文件 ID' };
  try {
    var bodyStr = JSON.stringify({ fileId: fileId, name: newName });
    var resp = host.http.request({
      url: 'https://personal-kd-njs.yun.139.com/hcy/file/update',
      method: 'POST',
      headers: buildC139CloudHeaders(bodyStr, cookie),
      body: bodyStr,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '139 重命名失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function moveItems(args) {
  var cookie = getC139Cookie(args);
  if (!cookie) return { ok: false, error: '请先登录中国移动云盘账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: false, error: '请先选择要移动的文件或文件夹' };
  var dest = args ? String(args.destParentId || args.destDirId || args.targetDirId || '').trim() : '';
  if (!dest) dest = '/';
  var ids = [];
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    var id = String(typeof it === 'string' ? it : (it && it.id) || '').trim();
    if (id) ids.push(id);
  }
  try {
    var bodyStr = JSON.stringify({ fileIds: ids, toParentFileId: dest });
    var resp = host.http.request({
      url: 'https://personal-kd-njs.yun.139.com/hcy/file/batchMove',
      method: 'POST',
      headers: buildC139CloudHeaders(bodyStr, cookie),
      body: bodyStr,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '移动云盘移动失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function deleteItems(args) {
  var cookie = getC139Cookie(args);
  if (!cookie) return { ok: false, error: '请先登录中国移动云盘账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: true, error: '' };
  var ids = [];
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    var id = String(typeof it === 'string' ? it : (it && it.id) || '').trim();
    if (id) ids.push(id);
  }
  if (ids.length === 0) return { ok: true, error: '' };
  try {
    var bodyStr = JSON.stringify({ fileIds: ids });
    var resp = host.http.request({
      url: 'https://personal-kd-njs.yun.139.com/hcy/file/batchDelete',
      method: 'POST',
      headers: buildC139CloudHeaders(bodyStr, cookie),
      body: bodyStr,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '139 彻底删除失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    var out = JSON.parse(String(resp.body || '{}'));
    if (!out.success && out.code && String(out.code) !== '0000') {
      return { ok: false, error: '139 彻底删除失败（' + out.code + ': ' + (out.message || '') + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var cookie = getC139Cookie({ accountId: ctx.accountId || ref.accountId, cookie: ctx.cookie, secret: ctx.secret, token: ctx.token });

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if (!shareId && shareUrl) {
    shareId = extractLinkId(shareUrl);
  }
  if (!fid && (shareUrl || shareId)) {
    var sUrl = shareUrl || ('https://yun.139.com/link/w/i/' + shareId);
    var shareRes = resolveC139Share({ input: sUrl, password: pwd });
    var items = (shareRes && shareRes.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && (!name || items[i].name === name || items.length === 1)) {
        fid = String(items[i].id || '');
        if (!shareId && items[i].shareId) shareId = String(items[i].shareId);
        if (!name) name = String(items[i].name || '');
        break;
      }
    }
  }
  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if (!shareId && !cookie) {
    throw new Error('139 云盘个人文件续链需要登录账号');
  }
  var fresh = getDownloadUrl({
    id: fid,
    fileId: fid,
    shareId: shareId,
    name: name,
    cookie: cookie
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
    headers: fresh.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://yun.139.com/' },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'mobile139',
  name: '中国移动云盘',
  matchPatterns: [
    'https://yun.139.com/*',
    'https://caiyun.139.com/*',
    'https://mcloud.139.com/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'noSaveDirect', 'refresh_link'],
  loginSpec: {
    methods: ['cookie', 'webLogin'],
    loginUrl: 'https://yun.139.com/',
    cookieKeys: ['authorization', 'auth_token'],
    hint: '登录后自动提取 authorization 或 auth_token Cookie'
  },
  resolveShare: resolveC139Share,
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
    var text = readText(input).trim();
    if (!extractLinkId(text)) return null;
    try {
      var res = resolveC139Share({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (!it || it.isDir) continue;
        try {
          var dl = getDownloadUrl(it);
          if (!dl || !dl.url) continue;
          var digest = host.crypto.digest('SHA-256', dl.url);
          out.push({
            url: dl.url,
            fileName: sanitizeFileName(it.name) || 'mobile139_file',
            size: it.size || 0,
            headers: dl.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://yun.139.com/' },
            stableKey: 'mobile139-' + digest.hex.slice(0, 16),
            tags: { provider: 'mobile139', plugin: 'provider.mobile139' }
          });
        } catch (e) {}
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('mobile139 parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
