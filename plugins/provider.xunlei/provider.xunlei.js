/*
 * provider.xunlei - 迅雷云盘跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐 YunGet Go 端 providers_remaining.go：
 *   - 10 盐 MD5 captcha_sign 初始化（xluser-ssl.xunlei.com/v1/shield/captcha/init）
 *   - 分享解析：api-pan.xunlei.com/drive/v1/share 与 /drive/v1/share/detail
 *   - 下载取链：分享文件先 /drive/v1/share/restore 转存，再 /drive/v1/files/{id}?_magic=2021&usage=PLAY
 *   - 可选账号凭证读取（仅在 host.capabilities() 包含 account 时访问）
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.xunlei', name: '迅雷云盘', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var UA_APP = 'ANDROID-com.xunlei.downloadprovider/8.31.0.9726 netWorkType/5G appid/40 deviceName/Xiaomi_M2004j7ac deviceModel/M2004J7AC OSVersion/12 protocolVersion/301 platformVersion/10 sdkVersion/512000 Oauth2Client/0.9 (Linux 4_14_186-perf-gddfs8vbb238b) (JAVA 0)';
var CLIENT_ID = 'Xp6vsxz_7IYVw2BB';
var CLIENT_VER = '8.31.0.9726';
var PKG_NAME = 'com.xunlei.downloadprovider';
var DEFAULT_DEVICE_ID = '78a70629a2b17d0b4302317ffa94807a';
var CAPTCHA_SALTS = [
  '9uJNVj/wLmdwKrJaVj/omlQ',
  'Oz64Lp0GigmChHMf/6TNfxx7O9PyopcczMsnf',
  'Eb+L7Ce+Ej48u',
  'jKY0',
  'ASr0zCl6v8W4aidjPK5KHd1Lq3t+vBFf41dqv5+fnOd',
  'wQlozdg6r1qxh0eRmt3QgNXOvSZO6q/GXK',
  'gmirk+ciAvIgA/cxUUCema47jr/YToixTT+Q6O',
  '5IiCoM9B1/788ntB',
  'P07JH0h6qoM6TSUAK2aL9T5s2QBVeY9JWvalf',
  '+oK0AN'
];

var RE_XUNLEI_SHARE = /pan\.xunlei\.com\/s\/([A-Za-z0-9_-]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code)=([A-Za-z0-9]{4,8})/i;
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

function getActiveToken() {
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'token') || host.account.getSecret(active.id, 'accessToken') || '');
  } catch (e) {
    return '';
  }
}

function md5Hex(s) {
  var r = host.crypto.digest('MD5', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
}

function captchaSign(deviceId, tsMs) {
  var h = CLIENT_ID + CLIENT_VER + PKG_NAME + deviceId + tsMs;
  for (var i = 0; i < CAPTCHA_SALTS.length; i++) {
    h = md5Hex(h + CAPTCHA_SALTS[i]);
  }
  return '1.' + h;
}

function initCaptcha(deviceId, action) {
  try {
    var ts = String(host.time.now());
    var body = JSON.stringify({
      action: action,
      captcha_token: '',
      client_id: CLIENT_ID,
      device_id: deviceId,
      meta: {
        client_version: CLIENT_VER,
        package_name: PKG_NAME,
        timestamp: ts,
        captcha_sign: captchaSign(deviceId, ts)
      },
      redirect_uri: 'xlaccsdk01://xunlei.com/callback?state=harbor'
    });
    var resp = host.http.request({
      url: 'https://xluser-ssl.xunlei.com/v1/shield/captcha/init',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Client-Id': CLIENT_ID,
        'X-Device-Id': deviceId
      },
      body: body,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (resp && resp.body) {
      var data = JSON.parse(String(resp.body));
      return data && data.captcha_token ? String(data.captcha_token) : '';
    }
  } catch (e) {}
  return '';
}

function authHeader(token) {
  var t = String(token || '').trim();
  if (!t) return '';
  if (t.slice(0, 7).toLowerCase() === 'bearer ') return t;
  return 'Bearer ' + t;
}

function resolveXunleiShare(args) {
  var raw = readText(args);
  var m = RE_XUNLEI_SHARE.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到迅雷云盘分享链接');
  var shareId = m[1];
  var pwd = '';
  if (args && (args.password || args.pwd)) pwd = String(args.password || args.pwd).trim();
  if (!pwd) {
    var pm = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (pm && pm[1]) pwd = pm[1];
  }
  var token = (args && args.token) ? String(args.token) : getActiveToken();
  var capTok = initCaptcha(DEFAULT_DEVICE_ID, 'GET:/drive/v1/share');
  var u = 'https://api-pan.xunlei.com/drive/v1/share?share_id=' + encodeURIComponent(shareId) +
    '&pass_code=' + encodeURIComponent(pwd) + '&limit=100&page_token=&thumbnail_size=SIZE_SMALL';
  var headers = {
    'User-Agent': UA_DESKTOP,
    'X-Client-Id': CLIENT_ID,
    'X-Device-Id': DEFAULT_DEVICE_ID
  };
  if (capTok) headers['X-Captcha-Token'] = capTok;
  var auth = authHeader(token);
  if (auth) headers['Authorization'] = auth;

  var resp = host.http.request({
    url: u,
    method: 'GET',
    headers: headers,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 2097152,
    as: 'text'
  });
  if (!resp || !resp.body) throw new Error('迅雷云盘分享请求无响应');
  var res = JSON.parse(String(resp.body));
  var status = String(res.share_status || '');
  if (status === 'PASS_CODE_EMPTY' || status === 'PASS_CODE_NEED') {
    throw new Error('迅雷分享需要提取码，请在提取码框中填写后重试');
  }
  if (status === 'PASS_CODE_ERROR') {
    throw new Error('迅雷分享提取码错误');
  }
  var files = res.files || [];
  var items = [];
  for (var i = 0; i < files.length; i++) {
    var f = files[i];
    if (!f || !f.id) continue;
    items.push({
      id: String(f.id),
      name: sanitizeFileName(f.name) || String(f.id),
      size: Number(f.size) || 0,
      isDir: f.kind === 'drive#folder',
      platform: 'xunlei',
      shareId: shareId,
      shareToken: String(res.pass_code_token || '')
    });
  }
  return {
    title: sanitizeFileName(res.title || shareId) || shareId,
    shareId: shareId,
    shareToken: String(res.pass_code_token || ''),
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId)) throw new Error('迅雷云盘缺少文件 id');
  var token = args.token ? String(args.token) : getActiveToken();
  var auth = authHeader(token);
  if (!auth) throw new Error('迅雷云盘获取直链需要登录账号 Token');
  var fileId = String(args.id || args.fileId);

  if (args.shareId && args.shareToken) {
    var restCap = initCaptcha(DEFAULT_DEVICE_ID, 'POST:/drive/v1/share/restore');
    var rHeaders = {
      'Content-Type': 'application/json',
      'User-Agent': UA_APP,
      'X-Client-Id': CLIENT_ID,
      'X-Device-Id': DEFAULT_DEVICE_ID,
      'Authorization': auth
    };
    if (restCap) rHeaders['X-Captcha-Token'] = restCap;
    var rResp = host.http.request({
      url: 'https://api-pan.xunlei.com/drive/v1/share/restore',
      method: 'POST',
      headers: rHeaders,
      body: JSON.stringify({
        share_id: String(args.shareId),
        pass_code_token: String(args.shareToken),
        parent_id: '',
        ancestor_ids: [],
        file_ids: [fileId],
        specify_parent_id: false
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (rResp && rResp.body) {
      try {
        var rr = JSON.parse(String(rResp.body));
        if (rr && rr.params && rr.params.trace_file_ids) {
          var tm = JSON.parse(String(rr.params.trace_file_ids));
          if (tm && tm[fileId]) fileId = String(tm[fileId]);
        } else if (rr && rr.file_id) {
          fileId = String(rr.file_id);
        }
      } catch (e) {}
    }
  }

  var capTok = initCaptcha(DEFAULT_DEVICE_ID, 'GET:/drive/v1/files/' + fileId);
  var fHeaders = {
    'User-Agent': UA_APP,
    'X-Client-Id': CLIENT_ID,
    'X-Device-Id': DEFAULT_DEVICE_ID,
    'Authorization': auth
  };
  if (capTok) fHeaders['X-Captcha-Token'] = capTok;
  var resp = host.http.request({
    url: 'https://api-pan.xunlei.com/drive/v1/files/' + encodeURIComponent(fileId) + '?_magic=2021&usage=PLAY',
    method: 'GET',
    headers: fHeaders,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  if (!resp || !resp.body) throw new Error('迅雷云盘获取直链无响应');
  var xr = JSON.parse(String(resp.body));
  var dl = '';
  if (xr && xr.links && xr.links['application/octet-stream'] && xr.links['application/octet-stream'].url) {
    dl = String(xr.links['application/octet-stream'].url);
  }
  if (!dl && xr && xr.web_content_link) dl = String(xr.web_content_link);
  if (!dl) throw new Error('迅雷未返回文件直链');
  return {
    url: dl,
    fileName: sanitizeFileName(args.name || xr.name || ''),
    size: Number(xr.size) || 0,
    headers: { 'User-Agent': UA_APP }
  };
}

// =========================================================================
// 个人网盘完整管理、账号验证与短信登录（对齐 baidu_xunlei_helpers.go /
// login_verify.go / providers_remaining.go / drive_ops_complete.go /
// drive_ops_upload_move_sms.go）
// =========================================================================

var WEB_CLIENT_ID = 'Xqp0kJBXWhwaTpB6';
var APP_CLIENT_SECRET = 'Xp6vsy4tN9toTVdMSpomVdXpRmES';
var WEB_SALTS_19310 = [
  'DVM8BRQfJWDsIE0JbH5GCUM0z0jU1yGymBTj4Eyloazv1F+w0G7ig',
  'T',
  'a1fUxfjOO1/dW++DpGupRgw9P93L',
  'aktKbp+/lQc3MvlMHIupt65LjAgJOL6ttMFvTKK+7+WKubSf9rT',
  'SB/ne9FQUnQmWz4Wuv9KqKfGOBOCUubpHpECxOHfD4hNoMclYA2Yq',
  'sOZFBQ8IMFy3OFjAIf/eA65iqFvS9TIKzLyrhiT6',
  'ZhJdLgL7MGh2GanboB0yk',
  'Osf',
  'v'
];
var WEB_SALTS_1939 = [
  'nSRZ+dnDOmo6D1T2nSKYP2qJ',
  'IYXEGQcnn9EPsfbBGN7mOTeo',
  'KsNB42qr58JR7sZw/ZJpH+cy2',
  'GxVMxHYFNwWCjtPE',
  '+QoEaqp',
  'hsCZLjlslE/6v6uziIzGCnw7mL',
  '1X5EmnTRduq9YHHJrna',
  'vtWp5chbRbIiVvNn+l',
  'Zfk0F',
  'l',
  'Wj+LeMfybKPoZep3m6T3k',
  'lybzZGLYzhgBwM3CDO',
  '7oNGgod8jui69+Z',
  'pGW',
  '+gjRQKugSO3PXtWKa31cYZKI+z'
];
var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function sha1Hex(s) {
  var r = host.crypto.digest('SHA-1', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
}

function xunleiDeviceSign(devId) {
  return 'div101.' + devId + md5Hex(sha1Hex(devId + 'com.xunlei.downloadprovider4034a062aaa22f906fca4fefe9fb3a3021'));
}

function b64UrlDecodeStr(input) {
  var s = String(input || '').replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4 !== 0) s += '=';
  var out = '';
  for (var i = 0; i < s.length; i += 4) {
    var c0 = B64_CHARS.indexOf(s.charAt(i));
    var c1 = B64_CHARS.indexOf(s.charAt(i + 1));
    var ch2 = s.charAt(i + 2);
    var ch3 = s.charAt(i + 3);
    var c2 = ch2 === '=' ? -1 : B64_CHARS.indexOf(ch2);
    var c3 = ch3 === '=' ? -1 : B64_CHARS.indexOf(ch3);
    if (c0 < 0 || c1 < 0) break;
    out += String.fromCharCode((c0 << 2) | (c1 >> 4));
    if (c2 >= 0) out += String.fromCharCode(((c1 & 15) << 4) | (c2 >> 2));
    if (c3 >= 0) out += String.fromCharCode(((c2 & 3) << 6) | c3);
  }
  return out;
}

function extractJwtClaim(tok, claim) {
  var parts = String(tok || '').trim().split('.');
  if (parts.length < 2) return '';
  try {
    var payload = JSON.parse(b64UrlDecodeStr(parts[1]));
    if (payload && typeof payload[claim] === 'string') return payload[claim].trim();
  } catch (e) {}
  return '';
}

function getXunleiSecret(args) {
  if (args) {
    if (args.token) return String(args.token).trim();
    if (args.secret) return String(args.secret).trim();
    if (args.cookie) return String(args.cookie).trim();
  }
  return getActiveToken();
}

function parseXunleiCred(raw) {
  var trimmed = String(raw || '').trim();
  if (trimmed.slice(0, 7).toLowerCase() === 'bearer ') trimmed = trimmed.slice(7).trim();
  var c = {
    accessToken: '',
    refreshToken: '',
    clientId: '',
    deviceId: '',
    captchaToken: '',
    userId: '',
    isWeb: false
  };
  if (trimmed.charAt(0) === '{') {
    try {
      var m = JSON.parse(trimmed);
      if (m && typeof m === 'object') {
        c.accessToken = String(m.access_token || m.accessToken || '').trim();
        c.refreshToken = String(m.refresh_token || m.refreshToken || '').trim();
        c.clientId = String(m.client_id || m.clientId || '').trim();
        c.deviceId = String(m.device_id || m.deviceId || '').trim();
        c.captchaToken = String(m.captcha_token || m.captchaToken || '').trim();
        c.userId = String(m.sub || m.user_id || '').trim();
      }
    } catch (e) {
      c.accessToken = trimmed;
    }
  } else {
    c.accessToken = trimmed;
  }
  if (!c.userId && c.accessToken) c.userId = extractJwtClaim(c.accessToken, 'sub');
  if (!c.clientId && c.accessToken) {
    c.clientId = extractJwtClaim(c.accessToken, 'cid') || extractJwtClaim(c.accessToken, 'client_id');
  }
  if (!c.clientId) c.clientId = WEB_CLIENT_ID;
  c.isWeb = (c.clientId === WEB_CLIENT_ID);
  if (!c.deviceId) {
    var seed = c.userId || c.accessToken || 'yunget-xunlei-default';
    c.deviceId = md5Hex('yunget-xl:' + seed);
  }
  return c;
}

function hasPlausibleXunleiCred(raw) {
  var trimmed = String(raw || '').trim();
  if (trimmed.slice(0, 7).toLowerCase() === 'bearer ') trimmed = trimmed.slice(7).trim();
  if ((trimmed.indexOf(';') >= 0 || trimmed.indexOf('=') >= 0) && trimmed.charAt(0) !== '{') {
    return false;
  }
  if (trimmed.split('.').length === 3 && trimmed.length > 40) return true;
  var c = parseXunleiCred(trimmed);
  return c.accessToken.length >= 24 || c.refreshToken.length >= 24;
}

function buildXunleiHeaders(xc, captchaToken, extra) {
  var h = {
    'X-Device-Id': xc.deviceId,
    'Origin': 'https://pan.xunlei.com',
    'Referer': 'https://pan.xunlei.com/'
  };
  if (xc.isWeb) {
    h['User-Agent'] = UA_DESKTOP;
    h['X-Client-Id'] = WEB_CLIENT_ID;
    h['X-Client-Version'] = '1.93.10';
  } else {
    h['User-Agent'] = UA_APP;
    h['X-Client-Id'] = CLIENT_ID;
    h['X-Client-Version'] = CLIENT_VER;
  }
  if (captchaToken) h['X-Captcha-Token'] = captchaToken;
  if (xc.accessToken) h['Authorization'] = 'Bearer ' + xc.accessToken;
  if (extra) {
    for (var k in extra) {
      if (Object.prototype.hasOwnProperty.call(extra, k)) h[k] = extra[k];
    }
  }
  return h;
}

function webCaptchaSign(devId, tsMs, version, salts) {
  var h = WEB_CLIENT_ID + version + 'pan.xunlei.com' + devId + tsMs;
  for (var i = 0; i < salts.length; i++) {
    h = md5Hex(h + salts[i]);
  }
  return '1.' + h;
}

function initCaptchaForCred(xc, action) {
  if (!xc.isWeb) return initCaptcha(xc.deviceId, action);
  var profiles = [
    { ver: '1.93.10', salts: WEB_SALTS_19310 },
    { ver: '1.93.9', salts: WEB_SALTS_1939 }
  ];
  for (var i = 0; i < profiles.length; i++) {
    try {
      var p = profiles[i];
      var ts = String(host.time.now());
      var body = JSON.stringify({
        client_id: WEB_CLIENT_ID,
        action: action,
        device_id: xc.deviceId,
        meta: {
          username: '',
          phone_number: '',
          email: '',
          package_name: 'pan.xunlei.com',
          client_version: p.ver,
          captcha_sign: webCaptchaSign(xc.deviceId, ts, p.ver, p.salts),
          timestamp: ts,
          user_id: xc.userId
        }
      });
      var resp = host.http.request({
        url: 'https://xluser-ssl.xunlei.com/v1/shield/captcha/init',
        method: 'POST',
        headers: {
          'Content-Type': 'text/plain;charset=UTF-8',
          'Origin': 'https://pan.xunlei.com',
          'Referer': 'https://pan.xunlei.com/',
          'User-Agent': UA_DESKTOP
        },
        body: body,
        followRedirects: true,
        timeoutMillis: 15000,
        maxBytes: 1048576,
        as: 'text'
      });
      if (resp && resp.status >= 200 && resp.status < 300 && resp.body) {
        var out = JSON.parse(String(resp.body));
        if (out && out.captcha_token) return String(out.captcha_token);
      }
    } catch (e) {}
  }
  return initCaptcha(xc.deviceId, action);
}

function verifyAccount(args) {
  var raw = getXunleiSecret(args);
  if (!hasPlausibleXunleiCred(raw)) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请提供有效的迅雷 access_token 或凭证 JSON' };
  }
  var xc = parseXunleiCred(raw);
  if (!xc.accessToken) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '迅雷凭证缺少 access_token' };
  }
  try {
    var capTok = xc.captchaToken || initCaptchaForCred(xc, 'GET:/drive/v1/files');
    var resp = host.http.request({
      url: 'https://api-pan.xunlei.com/drive/v1/files?limit=1',
      method: 'GET',
      headers: buildXunleiHeaders(xc, capTok),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status < 200 || resp.status >= 300) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '迅雷登录态已失效（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, nickname: '迅雷云盘账号', usedBytes: 0, totalBytes: 0, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  return { usedBytes: 0, totalBytes: 0 };
}

function listDir(args) {
  var raw = getXunleiSecret(args);
  if (!raw) throw new Error('请先在「网盘」页登录迅雷云盘后再浏览文件');
  var xc = parseXunleiCred(raw);
  var parentId = args ? String(args.dirId || args.parentId || '').trim() : '';
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var capTok = xc.captchaToken || initCaptchaForCred(xc, 'GET:/drive/v1/files');
  var filters = encodeURIComponent('{"trashed":{"eq":false}}');
  var items = [];
  var pageTok = '';

  for (var page = 0; page < 30; page++) {
    var u = 'https://api-pan.xunlei.com/drive/v1/files?limit=100&parent_id=' + encodeURIComponent(parentId) +
      '&filters=' + filters + '&page_token=' + encodeURIComponent(pageTok);
    var resp = host.http.request({
      url: u,
      method: 'GET',
      headers: buildXunleiHeaders(xc, capTok),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 4194304,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      throw new Error('迅雷目录读取失败（HTTP ' + (resp ? resp.status : 0) + '）');
    }
    var xr = JSON.parse(String(resp.body || '{}'));
    var files = xr.files || [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (!f || !f.id) continue;
      var name = String(f.name || f.id);
      if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: String(f.id),
        name: name,
        size: Number(f.size) || 0,
        isDir: f.kind === 'drive#folder',
        modTime: String(f.modified_time || ''),
        path: '',
        platform: 'xunlei'
      });
    }
    var nextTok = String(xr.next_page_token || '');
    if (!nextTok || nextTok === pageTok) break;
    pageTok = nextTok;
  }

  return { items: items };
}

function createFolder(args) {
  return { ok: false, error: '迅雷云盘新建目录暂未支持' };
}

function renameItem(args) {
  var raw = getXunleiSecret(args);
  if (!raw) return { ok: false, error: '请先登录迅雷云盘账号' };
  var newName = args && (args.newName || args.name) ? String(args.newName || args.name).trim() : '';
  if (!newName) return { ok: false, error: '新名称不能为空' };
  var item = (args && args.item) || args || {};
  var itemId = String(item.id || item.fileId || '').trim();
  if (!itemId) return { ok: false, error: '缺少文件 ID' };
  try {
    var xc = parseXunleiCred(raw);
    var capTok = xc.captchaToken || initCaptchaForCred(xc, 'PATCH:/drive/v1/files/' + itemId);
    var resp = host.http.request({
      url: 'https://api-pan.xunlei.com/drive/v1/files/' + encodeURIComponent(itemId),
      method: 'PATCH',
      headers: buildXunleiHeaders(xc, capTok, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ name: newName }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '迅雷重命名失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function moveItems(args) {
  var raw = getXunleiSecret(args);
  if (!raw) return { ok: false, error: '请先登录迅雷云盘账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: false, error: '请先选择要移动的文件或文件夹' };
  var dest = args ? String(args.destParentId || args.destDirId || args.targetDirId || '').trim() : '';
  var ids = [];
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    var id = String(typeof it === 'string' ? it : (it && it.id) || '').trim();
    if (id) ids.push(id);
  }
  try {
    var xc = parseXunleiCred(raw);
    var capTok = xc.captchaToken || initCaptchaForCred(xc, 'POST:/drive/v1/files:batchMove');
    var resp = host.http.request({
      url: 'https://api-pan.xunlei.com/drive/v1/files:batchMove',
      method: 'POST',
      headers: buildXunleiHeaders(xc, capTok, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ ids: ids, to: { parent_id: dest } }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '迅雷移动失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function deleteItems(args) {
  return { ok: false, error: '迅雷云盘批量删除暂未支持' };
}

function sendSmsCode(args) {
  var phone = args && args.phone ? String(args.phone).trim() : '';
  if (phone.length < 6) return { ok: false, error: '请输入正确的手机号' };
  var devId = md5Hex(phone + 'yunget-xunlei');
  try {
    var resp = host.http.request({
      url: 'https://xluser-ssl.xunlei.com/xluser.core.login/v3/sendsms',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'android-ok-http-client/xl-acc-sdk/version-5.0.12.512000'
      },
      body: JSON.stringify({
        clientVersion: CLIENT_VER,
        packageName: PKG_NAME,
        deviceModel: 'YunGet',
        deviceName: 'YunGet',
        OSVersion: '14',
        devicesign: xunleiDeviceSign(devId),
        platformVersion: '10',
        providerName: 'NONE',
        protocolVersion: '301',
        clientID: CLIENT_ID,
        appName: 'ANDROID-com.xunlei.downloadprovider',
        isCompressed: '0',
        sdkVersion: '231500',
        creditkey: '',
        mobile: phone,
        register: '0'
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var out = JSON.parse(String((resp && resp.body) || '{}'));
    if (out.errorCode && Number(out.errorCode) !== 0 && !out.creditkey) {
      return { ok: false, error: '迅雷发送短信失败：' + (out.errorDesc || '') };
    }
    return {
      ok: true,
      challenge: {
        platform: 'xunlei',
        phone: phone,
        deviceId: devId,
        creditKey: String(out.creditkey || ''),
        smsToken: String(out.token || ''),
        message: String(out.errorDesc || '迅雷短信验证码已发送')
      },
      message: String(out.errorDesc || '迅雷短信验证码已发送')
    };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function verifySmsLogin(args) {
  var ch = (args && args.challenge) || args || {};
  var code = args && (args.code || args.smsCode) ? String(args.code || args.smsCode).trim() : '';
  if (code.length < 4) return { ok: false, error: '请输入收到的短信验证码' };
  var phone = String(ch.phone || (args && args.phone) || '').trim();
  var devId = String(ch.deviceId || md5Hex(phone + 'yunget-xunlei'));
  try {
    var resp = host.http.request({
      url: 'https://xluser-ssl.xunlei.com/xluser.core.login/v3/smslogin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'android-ok-http-client/xl-acc-sdk/version-5.0.12.512000'
      },
      body: JSON.stringify({
        clientVersion: CLIENT_VER,
        packageName: PKG_NAME,
        deviceModel: 'YunGet',
        deviceName: 'YunGet',
        OSVersion: '14',
        devicesign: xunleiDeviceSign(devId),
        platformVersion: '10',
        providerName: 'NONE',
        protocolVersion: '301',
        clientID: CLIENT_ID,
        appName: 'ANDROID-com.xunlei.downloadprovider',
        isCompressed: '0',
        sdkVersion: '231500',
        creditkey: String(ch.creditKey || ''),
        mobile: phone,
        smsCode: code,
        token: String(ch.smsToken || ''),
        register: '0'
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var loginOut = JSON.parse(String((resp && resp.body) || '{}'));
    if (!loginOut.sessionID) {
      return { ok: false, error: '迅雷短信登录失败：' + (loginOut.errorDesc || '') };
    }

    var capTok = initCaptcha(devId, 'POST:/auth/signin/token');
    var exHeaders = {
      'Content-Type': 'application/json',
      'X-Client-Id': CLIENT_ID,
      'X-Device-Id': devId
    };
    if (capTok) exHeaders['X-Captcha-Token'] = capTok;
    var exResp = host.http.request({
      url: 'https://xluser-ssl.xunlei.com/v1/auth/signin/token',
      method: 'POST',
      headers: exHeaders,
      body: JSON.stringify({
        client_id: CLIENT_ID,
        client_secret: APP_CLIENT_SECRET,
        provider: 'access_end_point_token',
        signin_token: String(loginOut.sessionID)
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var tokOut = JSON.parse(String((exResp && exResp.body) || '{}'));
    if (!tokOut.access_token) {
      return { ok: false, error: '迅雷换取访问令牌失败' };
    }
    var cred = {
      access_token: String(tokOut.access_token),
      refresh_token: String(tokOut.refresh_token || ''),
      device_id: devId,
      client_id: CLIENT_ID
    };
    return {
      ok: true,
      secret: JSON.stringify(cred),
      token: String(tokOut.access_token),
      nickname: String(loginOut.nickName || phone),
      error: ''
    };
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
  var shareToken = String(ctx.shareToken || ref.shareToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if ((shareUrl || shareId) && (!fid || !shareToken)) {
    var targetShare = shareUrl || ('https://pan.xunlei.com/s/' + shareId);
    var shareRes = resolveXunleiShare({ input: targetShare, password: pwd });
    shareToken = String((shareRes && shareRes.shareToken) || shareToken);
    if (!shareId && shareRes && shareRes.shareId) shareId = String(shareRes.shareId);
    if (!fid) {
      var items = (shareRes && shareRes.items) || [];
      for (var i = 0; i < items.length; i++) {
        if (items[i] && !items[i].isDir && (!name || items[i].name === name || items.length === 1)) {
          fid = String(items[i].id || '');
          if (!name) name = String(items[i].name || '');
          break;
        }
      }
    }
  }
  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadUrl({
    id: fid,
    fileId: fid,
    shareId: shareId,
    shareToken: shareToken,
    name: name,
    token: ctx.token || ctx.secret || ''
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: fresh.fileName || name,
    size: Number(fresh.size || ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': UA_APP },
    shareToken: shareToken,
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'xunlei',
  name: '迅雷云盘',
  matchPatterns: [
    'https://pan.xunlei.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'sms', 'folderList', 'captchaSign', 'refresh_link'],
  loginSpec: {
    methods: ['sms', 'token', 'webLogin'],
    loginUrl: 'https://pan.xunlei.com/',
    hint: '支持短信验证码登录或粘贴 access_token / 凭证 JSON'
  },
  resolveShare: resolveXunleiShare,
  getDownloadUrl: getDownloadUrl,
  getDownloadLink: getDownloadUrl,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  createFolder: createFolder,
  renameItem: renameItem,
  moveItems: moveItems,
  deleteItems: deleteItems,
  sendSmsCode: sendSmsCode,
  verifySmsLogin: verifySmsLogin
});

plugin.registerParser({
  priority: 50,
  parse: function (input) {
    var text = readText(input).trim();
    if (!RE_XUNLEI_SHARE.test(text)) return null;
    try {
      var res = resolveXunleiShare({ input: text });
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
            fileName: sanitizeFileName(it.name) || 'xunlei_file',
            size: it.size || 0,
            headers: dl.headers || { 'User-Agent': UA_APP },
            stableKey: 'xunlei-' + digest.hex.slice(0, 16),
            tags: { provider: 'xunlei', plugin: 'provider.xunlei' }
          });
        } catch (e) {}
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('xunlei parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
