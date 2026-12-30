/*
 * provider.pikpak - PikPak 跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐 YunGet Go 端 providers_external.go：
 *   - Web / App 多盐 MD5 captcha_sign 初始化（user.mypikpak.com/v1/shield/captcha/init）
 *   - Token 自动刷新（user.mypikpak.com/v1/auth/token）
 *   - 分享列表：api-drive.mypikpak.com/drive/v1/share
 *   - 原文件直链：api-drive.mypikpak.com/drive/v1/files/{id}?thumbnail_size=SIZE_SMALL
 *   - 可选账号凭证读取（仅在 host.capabilities() 包含 account 时访问）
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.pikpak', name: 'PikPak', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var WEB_CID = 'YUMx5nI8ZU8Ap8pm';
var WEB_VER = '2.0.0';
var WEB_PKG = 'mypikpak.com';
var WEB_TS = '1792067577543';
var APP_CID = 'YNxT9w7GMdWvEOKa';
var APP_SEC = 'dbw2OtmVEeuUvIptb1Coyg';
var APP_VER = '1.21.0';
var APP_PKG = 'com.pikcloud.pikpak';
var APP_UA = 'ANDROID-com.pikcloud.pikpak/1.21.0';

var WEB_SALTS = [
  'C9qPpZLN8ucRTaTiUMWYS9cQvWOE', '+r6CQVxjzJV6LCV', 'F', 'pFJRC',
  '9WXYIDGrwTCz2OiVlgZa90qpECPD6olt', '/750aCr4lm/Sly/c', 'RB+DT/gZCrbV', '',
  'CyLsf7hdkIRxRm215hl', '7xHvLi2tOYP0Y92b', 'ZGTXXxu8E/MIWaEDB+Sm/', '1UI3',
  'E7fP5Pfijd+7K+t6Tg/NhuLq0eEUVChpJSkrKxpO', 'ihtqpG6FMt65+Xk+tWUH2', 'NhXXU9rg4XXdzo7u5o'
];
var APP_SALTS = [
  '', 'E32cSkYXC2bciKJGxRsE8ZgwmH/YwkvpD6/O9guSOa2irCwciH4xPHaH', 'QtqgfMgHP2TFl',
  'zOKgHT56L7nIzFzDpUGhpWFrgP53m3G6ML', 'S', 'THxpsktzfFXizUv7DK1y/N7NZ1WhayViluBEvAJJ8bA1Wr6',
  'y9PXH3xGUhG/zQI8CaapRw2LhldCaFM9CRlKpZXJvj+pifu', '+RaaG7T8FRTI4cP019N5y9ofLyHE9ySFUr',
  '6Pf1l8UTeuzYldGtb/d'
];

var RE_PIKPAK_SHARE = /(?:mypikpak|pikpakapp)\.com\/s\/([A-Za-z0-9_-]+)/i;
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

var STORAGE_KEY = 'provider.pikpak.panel';
var panelState = {
  autoRefreshToken: true,
  preferAppUserAgent: true
};

function hasPermission(name) {
  try {
    if (!host) return false;
    if (typeof host.hasCapability === 'function') return Boolean(host.hasCapability(name));
    if (typeof host.capabilities !== 'function') return false;
    var caps = host.capabilities();
    var list = (caps && (caps.granted || caps.permissions)) || [];
    var target = String(name).toLowerCase();
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === target) return true;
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
        if (saved.preferAppUserAgent !== undefined) panelState.preferAppUserAgent = Boolean(saved.preferAppUserAgent);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        autoRefreshToken: panelState.autoRefreshToken,
        preferAppUserAgent: panelState.preferAppUserAgent
      });
    }
  } catch (e) {}
}

loadPanelState();

function hasCapability(name) {
  return hasPermission(name);
}

function md5Hex(s) {
  var r = host.crypto.digest('MD5', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
}

function parseCred(secret) {
  var trimmed = String(secret || '').trim();
  var c = {
    accessToken: '',
    refreshToken: '',
    clientId: WEB_CID,
    deviceId: '',
    captchaToken: '',
    userId: ''
  };
  if (trimmed) {
    try {
      var m = JSON.parse(trimmed);
      if (m && typeof m === 'object') {
        c.accessToken = String(m.access_token || m.accessToken || '');
        c.refreshToken = String(m.refresh_token || m.refreshToken || '');
        if (m.client_id || m.clientId) c.clientId = String(m.client_id || m.clientId);
        c.deviceId = String(m.device_id || m.deviceId || '');
        c.captchaToken = String(m.captcha_token || m.captchaToken || '');
        c.userId = String(m.sub || m.user_id || '');
      }
    } catch (e) {
      if (trimmed.split('.').length === 3) {
        c.accessToken = trimmed.replace(/^Bearer\s+/i, '').trim();
      } else {
        c.refreshToken = trimmed;
      }
    }
  }
  if (!c.deviceId) {
    var seed = c.userId || c.accessToken || c.refreshToken || 'guest';
    c.deviceId = md5Hex('yunget-pikpak:' + seed);
  }
  return c;
}

function getActiveCred(args) {
  if (args) {
    var direct = args.token || args.secret || args.cookie || '';
    if (direct) return parseCred(direct);
  }
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') {
    return parseCred('');
  }
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return parseCred('');
    var s = host.account.getSecret(active.id, 'session') ||
      host.account.getSecret(active.id, 'token') ||
      host.account.getSecret(active.id, 'refreshToken') || '';
    return parseCred(s);
  } catch (e) {
    return parseCred('');
  }
}

function initCaptcha(cred, action) {
  var web = cred.clientId === WEB_CID;
  var ts = web ? WEB_TS : String(host.time.now());
  var ver = web ? WEB_VER : APP_VER;
  var pkg = web ? WEB_PKG : APP_PKG;
  var salts = web ? WEB_SALTS : APP_SALTS;
  var redir = web ? 'https://mypikpak.com/loading' : 'https://api.mypikpak.com/v1/auth/callback';
  var sign = cred.clientId + ver + pkg + cred.deviceId + ts;
  for (var i = 0; i < salts.length; i++) {
    sign = md5Hex(sign + salts[i]);
  }
  var headers = {
    'Content-Type': 'application/json',
    'X-Device-Id': cred.deviceId,
    'X-Client-Id': cred.clientId
  };
  if (web) {
    headers['User-Agent'] = UA_DESKTOP;
    headers['Origin'] = 'https://mypikpak.com';
    headers['Referer'] = 'https://mypikpak.com/';
    headers['X-Sdk-Version'] = '8.1.4';
    headers['X-Protocol-Version'] = '301';
  } else {
    headers['User-Agent'] = APP_UA;
  }
  var resp = host.http.request({
    url: 'https://user.mypikpak.com/v1/shield/captcha/init',
    method: 'POST',
    headers: headers,
    body: JSON.stringify({
      client_id: cred.clientId,
      device_id: cred.deviceId,
      action: action,
      captcha_token: cred.captchaToken,
      meta: {
        captcha_sign: '1.' + sign,
        user_id: cred.userId,
        package_name: pkg,
        client_version: ver,
        timestamp: ts
      },
      redirect_uri: redir
    }),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  var out = {};
  try { out = JSON.parse(String((resp && resp.body) || '{}')); } catch (e) {}
  if (out.url) throw new Error('PikPak 需要安全验证，请在网页登录后重试');
  if (!out.captcha_token) throw new Error('PikPak 验证码初始化失败（HTTP ' + (resp ? resp.status : 0) + '）');
  return String(out.captcha_token);
}

function refreshToken(cred) {
  if (!cred.refreshToken) throw new Error('PikPak 缺少 refresh_token');
  var payload = {
    client_id: cred.clientId,
    grant_type: 'refresh_token',
    refresh_token: cred.refreshToken
  };
  if (cred.clientId === APP_CID) payload.client_secret = APP_SEC;
  var resp = host.http.request({
    url: 'https://user.mypikpak.com/v1/auth/token',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Device-Id': cred.deviceId,
      'X-Client-Id': cred.clientId,
      'User-Agent': UA_DESKTOP
    },
    body: JSON.stringify(payload),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  var out = {};
  try { out = JSON.parse(String((resp && resp.body) || '{}')); } catch (e) {}
  if (!resp || resp.status < 200 || resp.status >= 300 || !out.access_token) {
    throw new Error('PikPak 刷新 Token 失败（HTTP ' + (resp ? resp.status : 0) + '）');
  }
  cred.accessToken = String(out.access_token);
  if (out.refresh_token) cred.refreshToken = String(out.refresh_token);
}

function pikpakRequestJson(cred, method, endpoint, bodyObj, action) {
  if (panelState.autoRefreshToken && !cred.accessToken && cred.refreshToken) {
    try { refreshToken(cred); } catch (e) {}
  }
  var refreshedAuth = false;
  var refreshedCap = false;
  var web = cred.clientId === WEB_CID;
  var reqMethod = String(method || 'GET').toUpperCase();
  for (var attempt = 0; attempt < 3; attempt++) {
    var headers = {
      'X-Device-Id': cred.deviceId,
      'X-Client-Id': cred.clientId
    };
    if (web) {
      headers['User-Agent'] = UA_DESKTOP;
      headers['Origin'] = 'https://mypikpak.com';
      headers['Referer'] = 'https://mypikpak.com/';
      headers['X-Sdk-Version'] = '8.1.4';
      headers['X-Protocol-Version'] = '301';
    } else {
      headers['User-Agent'] = APP_UA;
    }
    if (cred.accessToken) headers['Authorization'] = 'Bearer ' + cred.accessToken;
    if (cred.captchaToken) headers['X-Captcha-Token'] = cred.captchaToken;

    var reqOpts = {
      url: endpoint,
      method: reqMethod,
      headers: headers,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 4194304,
      as: 'text'
    };
    if (bodyObj !== null && bodyObj !== undefined && reqMethod !== 'GET' && reqMethod !== 'HEAD') {
      headers['Content-Type'] = 'application/json';
      reqOpts.body = typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj);
    }

    var resp = host.http.request(reqOpts);
    var out = {};
    try { out = JSON.parse(String((resp && resp.body) || '{}')); } catch (e) {}
    var errKey = String(out.error || '');
    var errCode = Number(out.error_code) || 0;
    var status = resp ? resp.status : 0;

    if (panelState.autoRefreshToken && (status === 401 || errCode === 4126 || errKey === 'unauthenticated') && !refreshedAuth && cred.refreshToken) {
      refreshedAuth = true;
      try { refreshToken(cred); continue; } catch (e) {}
    }
    if ((errKey === 'captcha_required' || errKey === 'captcha_invalid' || errKey === 'captcha_token_invalid') && !refreshedCap) {
      refreshedCap = true;
      cred.captchaToken = initCaptcha(cred, action);
      continue;
    }
    if (status === 401 || errCode === 4126 || errKey === 'unauthenticated') {
      throw new Error('PikPak 登录已过期，请重新登录');
    }
    if (status >= 400 || errCode !== 0 || errKey) {
      throw new Error('PikPak 请求失败（' + (out.error_description || errKey || ('HTTP ' + status)) + '）');
    }
    return out;
  }
  throw new Error('PikPak 请求失败，请重新登录');
}

function pikpakGetJson(cred, endpoint, action) {
  return pikpakRequestJson(cred, 'GET', endpoint, null, action);
}

function resolvePikPakShare(args) {
  var raw = readText(args);
  var m = RE_PIKPAK_SHARE.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到 PikPak 分享链接');
  var shareId = m[1];
  var pwd = '';
  if (args && (args.password || args.pwd)) pwd = String(args.password || args.pwd).trim();
  if (!pwd) {
    var pm = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (pm && pm[1]) pwd = pm[1];
  }
  var cred = getActiveCred(args);
  var u = 'https://api-drive.mypikpak.com/drive/v1/share?share_id=' + encodeURIComponent(shareId) +
    '&pass_code=' + encodeURIComponent(pwd) + '&limit=100&thumbnail_size=SIZE_SMALL';
  var out = pikpakGetJson(cred, u, 'GET:/drive/v1/share');
  var files = out.files || [];
  var items = [];
  for (var i = 0; i < files.length; i++) {
    var f = files[i];
    if (!f || !f.id) continue;
    items.push({
      id: String(f.id),
      name: sanitizeFileName(f.name) || String(f.id),
      size: Number(f.size) || 0,
      isDir: f.kind === 'drive#folder',
      platform: 'pikpak',
      shareId: shareId,
      shareToken: String(out.pass_code_token || '')
    });
  }
  return {
    title: sanitizeFileName((out.share_info && out.share_info.title) || out.title || shareId) || shareId,
    shareId: shareId,
    shareToken: String(out.pass_code_token || ''),
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId)) throw new Error('PikPak 缺少文件 id');
  var fileId = String(args.id || args.fileId);
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 获取原文件直链需要登录账号 Token');
  }
  var out = pikpakGetJson(
    cred,
    'https://api-drive.mypikpak.com/drive/v1/files/' + encodeURIComponent(fileId) + '?thumbnail_size=SIZE_SMALL',
    'GET:/drive/v1/files'
  );
  var dl = '';
  if (out.links && out.links['application/octet-stream'] && out.links['application/octet-stream'].url) {
    dl = String(out.links['application/octet-stream'].url);
  }
  if (!dl && out.web_content_link) dl = String(out.web_content_link);
  if (!dl) throw new Error('PikPak 未返回有效原文件直链');
  return {
    url: dl,
    fileName: sanitizeFileName(args.name || out.name || ''),
    size: Number(out.size) || 0,
    headers: { 'User-Agent': panelState.preferAppUserAgent ? APP_UA : UA_DESKTOP }
  };
}

function fetchQuota(args) {
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 查询容量需要登录账号 Token');
  }
  var out = pikpakGetJson(cred, 'https://api-drive.mypikpak.com/drive/v1/about', 'GET:/drive/v1/about');
  var quota = out.quota || {};
  return {
    usedBytes: Number(quota.usage) || 0,
    totalBytes: Number(quota.limit) || 0
  };
}

function verifyAccount(args) {
  try {
    var cred = getActiveCred(args);
    if (!cred.accessToken && !cred.refreshToken) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写 PikPak access_token、refresh_token 或 token JSON' };
    }
    var out = pikpakGetJson(cred, 'https://api-drive.mypikpak.com/drive/v1/about', 'GET:/drive/v1/about');
    var quota = out.quota || {};
    var nickname = 'PikPak 账号';
    if (out.user_info && (out.user_info.name || out.user_info.nickname)) {
      nickname = String(out.user_info.name || out.user_info.nickname);
    }
    return {
      ok: true,
      nickname: nickname,
      usedBytes: Number(quota.usage) || 0,
      totalBytes: Number(quota.limit) || 0,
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
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 浏览个人网盘需要登录账号 Token');
  }
  var parentId = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : ''));
  if (parentId === '/' || parentId === '0') parentId = '';
  var kw = String(args.keyword || '').trim().toLowerCase();
  var items = [];
  var pageTok = '';
  var seenTok = {};
  var filters = encodeURIComponent('{"trashed":{"eq":false}}');
  for (var page = 0; page < 30; page++) {
    var u = 'https://api-drive.mypikpak.com/drive/v1/files?parent_id=' + encodeURIComponent(parentId) +
      '&limit=500&with_audit=false&thumbnail_size=SIZE_SMALL&filters=' + filters +
      '&page_token=' + encodeURIComponent(pageTok);
    var out = pikpakGetJson(cred, u, 'GET:/drive/v1/files');
    var arr = out.files || [];
    for (var i = 0; i < arr.length; i++) {
      var m = arr[i];
      if (!m || !m.id || !m.name) continue;
      var name = String(m.name);
      if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
      var modTime = 0;
      if (m.modified_time) {
        var parsedTs = Date.parse(String(m.modified_time));
        if (!isNaN(parsedTs)) modTime = Math.floor(parsedTs / 1000);
      }
      items.push({
        id: String(m.id),
        name: name,
        size: Number(m.size) || 0,
        isDir: String(m.kind) === 'drive#folder',
        modTime: modTime,
        path: String(m.parent_id || parentId || ''),
        platform: 'pikpak'
      });
    }
    pageTok = String(out.next_page_token || '');
    if (!pageTok || seenTok[pageTok]) break;
    seenTok[pageTok] = true;
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 创建文件夹需要登录账号 Token');
  }
  var name = String(args.name || args.folderName || '').trim();
  if (!name) throw new Error('文件夹名称不能为空');
  var parentId = String(args.parentId !== undefined ? args.parentId : (args.dirId !== undefined ? args.dirId : ''));
  if (parentId === '/' || parentId === '0') parentId = '';
  var out = pikpakRequestJson(
    cred,
    'POST',
    'https://api-drive.mypikpak.com/drive/v1/files',
    {
      kind: 'drive#folder',
      name: name,
      parent_id: parentId
    },
    'POST:/drive/v1/files'
  );
  var f = out.file || out;
  return {
    ok: true,
    id: String(f.id || ''),
    name: String(f.name || name)
  };
}

function renameItem(args) {
  args = args || {};
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 重命名需要登录账号 Token');
  }
  var id = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!id) throw new Error('PikPak 缺少文件 id');
  if (!newName) throw new Error('新名称不能为空');
  var out = pikpakRequestJson(
    cred,
    'PATCH',
    'https://api-drive.mypikpak.com/drive/v1/files/' + encodeURIComponent(id),
    { name: newName },
    'PATCH:/drive/v1/files/' + id
  );
  return {
    ok: true,
    id: String(out.id || id),
    name: String(out.name || newName)
  };
}

function normalizeIdList(args) {
  var raw = [];
  if (args && Object.prototype.toString.call(args.ids) === '[object Array]') raw = args.ids;
  else if (args && Object.prototype.toString.call(args.items) === '[object Array]') raw = args.items;
  else if (args && (args.id || args.fileId)) raw = [args.id || args.fileId];
  var out = [];
  for (var i = 0; i < raw.length; i++) {
    var it = raw[i];
    var id = (it && typeof it === 'object') ? String(it.id || it.fileId || '') : String(it || '');
    if (id.trim()) out.push(id.trim());
  }
  return out;
}

function deleteItems(args) {
  args = args || {};
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 删除文件需要登录账号 Token');
  }
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要删除的文件');
  var endpoint = args.permanent
    ? 'https://api-drive.mypikpak.com/drive/v1/files:batchDelete'
    : 'https://api-drive.mypikpak.com/drive/v1/files:batchTrash';
  var action = args.permanent ? 'POST:/drive/v1/files:batchDelete' : 'POST:/drive/v1/files:batchTrash';
  pikpakRequestJson(cred, 'POST', endpoint, { ids: ids }, action);
  return { ok: true, count: ids.length };
}

function moveItems(args) {
  args = args || {};
  var cred = getActiveCred(args);
  if (!cred.accessToken && !cred.refreshToken) {
    throw new Error('PikPak 移动文件需要登录账号 Token');
  }
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要移动的文件');
  var targetId = String(args.targetId !== undefined ? args.targetId : (args.targetDirId !== undefined ? args.targetDirId : (args.dest || '')));
  if (targetId === '/' || targetId === '0') targetId = '';
  pikpakRequestJson(
    cred,
    'POST',
    'https://api-drive.mypikpak.com/drive/v1/files:batchMove',
    { ids: ids, to: { parent_id: targetId } },
    'POST:/drive/v1/files:batchMove'
  );
  return { ok: true, count: ids.length, targetId: targetId };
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

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if (!fid && (shareUrl || shareId)) {
    var targetShare = shareUrl || ('https://mypikpak.com/s/' + shareId);
    var shareRes = resolvePikPakShare({ input: targetShare, password: pwd });
    var items = (shareRes && shareRes.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && (!name || items[i].name === name || items.length === 1)) {
        fid = String(items[i].id || '');
        if (!name) name = String(items[i].name || '');
        break;
      }
    }
  }
  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadUrl({
    id: fid,
    fileId: fid,
    name: name,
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
    size: Number(fresh.size || ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': panelState.preferAppUserAgent ? APP_UA : UA_DESKTOP },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'pikpak',
  name: 'PikPak',
  matchPatterns: [
    'https://mypikpak.com/s/*',
    'https://*.mypikpak.com/s/*',
    'https://pikpakapp.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'captchaSign', 'tokenRefresh', 'refresh_link'],
  loginSpec: {
    methods: ['token', 'refreshToken', 'sessionJson'],
    secretKeys: ['session', 'token', 'refreshToken'],
    placeholder: '粘贴 PikPak access_token、refresh_token 或 token JSON',
    helpUrl: 'https://mypikpak.com/'
  },
  resolveShare: resolvePikPakShare,
  getDownloadUrl: getDownloadUrl,
  getDownloadLink: getDownloadUrl,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  createFolder: createFolder,
  renameItem: renameItem,
  deleteItems: deleteItems,
  moveItems: moveItems
});

plugin.registerParser({
  priority: 50,
  parse: function (input) {
    var text = readText(input).trim();
    if (!RE_PIKPAK_SHARE.test(text)) return null;
    try {
      var res = resolvePikPakShare({ input: text });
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
            fileName: sanitizeFileName(it.name) || 'pikpak_file',
            size: it.size || 0,
            headers: dl.headers || { 'User-Agent': APP_UA },
            stableKey: 'pikpak-' + digest.hex.slice(0, 16),
            tags: { provider: 'pikpak', plugin: 'provider.pikpak' }
          });
        } catch (e) {}
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('pikpak parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.pikpak.panel',
    slot: 'settings',
    title: 'PikPak 选项',
    render: function () {
      return [
        { key: 'h_pikpak', kind: 'heading', props: { text: 'PikPak 下载与会话策略' } },
        { key: 'kv_mode', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / drive v1 + captcha_sign' } },
        { key: 'sw_refresh', kind: 'switch', props: { label: 'Token 过期自动续期', checked: panelState.autoRefreshToken, actionId: 'toggle_refresh' } },
        { key: 'sw_appua', kind: 'switch', props: { label: '下载直链优先使用 App UA', checked: panelState.preferAppUserAgent, actionId: 'toggle_appua' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_refresh') {
        panelState.autoRefreshToken = val !== undefined ? Boolean(val) : !panelState.autoRefreshToken;
        savePanelState();
        return { autoRefreshToken: panelState.autoRefreshToken };
      }
      if (id === 'toggle_appua') {
        panelState.preferAppUserAgent = val !== undefined ? Boolean(val) : !panelState.preferAppUserAgent;
        savePanelState();
        return { preferAppUserAgent: panelState.preferAppUserAgent };
      }
      return null;
    }
  });
}
