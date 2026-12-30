plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.aliyun', name: '阿里云盘', version: '2.1.0', author: 'YunGet' });

var AUTH_TOKEN_URL = 'https://auth.aliyundrive.com/v2/account/token';
var USER_GET_URL = 'https://user.alipan.com/v2/user/get';
var CREATE_SESSION_URL = 'https://api.alipan.com/users/v1/users/device/create_session';
var FILE_LIST_URL = 'https://api.alipan.com/adrive/v3/file/list';
var DOWNLOAD_URL_ENDPOINT = 'https://api.alipan.com/v2/file/get_download_url';
var FILE_GET_ENDPOINT = 'https://api.alipan.com/v2/file/get';
var ORIGIN = 'https://www.alipan.com';
var REFERER = 'https://www.alipan.com/';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
var CANARY_WEB = 'client=web,app=adrive,version=v6.8.12';
var CANARY_ANDROID = 'client=Android,app=adrive,version=v4.1.0';
var RE_ALIYUN_SHARE = /(?:www\.)?(?:alipan|aliyundrive)\.com\/s\/([A-Za-z0-9]+)/i;

var STORAGE_KEY = 'provider.aliyun.panel';
var panelState = {
  preferAndroidCanary: false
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
        if (saved.preferAndroidCanary !== undefined) panelState.preferAndroidCanary = Boolean(saved.preferAndroidCanary);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        preferAndroidCanary: panelState.preferAndroidCanary
      });
    }
  } catch (e) {}
}

loadPanelState();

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
  if (cleaned === '') return 'aliyun_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

function md5Hex(s) {
  return host.crypto.digest('MD5', String(s)).hex.toLowerCase();
}

function isAllowedHttps(url) {
  return typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://';
}

function parseAliyunSession(raw) {
  var trimmed = String(raw || '').trim();
  var out = { accessToken: '', refreshToken: '', driveId: '' };
  if (!trimmed) return out;
  if (trimmed.charAt(0) === '{') {
    try {
      var m = JSON.parse(trimmed);
      if (m && typeof m === 'object') {
        out.accessToken = String(m.access_token || m.accessToken || '').trim();
        out.refreshToken = String(m.refresh_token || m.refreshToken || '').trim();
        out.driveId = String(m.resource_drive_id || m.default_drive_id || m.drive_id || '').trim();
        return out;
      }
    } catch (e) {}
  }
  var stripped = trimmed.replace(/^Bearer\s+/i, '').trim();
  if (stripped.split('.').length === 3 && stripped.length > 60) {
    out.accessToken = stripped;
  } else {
    out.refreshToken = trimmed;
  }
  return out;
}

function resolveSecret(args) {
  if (args && args.token) return String(args.token).trim();
  if (args && args.cookie) return String(args.cookie).trim();
  if (args && args.secret) return String(args.secret).trim();
  if (!hasPermission('account')) return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(
      host.account.getSecret(active.id, 'token') ||
      host.account.getSecret(active.id, 'refresh_token') ||
      host.account.getSecret(active.id, 'cookie') || ''
    ).trim();
  } catch (e) {
    return '';
  }
}

function extractJwtSub(jwt) {
  var parts = String(jwt || '').split('.');
  if (parts.length !== 3) return '';
  try {
    var b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    while (b64.length % 4 !== 0) b64 += '=';
    var text = host.crypto.base64DecodeText(b64);
    var obj = JSON.parse(text);
    return obj && obj.sub ? String(obj.sub) : '';
  } catch (e) {
    return '';
  }
}

function httpJson(opts) {
  var resp = host.http.request({
    url: opts.url,
    method: opts.method || 'GET',
    headers: opts.headers || {},
    body: opts.body,
    as: 'text',
    timeoutMillis: opts.timeoutMillis || 15000,
    maxBytes: opts.maxBytes || 4194304
  });
  var data = null;
  if (resp && typeof resp.body === 'string' && resp.body.length > 0) {
    try { data = JSON.parse(resp.body); } catch (e) { data = null; }
  }
  return { resp: resp, data: data };
}

function refreshToken(refreshTok) {
  var r = httpJson({
    url: AUTH_TOKEN_URL,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': DESKTOP_UA,
      'Origin': ORIGIN,
      'Referer': REFERER
    },
    body: JSON.stringify({ grant_type: 'refresh_token', refresh_token: refreshTok })
  });
  var d = r.data || {};
  if (!d.access_token) {
    throw new Error('阿里云盘刷新 Token 失败：' + (d.message || 'unknown'));
  }
  return {
    accessToken: String(d.access_token),
    driveId: String(d.resource_drive_id || d.default_drive_id || '')
  };
}

function ensureAccess(secret) {
  var sess = parseAliyunSession(secret);
  var at = sess.accessToken;
  var rt = sess.refreshToken;
  var drv = sess.driveId;
  if (!at && rt) {
    var refreshed = refreshToken(rt);
    at = refreshed.accessToken;
    if (!drv) drv = refreshed.driveId;
  }
  if (!at) throw new Error('请先配置阿里云盘 refresh_token 或 token JSON');
  if (!drv) {
    var r = httpJson({
      url: USER_GET_URL,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + at,
        'User-Agent': DESKTOP_UA
      },
      body: '{}'
    });
    if (r.resp && r.resp.status === 401 && rt) {
      var ref2 = refreshToken(rt);
      at = ref2.accessToken;
      drv = ref2.driveId;
    } else if (r.data) {
      drv = String(r.data.resource_drive_id || r.data.default_drive_id || '');
    }
  }
  if (!drv) throw new Error('未能获取阿里云盘 drive_id，请检查 Token 是否过期');
  return { accessToken: at, refreshToken: rt, driveId: drv };
}

function signedPost(endpoint, access, body, canary, args) {
  args = args || {};
  var at = access.accessToken;
  var rt = access.refreshToken;
  var uid = extractJwtSub(at);
  var devId = args.deviceId ? String(args.deviceId) : (uid ? md5Hex('yunget-alipan:' + uid) : '');
  var sig = args.signature ? String(args.signature) : '';
  var pubKey = args.pubKey ? String(args.pubKey) : '';

  if (pubKey && sig && devId) {
    try {
      httpJson({
        url: CREATE_SESSION_URL,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': 'Bearer ' + at,
          'User-Agent': DESKTOP_UA,
          'Origin': ORIGIN,
          'Referer': REFERER,
          'X-Device-Id': devId,
          'X-Signature': sig,
          'X-Canary': CANARY_WEB
        },
        body: JSON.stringify({ deviceName: 'Chrome浏览器', modelName: 'Windows网页版', pubKey: pubKey })
      });
    } catch (e) {}
  }

  for (var attempt = 0; attempt < 2; attempt++) {
    var h = {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + at,
      'User-Agent': DESKTOP_UA,
      'Origin': ORIGIN,
      'Referer': REFERER,
      'X-Canary': canary
    };
    if (devId) h['X-Device-Id'] = devId;
    if (sig) h['X-Signature'] = sig;
    var r = httpJson({ url: endpoint, method: 'POST', headers: h, body: JSON.stringify(body) });
    var out = r.data || {};
    var code = String(out.code || '');
    var status = r.resp ? Number(r.resp.status || 0) : 0;
    if ((status === 401 || code === 'AccessTokenInvalid' || code === 'AccessTokenExpired') && attempt === 0 && rt) {
      var ref = refreshToken(rt);
      at = ref.accessToken;
      access.accessToken = at;
      continue;
    }
    return { status: status, data: out };
  }
  throw new Error('阿里云盘认证已失效，请重新登录');
}

function resolveShare(args) {
  args = args || {};
  var raw = String(args.url || '').trim();
  var m = RE_ALIYUN_SHARE.exec(raw);
  if (m && !args.fileId && !args.listPersonal) {
    throw new Error('阿里云盘公开分享解析暂未在当前插件内启用，请先转存至个人网盘后通过账号文件列表获取直链');
  }
  var secret = resolveSecret(args);
  var access = ensureAccess(secret);
  var drv = args.driveId ? String(args.driveId) : access.driveId;
  var pdir = args.parentId ? String(args.parentId) : 'root';
  var res = signedPost(FILE_LIST_URL, access, {
    drive_id: drv,
    parent_file_id: pdir,
    limit: 200,
    all: false,
    fields: '*',
    order_by: 'updated_at',
    order_direction: 'DESC'
  }, CANARY_WEB, args);
  if (res.status >= 400) {
    throw new Error('阿里云盘目录读取失败：' + (res.data.message || ('HTTP ' + res.status)));
  }
  var arr = res.data.items || [];
  var items = [];
  for (var i = 0; i < arr.length; i++) {
    var it = arr[i];
    if (!it || !it.file_id || !it.name) continue;
    items.push({
      id: String(it.file_id),
      name: sanitizeFileName(it.name),
      size: Number(it.size || 0),
      isDir: it.type === 'folder',
      platform: 'aliyun',
      parentId: pdir,
      shareId: drv
    });
  }
  return { title: '', driveId: drv, items: items };
}

function getDownloadUrl(args) {
  args = args || {};
  var item = args.item || args;
  var fileId = String(item.id || item.fileId || '').trim();
  if (!fileId) throw new Error('阿里云盘文件缺少 file_id');
  var secret = resolveSecret(args);
  var access = ensureAccess(secret);
  var drv = String(item.driveId || item.shareId || access.driveId || '').trim();
  var canaries = panelState.preferAndroidCanary ? [CANARY_ANDROID, CANARY_WEB] : [CANARY_WEB, CANARY_ANDROID];
  var dl = '';
  var lastErrMsg = '';
  for (var i = 0; i < canaries.length; i++) {
    if (dl) break;
    var res = signedPost(DOWNLOAD_URL_ENDPOINT, access, {
      drive_id: drv,
      file_id: fileId,
      expire_sec: 14400
    }, canaries[i], args);
    var out = res.data || {};
    var keys = ['download_url', 'cdn_url', 'url', 'internal_url'];
    for (var k = 0; k < keys.length; k++) {
      var v = out[keys[k]];
      if (isAllowedHttps(v)) { dl = String(v); break; }
    }
    if (!dl && out.message) lastErrMsg = String(out.code || '') + ' ' + String(out.message);
  }
  if (!dl) {
    var fb = signedPost(FILE_GET_ENDPOINT, access, {
      drive_id: drv,
      file_id: fileId,
      fields: '*',
      url_expire_sec: 14400
    }, CANARY_WEB, args);
    if (fb.data && isAllowedHttps(fb.data.download_url)) {
      dl = String(fb.data.download_url);
    } else if (fb.data && fb.data.message) {
      lastErrMsg = String(fb.data.code || '') + ' ' + String(fb.data.message);
    }
  }
  if (!dl) {
    throw new Error('阿里云盘未返回有效下载地址' + (lastErrMsg ? '（' + lastErrMsg.trim() + '）' : ''));
  }
  return {
    url: dl,
    headers: { 'User-Agent': DESKTOP_UA, 'Referer': REFERER },
    size: Number(item.size || 0)
  };
}

function verifyAccount(args) {
  var secret = resolveSecret(args || {});
  var sess = parseAliyunSession(secret);
  if (sess.accessToken.length < 24 && sess.refreshToken.length < 24) {
    var missingMsg = '缺少有效的阿里云盘 access_token / refresh_token';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: missingMsg, reason: missingMsg };
  }
  try {
    var access = ensureAccess(secret);
    var r = httpJson({
      url: USER_GET_URL,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + access.accessToken,
        'User-Agent': DESKTOP_UA
      },
      body: '{}'
    });
    if (r.resp && r.resp.status >= 400) {
      var failMsg = '阿里云盘登录态已失效';
      return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
    }
    var out = r.data || {};
    var nick = String(out.nick_name || out.user_name || '').trim() || '阿里云盘账号';
    return {
      ok: true,
      valid: true,
      nickname: nick,
      usedBytes: Number(out.used_size || 0),
      totalBytes: Number(out.total_size || 0),
      driveId: access.driveId,
      error: ''
    };
  } catch (e) {
    var errMsg = e && e.message ? e.message : String(e);
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: errMsg, reason: errMsg };
  }
}

function fetchQuota(args) {
  var secret = resolveSecret(args || {});
  var access = ensureAccess(secret);
  var r = httpJson({
    url: USER_GET_URL,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + access.accessToken,
      'User-Agent': DESKTOP_UA
    },
    body: '{}'
  });
  var out = r.data || {};
  return {
    usedBytes: Number(out.used_size || 0),
    totalBytes: Number(out.total_size || 0)
  };
}

function listDir(args) {
  args = args || {};
  var secret = resolveSecret(args);
  var access = ensureAccess(secret);
  var drv = args.driveId ? String(args.driveId) : access.driveId;
  var pdir = String(args.dirId || args.parentId || 'root').trim() || 'root';
  var kw = String(args.keyword || '').trim().toLowerCase();
  var items = [];
  var marker = '';
  for (var page = 0; page < 30; page++) {
    var body = {
      drive_id: drv,
      parent_file_id: pdir,
      limit: 200,
      all: false,
      fields: '*',
      order_by: 'updated_at',
      order_direction: 'DESC'
    };
    if (marker) body.marker = marker;
    var res = signedPost(FILE_LIST_URL, access, body, CANARY_WEB, args);
    if (res.status >= 400) {
      throw new Error('阿里云盘目录读取失败：' + (res.data.message || '') + ' (HTTP ' + res.status + ')');
    }
    var arr = res.data.items || [];
    for (var i = 0; i < arr.length; i++) {
      var m = arr[i];
      if (!m || !m.file_id || !m.name) continue;
      var name = String(m.name);
      if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: String(m.file_id),
        name: name,
        size: Number(m.size || 0),
        isDir: m.type === 'folder',
        modTime: String(m.updated_at || m.created_at || ''),
        path: '',
        platform: 'aliyun',
        fidToken: '',
        parentId: pdir,
        shareId: drv
      });
    }
    marker = String(res.data.next_marker || '');
    if (!marker) break;
  }
  return { items: items };
}

function createFolder(args) {
  throw new Error('阿里云盘 新建目录暂未在 Go/插件实现中提供');
}

function renameItem(args) {
  throw new Error('阿里云盘 重命名暂未在 Go/插件实现中提供');
}

function moveItems(args) {
  throw new Error('阿里云盘 移动文件暂未在 Go/插件实现中提供');
}

function deleteItems(args) {
  throw new Error('阿里云盘 批量删除暂未在 Go/插件实现中提供');
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var driveId = String(ctx.driveId || ctx.shareId || ref.driveId || ref.shareId || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadUrl({
    item: { id: fid, fileId: fid, driveId: driveId, shareId: driveId, size: Number(ctx.size || ref.size || 0) },
    accountId: accountId,
    cookie: ctx.cookie,
    token: ctx.token,
    secret: ctx.secret
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: name,
    size: Number(fresh.size || ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': DESKTOP_UA, 'Referer': REFERER },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'aliyun',
  name: '阿里云盘',
  matchPatterns: [
    'https://www.alipan.com/s/*',
    'https://alipan.com/s/*',
    'https://www.aliyundrive.com/s/*',
    'https://aliyundrive.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'personalDrive', 'tokenRefresh', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['token', 'webLogin'],
    webLoginUrl: 'https://www.alipan.com/',
    credentialLabel: '阿里云盘 refresh_token 或 token JSON'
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
    var raw = readInput(input);
    if (!RE_ALIYUN_SHARE.test(raw)) return null;
    host.log.info('aliyun share link matched; personal drive token required for download');
    return null;
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.aliyun.panel',
    slot: 'settings',
    title: '阿里云盘选项',
    render: function () {
      return [
        { key: 'h_aliyun', kind: 'heading', props: { text: '阿里云盘下载策略' } },
        { key: 'kv_aliyun_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / adrive-v6' } },
        { key: 'sw_canary', kind: 'switch', props: { label: '优先使用 Android Canary', checked: panelState.preferAndroidCanary, actionId: 'toggle_canary' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_canary') {
        panelState.preferAndroidCanary = val !== undefined ? Boolean(val) : !panelState.preferAndroidCanary;
        savePanelState();
        return { preferAndroidCanary: panelState.preferAndroidCanary };
      }
      return null;
    }
  });
}
