plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.pan123', name: '123云盘', version: '2.1.1', author: 'YunGet' });

var API_BASE = 'https://yun.123pan.cn';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0.0.0 Safari/537.36';
var DART_UA = 'Dart/3.12 (dart:io)';
var SIGN_TABLE = 'adefghlmyijnopkqrstubcvwsz';
var SIGN_OFFSET = 57600;
var RE_PAN123 = /(?:^|[\/.])123(?:pan|\d+)\.(?:com|cn)\/s\/([A-Za-z0-9_-]+)/i;
var RE_PAN123_SUB = /123(?:pan|\d+)\.(?:com|cn)\/123pan\/([A-Za-z0-9_-]+)/i;
var RE_PAN123_SK = /123(?:pan|\d+)\.(?:com|cn)\/[^?\s]*[?&]sk=([A-Za-z0-9_-]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

var STORAGE_KEY = 'provider.pan123.panel';
var panelState = {
  followAutoRedirect: true
};

function loadPanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.get === 'function') {
      var saved = host.storage.get(STORAGE_KEY);
      if (saved && typeof saved === 'object') {
        if (saved.followAutoRedirect !== undefined) panelState.followAutoRedirect = Boolean(saved.followAutoRedirect);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        followAutoRedirect: panelState.followAutoRedirect
      });
    }
  } catch (e) {}
}

loadPanelState();

var CRC32_TABLE = (function () {
  var table = [];
  for (var n = 0; n < 256; n++) {
    var c = n;
    for (var k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    table[n] = c >>> 0;
  }
  return table;
})();

function crc32Hex(str) {
  var enc = encodeURIComponent(String(str));
  var crc = 0xFFFFFFFF;
  for (var i = 0; i < enc.length; i++) {
    var byteVal;
    if (enc.charAt(i) === '%') {
      byteVal = parseInt(enc.substr(i + 1, 2), 16);
      i += 2;
    } else {
      byteVal = enc.charCodeAt(i);
    }
    crc = CRC32_TABLE[(crc ^ byteVal) & 0xFF] ^ (crc >>> 8);
  }
  return ((crc ^ 0xFFFFFFFF) >>> 0).toString(16);
}

function pad2(n) {
  return n < 10 ? '0' + String(n) : String(n);
}

function pan123MakeSign(apiPath, tsSec) {
  var ts = tsSec && tsSec > 0 ? Math.floor(tsSec) : Math.floor(new Date().getTime() / 1000);
  var d = new Date((ts + SIGN_OFFSET) * 1000);
  var minute = String(d.getUTCFullYear()) +
    pad2(d.getUTCMonth() + 1) +
    pad2(d.getUTCDate()) +
    pad2(d.getUTCHours()) +
    pad2(d.getUTCMinutes());
  var sub = '';
  for (var i = 0; i < minute.length; i++) {
    var digit = minute.charCodeAt(i) - 48;
    if (digit >= 0 && digit < SIGN_TABLE.length) sub += SIGN_TABLE.charAt(digit);
  }
  var authKey = crc32Hex(sub);
  var rnd = Math.floor(Math.random() * 10000000);
  var data = String(ts) + '|' + String(rnd) + '|' + apiPath + '|web|3|' + authKey;
  var authVal = String(ts) + '-' + String(rnd) + '-' + crc32Hex(data);
  return { authKey: authKey, authValue: authVal };
}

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
  if (cleaned === '') return 'pan123_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

function extractShareInfo(text, manualPwd) {
  var raw = String(text || '').trim();
  var m = RE_PAN123.exec(raw) || RE_PAN123_SUB.exec(raw) || RE_PAN123_SK.exec(raw);
  if (!m) return null;
  var pwd = manualPwd ? String(manualPwd).trim() : '';
  if (!pwd) {
    var mp = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (mp) pwd = mp[1];
  }
  return { shareId: m[1], password: pwd, rawUrl: 'https://www.123pan.com/s/' + m[1] };
}

function extractToken(raw) {
  var trimmed = String(raw || '').replace(/^Bearer\s+/i, '').trim();
  if (!trimmed) return '';
  if (trimmed.charAt(0) === '{') {
    try {
      var obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object') {
        return String(obj.access_token || obj.accessToken || obj.token || obj.refresh_token || obj.refreshToken || '').trim();
      }
    } catch (e) { return ''; }
  }
  return trimmed;
}

function resolveToken(args) {
  if (args && args.token) return extractToken(args.token);
  if (args && args.cookie) return extractToken(args.cookie);
  if (args && args.secret) return extractToken(args.secret);
  if (!hasPermission('account')) return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return extractToken(
      host.account.getSecret(active.id, 'token') ||
      host.account.getSecret(active.id, 'access_token') ||
      host.account.getSecret(active.id, 'cookie') || ''
    );
  } catch (e) {
    return '';
  }
}

function isAllowedHttps(url) {
  return typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://';
}

function getQueryParam(rawUrl, key) {
  var qIdx = String(rawUrl || '').indexOf('?');
  if (qIdx < 0) return '';
  var query = rawUrl.slice(qIdx + 1).split('#')[0];
  var pairs = query.split('&');
  for (var i = 0; i < pairs.length; i++) {
    var eq = pairs[i].indexOf('=');
    var k = eq < 0 ? pairs[i] : pairs[i].slice(0, eq);
    if (k === key) {
      var v = eq < 0 ? '' : pairs[i].slice(eq + 1);
      try { return decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { return v; }
    }
  }
  return '';
}

function decodePan123DownloadURL(raw) {
  var s = String(raw || '').trim();
  if (s.toLowerCase().indexOf('download-v2') < 0) return s;
  var p = getQueryParam(s, 'params');
  if (!p) throw new Error('123 云盘 download-v2 缺少 params');
  var b64 = p.replace(/-/g, '+').replace(/_/g, '/');
  while (b64.length % 4 !== 0) b64 += '=';
  var decoded = String(host.crypto.base64DecodeText(b64) || '').trim();
  if (!/^https?:\/\//i.test(decoded)) throw new Error('123 云盘解码地址无效');
  return decoded;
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
  var pwdArg = args.password || args.passcode || args.pwd || args.sharePwd || '';
  var info = extractShareInfo(args.url || args.shareId || '', pwdArg);
  if (!info && args.shareId) {
    info = { shareId: String(args.shareId).trim(), password: String(pwdArg).trim(), rawUrl: 'https://www.123pan.com/s/' + String(args.shareId).trim() };
  }
  if (!info) throw new Error('未识别到有效的 123 云盘分享链接');
  var parentId = args.parentId ? String(args.parentId) : '0';
  var u = API_BASE + '/b/api/share/get?limit=100&next=0&orderBy=file_name&orderDirection=asc&shareKey=' +
    encodeURIComponent(info.shareId) + '&ParentFileId=' + encodeURIComponent(parentId) + '&Page=1';
  if (info.password) u += '&SharePwd=' + encodeURIComponent(info.password);
  var r = httpJson({ url: u, method: 'GET', headers: { 'User-Agent': DART_UA } });
  var pr = r.data || {};
  if (pr.code !== 0) {
    throw new Error('123 云盘解析失败：' + (pr.message || '') + ' (code=' + pr.code + ')');
  }
  var d = pr.data || {};
  if (d.Expired) throw new Error('123 云盘分享已失效');
  var list = d.InfoList || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    items.push({
      id: String(f.FileId),
      name: sanitizeFileName(f.FileName || ''),
      size: Number(f.Size || 0),
      isDir: Number(f.Type) === 1,
      platform: 'pan123',
      shareId: info.shareId,
      shareToken: info.password,
      fidToken: String(f.S3KeyFlag || '') + '|' + String(f.Etag || ''),
      parentId: parentId
    });
  }
  return { title: '', shareId: info.shareId, shareToken: info.password, items: items };
}

function getDownloadUrl(args) {
  args = args || {};
  var item = args.item || args;
  var fidNum = parseInt(String(item.id || item.fileId || '0'), 10);
  if (!fidNum || isNaN(fidNum)) throw new Error('123 云盘文件缺少 FileId');
  var parts = String(item.fidToken || '').split('|');
  var s3KeyFlag = parts[0] || '';
  var etag = parts[1] || '';
  var shareId = String(item.shareId || '').trim();
  var size = Number(item.size || 0);
  var token = resolveToken(args);

  var apiPath = shareId ? '/b/api/share/download/info' : '/api/file/download_info';
  var endpoint = API_BASE + apiPath;
  var bodyObj = shareId
    ? { ShareKey: shareId, FileID: fidNum, S3keyFlag: s3KeyFlag, Size: size, Etag: etag }
    : { driveId: 0, etag: etag, fileId: fidNum, s3keyFlag: s3KeyFlag, type: 0, fileName: String(item.name || ''), size: size };
  var sig = pan123MakeSign(apiPath, Math.floor(new Date().getTime() / 1000));
  var headers = {
    'Content-Type': 'application/json',
    'platform': 'web',
    'app-version': '3',
    'auth-key': sig.authKey,
    'auth-value': sig.authValue,
    'Origin': API_BASE,
    'Referer': API_BASE + '/',
    'User-Agent': DESKTOP_UA
  };
  if (token) headers['Authorization'] = 'Bearer ' + token;

  var r = httpJson({
    url: endpoint,
    method: 'POST',
    headers: headers,
    body: JSON.stringify(bodyObj)
  });
  var res = r.data || {};
  if (res.code !== 0) {
    throw new Error('123 云盘取链失败：' + (res.message || '') + ' (code=' + res.code + ')');
  }
  var d = res.data || {};
  var rawUrl = String(d.DownloadUrl || d.DownloadURL || '').trim();
  if (!rawUrl) throw new Error('123 云盘未返回下载地址');
  var finalUrl = decodePan123DownloadURL(rawUrl);

  if (panelState.followAutoRedirect) {
    for (var hop = 0; hop < 3; hop++) {
      if (finalUrl.indexOf('auto_redirect=0') < 0) break;
      try {
        var pr = httpJson({
          url: finalUrl,
          method: 'GET',
          headers: { 'Referer': 'https://www.123pan.com/', 'User-Agent': DART_UA },
          maxBytes: 16384
        });
        var nextUrl = pr.data && pr.data.data && pr.data.data.redirect_url;
        if (nextUrl && isAllowedHttps(nextUrl)) {
          finalUrl = String(nextUrl);
        } else {
          break;
        }
      } catch (e) {
        break;
      }
    }
  }

  if (!isAllowedHttps(finalUrl)) {
    throw new Error('123 云盘返回了非 HTTPS 下载地址');
  }
  return {
    url: finalUrl,
    headers: { 'Referer': 'https://www.123pan.com/', 'User-Agent': DART_UA },
    size: size
  };
}

function verifyAccount(args) {
  var tok = resolveToken(args || {});
  if (tok.split('.').length !== 3 || tok.length <= 40) {
    var missingMsg = '缺少有效的 123 云盘 Bearer JWT Token';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: missingMsg, reason: missingMsg };
  }
  var apiPath = '/b/api/user/info';
  var sig = pan123MakeSign(apiPath, Math.floor(new Date().getTime() / 1000));
  var r = httpJson({
    url: API_BASE + apiPath,
    method: 'GET',
    headers: {
      'Authorization': 'Bearer ' + tok,
      'Platform': 'web',
      'App-Version': '3',
      'auth-key': sig.authKey,
      'auth-value': sig.authValue,
      'Origin': API_BASE,
      'Referer': API_BASE + '/',
      'User-Agent': DESKTOP_UA
    }
  });
  var out = r.data || {};
  if (out.code !== 0) {
    var failMsg = '123 云盘登录态校验未通过';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
  }
  var d = out.data || {};
  var nick = d.Nickname ? String(d.Nickname).trim() : '';
  var usedBytes = Number(d.SpaceUsed || d.spaceUsed || 0);
  var totalBytes = Number(d.SpacePermanent || d.spacePermanent || d.SpaceTemp || 0);
  return {
    ok: true,
    valid: true,
    nickname: nick || '123 云盘账号',
    usedBytes: usedBytes,
    totalBytes: totalBytes,
    error: ''
  };
}

function fetchQuota(args) {
  var tok = resolveToken(args || {});
  if (!tok) throw new Error('未登录 123 云盘');
  var apiPath = '/b/api/user/info';
  var sig = pan123MakeSign(apiPath, Math.floor(new Date().getTime() / 1000));
  var r = httpJson({
    url: API_BASE + apiPath,
    method: 'GET',
    headers: {
      'Authorization': 'Bearer ' + tok,
      'Platform': 'web',
      'App-Version': '3',
      'auth-key': sig.authKey,
      'auth-value': sig.authValue,
      'Origin': API_BASE,
      'Referer': API_BASE + '/',
      'User-Agent': DESKTOP_UA
    }
  });
  var out = r.data || {};
  if (out.code !== 0) throw new Error('123 云盘配额查询失败：' + (out.message || '') + ' (code=' + (out.code || 0) + ')');
  var d = out.data || {};
  return {
    usedBytes: Number(d.SpaceUsed || d.spaceUsed || 0),
    totalBytes: Number(d.SpacePermanent || d.spacePermanent || d.SpaceTemp || 0)
  };
}

function listDir(args) {
  args = args || {};
  var tok = resolveToken(args);
  if (!tok) throw new Error('请先在「网盘」页登录 pan123 后再浏览或搜索文件');
  var pdir = String(args.dirId || args.parentId || '0').trim() || '0';
  var kw = String(args.keyword || '').trim();
  var apiPath = '/b/api/file/list/new';
  var q = 'driveId=0&limit=100&next=0&orderBy=file_name&orderDirection=asc&parentFileId=' +
    encodeURIComponent(pdir) + '&trashed=false&SearchData=' + encodeURIComponent(kw) + '&Page=1';
  var sig = pan123MakeSign(apiPath, Math.floor(new Date().getTime() / 1000));
  var r = httpJson({
    url: API_BASE + apiPath + '?' + q,
    method: 'GET',
    headers: {
      'Authorization': 'Bearer ' + tok,
      'platform': 'web',
      'app-version': '3',
      'auth-key': sig.authKey,
      'auth-value': sig.authValue,
      'Origin': API_BASE,
      'Referer': API_BASE + '/',
      'User-Agent': DESKTOP_UA
    }
  });
  var pr = r.data || {};
  if (pr.code !== 0) {
    throw new Error('123 云盘列表/搜索失败（code=' + (pr.code || 0) + ' ' + (pr.message || '') + '）');
  }
  var list = (pr.data && pr.data.InfoList) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    items.push({
      id: String(f.FileId !== undefined ? f.FileId : ''),
      name: String(f.FileName || ''),
      size: Number(f.Size || 0),
      isDir: Number(f.Type) === 1,
      modTime: String(f.UpdateAt || f.CreateAt || ''),
      path: '',
      platform: 'pan123',
      fidToken: String(f.S3KeyFlag || '') + '|' + String(f.Etag || ''),
      parentId: pdir
    });
  }
  return { items: items };
}

function createFolder(args) {
  throw new Error('123云盘 新建目录暂未在 Go/插件实现中提供');
}

function renameItem(args) {
  throw new Error('123云盘 重命名暂未在 Go/插件实现中提供');
}

function moveItems(args) {
  args = args || {};
  var tok = resolveToken(args);
  if (!tok) throw new Error('请先登录 123 云盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) throw new Error('请先选择要移动的文件或文件夹');
  var pid = parseInt(String(args.targetDirId || args.parentId || '0').trim() || '0', 10);
  if (isNaN(pid)) pid = 0;
  var list = [];
  for (var i = 0; i < ids.length; i++) {
    var fid = parseInt(String(ids[i] || '0'), 10);
    if (!isNaN(fid) && fid > 0) list.push({ FileId: fid });
  }
  if (list.length === 0) throw new Error('123 云盘所选文件缺少有效 FileId');
  var apiPath = '/b/api/file/mod_pid';
  var sig = pan123MakeSign(apiPath, Math.floor(new Date().getTime() / 1000));
  var u = API_BASE + apiPath + '?' + encodeURIComponent(sig.authKey) + '=' + encodeURIComponent(sig.authValue);
  var r = httpJson({
    url: u,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + tok,
      'Platform': 'web',
      'App-Version': '3',
      'User-Agent': DESKTOP_UA
    },
    body: JSON.stringify({
      fileIdList: list,
      parentFileId: pid,
      event: 'fileMove',
      operatePlace: 1,
      RequestSource: null
    })
  });
  var pr = r.data || {};
  if (pr.code !== 0) {
    throw new Error('123 云盘移动失败：' + (pr.message || '') + ' (code=' + (pr.code || 0) + ')');
  }
  return { ok: true };
}

function deleteItems(args) {
  throw new Error('123云盘 批量删除暂未在 Go/插件实现中提供');
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var fidToken = String(ctx.fidToken || ref.fidToken || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var size = Number(ctx.size || ref.size || 0);
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var targetItem = {
    id: fid,
    fileId: fid,
    fidToken: fidToken,
    shareId: shareId,
    name: name,
    size: size
  };
  if ((shareUrl || shareId) && (!fid || !fidToken)) {
    var targetShare = shareUrl || ('https://www.123pan.com/s/' + shareId);
    var shareRes = resolveShare({ url: targetShare, password: pwd });
    var items = (shareRes && shareRes.items) || [];
    var matched = null;
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && ((fid && String(items[i].id) === fid) || (name && items[i].name === name) || items.length === 1)) {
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
    accountId: accountId,
    token: ctx.token,
    secret: ctx.secret,
    cookie: ctx.cookie
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: name || targetItem.name || '',
    size: Number(fresh.size || size || 0),
    headers: fresh.headers || {},
    fidToken: targetItem.fidToken || fidToken,
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'pan123',
  name: '123云盘',
  matchPatterns: [
    'https://www.123pan.com/s/*',
    'https://www.123pan.cn/s/*',
    'https://yun.123pan.cn/s/*',
    'https://*.123684.com/s/*',
    'https://*.123865.com/s/*',
    'https://*.123912.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'personalDrive', 'crc32Sign', 'moveItems', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['token', 'webLogin'],
    webLoginUrl: 'https://www.123pan.com/',
    credentialLabel: '123云盘 Bearer JWT Token'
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
        var digest = host.crypto.digest('SHA-256', 'pan123:' + it.id + ':' + info.shareId);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          stableKey: 'pan123-' + digest.hex.slice(0, 16),
          tags: { provider: 'pan123', plugin: 'provider.pan123' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.warn('pan123 parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.pan123.panel',
    slot: 'settings',
    title: '123云盘选项',
    render: function () {
      return [
        { key: 'h_123', kind: 'heading', props: { text: '123 云盘下载策略' } },
        { key: 'kv_123_ver', kind: 'kv', props: { label: '签名协议', value: 'ABI v2 / CRC32' } },
        { key: 'sw_redir', kind: 'switch', props: { label: '自动跟随 auto_redirect=0 跳转', checked: panelState.followAutoRedirect, actionId: 'toggle_redirect' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_redirect') {
        panelState.followAutoRedirect = val !== undefined ? Boolean(val) : !panelState.followAutoRedirect;
        savePanelState();
        return { followAutoRedirect: panelState.followAutoRedirect };
      }
      return null;
    }
  });
}
