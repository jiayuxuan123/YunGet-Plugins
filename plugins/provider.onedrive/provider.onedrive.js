/*
 * provider.onedrive - OneDrive 跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 支持：
 *   - 1drv.ms 短链重定向展开
 *   - OneDrive Shares API v1.0（/v1.0/shares/u!<base64url>/driveItem?expand=children）
 *   - SharePoint / OneDrive for Business download=1 直链回退
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.onedrive', name: 'OneDrive', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
var RE_ONEDRIVE = /https?:\/\/(?:1drv\.ms\/[^\s<>"']+|onedrive\.live\.com\/[^\s<>"']+|[a-z0-9-]+\.sharepoint\.com\/[^\s<>"']+)/i;

var GRAPH_API = 'https://graph.microsoft.com/v1.0';
var STORAGE_KEY = 'provider.onedrive.panel';
var panelState = {
  preferDirectDownloadUrl: true,
  sharePointFallback: true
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
        if (saved.preferDirectDownloadUrl !== undefined) panelState.preferDirectDownloadUrl = Boolean(saved.preferDirectDownloadUrl);
        if (saved.sharePointFallback !== undefined) panelState.sharePointFallback = Boolean(saved.sharePointFallback);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        preferDirectDownloadUrl: panelState.preferDirectDownloadUrl,
        sharePointFallback: panelState.sharePointFallback
      });
    }
  } catch (e) {}
}

loadPanelState();

function parseTokenValue(raw) {
  var s = String(raw || '').trim();
  if (!s) return '';
  if (s.charAt(0) === '{') {
    try {
      var m = JSON.parse(s);
      if (m && typeof m === 'object') {
        var t = m.access_token || m.accessToken || m.token || '';
        if (t) return String(t).replace(/^Bearer\s+/i, '').trim();
      }
    } catch (e) {}
  }
  return s.replace(/^Bearer\s+/i, '').trim();
}

function getActiveToken(args) {
  if (args) {
    var direct = args.token || args.accessToken || args.secret || '';
    if (direct) return parseTokenValue(direct);
  }
  if (!hasPermission('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return parseTokenValue(
      host.account.getSecret(active.id, 'accessToken') ||
      host.account.getSecret(active.id, 'token') ||
      host.account.getSecret(active.id, 'session') || ''
    );
  } catch (e) {
    return '';
  }
}

function graphRequest(token, method, pathOrUrl, bodyObj) {
  var url = /^https?:\/\//i.test(pathOrUrl) ? pathOrUrl : (GRAPH_API + pathOrUrl);
  var reqMethod = String(method || 'GET').toUpperCase();
  var headers = {
    'Authorization': 'Bearer ' + token,
    'User-Agent': UA_DESKTOP,
    'Accept': 'application/json'
  };
  var reqOpts = {
    url: url,
    method: reqMethod,
    headers: headers,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  };
  if (bodyObj !== undefined && bodyObj !== null && reqMethod !== 'GET' && reqMethod !== 'HEAD') {
    headers['Content-Type'] = 'application/json';
    reqOpts.body = typeof bodyObj === 'string' ? bodyObj : JSON.stringify(bodyObj);
  }
  var resp = host.http.request(reqOpts);
  var status = resp ? resp.status : 0;
  var data = {};
  if (resp && resp.body) {
    try { data = JSON.parse(String(resp.body)); } catch (e) {}
  }
  if (status >= 400) {
    var msg = (data && data.error && (data.error.message || data.error.code)) || ('HTTP ' + status);
    throw new Error('OneDrive Graph API 请求失败（' + msg + '）');
  }
  return { status: status, data: data };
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

function strToUtf8Bytes(str) {
  var out = [];
  for (var i = 0; i < str.length; i++) {
    var c = str.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
    else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return out;
}

function b64UrlNoPad(str) {
  var bytes = strToUtf8Bytes(str);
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
  return out.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function getHeader(resp, name) {
  if (!resp || !resp.headers) return '';
  var lower = name.toLowerCase();
  for (var k in resp.headers) {
    if (Object.prototype.hasOwnProperty.call(resp.headers, k) && k.toLowerCase() === lower) {
      var v = resp.headers[k];
      return Object.prototype.toString.call(v) === '[object Array]' ? String(v[0] || '') : String(v || '');
    }
  }
  return '';
}

function expandShortUrl(rawUrl) {
  var cur = rawUrl;
  for (var hop = 0; hop < 4; hop++) {
    if (!/1drv\.ms/i.test(cur)) break;
    var resp = host.http.request({
      url: cur,
      method: 'HEAD',
      headers: { 'User-Agent': UA_DESKTOP },
      followRedirects: false,
      timeoutMillis: 10000,
      as: 'none'
    });
    var loc = resp && resp.status >= 300 && resp.status < 400 ? getHeader(resp, 'location') : '';
    if (!loc || !/^https?:\/\//i.test(loc)) break;
    cur = loc;
  }
  return cur;
}

function resolveOneDriveShare(args) {
  var raw = readText(args);
  var m = RE_ONEDRIVE.exec(raw);
  if (!m) throw new Error('未识别到 OneDrive 分享链接');
  var shareUrl = expandShortUrl(m[0]);
  var shareToken = 'u!' + b64UrlNoPad(shareUrl);
  var apiUrl = 'https://api.onedrive.com/v1.0/shares/' + encodeURIComponent(shareToken) + '/driveItem?expand=children';

  var resp = host.http.request({
    url: apiUrl,
    method: 'GET',
    headers: { 'User-Agent': UA_DESKTOP, 'Accept': 'application/json' },
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });

  if (resp && resp.status >= 200 && resp.status < 300 && resp.body) {
    var data = JSON.parse(String(resp.body));
    var title = sanitizeFileName(data.name || 'onedrive') || 'onedrive';
    if (data.folder && data.children && data.children.length > 0) {
      var items = [];
      for (var i = 0; i < data.children.length; i++) {
        var ch = data.children[i];
        if (!ch || !ch.id) continue;
        var dl = panelState.preferDirectDownloadUrl ? (ch['@content.downloadUrl'] || ch['@microsoft.graph.downloadUrl'] || '') : '';
        items.push({
          id: String(ch.id),
          name: sanitizeFileName(ch.name) || String(ch.id),
          size: Number(ch.size) || 0,
          isDir: Boolean(ch.folder),
          url: dl ? String(dl) : '',
          platform: 'onedrive',
          shareId: shareToken
        });
      }
      return { title: title, shareId: shareToken, isDir: true, items: items };
    }
    var singleDl = panelState.preferDirectDownloadUrl ? (data['@content.downloadUrl'] || data['@microsoft.graph.downloadUrl'] || '') : '';
    if (singleDl) {
      return {
        title: title,
        shareId: shareToken,
        isDir: false,
        items: [{
          id: String(data.id || shareToken),
          name: title,
          size: Number(data.size) || 0,
          isDir: false,
          url: String(singleDl),
          platform: 'onedrive',
          shareId: shareToken,
          headers: { 'User-Agent': UA_DESKTOP }
        }]
      };
    }
    if (!panelState.preferDirectDownloadUrl && data.id && !data.folder) {
      return {
        title: title,
        shareId: shareToken,
        isDir: false,
        items: [{
          id: String(data.id),
          name: title,
          size: Number(data.size) || 0,
          isDir: false,
          url: '',
          platform: 'onedrive',
          shareId: shareToken,
          headers: { 'User-Agent': UA_DESKTOP }
        }]
      };
    }
  }

  // SharePoint / personal direct download fallback
  if (panelState.sharePointFallback && /sharepoint\.com/i.test(shareUrl)) {
    var fbUrl = shareUrl + (shareUrl.indexOf('?') >= 0 ? '&' : '?') + 'download=1';
    return {
      title: 'onedrive_file',
      shareId: shareToken,
      isDir: false,
      items: [{
        id: shareToken,
        name: 'onedrive_file',
        size: 0,
        isDir: false,
        url: fbUrl,
        platform: 'onedrive',
        shareId: shareToken,
        headers: { 'User-Agent': UA_DESKTOP }
      }]
    };
  }

  throw new Error('OneDrive 分享解析失败（HTTP ' + (resp ? resp.status : 0) + '）');
}

function getDownloadUrl(args) {
  if (!args) throw new Error('OneDrive 缺少下载参数');
  if (args.url && /^https?:\/\//i.test(String(args.url))) {
    return {
      url: String(args.url),
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: { 'User-Agent': UA_DESKTOP }
    };
  }
  if (args.shareId && (args.id || args.fileId)) {
    var u = 'https://api.onedrive.com/v1.0/shares/' + encodeURIComponent(String(args.shareId)) +
      '/items/' + encodeURIComponent(String(args.id || args.fileId)) + '/content';
    var resp = host.http.request({
      url: u,
      method: 'HEAD',
      headers: { 'User-Agent': UA_DESKTOP },
      followRedirects: false,
      timeoutMillis: 15000,
      as: 'none'
    });
    var loc = resp && resp.status >= 300 && resp.status < 400 ? getHeader(resp, 'location') : '';
    return {
      url: loc || u,
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: { 'User-Agent': UA_DESKTOP }
    };
  }
  throw new Error('OneDrive 未返回有效直链');
}

function fetchQuota(args) {
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 查询容量需要 OAuth access_token');
  var res = graphRequest(token, 'GET', '/me/drive?$select=quota');
  var q = (res.data && res.data.quota) || {};
  return {
    usedBytes: Number(q.used) || 0,
    totalBytes: Number(q.total) || 0
  };
}

function verifyAccount(args) {
  try {
    var token = getActiveToken(args);
    if (!token) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写 Microsoft Graph OAuth access_token 或会话 JSON' };
    }
    var res = graphRequest(token, 'GET', '/me/drive');
    var d = res.data || {};
    var q = d.quota || {};
    var nickname = (d.owner && d.owner.user && d.owner.user.displayName) ? String(d.owner.user.displayName) : '';
    if (!nickname) {
      try {
        var me = graphRequest(token, 'GET', '/me?$select=displayName,userPrincipalName');
        nickname = String((me.data && (me.data.displayName || me.data.userPrincipalName)) || '');
      } catch (e) {}
    }
    return {
      ok: true,
      nickname: nickname || 'OneDrive 账号',
      usedBytes: Number(q.used) || 0,
      totalBytes: Number(q.total) || 0,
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
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 浏览个人网盘需要 OAuth access_token');
  var dirId = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : '')).trim();
  var dirPath = String(args.path || '').trim();
  var kw = String(args.keyword || '').trim();
  var select = '$top=100&$select=id,name,size,folder,lastModifiedDateTime,parentReference,@microsoft.graph.downloadUrl';
  var endpoint;
  if (kw) {
    var safeKw = kw.replace(/'/g, '\'\'');
    endpoint = '/me/drive/root/search(q=\'' + encodeURIComponent(safeKw) + '\')?' + select;
  } else if (dirId && dirId !== 'root' && dirId !== '0' && dirId !== '/') {
    endpoint = '/me/drive/items/' + encodeURIComponent(dirId) + '/children?' + select;
  } else if (dirPath && dirPath !== '/' && dirPath !== '0') {
    var cleanPath = dirPath.replace(/^\/+/, '').replace(/\/+$/, '');
    endpoint = '/me/drive/root:/' + encodeURIComponent(cleanPath).replace(/%2F/g, '/') + ':/children?' + select;
  } else {
    endpoint = '/me/drive/root/children?' + select;
  }

  var items = [];
  var nextUrl = endpoint;
  for (var page = 0; page < 10 && nextUrl; page++) {
    var res = graphRequest(token, 'GET', nextUrl);
    var arr = (res.data && res.data.value) || [];
    for (var i = 0; i < arr.length; i++) {
      var ch = arr[i];
      if (!ch || !ch.id) continue;
      var modTime = 0;
      if (ch.lastModifiedDateTime) {
        var parsedTs = Date.parse(String(ch.lastModifiedDateTime));
        if (!isNaN(parsedTs)) modTime = Math.floor(parsedTs / 1000);
      }
      var pRef = (ch.parentReference && ch.parentReference.path) ? String(ch.parentReference.path) : '';
      var cleanPRef = pRef.replace(/^\/drive\/root:?/i, '');
      var fullPath = (cleanPRef ? cleanPRef : '') + '/' + String(ch.name || ch.id);
      items.push({
        id: String(ch.id),
        name: String(ch.name || ch.id),
        size: Number(ch.size) || 0,
        isDir: Boolean(ch.folder),
        modTime: modTime,
        path: fullPath,
        platform: 'onedrive'
      });
    }
    nextUrl = (res.data && res.data['@odata.nextLink']) ? String(res.data['@odata.nextLink']) : '';
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 创建文件夹需要 OAuth access_token');
  var name = String(args.name || args.folderName || '').trim();
  if (!name) throw new Error('文件夹名称不能为空');
  var parentId = String(args.parentId !== undefined ? args.parentId : (args.dirId !== undefined ? args.dirId : '')).trim();
  var endpoint = (parentId && parentId !== 'root' && parentId !== '0' && parentId !== '/')
    ? ('/me/drive/items/' + encodeURIComponent(parentId) + '/children')
    : '/me/drive/root/children';
  var res = graphRequest(token, 'POST', endpoint, {
    name: name,
    folder: {},
    '@microsoft.graph.conflictBehavior': 'rename'
  });
  var d = res.data || {};
  return {
    ok: true,
    id: String(d.id || ''),
    name: String(d.name || name)
  };
}

function renameItem(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 重命名需要 OAuth access_token');
  var id = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!id) throw new Error('OneDrive 缺少文件 id');
  if (!newName) throw new Error('新名称不能为空');
  var res = graphRequest(token, 'PATCH', '/me/drive/items/' + encodeURIComponent(id), { name: newName });
  var d = res.data || {};
  return {
    ok: true,
    id: String(d.id || id),
    name: String(d.name || newName)
  };
}

function deleteItems(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 删除文件需要 OAuth access_token');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要删除的文件');
  for (var i = 0; i < ids.length; i++) {
    graphRequest(token, 'DELETE', '/me/drive/items/' + encodeURIComponent(ids[i]));
  }
  return { ok: true, count: ids.length };
}

function moveItems(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('OneDrive 移动文件需要 OAuth access_token');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要移动的文件');
  var targetId = String(args.targetId !== undefined ? args.targetId : (args.targetDirId !== undefined ? args.targetDirId : '')).trim();
  var targetPath = String(args.targetPath || args.dest || '').trim();
  var parentRef;
  if (targetId && targetId !== 'root' && targetId !== '0' && targetId !== '/') {
    parentRef = { id: targetId };
  } else if (targetPath && targetPath !== '/' && targetPath !== '0') {
    var clean = targetPath.charAt(0) === '/' ? targetPath : ('/' + targetPath);
    parentRef = { path: '/drive/root:' + clean };
  } else {
    parentRef = { path: '/drive/root:' };
  }
  for (var i = 0; i < ids.length; i++) {
    graphRequest(token, 'PATCH', '/me/drive/items/' + encodeURIComponent(ids[i]), { parentReference: parentRef });
  }
  return { ok: true, count: ids.length };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var token = getActiveToken({ token: ctx.token || ctx.secret || '' });

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh;
  if (shareId && fid) {
    fresh = getDownloadUrl({ shareId: shareId, id: fid, fileId: fid, name: name });
  } else if (shareUrl) {
    var shareRes = resolveOneDriveShare({ input: shareUrl });
    var items = (shareRes && shareRes.items) || [];
    var matched = null;
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir && ((fid && String(items[i].id) === fid) || (name && items[i].name === name) || items.length === 1)) {
        matched = items[i];
        break;
      }
    }
    if (matched && matched.url) {
      fresh = {
        url: matched.url,
        fileName: matched.name || name,
        size: matched.size || 0,
        headers: matched.headers || { 'User-Agent': UA_DESKTOP }
      };
    }
  } else if (fid && token) {
    var meta = graphRequest(token, 'GET', '/me/drive/items/' + encodeURIComponent(fid) + '?$select=id,name,size,@microsoft.graph.downloadUrl');
    var d = (meta && meta.data) || {};
    var dl = String(d['@microsoft.graph.downloadUrl'] || '').trim();
    if (dl) {
      fresh = {
        url: dl,
        fileName: sanitizeFileName(d.name || name),
        size: Number(d.size) || 0,
        headers: { 'User-Agent': UA_DESKTOP }
      };
    }
  }
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: fresh.fileName || name,
    size: Number(fresh.size || ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': UA_DESKTOP },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'onedrive',
  name: 'OneDrive',
  matchPatterns: [
    'https://1drv.ms/*',
    'https://onedrive.live.com/*',
    'https://*.sharepoint.com/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'noSaveDirect', 'refresh_link'],
  loginSpec: {
    methods: ['oauth', 'token', 'sessionJson'],
    secretKeys: ['accessToken', 'token', 'session'],
    placeholder: '粘贴 Microsoft Graph OAuth access_token 或会话 JSON',
    helpUrl: 'https://onedrive.live.com/'
  },
  resolveShare: resolveOneDriveShare,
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
    if (!RE_ONEDRIVE.test(text)) return null;
    try {
      var res = resolveOneDriveShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (!it || it.isDir || !it.url) continue;
        var digest = host.crypto.digest('SHA-256', it.url);
        out.push({
          url: it.url,
          fileName: sanitizeFileName(it.name) || 'onedrive_file',
          size: it.size || 0,
          headers: it.headers || { 'User-Agent': UA_DESKTOP },
          stableKey: 'onedrive-' + digest.hex.slice(0, 16),
          tags: { provider: 'onedrive', plugin: 'provider.onedrive' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('onedrive parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.onedrive.panel',
    slot: 'settings',
    title: 'OneDrive 选项',
    render: function () {
      return [
        { key: 'h_onedrive', kind: 'heading', props: { text: 'OneDrive Graph 策略' } },
        { key: 'kv_mode', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / Graph API v1.0' } },
        { key: 'sw_dl', kind: 'switch', props: { label: '优先使用官方直链字段', checked: panelState.preferDirectDownloadUrl, actionId: 'toggle_dl' } },
        { key: 'sw_sp', kind: 'switch', props: { label: 'SharePoint download=1 回退', checked: panelState.sharePointFallback, actionId: 'toggle_sp' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_dl') {
        panelState.preferDirectDownloadUrl = val !== undefined ? Boolean(val) : !panelState.preferDirectDownloadUrl;
        savePanelState();
        return { preferDirectDownloadUrl: panelState.preferDirectDownloadUrl };
      }
      if (id === 'toggle_sp') {
        panelState.sharePointFallback = val !== undefined ? Boolean(val) : !panelState.sharePointFallback;
        savePanelState();
        return { sharePointFallback: panelState.sharePointFallback };
      }
      return null;
    }
  });
}
