/*
 * provider.gdrive - Google Drive 跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 支持：
 *   - 单文件直链：drive.google.com/file/d/{id}、open?id={id}、uc?id={id}
 *   - 大文件病毒扫描确认页表单解析（drive.usercontent.google.com/download）
 *   - 可选 Drive API v3（仅在 host.capabilities() 包含 account 且有 OAuth Token 时启用）
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.gdrive', name: 'Google Drive', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_GDRIVE_FILE = /drive\.google\.com\/file\/d\/([A-Za-z0-9_-]+)/i;
var RE_GDRIVE_FOLDER = /drive\.google\.com\/drive\/(?:u\/\d+\/)?folders\/([A-Za-z0-9_-]+)/i;
var RE_GDRIVE_ID = /drive\.(?:google|usercontent\.google)\.com\/[^?\s]*[?&]id=([A-Za-z0-9_-]+)/i;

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

var GDRIVE_API = 'https://www.googleapis.com/drive/v3';
var STORAGE_KEY = 'provider.gdrive.panel';
var panelState = {
  autoConfirmScanWarning: true,
  preferApiWhenLoggedIn: true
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
        if (saved.autoConfirmScanWarning !== undefined) panelState.autoConfirmScanWarning = Boolean(saved.autoConfirmScanWarning);
        if (saved.preferApiWhenLoggedIn !== undefined) panelState.preferApiWhenLoggedIn = Boolean(saved.preferApiWhenLoggedIn);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        autoConfirmScanWarning: panelState.autoConfirmScanWarning,
        preferApiWhenLoggedIn: panelState.preferApiWhenLoggedIn
      });
    }
  } catch (e) {}
}

loadPanelState();

function hasCapability(name) {
  return hasPermission(name);
}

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
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') return '';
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

function gdriveRequest(token, method, pathOrUrl, bodyObj) {
  var url = /^https?:\/\//i.test(pathOrUrl) ? pathOrUrl : (GDRIVE_API + pathOrUrl);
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
    var msg = (data && data.error && (data.error.message || data.error.status)) || ('HTTP ' + status);
    throw new Error('Google Drive API 请求失败（' + msg + '）');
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

function extractFileNameFromCd(cd) {
  if (!cd) return '';
  var m = /filename\*\s*=\s*(?:UTF-8)?''([^;]+)/i.exec(cd);
  if (m && m[1]) {
    try { return decodeURIComponent(m[1].trim().replace(/^["']|["']$/g, '')); } catch (e) {}
  }
  m = /filename\s*=\s*"([^"]+)"/i.exec(cd) || /filename\s*=\s*([^;\s]+)/i.exec(cd);
  if (m && m[1]) return m[1].trim().replace(/^["']|["']$/g, '');
  return '';
}

function buildConfirmUrl(html, fileId) {
  var formMatch = /<form[^>]+id=["']download-form["'][^>]+action=["']([^"']+)["'][^>]*>([\s\S]*?)<\/form>/i.exec(html || '');
  var action = formMatch && formMatch[1] ? formMatch[1].replace(/&amp;/g, '&') : 'https://drive.usercontent.google.com/download';
  var body = formMatch && formMatch[2] ? formMatch[2] : (html || '');
  var params = [];
  var reInput = /<input[^>]+type=["']hidden["'][^>]*>/gi;
  var tag;
  while ((tag = reInput.exec(body)) !== null) {
    var nm = /name=["']([^"']+)["']/i.exec(tag[0]);
    var vm = /value=["']([^"']*)["']/i.exec(tag[0]);
    if (nm && nm[1]) {
      params.push(encodeURIComponent(nm[1]) + '=' + encodeURIComponent(vm ? vm[1] : ''));
    }
  }
  if (params.length === 0) {
    var cm = /confirm=([0-9A-Za-z_-]+)/i.exec(html || '');
    var confirm = cm && cm[1] ? cm[1] : 't';
    return 'https://drive.usercontent.google.com/download?id=' + encodeURIComponent(fileId) + '&export=download&confirm=' + encodeURIComponent(confirm);
  }
  return action + (action.indexOf('?') >= 0 ? '&' : '?') + params.join('&');
}

function resolveGDriveFileViaApi(fileId, token) {
  var metaResp = host.http.request({
    url: 'https://www.googleapis.com/drive/v3/files/' + encodeURIComponent(fileId) + '?fields=id,name,size,mimeType',
    method: 'GET',
    headers: { 'Authorization': 'Bearer ' + token, 'User-Agent': UA_DESKTOP },
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  if (!metaResp || metaResp.status < 200 || metaResp.status >= 300 || !metaResp.body) return null;
  var meta = JSON.parse(String(metaResp.body));
  return {
    id: String(meta.id || fileId),
    name: sanitizeFileName(meta.name) || fileId,
    size: Number(meta.size) || 0,
    isDir: meta.mimeType === 'application/vnd.google-apps.folder',
    url: 'https://www.googleapis.com/drive/v3/files/' + encodeURIComponent(fileId) + '?alt=media',
    platform: 'gdrive',
    headers: { 'Authorization': 'Bearer ' + token, 'User-Agent': UA_DESKTOP }
  };
}

function resolveGDriveShare(args) {
  var raw = readText(args);
  var fm = RE_GDRIVE_FOLDER.exec(raw);
  if (fm && fm[1]) {
    var folderId = fm[1];
    var token = (args && args.token) ? String(args.token) : getActiveToken();
    if (!token) throw new Error('Google Drive 文件夹列举需要登录账号 OAuth Token');
    var q = encodeURIComponent('\'' + folderId + '\' in parents and trashed=false');
    var lResp = host.http.request({
      url: 'https://www.googleapis.com/drive/v3/files?q=' + q + '&fields=files(id,name,size,mimeType)&pageSize=100',
      method: 'GET',
      headers: { 'Authorization': 'Bearer ' + token, 'User-Agent': UA_DESKTOP },
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 2097152,
      as: 'text'
    });
    var lData = JSON.parse(String((lResp && lResp.body) || '{}'));
    var files = lData.files || [];
    var items = [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (!f || !f.id) continue;
      items.push({
        id: String(f.id),
        name: sanitizeFileName(f.name) || String(f.id),
        size: Number(f.size) || 0,
        isDir: f.mimeType === 'application/vnd.google-apps.folder',
        platform: 'gdrive',
        shareId: folderId
      });
    }
    return { title: folderId, shareId: folderId, isDir: true, items: items };
  }

  var m = RE_GDRIVE_FILE.exec(raw) || RE_GDRIVE_ID.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到 Google Drive 分享链接');
  var fileId = m[1];
  var accTok = (args && args.token) ? String(args.token) : getActiveToken();
  if (accTok && panelState.preferApiWhenLoggedIn) {
    try {
      var apiItem = resolveGDriveFileViaApi(fileId, accTok);
      if (apiItem) return { title: apiItem.name, shareId: fileId, isDir: apiItem.isDir, items: [apiItem] };
    } catch (e) {}
  }

  var dlUrl = 'https://drive.google.com/uc?export=download&id=' + encodeURIComponent(fileId);
  var resp = host.http.request({
    url: dlUrl,
    method: 'GET',
    headers: { 'User-Agent': UA_DESKTOP },
    followRedirects: false,
    timeoutMillis: 15000,
    maxBytes: 524288,
    as: 'text'
  });
  var fileName = '';
  var size = 0;
  var finalUrl = dlUrl;
  if (resp && resp.status >= 300 && resp.status < 400) {
    var loc = getHeader(resp, 'location');
    if (loc && /^https?:\/\//i.test(loc)) finalUrl = loc;
  } else if (resp && resp.body) {
    var ct = getHeader(resp, 'content-type').toLowerCase();
    var cd = getHeader(resp, 'content-disposition');
    fileName = extractFileNameFromCd(cd);
    if (ct.indexOf('text/html') >= 0) {
      var html = String(resp.body);
      var fnSpan = /class=["']uc-name-size["'][^>]*>\s*<a[^>]*>([^<]+)<\/a>/i.exec(html);
      if (fnSpan && fnSpan[1]) fileName = fnSpan[1].trim();
      if (panelState.autoConfirmScanWarning) {
        finalUrl = buildConfirmUrl(html, fileId);
      }
    }
  }
  fileName = sanitizeFileName(fileName) || ('gdrive_' + fileId);
  return {
    title: fileName,
    shareId: fileId,
    isDir: false,
    items: [{
      id: fileId,
      name: fileName,
      size: size,
      isDir: false,
      url: finalUrl,
      platform: 'gdrive',
      shareId: fileId,
      headers: { 'User-Agent': UA_DESKTOP }
    }]
  };
}

function getDownloadUrl(args) {
  if (!args) throw new Error('Google Drive 缺少下载参数');
  if (args.url && /^https?:\/\//i.test(String(args.url))) {
    return {
      url: String(args.url),
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: args.headers || { 'User-Agent': UA_DESKTOP }
    };
  }
  var fileId = String(args.id || args.fileId || '');
  if (!fileId) throw new Error('Google Drive 缺少文件 id');
  var res = resolveGDriveShare({ input: 'https://drive.google.com/file/d/' + fileId + '/view', token: args.token });
  if (res && res.items && res.items[0] && res.items[0].url) {
    return {
      url: res.items[0].url,
      fileName: res.items[0].name,
      size: res.items[0].size || 0,
      headers: res.items[0].headers || { 'User-Agent': UA_DESKTOP }
    };
  }
  throw new Error('Google Drive 未返回有效直链');
}

function fetchQuota(args) {
  var token = getActiveToken(args);
  if (!token) throw new Error('Google Drive 查询容量需要 OAuth access_token');
  var res = gdriveRequest(token, 'GET', '/about?fields=storageQuota(limit,usage)');
  var q = (res.data && res.data.storageQuota) || {};
  return {
    usedBytes: Number(q.usage) || 0,
    totalBytes: Number(q.limit) || 0
  };
}

function verifyAccount(args) {
  try {
    var token = getActiveToken(args);
    if (!token) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写 Google Drive OAuth access_token 或会话 JSON' };
    }
    var res = gdriveRequest(token, 'GET', '/about?fields=user(displayName,emailAddress),storageQuota(limit,usage)');
    var d = res.data || {};
    var user = d.user || {};
    var q = d.storageQuota || {};
    return {
      ok: true,
      nickname: String(user.displayName || user.emailAddress || 'Google Drive 账号'),
      usedBytes: Number(q.usage) || 0,
      totalBytes: Number(q.limit) || 0,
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
  if (!token) throw new Error('Google Drive 浏览个人网盘需要 OAuth access_token');
  var parentId = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : '')).trim();
  if (!parentId || parentId === '/' || parentId === '0') parentId = 'root';
  var kw = String(args.keyword || '').trim();
  var q;
  if (kw) {
    var safeKw = kw.replace(/\\/g, '\\\\').replace(/'/g, '\\\'');
    q = 'name contains \'' + safeKw + '\' and trashed=false';
    if (parentId !== 'root') {
      q = '\'' + parentId.replace(/'/g, '\\\'') + '\' in parents and ' + q;
    }
  } else {
    q = '\'' + parentId.replace(/'/g, '\\\'') + '\' in parents and trashed=false';
  }

  var items = [];
  var pageToken = '';
  for (var page = 0; page < 10; page++) {
    var endpoint = '/files?q=' + encodeURIComponent(q) +
      '&fields=nextPageToken,files(id,name,size,mimeType,modifiedTime,parents)&pageSize=100' +
      (pageToken ? ('&pageToken=' + encodeURIComponent(pageToken)) : '');
    var res = gdriveRequest(token, 'GET', endpoint);
    var files = (res.data && res.data.files) || [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      if (!f || !f.id) continue;
      var modTime = 0;
      if (f.modifiedTime) {
        var parsedTs = Date.parse(String(f.modifiedTime));
        if (!isNaN(parsedTs)) modTime = Math.floor(parsedTs / 1000);
      }
      var parent = (f.parents && f.parents[0]) ? String(f.parents[0]) : parentId;
      items.push({
        id: String(f.id),
        name: String(f.name || f.id),
        size: Number(f.size) || 0,
        isDir: String(f.mimeType) === 'application/vnd.google-apps.folder',
        modTime: modTime,
        path: parent,
        platform: 'gdrive'
      });
    }
    pageToken = (res.data && res.data.nextPageToken) ? String(res.data.nextPageToken) : '';
    if (!pageToken) break;
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('Google Drive 创建文件夹需要 OAuth access_token');
  var name = String(args.name || args.folderName || '').trim();
  if (!name) throw new Error('文件夹名称不能为空');
  var parentId = String(args.parentId !== undefined ? args.parentId : (args.dirId !== undefined ? args.dirId : '')).trim();
  if (!parentId || parentId === '/' || parentId === '0') parentId = 'root';
  var res = gdriveRequest(token, 'POST', '/files', {
    name: name,
    mimeType: 'application/vnd.google-apps.folder',
    parents: [parentId]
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
  if (!token) throw new Error('Google Drive 重命名需要 OAuth access_token');
  var id = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!id) throw new Error('Google Drive 缺少文件 id');
  if (!newName) throw new Error('新名称不能为空');
  var res = gdriveRequest(token, 'PATCH', '/files/' + encodeURIComponent(id), { name: newName });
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
  if (!token) throw new Error('Google Drive 删除文件需要 OAuth access_token');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要删除的文件');
  for (var i = 0; i < ids.length; i++) {
    if (args.permanent) {
      gdriveRequest(token, 'DELETE', '/files/' + encodeURIComponent(ids[i]));
    } else {
      gdriveRequest(token, 'PATCH', '/files/' + encodeURIComponent(ids[i]), { trashed: true });
    }
  }
  return { ok: true, count: ids.length };
}

function moveItems(args) {
  args = args || {};
  var token = getActiveToken(args);
  if (!token) throw new Error('Google Drive 移动文件需要 OAuth access_token');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要移动的文件');
  var targetId = String(args.targetId !== undefined ? args.targetId : (args.targetDirId !== undefined ? args.targetDirId : (args.dest || ''))).trim();
  if (!targetId || targetId === '/' || targetId === '0') targetId = 'root';
  for (var i = 0; i < ids.length; i++) {
    var meta = gdriveRequest(token, 'GET', '/files/' + encodeURIComponent(ids[i]) + '?fields=parents');
    var oldParents = (meta.data && meta.data.parents) ? meta.data.parents.join(',') : '';
    var endpoint = '/files/' + encodeURIComponent(ids[i]) + '?addParents=' + encodeURIComponent(targetId);
    if (oldParents) endpoint += '&removeParents=' + encodeURIComponent(oldParents);
    gdriveRequest(token, 'PATCH', endpoint, {});
  }
  return { ok: true, count: ids.length, targetId: targetId };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var token = ctx.token || ctx.secret || '';

  if (!fid && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh;
  if (fid) {
    fresh = getDownloadUrl({ id: fid, fileId: fid, name: name, token: token });
  } else {
    var shareRes = resolveGDriveShare({ input: shareUrl, token: token });
    var items = (shareRes && shareRes.items) || [];
    var matched = items[0] || null;
    if (matched && matched.url) {
      fresh = {
        url: matched.url,
        fileName: matched.name || name,
        size: matched.size || 0,
        headers: matched.headers || { 'User-Agent': UA_DESKTOP }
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
  id: 'gdrive',
  name: 'Google Drive',
  matchPatterns: [
    'https://drive.google.com/*',
    'https://drive.usercontent.google.com/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'noSaveDirect', 'refresh_link'],
  loginSpec: {
    methods: ['oauth', 'token', 'sessionJson'],
    secretKeys: ['accessToken', 'token', 'session'],
    placeholder: '粘贴 Google Drive OAuth access_token 或会话 JSON',
    helpUrl: 'https://drive.google.com/'
  },
  resolveShare: resolveGDriveShare,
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
    if (!RE_GDRIVE_FILE.test(text) && !RE_GDRIVE_ID.test(text)) return null;
    try {
      var res = resolveGDriveShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (!it || it.isDir || !it.url) continue;
        var digest = host.crypto.digest('SHA-256', it.url);
        out.push({
          url: it.url,
          fileName: sanitizeFileName(it.name) || 'gdrive_file',
          size: it.size || 0,
          headers: it.headers || { 'User-Agent': UA_DESKTOP },
          stableKey: 'gdrive-' + digest.hex.slice(0, 16),
          tags: { provider: 'gdrive', plugin: 'provider.gdrive' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('gdrive parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.gdrive.panel',
    slot: 'settings',
    title: 'Google Drive 选项',
    render: function () {
      return [
        { key: 'h_gdrive', kind: 'heading', props: { text: 'Google Drive 解析策略' } },
        { key: 'kv_mode', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / Drive API v3' } },
        { key: 'sw_confirm', kind: 'switch', props: { label: '自动处理大文件扫描确认页', checked: panelState.autoConfirmScanWarning, actionId: 'toggle_confirm' } },
        { key: 'sw_api', kind: 'switch', props: { label: '登录后优先使用 API v3', checked: panelState.preferApiWhenLoggedIn, actionId: 'toggle_api' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_confirm') {
        panelState.autoConfirmScanWarning = val !== undefined ? Boolean(val) : !panelState.autoConfirmScanWarning;
        savePanelState();
        return { autoConfirmScanWarning: panelState.autoConfirmScanWarning };
      }
      if (id === 'toggle_api') {
        panelState.preferApiWhenLoggedIn = val !== undefined ? Boolean(val) : !panelState.preferApiWhenLoggedIn;
        savePanelState();
        return { preferApiWhenLoggedIn: panelState.preferApiWhenLoggedIn };
      }
      return null;
    }
  });
}
