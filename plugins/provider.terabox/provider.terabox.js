/*
 * provider.terabox - TeraBox 跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 支持：
 *   - 主域名与镜像域名：terabox.com / teraboxapp.com / 1024terabox.com / 1024tera.com / nephobox.com / 4funbox.com / mirrobox.com
 *   - jsToken 页面提取、提取码校验（/share/verify）
 *   - 分享列表（/share/list & /api/shorturlinfo）与 dlink 返回
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.terabox', name: 'TeraBox', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_TERABOX = /https?:\/\/(?:www\.)?((?:terabox|teraboxapp|1024terabox|1024tera|nephobox|4funbox|mirrobox)\.com)\/s\/([A-Za-z0-9_-]+)/i;
var RE_TERABOX_SURL = /https?:\/\/(?:www\.)?((?:terabox|teraboxapp|1024terabox|1024tera|nephobox|4funbox|mirrobox)\.com)\/[^?\s]*[?&]surl=([A-Za-z0-9_-]+)/i;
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

var STORAGE_KEY = 'provider.terabox.panel';
var panelState = {
  defaultDomain: 'www.terabox.com',
  preferShareListApi: true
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
        if (typeof saved.defaultDomain === 'string' && saved.defaultDomain.trim()) panelState.defaultDomain = saved.defaultDomain.trim();
        if (saved.preferShareListApi !== undefined) panelState.preferShareListApi = Boolean(saved.preferShareListApi);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        defaultDomain: panelState.defaultDomain,
        preferShareListApi: panelState.preferShareListApi
      });
    }
  } catch (e) {}
}

loadPanelState();

function hasCapability(name) {
  return hasPermission(name);
}

function getActiveCookie(args) {
  if (args) {
    var direct = args.cookie || args.token || args.secret || '';
    if (direct) return String(direct).trim();
  }
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || host.account.getSecret(active.id, 'session') || '');
  } catch (e) {
    return '';
  }
}

function resolveOrigin(args) {
  if (args && args.domain) {
    var d = String(args.domain).replace(/^https?:\/\//i, '').replace(/\/+$/, '');
    if (d) return 'https://' + d;
  }
  return 'https://' + (panelState.defaultDomain || 'www.terabox.com');
}

function normalizeDrivePath(p) {
  var s = String(p === undefined || p === null ? '' : p).trim();
  if (!s || s === '0' || s === '/') return '/';
  if (s.charAt(0) !== '/') s = '/' + s;
  if (s.length > 1) s = s.replace(/\/+$/, '');
  return s;
}

function baseName(p) {
  var s = String(p || '').replace(/\/+$/, '');
  var idx = s.lastIndexOf('/');
  return idx >= 0 ? s.slice(idx + 1) : s;
}

function teraboxRequestJson(method, url, cookie, origin, formBody) {
  var headers = {
    'User-Agent': UA_DESKTOP,
    'Referer': origin + '/main',
    'Accept': 'application/json, text/plain, */*'
  };
  if (cookie) headers['Cookie'] = cookie;
  var reqOpts = {
    url: url,
    method: method,
    headers: headers,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  };
  if (formBody !== undefined && formBody !== null && method === 'POST') {
    headers['Content-Type'] = 'application/x-www-form-urlencoded';
    reqOpts.body = String(formBody);
  }
  var resp = host.http.request(reqOpts);
  var data = {};
  try { data = JSON.parse(String((resp && resp.body) || '{}')); } catch (e) {}
  return { status: resp ? resp.status : 0, data: data };
}

function normalizePathList(args) {
  var raw = [];
  if (args && Object.prototype.toString.call(args.paths) === '[object Array]') raw = args.paths;
  else if (args && Object.prototype.toString.call(args.items) === '[object Array]') raw = args.items;
  else if (args && args.path) raw = [args.path];
  var out = [];
  for (var i = 0; i < raw.length; i++) {
    var it = raw[i];
    var p = (it && typeof it === 'object') ? String(it.path || '') : String(it || '');
    if (p.trim()) out.push(normalizeDrivePath(p));
  }
  return out;
}

function parseLink(text) {
  var m = RE_TERABOX.exec(text);
  if (m && m[1] && m[2]) {
    var sid = m[2];
    var shorturl = sid.length > 1 && sid.charAt(0) === '1' ? sid.slice(1) : sid;
    return { domain: m[1].toLowerCase(), shareId: sid, shorturl: shorturl };
  }
  m = RE_TERABOX_SURL.exec(text);
  if (m && m[1] && m[2]) {
    return { domain: m[1].toLowerCase(), shareId: '1' + m[2], shorturl: m[2] };
  }
  return null;
}

function fetchJsToken(origin, shorturl, cookie) {
  try {
    var headers = { 'User-Agent': UA_DESKTOP };
    if (cookie) headers['Cookie'] = cookie;
    var resp = host.http.request({
      url: origin + '/sharing/link?surl=' + encodeURIComponent(shorturl),
      method: 'GET',
      headers: headers,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 2097152,
      as: 'text'
    });
    var html = String((resp && resp.body) || '');
    var m = /fn%28%22([A-Fa-f0-9]+)%22%29/.exec(html) ||
      /jsToken\s*=\s*["']([A-Fa-f0-9]+)["']/.exec(html);
    return m && m[1] ? m[1] : '';
  } catch (e) {
    return '';
  }
}

function verifyPassword(origin, shorturl, pwd, jsToken, cookie) {
  var headers = {
    'Content-Type': 'application/x-www-form-urlencoded',
    'User-Agent': UA_DESKTOP,
    'Referer': origin + '/sharing/link?surl=' + encodeURIComponent(shorturl)
  };
  if (cookie) headers['Cookie'] = cookie;
  var url = origin + '/share/verify?app_id=250528&web=1&surl=' + encodeURIComponent(shorturl);
  if (jsToken) url += '&jsToken=' + encodeURIComponent(jsToken);
  var resp = host.http.request({
    url: url,
    method: 'POST',
    headers: headers,
    body: 'pwd=' + encodeURIComponent(pwd) + '&vcode=&vcode_str=',
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  var data = JSON.parse(String((resp && resp.body) || '{}'));
  if (data && Number(data.errno) !== 0) {
    throw new Error('TeraBox 提取码验证失败（errno=' + data.errno + '）');
  }
  return data && data.randsk ? String(data.randsk) : '';
}

function resolveTeraBoxShare(args) {
  var raw = readText(args);
  var info = parseLink(raw);
  if (!info) throw new Error('未识别到 TeraBox 分享链接');
  var origin = 'https://www.' + info.domain;
  var cookie = (args && args.cookie) ? String(args.cookie) : getActiveCookie();
  var pwd = '';
  if (args && (args.password || args.pwd)) pwd = String(args.password || args.pwd).trim();
  if (!pwd) {
    var pm = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (pm && pm[1]) pwd = pm[1];
  }

  var jsToken = fetchJsToken(origin, info.shorturl, cookie);
  var sekey = '';
  if (pwd) {
    sekey = verifyPassword(origin, info.shorturl, pwd, jsToken, cookie);
  }

  var headers = {
    'User-Agent': UA_DESKTOP,
    'Referer': origin + '/sharing/link?surl=' + encodeURIComponent(info.shorturl)
  };
  if (cookie) headers['Cookie'] = cookie;

  var listUrl = origin + '/share/list?app_id=250528&web=1&channel=dubox&clienttype=0' +
    '&shorturl=' + encodeURIComponent(info.shorturl) + '&root=1&page=1&num=100';
  if (jsToken) listUrl += '&jsToken=' + encodeURIComponent(jsToken);
  if (sekey) listUrl += '&sekey=' + encodeURIComponent(sekey);
  var shortInfoUrl = origin + '/api/shorturlinfo?app_id=250528&web=1&shorturl=' + encodeURIComponent(info.shorturl) + '&root=1';

  var primaryUrl = panelState.preferShareListApi ? listUrl : shortInfoUrl;
  var fallbackUrl = panelState.preferShareListApi ? shortInfoUrl : listUrl;

  var resp = host.http.request({
    url: primaryUrl,
    method: 'GET',
    headers: headers,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  var data = {};
  try { data = JSON.parse(String((resp && resp.body) || '{}')); } catch (e) {}

  if (!data || !data.list || data.list.length === 0) {
    var fbResp = host.http.request({
      url: fallbackUrl,
      method: 'GET',
      headers: headers,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 4194304,
      as: 'text'
    });
    try { data = JSON.parse(String((fbResp && fbResp.body) || '{}')); } catch (e) {}
  }

  if (data && data.errno !== undefined && Number(data.errno) !== 0 && (!data.list || data.list.length === 0)) {
    throw new Error('TeraBox 分享解析失败（errno=' + data.errno + '）');
  }

  var list = data.list || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    var fid = String(f.fs_id || f.id || '');
    var name = sanitizeFileName(f.server_filename || f.name || fid) || fid;
    items.push({
      id: fid,
      name: name,
      size: Number(f.size) || 0,
      isDir: Number(f.isdir) === 1,
      url: f.dlink ? String(f.dlink) : '',
      platform: 'terabox',
      path: String(f.path || ''),
      shareId: info.shorturl,
      shareToken: sekey || jsToken,
      headers: { 'User-Agent': UA_DESKTOP, 'Referer': origin + '/' }
    });
  }
  return {
    title: sanitizeFileName(data.title || info.shorturl) || info.shorturl,
    shareId: info.shorturl,
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args) throw new Error('TeraBox 缺少下载参数');
  if (args.url && /^https?:\/\//i.test(String(args.url))) {
    return {
      url: String(args.url),
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: args.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.terabox.com/' }
    };
  }
  if (args.shareId) {
    var res = resolveTeraBoxShare({ input: 'https://www.terabox.com/s/1' + String(args.shareId), cookie: args.cookie });
    for (var i = 0; i < res.items.length; i++) {
      var it = res.items[i];
      if (it && (!args.id || String(it.id) === String(args.id)) && it.url) {
        return {
          url: it.url,
          fileName: it.name,
          size: it.size || 0,
          headers: it.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.terabox.com/' }
        };
      }
    }
  }
  throw new Error('TeraBox 未返回有效直链');
}

function fetchQuota(args) {
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 查询容量需要登录 Cookie');
  var origin = resolveOrigin(args);
  var res = teraboxRequestJson('GET', origin + '/api/quota?checkfree=1&checkexpire=1&app_id=250528&web=1&channel=dubox&clienttype=0', cookie, origin);
  var d = res.data || {};
  if (res.status >= 400 || (d.errno !== undefined && Number(d.errno) !== 0)) {
    throw new Error('TeraBox 容量查询失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  return {
    usedBytes: Number(d.used) || 0,
    totalBytes: Number(d.total) || 0
  };
}

function verifyAccount(args) {
  try {
    var cookie = getActiveCookie(args);
    if (!cookie) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写 TeraBox Cookie（包含 ndus=...）' };
    }
    var origin = resolveOrigin(args);
    var res = teraboxRequestJson('GET', origin + '/api/quota?checkfree=1&checkexpire=1&app_id=250528&web=1&channel=dubox&clienttype=0', cookie, origin);
    var d = res.data || {};
    if (res.status >= 400 || Number(d.errno) !== 0 || (Number(d.total) || 0) <= 0) {
      return {
        ok: false,
        nickname: '',
        usedBytes: 0,
        totalBytes: 0,
        error: 'TeraBox 登录态无效或已过期（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）'
      };
    }
    var nickname = 'TeraBox 账号';
    try {
      var info = teraboxRequestJson('GET', origin + '/passport/get_info?app_id=250528&web=1&channel=dubox&clienttype=0', cookie, origin);
      var ud = (info.data && info.data.data) || info.data || {};
      if (ud.display_name || ud.username || ud.nick_name) {
        nickname = String(ud.display_name || ud.nick_name || ud.username);
      }
    } catch (e) {}
    return {
      ok: true,
      nickname: nickname,
      usedBytes: Number(d.used) || 0,
      totalBytes: Number(d.total) || 0,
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
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 浏览个人网盘需要登录 Cookie');
  var origin = resolveOrigin(args);
  var dir = normalizeDrivePath(args.path || args.dirId || args.parentId || '/');
  var kw = String(args.keyword || '').trim();
  var apiUrl = kw
    ? origin + '/api/search?app_id=250528&web=1&channel=dubox&clienttype=0&key=' + encodeURIComponent(kw) + '&dir=' + encodeURIComponent(dir) + '&page=1&num=100'
    : origin + '/api/list?app_id=250528&web=1&channel=dubox&clienttype=0&order=time&desc=1&showempty=0&page=1&num=100&dir=' + encodeURIComponent(dir);
  var res = teraboxRequestJson('GET', apiUrl, cookie, origin);
  var d = res.data || {};
  if (res.status >= 400 || (d.errno !== undefined && Number(d.errno) !== 0)) {
    throw new Error('TeraBox 文件列表获取失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  var list = d.list || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    var p = String(f.path || '');
    items.push({
      id: String(f.fs_id || f.id || p),
      name: String(f.server_filename || f.name || baseName(p)),
      size: Number(f.size) || 0,
      isDir: Number(f.isdir) === 1,
      modTime: Number(f.server_mtime || f.local_mtime) || 0,
      path: p,
      platform: 'terabox'
    });
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 创建文件夹需要登录 Cookie');
  var name = String(args.name || args.folderName || '').trim();
  if (!name) throw new Error('文件夹名称不能为空');
  var parent = normalizeDrivePath(args.path || args.parentId || args.dirId || '/');
  var fullPath = parent === '/' ? ('/' + name) : (parent + '/' + name);
  var origin = resolveOrigin(args);
  var body = 'path=' + encodeURIComponent(fullPath) + '&isdir=1&block_list=%5B%5D&rtype=0';
  var res = teraboxRequestJson('POST', origin + '/api/create?a=commit&channel=dubox&web=1&app_id=250528&clienttype=0', cookie, origin, body);
  var d = res.data || {};
  if (res.status >= 400 || Number(d.errno) !== 0) {
    throw new Error('TeraBox 创建文件夹失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  return {
    ok: true,
    id: String(d.fs_id || d.path || fullPath),
    name: name,
    path: String(d.path || fullPath)
  };
}

function renameItem(args) {
  args = args || {};
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 重命名需要登录 Cookie');
  var itemPath = String(args.path || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!itemPath) throw new Error('TeraBox 重命名缺少文件 path');
  if (!newName) throw new Error('新名称不能为空');
  var origin = resolveOrigin(args);
  var filelist = JSON.stringify([{ path: normalizeDrivePath(itemPath), newname: newName }]);
  var res = teraboxRequestJson(
    'POST',
    origin + '/api/filemanager?opera=rename&async=2&onnest=fail&channel=dubox&web=1&app_id=250528&clienttype=0',
    cookie,
    origin,
    'filelist=' + encodeURIComponent(filelist)
  );
  var d = res.data || {};
  if (res.status >= 400 || Number(d.errno) !== 0) {
    throw new Error('TeraBox 重命名失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  return { ok: true, path: itemPath, name: newName };
}

function deleteItems(args) {
  args = args || {};
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 删除文件需要登录 Cookie');
  var paths = normalizePathList(args);
  if (paths.length === 0) throw new Error('TeraBox 删除文件缺少 paths');
  var origin = resolveOrigin(args);
  var res = teraboxRequestJson(
    'POST',
    origin + '/api/filemanager?opera=delete&async=2&onnest=fail&channel=dubox&web=1&app_id=250528&clienttype=0',
    cookie,
    origin,
    'filelist=' + encodeURIComponent(JSON.stringify(paths))
  );
  var d = res.data || {};
  if (res.status >= 400 || Number(d.errno) !== 0) {
    throw new Error('TeraBox 删除失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  return { ok: true, count: paths.length };
}

function moveItems(args) {
  args = args || {};
  var cookie = getActiveCookie(args);
  if (!cookie) throw new Error('TeraBox 移动文件需要登录 Cookie');
  var paths = normalizePathList(args);
  if (paths.length === 0) throw new Error('TeraBox 移动文件缺少 paths');
  var dest = normalizeDrivePath(args.dest || args.targetPath || args.targetDirId || args.targetId || '/');
  var filelist = [];
  for (var i = 0; i < paths.length; i++) {
    filelist.push({
      path: paths[i],
      dest: dest,
      newname: baseName(paths[i]),
      ondup: 'fail'
    });
  }
  var origin = resolveOrigin(args);
  var res = teraboxRequestJson(
    'POST',
    origin + '/api/filemanager?opera=move&async=2&onnest=fail&channel=dubox&web=1&app_id=250528&clienttype=0',
    cookie,
    origin,
    'filelist=' + encodeURIComponent(JSON.stringify(filelist))
  );
  var d = res.data || {};
  if (res.status >= 400 || Number(d.errno) !== 0) {
    throw new Error('TeraBox 移动失败（errno=' + (d.errno !== undefined ? d.errno : res.status) + '）');
  }
  return { ok: true, count: paths.length, dest: dest };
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
  var cookie = getActiveCookie({ cookie: ctx.cookie, secret: ctx.secret, token: ctx.token });

  if (!shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var targetShare = shareUrl || ('https://www.terabox.com/s/1' + shareId);
  var res = resolveTeraBoxShare({ input: targetShare, password: pwd, cookie: cookie });
  var items = (res && res.items) || [];
  var matched = null;
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    if (!it || it.isDir || !it.url) continue;
    if ((fid && String(it.id) === fid) || (name && it.name === name) || items.length === 1) {
      matched = it;
      break;
    }
  }
  var newUrl = matched && matched.url ? String(matched.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: matched.name || name,
    size: Number(matched.size || ctx.size || ref.size || 0),
    headers: matched.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.terabox.com/' },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'terabox',
  name: 'TeraBox',
  matchPatterns: [
    'https://www.terabox.com/s/*',
    'https://terabox.com/s/*',
    'https://teraboxapp.com/s/*',
    'https://1024terabox.com/s/*',
    'https://1024tera.com/s/*',
    'https://nephobox.com/s/*',
    'https://4funbox.com/s/*',
    'https://mirrobox.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'refresh_link'],
  loginSpec: {
    methods: ['cookie'],
    secretKeys: ['cookie'],
    placeholder: '粘贴 TeraBox Cookie（包含 ndus=...）',
    helpUrl: 'https://www.terabox.com/'
  },
  resolveShare: resolveTeraBoxShare,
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
    if (!parseLink(text)) return null;
    try {
      var res = resolveTeraBoxShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (!it || it.isDir || !it.url) continue;
        var digest = host.crypto.digest('SHA-256', it.url);
        out.push({
          url: it.url,
          fileName: sanitizeFileName(it.name) || 'terabox_file',
          size: it.size || 0,
          headers: it.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.terabox.com/' },
          stableKey: 'terabox-' + digest.hex.slice(0, 16),
          tags: { provider: 'terabox', plugin: 'provider.terabox' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('terabox parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.terabox.panel',
    slot: 'settings',
    title: 'TeraBox 选项',
    render: function () {
      return [
        { key: 'h_terabox', kind: 'heading', props: { text: 'TeraBox 镜像与解析策略' } },
        { key: 'kv_domain', kind: 'kv', props: { label: '默认域名', value: panelState.defaultDomain } },
        { key: 'sw_list', kind: 'switch', props: { label: '优先使用 /share/list 接口', checked: panelState.preferShareListApi, actionId: 'toggle_list_api' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_list_api') {
        panelState.preferShareListApi = val !== undefined ? Boolean(val) : !panelState.preferShareListApi;
        savePanelState();
        return { preferShareListApi: panelState.preferShareListApi };
      }
      return null;
    }
  });
}
