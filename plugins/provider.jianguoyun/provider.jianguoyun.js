/*
 * provider.jianguoyun - 坚果云跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 支持：
 *   - 公开分享链接：https://www.jianguoyun.com/p/<shareId>
 *   - 提取页内文件信息与直链下载跳转（/d/s/... 或 ?f=...）
 *   - WebDAV 直链地址识别（https://dav.jianguoyun.com/dav/...，可选账号 Basic Auth）
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.jianguoyun', name: '坚果云', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_JGY_SHARE = /(?:www\.)?jianguoyun\.com\/p\/([A-Za-z0-9_-]+)/i;
var RE_JGY_DAV = /dav\.jianguoyun\.com\/dav\/([^\s#?]+)/i;
var B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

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

function b64Ascii(str) {
  var out = '';
  for (var i = 0; i < str.length; i += 3) {
    var b0 = str.charCodeAt(i) & 0xff;
    var has1 = i + 1 < str.length;
    var has2 = i + 2 < str.length;
    var b1 = has1 ? (str.charCodeAt(i + 1) & 0xff) : 0;
    var b2 = has2 ? (str.charCodeAt(i + 2) & 0xff) : 0;
    out += B64_CHARS.charAt(b0 >> 2);
    out += B64_CHARS.charAt(((b0 & 3) << 4) | (b1 >> 4));
    out += has1 ? B64_CHARS.charAt(((b1 & 15) << 2) | (b2 >> 6)) : '=';
    out += has2 ? B64_CHARS.charAt(b2 & 63) : '=';
  }
  return out;
}

function getDavAuthHeader() {
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    var user = host.account.getSecret(active.id, 'username') || host.account.getSecret(active.id, 'email') || '';
    var pass = host.account.getSecret(active.id, 'password') || host.account.getSecret(active.id, 'token') || '';
    if (user && pass) return 'Basic ' + b64Ascii(user + ':' + pass);
  } catch (e) {}
  return '';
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

function decodeHtml(s) {
  return String(s || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, '\'');
}

function resolveJianguoyunShare(args) {
  var raw = readText(args).trim();
  var davMatch = RE_JGY_DAV.exec(raw);
  if (davMatch && davMatch[1]) {
    var davUrl = raw.match(/https?:\/\/dav\.jianguoyun\.com\/dav\/[^\s<>"']+/i);
    var target = davUrl ? davUrl[0] : ('https://dav.jianguoyun.com/dav/' + davMatch[1]);
    var name = sanitizeFileName(decodeURIComponent(davMatch[1].split('/').pop())) || 'jianguoyun_file';
    var headers = { 'User-Agent': UA_DESKTOP };
    var auth = getDavAuthHeader();
    if (auth) headers['Authorization'] = auth;
    return {
      title: name,
      shareId: davMatch[1],
      isDir: false,
      items: [{
        id: target,
        name: name,
        size: 0,
        isDir: false,
        url: target,
        platform: 'jianguoyun',
        headers: headers
      }]
    };
  }

  var m = RE_JGY_SHARE.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到坚果云分享链接');
  var shareId = m[1];
  var pageUrl = 'https://www.jianguoyun.com/p/' + shareId;
  var resp = host.http.request({
    url: pageUrl,
    method: 'GET',
    headers: { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.jianguoyun.com/' },
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 2097152,
    as: 'text'
  });
  if (!resp || resp.status >= 400) {
    throw new Error('坚果云分享页面请求失败（HTTP ' + (resp ? resp.status : 0) + '）');
  }
  var html = String(resp.body || '');
  if (html.indexOf('请输入提取码') >= 0 || html.indexOf('name="password"') >= 0) {
    throw new Error('该坚果云分享需要访问密码，暂请在网页端验证后下载');
  }

  var fileName = '';
  var fnMatch = /data-file-name=["']([^"']+)["']/i.exec(html) ||
    /["']fileName["']\s*:\s*["']([^"']+)["']/i.exec(html) ||
    /<title>([^<]+)<\/title>/i.exec(html);
  if (fnMatch && fnMatch[1]) {
    fileName = decodeHtml(fnMatch[1]).replace(/\s*-\s*坚果云.*$/i, '').trim();
  }
  fileName = sanitizeFileName(fileName) || shareId;

  var dlUrl = '';
  var dlMatch = /data-download-url=["']([^"']+)["']/i.exec(html) ||
    /href=["'](\/d\/s\/[^"']+)["']/i.exec(html) ||
    /["']downloadUrl["']\s*:\s*["']([^"']+)["']/i.exec(html);
  if (dlMatch && dlMatch[1]) {
    dlUrl = decodeHtml(dlMatch[1]);
    if (dlUrl.charAt(0) === '/') dlUrl = 'https://www.jianguoyun.com' + dlUrl;
  } else {
    dlUrl = pageUrl + '?dl=1';
  }

  var szMatch = /["']fileSize["']\s*:\s*(\d+)/i.exec(html);
  var size = szMatch ? (Number(szMatch[1]) || 0) : 0;

  return {
    title: fileName,
    shareId: shareId,
    isDir: false,
    items: [{
      id: shareId,
      name: fileName,
      size: size,
      isDir: false,
      url: dlUrl,
      platform: 'jianguoyun',
      shareId: shareId,
      headers: { 'User-Agent': UA_DESKTOP, 'Referer': pageUrl }
    }]
  };
}

function getDownloadUrl(args) {
  if (!args) throw new Error('坚果云缺少下载参数');
  var target = String(args.url || '');
  if (!target && args.shareId) {
    var resolved = resolveJianguoyunShare({ input: 'https://www.jianguoyun.com/p/' + String(args.shareId) });
    if (resolved && resolved.items && resolved.items[0]) {
      return {
        url: resolved.items[0].url,
        fileName: resolved.items[0].name,
        size: resolved.items[0].size || 0,
        headers: resolved.items[0].headers
      };
    }
  }
  if (!target) throw new Error('坚果云未返回有效下载地址');
  var headers = args.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.jianguoyun.com/' };
  if (RE_JGY_DAV.test(target) && !headers['Authorization']) {
    var auth = getDavAuthHeader();
    if (auth) headers['Authorization'] = auth;
  }
  var resp = host.http.request({
    url: target,
    method: 'HEAD',
    headers: headers,
    followRedirects: false,
    timeoutMillis: 10000,
    as: 'none'
  });
  var loc = resp && resp.status >= 300 && resp.status < 400 ? getHeader(resp, 'location') : '';
  return {
    url: loc && /^https?:\/\//i.test(loc) ? loc : target,
    fileName: sanitizeFileName(args.name || args.fileName || ''),
    headers: headers
  };
}

// =========================================================================
// WebDAV 个人网盘完整管理与账号验证（PROPFIND / MKCOL / MOVE / DELETE）
// =========================================================================

var DAV_ORIGIN = 'https://dav.jianguoyun.com';
var DAV_ROOT = DAV_ORIGIN + '/dav/';

function resolveDavAuth(args) {
  var user = '';
  var pass = '';
  if (args) {
    user = String(args.username || args.email || '').trim();
    pass = String(args.password || '').trim();
    var raw = String(args.secret || args.token || args.cookie || '').trim();
    if ((!user || !pass) && raw) {
      if (raw.slice(0, 6).toLowerCase() === 'basic ') {
        return { user: user || '坚果云账号', authHeader: raw };
      }
      if (raw.charAt(0) === '{') {
        try {
          var obj = JSON.parse(raw);
          if (obj && typeof obj === 'object') {
            user = user || String(obj.username || obj.email || '').trim();
            pass = pass || String(obj.password || obj.token || obj.appPassword || '').trim();
          }
        } catch (e) {}
      } else if (raw.indexOf(':') > 0) {
        var idx = raw.indexOf(':');
        user = user || raw.slice(0, idx).trim();
        pass = pass || raw.slice(idx + 1).trim();
      }
    }
  }
  if (user && pass) {
    return { user: user, authHeader: 'Basic ' + b64Ascii(user + ':' + pass) };
  }
  var fallback = getDavAuthHeader();
  if (fallback) {
    return { user: user || '坚果云账号', authHeader: fallback };
  }
  return { user: '', authHeader: '' };
}

function normalizeDavPath(rawPath) {
  var p = String(rawPath || '').trim();
  if (!p) return '/';
  if (/^https?:\/\//i.test(p)) {
    var m = /^https?:\/\/[^/]+(\/dav(?:\/[^?#]*)?)/i.exec(p);
    p = m && m[1] ? m[1] : '/';
  }
  p = p.replace(/^\/dav(?=\/|$)/i, '');
  if (p.charAt(0) !== '/') p = '/' + p;
  return p.replace(/\/+/g, '/');
}

function encodeDavUrl(rawPath, isDir) {
  var p = normalizeDavPath(rawPath);
  var segs = p.split('/');
  var encoded = [];
  for (var i = 0; i < segs.length; i++) {
    if (!segs[i]) continue;
    var dec = segs[i];
    try { dec = decodeURIComponent(dec); } catch (e) {}
    encoded.push(encodeURIComponent(dec));
  }
  var out = DAV_ROOT + encoded.join('/');
  if (isDir && out.charAt(out.length - 1) !== '/') out += '/';
  return out;
}

function decodeDavPathFromHref(href) {
  var p = String(href || '').trim();
  if (/^https?:\/\//i.test(p)) {
    var m = /^https?:\/\/[^/]+(\/[^?#]*)/i.exec(p);
    p = m && m[1] ? m[1] : '/';
  }
  p = p.replace(/^\/dav(?=\/|$)/i, '');
  var segs = p.split('/');
  var out = [];
  for (var i = 0; i < segs.length; i++) {
    if (!segs[i]) continue;
    var s = segs[i];
    try { s = decodeURIComponent(s); } catch (e) {}
    out.push(s);
  }
  return '/' + out.join('/');
}

function extractXmlTag(block, localName) {
  var re = new RegExp('<(?:[A-Za-z0-9_-]+:)?' + localName + '(?:\\s[^>]*)?>([\\s\\S]*?)<\\/(?:[A-Za-z0-9_-]+:)?' + localName + '>', 'i');
  var m = re.exec(block || '');
  return m && m[1] !== undefined ? decodeHtml(String(m[1]).trim()) : '';
}

function hasCollectionTag(block) {
  var rt = extractXmlTag(block, 'resourcetype');
  return /<(?:[A-Za-z0-9_-]+:)?collection(?:\s|>|\/)/i.test(rt);
}

function parseQuotaFromXml(xml) {
  var used = parseInt(extractXmlTag(xml, 'quota-used-bytes'), 10);
  var avail = parseInt(extractXmlTag(xml, 'quota-available-bytes'), 10);
  if (isNaN(used) || used < 0) used = 0;
  if (isNaN(avail) || avail < 0) avail = 0;
  return { usedBytes: used, totalBytes: (used + avail > 0 ? used + avail : 0) };
}

function verifyAccount(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写坚果云邮箱账号和 WebDAV 应用专用密码' };
  }
  try {
    var body = '<?xml version="1.0" encoding="utf-8"?>' +
      '<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:quota-used-bytes/><D:quota-available-bytes/></D:prop></D:propfind>';
    var resp = host.http.request({
      url: DAV_ROOT,
      method: 'PROPFIND',
      headers: {
        'Authorization': cred.authHeader,
        'Depth': '0',
        'Content-Type': 'application/xml; charset=utf-8',
        'User-Agent': UA_DESKTOP
      },
      body: body,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp) return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '坚果云 WebDAV 无响应' };
    if (resp.status === 401 || resp.status === 403) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '坚果云 WebDAV 账号或应用密码错误（HTTP ' + resp.status + '）' };
    }
    if (resp.status !== 200 && resp.status !== 207) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '坚果云 WebDAV 验证失败（HTTP ' + resp.status + '）' };
    }
    var quota = parseQuotaFromXml(String(resp.body || ''));
    return {
      ok: true,
      nickname: cred.user || '坚果云账号',
      usedBytes: quota.usedBytes,
      totalBytes: quota.totalBytes,
      error: ''
    };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) return { usedBytes: 0, totalBytes: 0 };
  try {
    var body = '<?xml version="1.0" encoding="utf-8"?>' +
      '<D:propfind xmlns:D="DAV:"><D:prop><D:quota-used-bytes/><D:quota-available-bytes/></D:prop></D:propfind>';
    var resp = host.http.request({
      url: DAV_ROOT,
      method: 'PROPFIND',
      headers: {
        'Authorization': cred.authHeader,
        'Depth': '0',
        'Content-Type': 'application/xml; charset=utf-8',
        'User-Agent': UA_DESKTOP
      },
      body: body,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || (resp.status !== 200 && resp.status !== 207)) {
      return { usedBytes: 0, totalBytes: 0 };
    }
    return parseQuotaFromXml(String(resp.body || ''));
  } catch (e) {
    return { usedBytes: 0, totalBytes: 0 };
  }
}

function listDir(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) throw new Error('请先配置坚果云 WebDAV 账号与应用密码');
  var rawDir = args ? String(args.path || args.dirId || args.parentId || '/').trim() : '/';
  var normDir = normalizeDavPath(rawDir);
  var targetUrl = encodeDavUrl(normDir, true);
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var body = '<?xml version="1.0" encoding="utf-8"?>' +
    '<D:propfind xmlns:D="DAV:"><D:prop><D:displayname/><D:getcontentlength/><D:getlastmodified/><D:resourcetype/></D:prop></D:propfind>';
  var resp = host.http.request({
    url: targetUrl,
    method: 'PROPFIND',
    headers: {
      'Authorization': cred.authHeader,
      'Depth': '1',
      'Content-Type': 'application/xml; charset=utf-8',
      'User-Agent': UA_DESKTOP
    },
    body: body,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || (resp.status !== 200 && resp.status !== 207)) {
    throw new Error('坚果云 WebDAV 目录读取失败（HTTP ' + (resp ? resp.status : 0) + '）');
  }
  var xml = String(resp.body || '');
  var reResp = /<(?:[A-Za-z0-9_-]+:)?response(?:\s[^>]*)?>([\s\S]*?)<\/(?:[A-Za-z0-9_-]+:)?response>/gi;
  var items = [];
  var m;
  var normDirClean = normDir.replace(/\/+$/, '') || '/';
  while ((m = reResp.exec(xml)) !== null) {
    var block = m[1];
    var href = extractXmlTag(block, 'href');
    if (!href) continue;
    var itemPath = decodeDavPathFromHref(href);
    var itemPathClean = itemPath.replace(/\/+$/, '') || '/';
    if (itemPathClean === normDirClean) continue;
    var isDir = hasCollectionTag(block) || href.charAt(href.length - 1) === '/';
    var name = extractXmlTag(block, 'displayname');
    if (!name) {
      var parts = itemPathClean.split('/');
      name = parts[parts.length - 1] || itemPathClean;
    }
    if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
    var sizeVal = parseInt(extractXmlTag(block, 'getcontentlength'), 10);
    if (isNaN(sizeVal) || sizeVal < 0 || isDir) sizeVal = 0;
    var modTime = extractXmlTag(block, 'getlastmodified');
    var fullUrl = encodeDavUrl(itemPath, isDir);
    items.push({
      id: fullUrl,
      name: name,
      size: sizeVal,
      isDir: isDir,
      modTime: modTime,
      path: itemPath,
      platform: 'jianguoyun'
    });
  }
  return { items: items };
}

function createFolder(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) return { ok: false, error: '请先配置坚果云 WebDAV 账号与应用密码' };
  var name = args && args.name ? String(args.name).trim() : '';
  if (!name) return { ok: false, error: '目录名称不能为空' };
  var parentPath = normalizeDavPath(args ? (args.parentId || args.dirId || args.path || '/') : '/');
  var fullPath = (parentPath === '/' ? '' : parentPath.replace(/\/+$/, '')) + '/' + name;
  try {
    var resp = host.http.request({
      url: encodeDavUrl(fullPath, true),
      method: 'MKCOL',
      headers: {
        'Authorization': cred.authHeader,
        'User-Agent': UA_DESKTOP
      },
      followRedirects: true,
      timeoutMillis: 15000,
      as: 'none'
    });
    if (!resp || (resp.status !== 201 && resp.status !== 200 && resp.status !== 204)) {
      return { ok: false, error: '坚果云新建目录失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function renameItem(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) return { ok: false, error: '请先配置坚果云 WebDAV 账号与应用密码' };
  var newName = args && (args.newName || args.name) ? String(args.newName || args.name).trim() : '';
  if (!newName) return { ok: false, error: '新名称不能为空' };
  var item = (args && args.item) || args || {};
  var rawSrc = String(item.path || item.id || item.url || '').trim();
  if (!rawSrc) return { ok: false, error: '缺少原文件路径' };
  var isDir = Boolean(item.isDir) || rawSrc.charAt(rawSrc.length - 1) === '/';
  var srcPath = normalizeDavPath(rawSrc).replace(/\/+$/, '');
  var slash = srcPath.lastIndexOf('/');
  var parent = slash > 0 ? srcPath.slice(0, slash) : '';
  var destPath = parent + '/' + newName;
  try {
    var resp = host.http.request({
      url: encodeDavUrl(srcPath, isDir),
      method: 'MOVE',
      headers: {
        'Authorization': cred.authHeader,
        'Destination': encodeDavUrl(destPath, isDir),
        'Overwrite': 'F',
        'User-Agent': UA_DESKTOP
      },
      followRedirects: true,
      timeoutMillis: 15000,
      as: 'none'
    });
    if (!resp || (resp.status !== 201 && resp.status !== 204 && resp.status !== 200)) {
      return { ok: false, error: '坚果云重命名失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function moveItems(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) return { ok: false, error: '请先配置坚果云 WebDAV 账号与应用密码' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: false, error: '请先选择要移动的文件或文件夹' };
  var destDir = normalizeDavPath(args ? (args.destParentId || args.destDirId || args.targetDirId || '/') : '/').replace(/\/+$/, '');
  try {
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var rawSrc = typeof it === 'string' ? it : String((it && (it.path || it.id || it.url)) || '');
      if (!rawSrc) continue;
      var isDir = (it && typeof it === 'object' && Boolean(it.isDir)) || rawSrc.charAt(rawSrc.length - 1) === '/';
      var srcPath = normalizeDavPath(rawSrc).replace(/\/+$/, '');
      var name = (it && typeof it === 'object' && it.name) ? String(it.name).trim() : '';
      if (!name) {
        var parts = srcPath.split('/');
        name = parts[parts.length - 1];
      }
      var destPath = (destDir || '') + '/' + name;
      var resp = host.http.request({
        url: encodeDavUrl(srcPath, isDir),
        method: 'MOVE',
        headers: {
          'Authorization': cred.authHeader,
          'Destination': encodeDavUrl(destPath, isDir),
          'Overwrite': 'T',
          'User-Agent': UA_DESKTOP
        },
        followRedirects: true,
        timeoutMillis: 15000,
        as: 'none'
      });
      if (!resp || (resp.status !== 201 && resp.status !== 204 && resp.status !== 200)) {
        return { ok: false, error: '坚果云移动失败（HTTP ' + (resp ? resp.status : 0) + '）' };
      }
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function deleteItems(args) {
  var cred = resolveDavAuth(args);
  if (!cred.authHeader) return { ok: false, error: '请先配置坚果云 WebDAV 账号与应用密码' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: true, error: '' };
  try {
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var rawTarget = typeof it === 'string' ? it : String((it && (it.path || it.id || it.url)) || '');
      if (!rawTarget) continue;
      var isDir = (it && typeof it === 'object' && Boolean(it.isDir)) || rawTarget.charAt(rawTarget.length - 1) === '/';
      var resp = host.http.request({
        url: encodeDavUrl(rawTarget, isDir),
        method: 'DELETE',
        headers: {
          'Authorization': cred.authHeader,
          'User-Agent': UA_DESKTOP
        },
        followRedirects: true,
        timeoutMillis: 15000,
        as: 'none'
      });
      if (!resp || (resp.status !== 204 && resp.status !== 200 && resp.status !== 202)) {
        return { ok: false, error: '坚果云删除失败（HTTP ' + (resp ? resp.status : 0) + '）' };
      }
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
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var path = String(ctx.path || ref.path || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ref.password || ref.pwd || '').trim();

  if (!shareUrl && !shareId && !path && !fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh;
  if (shareUrl || shareId) {
    var targetShare = shareUrl || ('https://www.jianguoyun.com/p/' + shareId);
    var res = resolveJianguoyunShare({ input: targetShare, password: pwd });
    var it = (res && res.items && res.items[0]) || null;
    if (it && it.url) {
      fresh = {
        url: it.url,
        fileName: it.name || name,
        size: it.size || 0,
        headers: it.headers || { 'User-Agent': UA_DESKTOP }
      };
    }
  } else {
    var davTarget = path && /^https?:\/\//i.test(path) ? path : (fid && /^https?:\/\//i.test(fid) ? fid : encodeDavUrl(path || fid, false));
    fresh = getDownloadUrl({ url: davTarget, name: name });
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
  id: 'jianguoyun',
  name: '坚果云',
  matchPatterns: [
    'https://www.jianguoyun.com/p/*',
    'https://jianguoyun.com/p/*',
    'https://dav.jianguoyun.com/dav/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'webdav', 'noSaveDirect', 'refresh_link'],
  loginSpec: {
    methods: ['webdav', 'password'],
    loginUrl: 'https://www.jianguoyun.com/#/safety',
    hint: '请填写坚果云邮箱账号与 WebDAV 应用专用密码（在「账户信息 → 安全选项 → 第三方应用管理」生成）'
  },
  resolveShare: resolveJianguoyunShare,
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
    if (!RE_JGY_SHARE.test(text) && !RE_JGY_DAV.test(text)) return null;
    try {
      var res = resolveJianguoyunShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      for (var i = 0; i < res.items.length; i++) {
        var it = res.items[i];
        if (!it || it.isDir || !it.url) continue;
        var digest = host.crypto.digest('SHA-256', it.url);
        out.push({
          url: it.url,
          fileName: sanitizeFileName(it.name) || 'jianguoyun_file',
          size: it.size || 0,
          headers: it.headers || { 'User-Agent': UA_DESKTOP },
          stableKey: 'jianguoyun-' + digest.hex.slice(0, 16),
          tags: { provider: 'jianguoyun', plugin: 'provider.jianguoyun' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('jianguoyun parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
