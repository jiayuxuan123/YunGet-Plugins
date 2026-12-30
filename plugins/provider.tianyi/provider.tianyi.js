/*
 * provider.tianyi - 天翼云盘跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐 YunGet Go 端 providers_external.go：
 *   - 分享解析：getShareInfoByCodeV2 / checkAccessCode / listShareDir
 *   - 文件直链：getFileDownloadUrl + FileTooLarge 时自动降级 H5 AppKey=600100422 MD5 签名链路
 *   - 可选账号凭证读取（仅在 host.capabilities() 包含 account 时访问）
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.tianyi', name: '天翼云盘', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var UA_MOBILE = 'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';
var APP_KEY_H5 = '600100422';

var RE_TIANYI_SHORT = /cloud\.189\.cn\/t\/([A-Za-z0-9]+)/i;
var RE_TIANYI_CODE = /cloud\.189\.cn\/web\/share\?[^#\s]*[?&]?code=([A-Za-z0-9]+)/i;
var RE_TIANYI_H5 = /h5\.cloud\.189\.cn\/share\.html#\/t\/([A-Za-z0-9]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|accessCode)=([A-Za-z0-9]{4,8})/i;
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

function unwrapCredential(raw) {
  var text = String(raw === undefined || raw === null ? '' : raw).trim();
  if (!text) return { cookie: '', browserId: '' };
  if (text.charAt(0) === '{') {
    try {
      var obj = JSON.parse(text);
      if (obj && typeof obj === 'object') {
        var c = String(obj.cookie || obj.Cookie || obj.secret || obj.token || '').trim();
        var b = String(obj.browserId || obj.browser_id || obj.BrowserId || '').trim();
        if (c) return { cookie: c, browserId: b };
      }
    } catch (e) {}
  }
  return { cookie: text, browserId: '' };
}

function getActiveCred() {
  if (!hasCapability('account') || !host.account || typeof host.account.getActive !== 'function') {
    return { cookie: '', browserId: '' };
  }
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return { cookie: '', browserId: '' };
    var raw = host.account.getSecret(active.id, 'cookie') ||
      host.account.getSecret(active.id, 'token') ||
      host.account.getSecret(active.id, 'secret') || '';
    return unwrapCredential(raw);
  } catch (e) {
    return { cookie: '', browserId: '' };
  }
}

function getActiveCookie() {
  return getActiveCred().cookie;
}

function extractShareCode(text) {
  var m = RE_TIANYI_SHORT.exec(text) || RE_TIANYI_H5.exec(text) || RE_TIANYI_CODE.exec(text);
  return m && m[1] ? m[1] : '';
}

function extractPassword(text, explicit) {
  if (explicit && String(explicit).trim()) return String(explicit).trim();
  var m = RE_PWD_TEXT.exec(text || '');
  if (m && m[1]) return m[1];
  m = RE_PWD_URL.exec(text || '');
  if (m && m[1] && m[1] !== extractShareCode(text)) return m[1];
  return '';
}

function md5Hex(s) {
  var r = host.crypto.digest('MD5', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
}

function tianyiSignature(params) {
  var keys = [];
  for (var k in params) {
    if (Object.prototype.hasOwnProperty.call(params, k)) keys.push(k);
  }
  keys.sort();
  var parts = [];
  for (var i = 0; i < keys.length; i++) {
    parts.push(keys[i] + '=' + params[keys[i]]);
  }
  return md5Hex(parts.join('&'));
}

function randomHex32() {
  try {
    var r = host.crypto.randomBytes(16);
    if (r && r.hex) return String(r.hex).toLowerCase();
  } catch (e) {}
  return md5Hex(String(host.time.now()) + ':tianyi');
}

function withNoCache(url) {
  var s = String(url || '');
  if (s.indexOf('noCache=') >= 0) return s;
  var sep = s.indexOf('?') >= 0 ? '&' : '?';
  return s + sep + 'noCache=0.' + String(host.time.now());
}

function httpGetJson(url, headers) {
  var resp = host.http.request({
    url: url,
    method: 'GET',
    headers: headers,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || resp.body === undefined || resp.body === null || String(resp.body) === '') {
    var stEmpty = resp ? (resp.status || 0) : 0;
    if (stEmpty === 401 || stEmpty === 403) {
      throw new Error('天翼云盘登录已过期，请重新登录');
    }
    if (stEmpty === 400) {
      throw new Error('天翼云盘登录态未生效（HTTP 400），请确认已在页面进入个人网盘后再点保存');
    }
    throw new Error('天翼云盘请求无响应（HTTP ' + stEmpty + '）');
  }
  var status = Number(resp.status) || 0;
  if (status === 401 || status === 403) {
    throw new Error('天翼云盘登录已过期，请重新登录');
  }
  try {
    return JSON.parse(String(resp.body));
  } catch (e) {
    if (status === 400) {
      throw new Error('天翼云盘登录态未生效（HTTP 400），请确认已在页面进入个人网盘后再点保存');
    }
    throw new Error('天翼云盘返回格式异常（HTTP ' + status + '）');
  }
}

function tianyiHeaders(cookie, browserId) {
  var bid = String(browserId || '').trim() || randomHex32();
  var h = {
    'Accept': 'application/json;charset=UTF-8',
    'Sign-Type': '1',
    'Origin': 'https://cloud.189.cn',
    'Referer': 'https://cloud.189.cn/',
    'X-Requested-With': 'XMLHttpRequest',
    'Browser-Id': bid,
    'User-Agent': UA_DESKTOP
  };
  if (cookie) h['Cookie'] = cookie;
  return h;
}

function normalizeTianyiUrl(raw) {
  var dl = String(raw || '').replace(/&amp;/g, '&').trim();
  if (dl.slice(0, 27).toLowerCase() === 'http://download.cloud.189.cn') {
    dl = 'https://' + dl.slice(7);
  }
  return dl;
}

function tianyiH5SignedDownload(cookie, fileId, browserId) {
  var headers = tianyiHeaders(cookie, browserId);
  var brief = httpGetJson(withNoCache('https://cloud.189.cn/api/portal/v2/getUserBriefInfo.action'), headers);
  var sessionKey = brief && brief.sessionKey ? String(brief.sessionKey) : '';
  if (!sessionKey) throw new Error('天翼大文件降级失败：缺少 sessionKey');

  var ts1 = String(host.time.now());
  var sig1 = tianyiSignature({ AppKey: APP_KEY_H5, Timestamp: ts1, sessionKey: sessionKey });
  var tokHeaders = tianyiHeaders(cookie, browserId);
  tokHeaders['AppKey'] = APP_KEY_H5;
  tokHeaders['Timestamp'] = ts1;
  tokHeaders['Signature'] = sig1;
  var tokResp = httpGetJson(
    'https://cloud.189.cn/api/open/oauth2/getAccessTokenBySsKey.action?sessionKey=' + encodeURIComponent(sessionKey),
    tokHeaders
  );
  var accessToken = tokResp && tokResp.accessToken ? String(tokResp.accessToken) : '';
  if (!accessToken) throw new Error('天翼大文件降级失败：获取 AccessToken 失败');

  var ts2 = String(host.time.now());
  var sig2 = tianyiSignature({ AccessToken: accessToken, Timestamp: ts2, fileId: String(fileId) });
  var dlResp = httpGetJson(
    'https://api.cloud.189.cn/open/file/getFileDownloadUrl.action?fileId=' + encodeURIComponent(String(fileId)),
    {
      'User-Agent': UA_MOBILE,
      'Accept': 'application/json;charset=UTF-8',
      'Origin': 'https://h5.cloud.189.cn',
      'Referer': 'https://h5.cloud.189.cn/',
      'AccessToken': accessToken,
      'Timestamp': ts2,
      'Signature': sig2,
      'Sign-Type': '1',
      'X-Request-ID': randomHex32()
    }
  );
  if (!dlResp || !dlResp.fileDownloadUrl) throw new Error('天翼大文件未返回下载地址');
  return normalizeTianyiUrl(dlResp.fileDownloadUrl);
}

function resolveTianyiShare(args) {
  var raw = readText(args);
  var shareCode = extractShareCode(raw);
  if (!shareCode) throw new Error('未识别到天翼云盘分享链接');
  var accessCode = extractPassword(raw, args && (args.password || args.pwd || args.accessCode));
  var cred = getTianyiCred(args);
  var headers = tianyiHeaders(cred.cookie, cred.browserId);

  var info = httpGetJson(
    'https://cloud.189.cn/api/open/share/getShareInfoByCodeV2.action?shareCode=' + encodeURIComponent(shareCode),
    headers
  );
  if (!info || (info.res_code !== undefined && Number(info.res_code) !== 0)) {
    throw new Error('天翼云盘分享信息获取失败：' + ((info && info.res_message) || '链接无效或已过期'));
  }

  var shareId = String(info.shareId || '');
  var shareMode = String(info.shareMode || '1');
  var isFolder = Boolean(info.isFolder);
  var fileId = String(info.fileId || '');
  var fileName = sanitizeFileName(info.fileName || shareCode) || shareCode;
  var fileSize = Number(info.fileSize) || 0;

  if (info.needAccessCode || shareMode === '1') {
    if (accessCode) {
      var chk = httpGetJson(
        'https://cloud.189.cn/api/open/share/checkAccessCode.action?shareCode=' + encodeURIComponent(shareCode) +
          '&accessCode=' + encodeURIComponent(accessCode),
        headers
      );
      if (chk && chk.shareId) shareId = String(chk.shareId);
    } else if (!shareId) {
      throw new Error('该天翼云盘分享需要访问码');
    }
  }

  if (!isFolder && fileId) {
    return {
      title: fileName,
      shareId: shareId || shareCode,
      isDir: false,
      items: [{
        id: fileId,
        name: fileName,
        size: fileSize,
        isDir: false,
        platform: 'tianyi',
        shareId: shareId || shareCode,
        shareToken: accessCode
      }]
    };
  }

  var items = [];
  var listUrl = 'https://cloud.189.cn/api/open/share/listShareDir.action?pageNum=1&pageSize=100' +
    '&fileId=' + encodeURIComponent(fileId || '-11') +
    '&shareDirFileId=' + encodeURIComponent(fileId || '-11') +
    '&isFolder=true&shareId=' + encodeURIComponent(shareId) +
    '&shareMode=' + encodeURIComponent(shareMode) +
    '&iconOption=5&orderBy=lastOpTime&descending=true' +
    (accessCode ? ('&accessCode=' + encodeURIComponent(accessCode)) : '');
  var listing = httpGetJson(listUrl, headers);
  if (!listing || (listing.res_code !== undefined && Number(listing.res_code) !== 0)) {
    throw new Error('天翼云盘目录获取失败：' + ((listing && listing.res_message) || '未知错误'));
  }
  var ao = listing.fileListAO || {};
  var folders = ao.folderList || [];
  for (var i = 0; i < folders.length; i++) {
    var d = folders[i];
    if (!d || !d.id) continue;
    items.push({
      id: String(d.id),
      name: sanitizeFileName(d.name) || String(d.id),
      size: 0,
      isDir: true,
      platform: 'tianyi',
      shareId: shareId,
      shareToken: accessCode
    });
  }
  var files = ao.fileList || [];
  for (var j = 0; j < files.length; j++) {
    var f = files[j];
    if (!f || !f.id) continue;
    items.push({
      id: String(f.id),
      name: sanitizeFileName(f.name) || String(f.id),
      size: Number(f.size) || 0,
      isDir: false,
      platform: 'tianyi',
      shareId: shareId,
      shareToken: accessCode
    });
  }
  return {
    title: fileName,
    shareId: shareId || shareCode,
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId)) throw new Error('天翼云盘缺少文件 id');
  var fileId = String(args.id || args.fileId);
  var cred = getTianyiCred(args);
  if (!cred.cookie) throw new Error('天翼云盘获取直链需要登录账号 Cookie');

  var u = withNoCache('https://cloud.189.cn/api/open/file/getFileDownloadUrl.action?fileId=' + encodeURIComponent(fileId));
  var out = httpGetJson(u, tianyiHeaders(cred.cookie, cred.browserId));
  var dl = out && out.fileDownloadUrl ? String(out.fileDownloadUrl) : '';
  var errCode = out && out.errorCode ? String(out.errorCode) : '';
  var resMsg = out && out.res_message ? String(out.res_message) : '';
  var mobile = false;
  if (!dl && (errCode.toLowerCase() === 'filetoolarge' || resMsg.indexOf('FileTooLarge') >= 0)) {
    dl = tianyiH5SignedDownload(cred.cookie, fileId, cred.browserId);
    mobile = true;
  }
  if (!dl) throw new Error('天翼云盘未返回下载地址（' + (resMsg || errCode || '未知原因') + '）');
  return {
    url: normalizeTianyiUrl(dl),
    fileName: sanitizeFileName(args.name || args.fileName || ''),
    headers: {
      'User-Agent': mobile ? UA_MOBILE : UA_DESKTOP,
      'Referer': mobile ? 'https://h5.cloud.189.cn/' : 'https://cloud.189.cn/'
    }
  };
}

// =========================================================================
// 个人网盘浏览与账号验证（对齐 login_verify.go / providers_external.go / NativeExternalDriveApis.kt）
// =========================================================================

function getTianyiCred(args) {
  if (args) {
    var explicitBrowserId = String(args.browserId || args.browser_id || '').trim();
    var candidates = [args.cookie, args.secret, args.token];
    for (var i = 0; i < candidates.length; i++) {
      if (candidates[i]) {
        var parsed = unwrapCredential(candidates[i]);
        if (parsed.cookie) {
          return {
            cookie: parsed.cookie,
            browserId: parsed.browserId || explicitBrowserId
          };
        }
      }
    }
    if (args.accountId && hasCapability('account') && host.account && typeof host.account.getSecret === 'function') {
      try {
        var acctRaw = host.account.getSecret(String(args.accountId), 'cookie') ||
          host.account.getSecret(String(args.accountId), 'token') ||
          host.account.getSecret(String(args.accountId), 'secret') || '';
        var parsedAcct = unwrapCredential(acctRaw);
        if (parsedAcct.cookie) {
          return {
            cookie: parsedAcct.cookie,
            browserId: parsedAcct.browserId || explicitBrowserId
          };
        }
      } catch (e) {}
    }
  }
  return getActiveCred();
}

function getTianyiCookie(args) {
  return getTianyiCred(args).cookie;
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

function hasPlausibleTianyiCookie(cookie) {
  var m = parseCookieMap(cookie);
  function has(k, minLen) {
    return String(m[k] || '').trim().length >= minLen;
  }
  return has('cookie_login_user', 10) ||
    has('login_user', 10) ||
    has('sessionid', 10) ||
    has('skey', 8) ||
    has('sson', 10);
}

function fetchTianyiAccountSnapshot(cred) {
  var browserId = cred.browserId || randomHex32();
  var headers = tianyiHeaders(cred.cookie, browserId);
  var endpoints = [
    { key: 'brief', url: 'https://cloud.189.cn/api/portal/v2/getUserBriefInfo.action' },
    { key: 'portal', url: 'https://cloud.189.cn/api/open/user/getUserInfoForPortal.action' },
    { key: 'sizeInfo', url: 'https://cloud.189.cn/api/portal/getUserSizeInfo.action?needClassification=true' }
  ];
  var results = {};
  var lastErr = '';
  for (var i = 0; i < endpoints.length; i++) {
    try {
      var res = httpGetJson(withNoCache(endpoints[i].url), headers);
      if (res && (res.res_code === undefined || Number(res.res_code) === 0)) {
        results[endpoints[i].key] = res;
      } else if (res && res.res_message) {
        lastErr = String(res.res_message);
      }
    } catch (e) {
      lastErr = e && e.message ? e.message : String(e);
    }
  }
  if (!results.brief && !results.portal && !results.sizeInfo) {
    try {
      var probe = httpGetJson(
        withNoCache('https://cloud.189.cn/api/open/file/listFiles.action?pageSize=1&pageNum=1&mediaType=0&folderId=-11'),
        headers
      );
      if (probe && (probe.res_code === undefined || Number(probe.res_code) === 0)) {
        results.probe = probe;
      } else if (probe && probe.res_message) {
        lastErr = String(probe.res_message);
      }
    } catch (e) {
      lastErr = e && e.message ? e.message : String(e);
    }
  }
  if (!results.brief && !results.portal && !results.sizeInfo && !results.probe) {
    return {
      ok: false,
      nickname: '',
      usedBytes: 0,
      totalBytes: 0,
      error: lastErr || '天翼云盘登录态无效或已过期，请确认已在页面进入个人网盘后再点保存'
    };
  }
  var portal = results.portal || null;
  var brief = results.brief || null;
  var sizeInfo = results.sizeInfo || null;
  var nick = String(
    (portal && portal.userExtResp && portal.userExtResp.nickName) ||
    (brief && brief.nickname) ||
    (brief && brief.loginName) ||
    (portal && portal.nickName) ||
    (portal && portal.loginName) ||
    ''
  ).trim() || '天翼云盘用户';
  var cap = sizeInfo && sizeInfo.cloudCapacityInfo ? sizeInfo.cloudCapacityInfo : null;
  var used = (cap && cap.usedSize !== undefined && Number(cap.usedSize) >= 0)
    ? Number(cap.usedSize)
    : (Number(portal && portal.size) || 0);
  var total = (cap && cap.totalSize !== undefined && Number(cap.totalSize) >= 0)
    ? Number(cap.totalSize)
    : (Number(portal && portal.capacity) || 0);
  return {
    ok: true,
    nickname: nick,
    usedBytes: used,
    totalBytes: total,
    browserId: browserId,
    error: ''
  };
}

function verifyAccount(args) {
  var cred = getTianyiCred(args);
  if (!hasPlausibleTianyiCookie(cred.cookie)) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '天翼云盘 Cookie 缺少有效的登录凭证' };
  }
  var snap = fetchTianyiAccountSnapshot(cred);
  return {
    ok: snap.ok,
    nickname: snap.nickname,
    usedBytes: snap.usedBytes,
    totalBytes: snap.totalBytes,
    error: snap.error
  };
}

function fetchQuota(args) {
  var cred = getTianyiCred(args);
  if (!cred.cookie) return { usedBytes: 0, totalBytes: 0 };
  var snap = fetchTianyiAccountSnapshot(cred);
  if (!snap.ok) return { usedBytes: 0, totalBytes: 0 };
  return { usedBytes: snap.usedBytes, totalBytes: snap.totalBytes };
}

function listDir(args) {
  var cred = getTianyiCred(args);
  if (!cred.cookie) throw new Error('请先在「网盘」页登录天翼云盘后再浏览文件');
  var fid = args ? String(args.dirId || args.parentId || '').trim() : '';
  if (!fid) fid = '-11';
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var headers = tianyiHeaders(cred.cookie, cred.browserId);
  var items = [];
  var seen = {};

  for (var page = 1; page <= 30; page++) {
    var u = 'https://cloud.189.cn/api/open/file/listFiles.action?pageSize=100&pageNum=' + page +
      '&mediaType=0&folderId=' + encodeURIComponent(fid) +
      '&iconOption=5&orderBy=lastOpTime&descending=true&noCache=0.' + String(host.time.now());
    var tr = httpGetJson(u, headers);
    if (!tr || (tr.res_code !== undefined && Number(tr.res_code) !== 0)) {
      throw new Error('天翼云盘目录失败：' + ((tr && tr.res_message) || '') + ' (' + (tr ? tr.res_code : 0) + ')');
    }
    var ao = tr.fileListAO || {};
    var folders = ao.folderList || [];
    var files = ao.fileList || [];
    var added = 0;

    for (var i = 0; i < folders.length; i++) {
      var d = folders[i];
      if (!d || d.id === undefined || d.id === null) continue;
      var did = String(d.id);
      if (!did || seen['d:' + did]) continue;
      seen['d:' + did] = true;
      added++;
      var dName = String(d.name || did);
      if (kw && dName.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: did,
        name: dName,
        size: 0,
        isDir: true,
        modTime: String(d.lastOpTime || ''),
        path: '',
        platform: 'tianyi'
      });
    }
    for (var j = 0; j < files.length; j++) {
      var f = files[j];
      if (!f || f.id === undefined || f.id === null) continue;
      var fidItem = String(f.id);
      if (!fidItem || seen['f:' + fidItem]) continue;
      seen['f:' + fidItem] = true;
      added++;
      var fName = String(f.name || fidItem);
      if (kw && fName.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: fidItem,
        name: fName,
        size: Number(f.size) || 0,
        isDir: false,
        modTime: String(f.lastOpTime || ''),
        path: '',
        platform: 'tianyi'
      });
    }
    if (folders.length + files.length === 0 || added === 0) break;
  }

  return { items: items };
}

function createFolder(args) {
  return { ok: false, error: '天翼云盘新建目录暂未支持' };
}

function renameItem(args) {
  return { ok: false, error: '天翼云盘重命名暂未支持' };
}

function moveItems(args) {
  return { ok: false, error: '天翼云盘移动文件暂未支持' };
}

function deleteItems(args) {
  return { ok: false, error: '天翼云盘批量删除暂未支持' };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid && !shareUrl && !shareId) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var cred = getTianyiCred({
    accountId: accountId,
    cookie: ctx.cookie,
    secret: ctx.secret,
    token: ctx.token,
    browserId: ctx.browserId || ref.browserId
  });
  if (!cred.cookie) {
    throw new Error('天翼云盘续链需要登录账号 Cookie，请先登录账号');
  }
  if (!fid && (shareUrl || shareId)) {
    var targetShare = shareUrl || ('https://cloud.189.cn/t/' + shareId);
    var shareRes = resolveTianyiShare({ url: targetShare, password: pwd, cookie: cred.cookie, browserId: cred.browserId });
    var items = (shareRes && shareRes.items) || [];
    for (var i = 0; i < items.length; i++) {
      if (items[i] && !items[i].isDir) {
        if (!name || items[i].name === name || items.length === 1) {
          fid = String(items[i].id || '');
          if (!name) name = String(items[i].name || '');
          break;
        }
      }
    }
    if (!fid) {
      throw new Error('分享中未找到目标文件，无法自动续链');
    }
  }
  var fresh = getDownloadUrl({
    id: fid,
    fileId: fid,
    name: name,
    cookie: cred.cookie,
    browserId: cred.browserId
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
    headers: fresh.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://cloud.189.cn/' },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'tianyi',
  name: '天翼云盘',
  matchPatterns: [
    'https://cloud.189.cn/t/*',
    'https://cloud.189.cn/web/share*',
    'https://h5.cloud.189.cn/share.html*'
  ],
  capabilities: ['share', 'drive', 'account', 'folderList', 'h5SignFallback', 'refresh_link'],
  loginSpec: {
    methods: ['cookie', 'webLogin'],
    loginUrl: 'https://cloud.189.cn/',
    cookieKeys: ['COOKIE_LOGIN_USER', 'SESSIONID', 'SKEY', 'SSON'],
    hint: '登录后自动提取 COOKIE_LOGIN_USER / SESSIONID Cookie'
  },
  resolveShare: resolveTianyiShare,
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
    if (!extractShareCode(text)) return null;
    try {
      var res = resolveTianyiShare({ input: text });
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
            fileName: sanitizeFileName(it.name) || 'tianyi_file',
            size: it.size || 0,
            headers: dl.headers || { 'User-Agent': UA_DESKTOP },
            stableKey: 'tianyi-' + digest.hex.slice(0, 16),
            tags: { provider: 'tianyi', plugin: 'provider.tianyi' }
          });
        } catch (e) {}
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('tianyi parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
