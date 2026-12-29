plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.ctfile', name: '城通网盘', version: '2.0.0', author: 'YunGet' });

var WEBAPI_BASE = 'https://webapi.ctfile.com';
var API_V4_BASE = 'https://api.ctfile.com/v4/';
var REST_V1_BASE = 'https://rest.ctfile.com';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_CTFILE = /(?:^|[/.])(?:ctfile\.(?:com|net|cc|cn)|545c\.com|400gb\.com|pipipan\.com)\/(?:f|file)\/([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)*)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_FRAGMENT = /#([A-Za-z0-9]{4,6})$/;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

var STORAGE_KEY = 'provider.ctfile.panel';
var panelState = {
  preferWebV4: true
};

var v4TokenCache = {};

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
        if (saved.preferWebV4 !== undefined) panelState.preferWebV4 = Boolean(saved.preferWebV4);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        preferWebV4: panelState.preferWebV4
      });
    }
  } catch (e) {}
}

loadPanelState();

function nowMs() {
  try {
    if (host && host.time && typeof host.time.now === 'function') return Number(host.time.now());
  } catch (e) {}
  return new Date().getTime();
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
  if (cleaned === '') return 'ctfile_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

function parseCookieMap(cookieHeader) {
  var out = {};
  var parts = String(cookieHeader || '').split(';');
  for (var i = 0; i < parts.length; i++) {
    var kv = parts[i].trim();
    var eq = kv.indexOf('=');
    if (eq <= 0) continue;
    var k = kv.slice(0, eq).trim().toLowerCase();
    var v = kv.slice(eq + 1).trim();
    if (k && v) out[k] = v;
  }
  return out;
}

function resolveCookie(args) {
  args = args || {};
  var raw = String(args.cookie || args.session || args.secret || args.token || '').trim();
  if (!raw && hasPermission('account') && host.account && typeof host.account.getActive === 'function') {
    try {
      var active = host.account.getActive();
      if (active && active.id) {
        raw = String(
          host.account.getSecret(active.id, 'cookie') ||
          host.account.getSecret(active.id, 'session') ||
          host.account.getSecret(active.id, 'secret') ||
          host.account.getSecret(active.id, 'token') || ''
        ).trim();
      }
    } catch (e) {}
  }
  return raw;
}

function isCtfileWebV4(cookie) {
  if (!panelState.preferWebV4) return false;
  return Boolean(String(parseCookieMap(cookie)['ctfile_session'] || '').trim());
}

function extractShareInfo(text, manualPwd) {
  var raw = String(text || '').trim();
  var m = RE_CTFILE.exec(raw);
  if (!m || !m[1]) return null;
  var pwd = manualPwd ? String(manualPwd).trim() : '';
  if (!pwd) {
    var mp = RE_PWD_URL.exec(raw) || RE_PWD_FRAGMENT.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (mp && mp[1]) pwd = mp[1];
  }
  return {
    fileCode: m[1],
    password: pwd,
    rawUrl: raw.indexOf('http') === 0 ? raw : ('https://url.ctfile.com/f/' + m[1])
  };
}

function httpJson(opts) {
  var resp = host.http.request({
    url: opts.url,
    method: opts.method || 'GET',
    headers: opts.headers || { 'User-Agent': DESKTOP_UA, 'Referer': 'https://www.ctfile.com/' },
    body: opts.body,
    followRedirects: opts.followRedirects !== false,
    timeoutMillis: opts.timeoutMillis || 15000,
    maxBytes: opts.maxBytes || 4194304,
    as: 'text'
  });
  var data = {};
  if (resp && resp.body) {
    try { data = JSON.parse(String(resp.body)); } catch (e) {}
  }
  return { resp: resp, data: data };
}

function ctfileV4Token(cookie, force) {
  var now = nowMs();
  if (!force && v4TokenCache[cookie] && now < v4TokenCache[cookie].expiresAt) {
    return v4TokenCache[cookie].token;
  }
  var r = httpJson({
    url: API_V4_BASE + 'user/auth/exchange-token',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Cookie': cookie,
      'Referer': 'https://my.ctfile.com/',
      'User-Agent': DESKTOP_UA,
      'Accept-Language': 'zh-CN'
    },
    body: '{"rotate_token":false}'
  });
  var out = r.data || {};
  var status = r.resp ? r.resp.status : 0;
  if (status === 401 || Number(out.code) === 401) {
    throw new Error('城通登录已过期，请重新登录');
  }
  var tok = String((out.data && out.data.token) || out.token || '').trim();
  if (status >= 400 || Number(out.code) !== 200 || !tok) {
    throw new Error('城通换取令牌失败：' + String(out.message || '') + ' (' + String(out.code !== undefined ? out.code : status) + ')');
  }
  var ttl = Number(out.data && out.data.expires_in) || 900;
  if (ttl < 60) ttl = 900;
  v4TokenCache[cookie] = {
    token: tok,
    expiresAt: now + (ttl - 30) * 1000
  };
  return tok;
}

function ctfileV4Post(cookie, apiPath, body) {
  var payload = JSON.stringify(body || {});
  for (var attempt = 0; attempt < 2; attempt++) {
    var tok = ctfileV4Token(cookie, attempt > 0);
    var r = httpJson({
      url: API_V4_BASE + apiPath,
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': 'Bearer ' + tok,
        'Referer': 'https://my.ctfile.com/',
        'User-Agent': DESKTOP_UA,
        'Accept-Language': 'zh-CN'
      },
      body: payload
    });
    var out = r.data || {};
    var status = r.resp ? r.resp.status : 0;
    var code = out.code !== undefined ? Number(out.code) : 0;
    if ((status === 401 || code === 401) && attempt === 0) {
      delete v4TokenCache[cookie];
      continue;
    }
    if (status >= 400 || code !== 200) {
      throw new Error('城通请求失败：' + String(out.message || '') + ' (' + String(code || status) + ')');
    }
    if (out.data && typeof out.data === 'object' && !Array.isArray(out.data)) {
      for (var k in out.data) {
        if (Object.prototype.hasOwnProperty.call(out.data, k)) {
          out[k] = out.data[k];
        }
      }
    }
    return out;
  }
  throw new Error('城通登录已过期，请重新登录');
}

function ctfileV4DefaultWorkspace(cookie) {
  var res = ctfileV4Post(cookie, 'workspace/manage/list', { start: 0, pagesize: 100 });
  var arr = res.workspaces || [];
  var fallback = '';
  for (var i = 0; i < arr.length; i++) {
    var m = arr[i];
    if (!m || typeof m !== 'object') continue;
    var id = String(m.id || '').trim();
    if (!id) continue;
    if (!fallback) fallback = id;
    if (m.is_default === true) return id;
  }
  if (!fallback) throw new Error('城通账号暂无可访问的存储空间');
  return fallback;
}

function resolveShare(args) {
  args = args || {};
  var raw = readInput(args);
  var info = extractShareInfo(raw, args.password || args.pwd || '');
  if (!info) throw new Error('未识别到城通网盘分享链接');
  var cookie = resolveCookie(args);
  var headers = {
    'User-Agent': DESKTOP_UA,
    'Referer': 'https://www.ctfile.com/'
  };
  if (cookie) headers['Cookie'] = cookie;

  var q = 'path=f&f=' + encodeURIComponent(info.fileCode) +
    '&passcode=' + encodeURIComponent(info.password || '') +
    '&url=' + encodeURIComponent(info.rawUrl);
  var r = httpJson({
    url: WEBAPI_BASE + '/getfile.php?' + q,
    method: 'GET',
    headers: headers
  });
  var cr = r.data || {};
  var fileObj = cr.file || {};
  var errType = String(fileObj.error_type || '');
  if (Number(cr.code) === 423 || errType.indexOf('captcha_') === 0) {
    throw new Error('此城通分享需要网页安全验证（验证码），请在浏览器打开确认后重试');
  }
  if (cr.code !== undefined && Number(cr.code) !== 200 && Number(cr.code) !== 0) {
    throw new Error('城通分享失败：' + String(fileObj.message || cr.message || '') + ' (' + String(cr.code) + ')');
  }
  var fileId = String(fileObj.file_id || '').trim();
  var fileName = sanitizeFileName(fileObj.file_name || info.fileCode);
  var fileSize = Number(fileObj.file_size_bytes || 0) || 0;
  var userId = String(fileObj.userid || '').trim();
  var fileChk = String(fileObj.file_chk || '').trim();
  var startTime = Number(fileObj.start_time || 0) || 0;
  var waitSeconds = Number(fileObj.wait_seconds || 0) || 0;

  var dlUrl = '';
  if (userId && fileChk && waitSeconds <= 60) {
    if (waitSeconds > 0 && host && host.time && typeof host.time.sleep === 'function') {
      try { host.time.sleep(waitSeconds * 1000); } catch (e) {}
    }
    var dq = 'uid=' + encodeURIComponent(userId) +
      '&fid=' + encodeURIComponent(fileId) +
      '&file_chk=' + encodeURIComponent(fileChk) +
      '&start_time=' + encodeURIComponent(String(startTime)) +
      '&wait_seconds=' + encodeURIComponent(String(waitSeconds));
    var r2 = httpJson({
      url: WEBAPI_BASE + '/get_down_url.php?' + dq,
      method: 'GET',
      headers: headers
    });
    var dr = r2.data || {};
    dlUrl = String(dr.download_url || dr.downurl || '');
  }

  return {
    title: fileName,
    shareId: info.fileCode,
    isDir: false,
    items: [{
      id: 'f' + fileId,
      name: fileName,
      size: fileSize,
      isDir: false,
      url: dlUrl,
      platform: 'ctfile',
      shareId: info.fileCode,
      headers: {
        'User-Agent': DESKTOP_UA,
        'Referer': 'https://www.ctfile.com/'
      }
    }]
  };
}

function verifyAccount(args) {
  try {
    var cookie = resolveCookie(args);
    if (!cookie) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写城通网盘 Cookie（ctfile_session 或 pubcookie）' };
    }
    if (isCtfileWebV4(cookie)) {
      var prof = ctfileV4Post(cookie, 'user/profile/info', {});
      var nick = String(prof.nick_name || prof.display_name || prof.username || '城通网盘账号').trim();
      var usedBytes = Number(prof.used_space || prof.storage_used || 0) || 0;
      var totalBytes = Number(prof.total_space || prof.storage_limit || 0) || 0;
      return { ok: true, nickname: nick || '城通网盘账号', usedBytes: usedBytes, totalBytes: totalBytes, error: '' };
    }
    var cm = parseCookieMap(cookie);
    var session = cm['pubcookie'] || cookie;
    var r = httpJson({
      url: REST_V1_BASE + '/v1/public/file/list',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Cookie': cookie,
        'Referer': 'https://www.ctfile.com/',
        'User-Agent': DESKTOP_UA
      },
      body: JSON.stringify({ session: session, folder_id: 'd0', reload: false })
    });
    var cr = r.data || {};
    var status = r.resp ? r.resp.status : 0;
    if (status < 200 || status >= 300 || (Number(cr.code) !== 200 && Number(cr.code) !== 0)) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '城通登录态无效或已过期' };
    }
    return { ok: true, nickname: '城通网盘账号', usedBytes: 0, totalBytes: 0, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  var res = verifyAccount(args);
  if (!res.ok) throw new Error(res.error);
  return { usedBytes: res.usedBytes, totalBytes: res.totalBytes };
}

function listDir(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录城通网盘');
  var folderID = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : 'd0')).trim() || 'd0';
  var kw = String(args.keyword || '').trim().toLowerCase();

  if (isCtfileWebV4(cookie)) {
    var wsID = String(args.workspaceId || args.shareId || '').trim() || ctfileV4DefaultWorkspace(cookie);
    var items = [];
    var start = 0;
    for (var page = 0; page < 30; page++) {
      var res = ctfileV4Post(cookie, 'file/browse/list', {
        workspace_id: wsID,
        folder_id: folderID,
        start: start,
        pagesize: 100,
        orderby: 'old'
      });
      var rows = res.results || [];
      for (var i = 0; i < rows.length; i++) {
        var m = rows[i];
        if (!m || typeof m !== 'object') continue;
        var id = String(m.fid || m.key || '').trim();
        var name = String(m.name || '').trim();
        if (!id || !name) continue;
        if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
        items.push({
          id: id,
          name: sanitizeFileName(name),
          size: Number(m.size || 0) || 0,
          isDir: id.charAt(0) === 'd',
          platform: 'ctfile',
          parentId: folderID,
          shareId: wsID
        });
      }
      var total = res.totalNum !== undefined ? Number(res.totalNum) : -1;
      if (rows.length === 0 || (total >= 0 && items.length >= total)) break;
      start += rows.length;
    }
    return { items: items };
  }

  // OpenAPI v1 回退
  var cm = parseCookieMap(cookie);
  var session = cm['pubcookie'] || cookie;
  var r = httpJson({
    url: REST_V1_BASE + '/v1/public/file/list',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA,
      'Referer': 'https://www.ctfile.com/'
    },
    body: JSON.stringify({ session: session, folder_id: folderID, reload: true })
  });
  var cr = r.data || {};
  if (Number(cr.code) !== 0 && Number(cr.code) !== 200) {
    throw new Error('城通目录失败：' + String(cr.message || '') + ' (' + String(cr.code || 0) + ')');
  }
  var results = cr.results || [];
  var out = [];
  for (var j = 0; j < results.length; j++) {
    var f = results[j];
    if (!f || !f.key || !f.name) continue;
    var fname = String(f.name);
    if (kw && fname.toLowerCase().indexOf(kw) < 0) continue;
    var fkey = String(f.key);
    out.push({
      id: fkey,
      name: sanitizeFileName(fname),
      size: Number(f.size || 0) || 0,
      isDir: fkey.charAt(0) === 'd' || f.icon === 'folder',
      platform: 'ctfile',
      parentId: folderID
    });
  }
  return { items: out };
}

function getDownloadLink(args) {
  args = args || {};
  var item = args.item && typeof args.item === 'object' ? args.item : args;
  if (item.url && /^https?:\/\//i.test(String(item.url))) {
    return {
      url: String(item.url),
      fileName: sanitizeFileName(item.name || args.name || ''),
      headers: item.headers || { 'User-Agent': DESKTOP_UA, 'Referer': 'https://www.ctfile.com/' }
    };
  }
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('城通网盘获取个人文件直链需要登录 Cookie');
  var itemId = String(item.id || args.id || args.fileId || '').trim();
  if (!itemId) throw new Error('城通网盘缺少文件 id');

  if (isCtfileWebV4(cookie)) {
    var wsID = String(item.shareId || args.workspaceId || args.shareId || '').trim() || ctfileV4DefaultWorkspace(cookie);
    var res = ctfileV4Post(cookie, 'file/browse/fetch-url', {
      workspace_id: wsID,
      file_id: itemId
    });
    var dl = String(res.download_url || '').trim();
    if (!dl) throw new Error('城通未返回有效下载地址');
    return {
      url: dl,
      fileName: sanitizeFileName(item.name || args.name || ''),
      headers: { 'User-Agent': DESKTOP_UA, 'Referer': 'https://my.ctfile.com/' }
    };
  }

  // OpenAPI v1 回退
  var cm = parseCookieMap(cookie);
  var session = cm['pubcookie'] || cookie;
  var cleanID = itemId.replace(/^f/, '');
  var r = httpJson({
    url: REST_V1_BASE + '/v1/public/file/fetch_url',
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA,
      'Referer': 'https://www.ctfile.com/'
    },
    body: JSON.stringify({ session: session, file_id: cleanID })
  });
  var out = r.data || {};
  var dlUrl = String(out.download_url || out.downurl || '').trim();
  if (!dlUrl) throw new Error('城通网盘未返回下载地址');
  return {
    url: dlUrl,
    fileName: sanitizeFileName(item.name || args.name || ''),
    headers: { 'User-Agent': DESKTOP_UA, 'Referer': 'https://www.ctfile.com/' }
  };
}

plugin.registerCloudProvider({
  id: 'ctfile',
  name: '城通网盘',
  matchPatterns: [
    'https://ctfile.com/f/*',
    'https://ctfile.com/file/*',
    'https://*.ctfile.com/f/*',
    'https://*.ctfile.com/file/*',
    'https://ctfile.net/f/*',
    'https://*.ctfile.net/f/*',
    'https://ctfile.cc/f/*',
    'https://*.ctfile.cc/f/*',
    'https://*.545c.com/f/*',
    'https://*.400gb.com/f/*',
    'https://*.pipipan.com/f/*'
  ],
  capabilities: ['share', 'drive', 'account', 'verifyAccount', 'quota', 'webV4'],
  loginSpec: {
    methods: ['cookie', 'webLogin'],
    webLoginUrl: 'https://my.ctfile.com/',
    credentialLabel: '城通网盘 Cookie（ctfile_session 或 pubcookie）'
  },
  resolveShare: resolveShare,
  getDownloadLink: getDownloadLink,
  getDownloadUrl: getDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir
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
        if (it.isDir || !it.url) continue;
        var digest = host.crypto.digest('SHA-256', 'ctfile:' + it.id + ':' + info.fileCode);
        out.push({
          url: it.url,
          fileName: sanitizeFileName(it.name),
          headers: it.headers,
          stableKey: 'ctfile-' + digest.hex.slice(0, 16),
          tags: { provider: 'ctfile', plugin: 'provider.ctfile' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      if (host && host.log) host.log.warn('ctfile parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.ctfile.panel',
    slot: 'settings',
    title: '城通网盘选项',
    render: function () {
      return [
        { key: 'h_ctfile', kind: 'heading', props: { text: '城通网盘下载策略' } },
        { key: 'kv_ctfile_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / Web v4 + OpenAPI v1' } },
        { key: 'sw_v4', kind: 'switch', props: { fieldId: 'preferWebV4', actionId: 'toggle_v4', label: '检测到 ctfile_session 时优先使用 Web v4', checked: panelState.preferWebV4 } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_v4' || id === 'preferWebV4') {
        panelState.preferWebV4 = val !== undefined ? Boolean(val) : !panelState.preferWebV4;
        savePanelState();
        return { preferWebV4: panelState.preferWebV4 };
      }
      return null;
    }
  });
}
