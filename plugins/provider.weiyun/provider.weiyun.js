plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.weiyun', name: '腾讯微云', version: '2.0.0', author: 'YunGet' });

var SITE_ORIGIN = 'https://www.weiyun.com';
var SITE_REFERER = 'https://www.weiyun.com/disk';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

var STORAGE_KEY = 'provider.weiyun.panel';
var panelState = {
  preferHttpsUrl: true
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
        if (saved.preferHttpsUrl !== undefined) panelState.preferHttpsUrl = Boolean(saved.preferHttpsUrl);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        preferHttpsUrl: panelState.preferHttpsUrl
      });
    }
  } catch (e) {}
}

loadPanelState();

function nowSec() {
  try {
    if (host && host.time && typeof host.time.now === 'function') {
      return Math.floor(Number(host.time.now()) / 1000);
    }
  } catch (e) {}
  return Math.floor(new Date().getTime() / 1000);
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
  if (cleaned === '') return 'weiyun_file.bin';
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
  var raw = String(args.cookie || args.secret || args.token || '').trim();
  if (!raw && hasPermission('account') && host.account && typeof host.account.getActive === 'function') {
    try {
      var active = host.account.getActive();
      if (active && active.id) {
        raw = String(
          host.account.getSecret(active.id, 'cookie') ||
          host.account.getSecret(active.id, 'session') ||
          host.account.getSecret(active.id, 'secret') || ''
        ).trim();
      }
    } catch (e) {}
  }
  return raw;
}

// DJB2 g_tk 算法（与 Go parser/providers_external.go 逐字节一致）
function weiyunGtk(cookie) {
  var cm = parseCookieMap(cookie);
  var wyc = String(cm['wyctoken'] || '').trim();
  if (wyc) return wyc;
  var key = String(cm['p_skey'] || cm['skey'] || '').trim();
  if (!key) return '5381';
  var h = 5381;
  for (var i = 0; i < key.length; i++) {
    // 使用 Math.imul 或 32 位整型避免 JS 浮点精度丢失
    h = (h + ((h << 5) | 0) + key.charCodeAt(i)) | 0;
  }
  return String(h & 0x7fffffff);
}

// 兼容 3 种 Cookie 登录态：weiyun_qq_openid/weiyun_wx_openid、openid+access_token、p_skey
function weiyunTokenInfo(cookie) {
  var cm = parseCookieMap(cookie);
  if (cm['weiyun_qq_openid'] || cm['weiyun_wx_openid']) {
    var m = { token_type: 3, login_key_type: 1540 };
    if (cm['weiyun_qq_openid']) m.qq_openid = cm['weiyun_qq_openid'];
    if (cm['weiyun_wx_openid']) m.openid = cm['weiyun_wx_openid'];
    return m;
  }
  if (cm['openid'] && cm['access_token']) {
    return {
      token_type: 1,
      openid: cm['openid'],
      open_appid: cm['wy_appid'] || '',
      access_token: cm['access_token'],
      login_key_type: 192,
      login_key_value: cm['access_token']
    };
  }
  return {
    token_type: 0,
    login_key_type: 27,
    login_key_value: cm['p_skey'] || '',
    openid: ''
  };
}

function asMap(v) {
  if (v && typeof v === 'object' && !Array.isArray(v)) return v;
  if (typeof v === 'string') {
    try {
      var parsed = JSON.parse(v);
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed;
    } catch (e) {}
  }
  return null;
}

function weiyunCall(protocol, name, cmd, body, cookie) {
  var info = weiyunTokenInfo(cookie);
  var gtk = weiyunGtk(cookie);
  var reqHeader = {
    seq: nowSec(),
    cmd: cmd,
    wx_openid: info.openid || '',
    qq_openid: info.qq_openid || '',
    user_flag: info.token_type,
    type: 1,
    appid: 30013,
    version: 3,
    major_version: 3,
    minor_version: 3,
    fix_version: 3
  };
  var innerReq = {
    ext_req_head: {
      token_info: info,
      language_info: { language_type: 2052 }
    }
  };
  innerReq['.weiyun.' + name + 'MsgReq_body'] = body || {};
  var payload = JSON.stringify({
    req_header: JSON.stringify(reqHeader),
    req_body: JSON.stringify({ ReqMsg_body: innerReq })
  });
  var u = SITE_ORIGIN + '/webapp/json/' + encodeURIComponent(protocol) + '/' + encodeURIComponent(name) +
    '?g_tk=' + encodeURIComponent(gtk) + '&cmd=' + String(cmd);
  var resp = host.http.request({
    url: u,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA,
      'Origin': SITE_ORIGIN,
      'Referer': SITE_REFERER
    },
    body: payload,
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp) throw new Error('腾讯微云网络请求失败');
  if (resp.status === 401 || resp.status === 403) {
    throw new Error('腾讯微云登录已过期，请重新登录');
  }
  var root = null;
  try { root = JSON.parse(String(resp.body || '')); } catch (e) {}
  if (!root || typeof root !== 'object') {
    throw new Error('腾讯微云响应解析失败（HTTP ' + resp.status + '）');
  }
  var env = asMap(root.data) || asMap(root.result) || root;
  var rspHeader = asMap(env.rsp_header);
  if (rspHeader && rspHeader.retcode !== undefined && Number(rspHeader.retcode) !== 0) {
    throw new Error('腾讯微云请求失败（' + String(rspHeader.retcode) + ' ' + String(rspHeader.retmsg || '') + '）');
  }
  var rspBody = asMap(env.rsp_body);
  if (!rspBody) return env;
  var msgBody = asMap(rspBody.RspMsg_body);
  if (!msgBody) return rspBody;
  var exact = asMap(msgBody['.weiyun.' + name + 'MsgRsp_body']) || asMap(msgBody['weiyun.' + name + 'MsgRsp_body']);
  if (exact) return exact;
  for (var k in msgBody) {
    if (Object.prototype.hasOwnProperty.call(msgBody, k) && k.slice(-11) === 'MsgRsp_body') {
      var found = asMap(msgBody[k]);
      if (found) return found;
    }
  }
  return msgBody;
}

function verifyAccount(args) {
  try {
    var cookie = resolveCookie(args);
    if (!cookie) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写腾讯微云 Cookie（需包含 p_skey / weiyun_qq_openid / access_token）' };
    }
    var info = weiyunCall('weiyunQdiskClient', 'DiskUserInfoGet', 2201, {
      is_get_weiyun_flag: false,
      is_get_photo_flag: false
    }, cookie);
    var mainDirKey = String(info.main_dir_key || '').trim();
    var userName = String(info.user_name || '').trim();
    var nick = String(info.nick_name || info.nickname || userName || '').trim();
    if (!mainDirKey && !userName) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '腾讯微云登录态无效或已过期' };
    }
    var usedBytes = Number(info.used_space || info.used_bytes || 0) || 0;
    var totalBytes = Number(info.total_space || info.total_bytes || 0) || 0;
    return {
      ok: true,
      nickname: nick || '腾讯微云账号',
      usedBytes: usedBytes,
      totalBytes: totalBytes,
      error: ''
    };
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
  if (!cookie) throw new Error('请先登录腾讯微云');
  var mainDir = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : '')).trim();
  if (!mainDir || mainDir === '/' || mainDir === '0') {
    var info = weiyunCall('weiyunQdiskClient', 'DiskUserInfoGet', 2201, {
      is_get_upload_flow_flag: false,
      is_get_high_speed_flow_info: false,
      is_get_weiyun_flag: false,
      is_get_space_clean_info: false,
      is_get_user_reward_info: false
    }, cookie);
    mainDir = String(info.main_dir_key || '').trim();
  }
  var kw = String(args.keyword || '').trim().toLowerCase();
  var items = [];
  var start = 0;
  var seen = {};
  for (var page = 0; page < 30; page++) {
    var res = weiyunCall('weiyunQdisk', 'DiskDirList', 2208, {
      get_type: 0,
      start: start,
      count: 500,
      sort_field: 2,
      reverse_order: false,
      get_abstract_url: true,
      dir_key: mainDir
    }, cookie);
    var addedTotal = 0;
    var addedFiles = 0;
    var dirs = res.dir_list || [];
    for (var i = 0; i < dirs.length; i++) {
      var d = dirs[i];
      if (!d) continue;
      var dk = String(d.dir_key || '').trim();
      var dn = String(d.dir_name || '').trim();
      if (!dk || !dn || seen['d:' + dk]) continue;
      seen['d:' + dk] = true;
      addedTotal++;
      if (kw && dn.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: dk,
        name: sanitizeFileName(dn),
        size: 0,
        isDir: true,
        platform: 'weiyun',
        parentId: mainDir
      });
    }
    var files = res.file_list || [];
    for (var j = 0; j < files.length; j++) {
      var f = files[j];
      if (!f) continue;
      var fid = String(f.file_id || '').trim();
      var fn = String(f.filename || '').trim();
      if (!fid || !fn || seen['f:' + fid]) continue;
      seen['f:' + fid] = true;
      addedTotal++;
      addedFiles++;
      if (kw && fn.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: fid,
        name: sanitizeFileName(fn),
        size: Number(f.file_size || 0) || 0,
        isDir: false,
        platform: 'weiyun',
        parentId: mainDir,
        path: mainDir
      });
    }
    var fv = res.finish_flag;
    var finished = fv === true || fv === 1 || fv === '1' || String(fv).toLowerCase() === 'true';
    if (finished || addedTotal === 0 || addedFiles === 0) break;
    start += addedFiles;
  }
  return { items: items };
}

function getDownloadLink(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录腾讯微云');
  var item = args.item && typeof args.item === 'object' ? args.item : args;
  var fileId = String(item.id || args.id || args.fileId || '').trim();
  if (!fileId) throw new Error('腾讯微云缺少 file_id');
  var pdirKey = String(item.path || item.parentId || args.path || args.parentId || '').trim();
  var fileName = String(item.name || args.name || '').trim();
  var res = weiyunCall('weiyunQdiskClient', 'DiskFileBatchDownload', 2402, {
    download_type: 0,
    file_list: [{ file_id: fileId, pdir_key: pdirKey, filename: fileName }]
  }, cookie);
  var arr = res.file_list || [];
  if (arr.length === 0 || !arr[0]) {
    throw new Error('腾讯微云未返回下载地址');
  }
  var fm = arr[0];
  var dl = panelState.preferHttpsUrl
    ? String(fm.https_download_url || fm.download_url || '')
    : String(fm.download_url || fm.https_download_url || '');
  if (!dl) throw new Error('腾讯微云未返回有效直链');
  var headers = {
    'User-Agent': DESKTOP_UA,
    'Referer': SITE_ORIGIN + '/'
  };
  var cn = String(fm.cookie_name || '').trim();
  var cv = String(fm.cookie_value || '').trim();
  if (cn && cv) {
    headers['Cookie'] = cn + '=' + cv;
  }
  return {
    url: dl,
    fileName: sanitizeFileName(fileName || fm.filename || ''),
    headers: headers
  };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var parentId = String(ctx.parentId || ctx.path || ref.parentId || ref.path || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadLink({
    item: { id: fid, path: parentId, parentId: parentId, name: name },
    cookie: ctx.cookie,
    secret: ctx.secret,
    token: ctx.token,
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
    size: Number(ctx.size || ref.size || 0),
    headers: fresh.headers || { 'User-Agent': DESKTOP_UA, 'Referer': SITE_ORIGIN + '/' },
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'weiyun',
  name: '腾讯微云',
  matchPatterns: [
    'https://www.weiyun.com/*',
    'https://share.weiyun.com/*'
  ],
  capabilities: ['drive', 'account', 'verifyAccount', 'quota', 'refresh_link'],
  loginSpec: {
    methods: ['cookie', 'webLogin'],
    webLoginUrl: 'https://www.weiyun.com/disk',
    credentialLabel: '腾讯微云 Cookie（兼容 p_skey / weiyun_qq_openid / access_token）'
  },
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  getDownloadLink: getDownloadLink,
  getDownloadUrl: getDownloadLink,
  onRefreshDownloadLink: onRefreshDownloadLink
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.weiyun.panel',
    slot: 'settings',
    title: '腾讯微云选项',
    render: function () {
      return [
        { key: 'h_weiyun', kind: 'heading', props: { text: '腾讯微云下载策略' } },
        { key: 'kv_weiyun_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / DJB2 g_tk' } },
        { key: 'sw_https', kind: 'switch', props: { fieldId: 'preferHttpsUrl', actionId: 'toggle_https', label: '优先使用 https_download_url 直链', checked: panelState.preferHttpsUrl } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_https' || id === 'preferHttpsUrl') {
        panelState.preferHttpsUrl = val !== undefined ? Boolean(val) : !panelState.preferHttpsUrl;
        savePanelState();
        return { preferHttpsUrl: panelState.preferHttpsUrl };
      }
      return null;
    }
  });
}
