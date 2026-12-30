plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.uc', name: 'UC网盘', version: '2.1.1', author: 'YunGet' });

var API_BASE = 'https://pc-api.uc.cn';
var SITE_ORIGIN = 'https://drive.uc.cn';
var SITE_REFERER = 'https://drive.uc.cn/';
var FAST_ORIGIN = 'https://fast.uc.cn';
var FAST_REFERER = 'https://fast.uc.cn/';
var PR = 'UCBrowser';
var DOWNLOAD_ENDPOINT = API_BASE + '/1/clouddrive/file/download?pr=UCBrowser&fr=pc&sys=win32&ve=1.6.1';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
var UC_DOWNLOAD_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) uc-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 Safari/537.36 Channel/pckk_other_ch';
var TEMP_SAVE_DIR = 'YunGet临时转存';
var RE_SHARE = /drive\.uc\.cn\/s\/([A-Za-z0-9]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

var STORAGE_KEY = 'provider.uc.panel';
var panelState = {
  autoCleanupTemp: true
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
        if (saved.autoCleanupTemp !== undefined) panelState.autoCleanupTemp = Boolean(saved.autoCleanupTemp);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        autoCleanupTemp: panelState.autoCleanupTemp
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
  if (cleaned === '') return 'uc_file.bin';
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
  var m = RE_SHARE.exec(raw);
  if (!m) return null;
  var pwd = manualPwd ? String(manualPwd).trim() : '';
  if (!pwd) {
    var mp = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (mp) pwd = mp[1];
  }
  return { shareId: m[1], password: pwd, rawUrl: 'https://drive.uc.cn/s/' + m[1] };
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

function hasPlausibleCookie(cookieHeader) {
  var m = parseCookieMap(cookieHeader);
  return (m['__pus'] || '').length >= 8 && (m['__puus'] || '').length >= 8;
}

function getSetCookies(resp) {
  if (!resp) return [];
  if (resp.headersList) {
    for (var k in resp.headersList) {
      if (k.toLowerCase() === 'set-cookie' && resp.headersList[k]) return resp.headersList[k];
    }
  }
  if (resp.headers) {
    for (var hk in resp.headers) {
      if (hk.toLowerCase() === 'set-cookie' && resp.headers[hk]) return [String(resp.headers[hk])];
    }
  }
  return [];
}

function mergeSetCookies(baseCookie, setCookies) {
  if (!setCookies || setCookies.length === 0) return String(baseCookie || '');
  var order = [];
  var vals = {};
  function add(k, v) {
    k = String(k || '').trim();
    v = String(v || '').trim();
    if (!k || !v) return;
    if (vals[k] === undefined) order.push(k);
    vals[k] = v;
  }
  var baseParts = String(baseCookie || '').split(';');
  for (var i = 0; i < baseParts.length; i++) {
    var eq = baseParts[i].indexOf('=');
    if (eq > 0) add(baseParts[i].slice(0, eq), baseParts[i].slice(eq + 1));
  }
  for (var j = 0; j < setCookies.length; j++) {
    var first = String(setCookies[j] || '').split(';')[0].trim();
    var seq = first.indexOf('=');
    if (seq > 0) add(first.slice(0, seq), first.slice(seq + 1));
  }
  var out = [];
  for (var idx = 0; idx < order.length; idx++) {
    out.push(order[idx] + '=' + vals[order[idx]]);
  }
  return out.join('; ');
}

function resolveCookie(args) {
  if (args && args.cookie) return String(args.cookie).trim();
  if (args && args.token) return String(args.token).trim();
  if (args && args.secret) return String(args.secret).trim();
  if (!hasPermission('account')) return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || '').trim();
  } catch (e) {
    return '';
  }
}

function friendlyUCMessage(raw) {
  var msg = String(raw || '').trim();
  if (!msg) return '请求失败';
  var low = msg.toLowerCase();
  if (low.indexOf('no token') >= 0 || low.indexOf('invalid token') >= 0 ||
      low.indexOf('token expired') >= 0 || low.indexOf('require login') >= 0 ||
      low.indexOf('not login') >= 0 || low.indexOf('unauthorized') >= 0) {
    return 'UC 网盘未登录或登录令牌已失效，请重新登录 UC 账号后重试';
  }
  if (low.indexOf('invalid passcode') >= 0 || low.indexOf('passcode error') >= 0) {
    return '提取码错误，请核对后重试';
  }
  if (low.indexOf('share not exist') >= 0 || low.indexOf('share expired') >= 0) {
    return '该 UC 分享链接已失效或已被取消';
  }
  return msg;
}

function isSpaceFullMessage(msg) {
  var low = String(msg || '').toLowerCase();
  var kws = ['32003', '空间不足', '空间已满', '容量不足', '容量已满', 'not enough space', 'space full', 'capacity'];
  for (var i = 0; i < kws.length; i++) {
    if (low.indexOf(kws[i]) >= 0) return true;
  }
  return false;
}

function isAllowedHttps(url) {
  return typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://';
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

function baseHeaders(ua, cookie, origin, referer) {
  var h = { 'User-Agent': ua, 'Origin': origin || SITE_ORIGIN, 'Referer': referer || SITE_REFERER };
  if (cookie) h['Cookie'] = cookie;
  return h;
}

function deleteTempDir(cookie, fidToClean, baseDirFid) {
  if (!cookie || !fidToClean) return;
  var delUrl = API_BASE + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc&uc_param_str=';
  var delHeaders = baseHeaders(UC_DOWNLOAD_UA, cookie);
  delHeaders['Content-Type'] = 'application/json';
  try {
    httpJson({
      url: delUrl,
      method: 'POST',
      headers: delHeaders,
      body: JSON.stringify({ action_type: 2, filelist: [fidToClean], exclude_fids: [] })
    });
    if (baseDirFid && baseDirFid !== fidToClean) {
      var chkUrl = API_BASE + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(baseDirFid) + '&_page=1&_size=10';
      var chk = httpJson({ url: chkUrl, method: 'GET', headers: baseHeaders(UC_DOWNLOAD_UA, cookie) });
      var list = chk.data && chk.data.data && chk.data.data.list;
      if (list && list.length === 0) {
        httpJson({
          url: delUrl,
          method: 'POST',
          headers: delHeaders,
          body: JSON.stringify({ action_type: 2, filelist: [baseDirFid], exclude_fids: [] })
        });
      }
    }
  } catch (e) {}
}

function createFolder(cookie, pdirFid, name) {
  var h = baseHeaders(UC_DOWNLOAD_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/file?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ pdir_fid: pdirFid, file_name: name, dir_path: '', dir_init_lock: false })
  });
  var fid = r.data && r.data.data && r.data.data.fid;
  return fid ? String(fid).trim() : '';
}

function scheduleTempCleanup(_fn) {
  // 统一交由下次 ensureTempDir 惰性清理超过 30 分钟的旧临时目录，避免同步删除导致慢速大文件直链 404/403
}

function lazyCleanupOldTempSubDirs(cookie, baseDirFid) {
  if (!panelState.autoCleanupTemp || !baseDirFid || baseDirFid === '0') return;
  try {
    var now = new Date().getTime();
    var chkUrl = API_BASE + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(baseDirFid) + '&_page=1&_size=100';
    var chk = httpJson({ url: chkUrl, method: 'GET', headers: baseHeaders(UC_DOWNLOAD_UA, cookie) });
    var list = (chk.data && chk.data.data && chk.data.data.list) || [];
    var staleFids = [];
    for (var i = 0; i < list.length; i++) {
      var it = list[i];
      if (!it || !it.fid) continue;
      var m = /^tr_(\d{10,})$/.exec(String(it.file_name || ''));
      if (m) {
        var createdAt = parseInt(m[1], 10);
        if (!isNaN(createdAt) && (now - createdAt) >= 1800000) {
          staleFids.push(String(it.fid));
        }
      }
    }
    if (staleFids.length > 0) {
      var delHeaders = baseHeaders(UC_DOWNLOAD_UA, cookie);
      delHeaders['Content-Type'] = 'application/json';
      httpJson({
        url: API_BASE + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc',
        method: 'POST',
        headers: delHeaders,
        body: JSON.stringify({ action_type: 2, filelist: staleFids, exclude_fids: [] })
      });
    }
  } catch (e) {}
}

function ensureTempDir(cookie) {
  var listUrl = API_BASE + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=0&_page=1&_size=100&_sort=file_type:asc,updated_at:desc';
  var baseDirFid = '';
  try {
    var lr = httpJson({ url: listUrl, method: 'GET', headers: baseHeaders(UC_DOWNLOAD_UA, cookie) });
    var list = (lr.data && lr.data.data && lr.data.data.list) || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i] && list[i].dir && list[i].file_name === TEMP_SAVE_DIR && list[i].fid) {
        baseDirFid = String(list[i].fid);
        break;
      }
    }
  } catch (e) {}
  if (!baseDirFid) {
    baseDirFid = createFolder(cookie, '0', TEMP_SAVE_DIR) || '0';
  } else {
    lazyCleanupOldTempSubDirs(cookie, baseDirFid);
  }
  var subDirFid = '';
  if (baseDirFid && baseDirFid !== '0') {
    subDirFid = createFolder(cookie, baseDirFid, 'tr_' + String(new Date().getTime()));
  }
  return { baseDirFid: baseDirFid, subDirFid: subDirFid };
}

function saveShareFile(cookie, shareId, stoken, fid, fidToken, toPdirFid) {
  var h = baseHeaders(UC_DOWNLOAD_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/share/sharepage/save?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({
      pwd_id: shareId,
      stoken: stoken,
      pdir_fid: '0',
      to_pdir_fid: toPdirFid,
      fid_list: [fid],
      fid_token_list: [fidToken],
      scene: 'link'
    })
  });
  var d = r.data || {};
  var taskId = d.data && d.data.task_id;
  if (!taskId) throw new Error('code=' + (d.code || 0) + ' ' + friendlyUCMessage(d.message));
  return String(taskId);
}

function pollTask(cookie, taskId) {
  var url = API_BASE + '/1/clouddrive/task?pr=' + PR + '&fr=pc&task_id=' + encodeURIComponent(taskId) + '&retry_index=0';
  for (var i = 0; i < 15; i++) {
    var r = httpJson({ url: url, method: 'GET', headers: baseHeaders(UC_DOWNLOAD_UA, cookie) });
    var tr = r.data || {};
    var td = tr.data || {};
    var finished = (td.finished_at && td.finished_at > 0) || td.status === 2 || td.task_status === 2;
    var topFids = td.save_as && td.save_as.save_as_top_fids;
    if (finished && topFids && topFids.length > 0 && topFids[0]) {
      return String(topFids[0]);
    }
    if (td.status === 3 || td.task_status === 3) {
      throw new Error('转存任务失败：' + friendlyUCMessage(tr.message));
    }
    if (hasPermission('time')) {
      try { host.time.sleep(600); } catch (e) {}
    }
  }
  throw new Error('等待 UC 转存超时');
}

function resolveShare(args) {
  args = args || {};
  var info = extractShareInfo(args.url || args.shareId || '', args.password || args.passcode || args.pwd || '');
  if (!info && args.shareId) {
    info = { shareId: String(args.shareId).trim(), password: String(args.password || args.passcode || args.pwd || '').trim(), rawUrl: 'https://drive.uc.cn/s/' + String(args.shareId).trim() };
  }
  if (!info) throw new Error('未识别到有效的 UC 网盘分享链接');
  var cookie = resolveCookie(args);
  var stoken = String(args.shareToken || args.stoken || '').trim();
  var title = '';
  function fetchShareToken() {
    var tokHeaders = baseHeaders(DESKTOP_UA, cookie, SITE_ORIGIN, SITE_REFERER);
    tokHeaders['Content-Type'] = 'application/json;charset=UTF-8';
    var tokRes = httpJson({
      url: API_BASE + '/1/clouddrive/share/sharepage/token?pr=' + PR + '&fr=pc',
      method: 'POST',
      headers: tokHeaders,
      body: JSON.stringify({ pwd_id: info.shareId, passcode: info.password, share_for_transfer: true })
    });
    var tr = tokRes.data || {};
    var nextTok = tr.data && tr.data.stoken ? String(tr.data.stoken) : '';
    if ((tr.status !== 200 && tr.status !== 0 && tr.status !== undefined) || !nextTok) {
      throw new Error('UC 分享验证失败：' + friendlyUCMessage(tr.message));
    }
    title = (tr.data && tr.data.title) || '';
    return nextTok;
  }
  if (!stoken) {
    stoken = fetchShareToken();
  }
  var pdirFid = args.parentId ? String(args.parentId) : (args.dirId ? String(args.dirId) : '0');
  function fetchShareDetail(tok) {
    var detailUrl = API_BASE + '/1/clouddrive/transfer_share/detail?pr=' + PR + '&fr=pc&entry=ft&fetch_file_list=1&pwd_id=' +
      encodeURIComponent(info.shareId) + '&stoken=' + encodeURIComponent(tok) +
      '&pdir_fid=' + encodeURIComponent(pdirFid) + '&_page=1&_size=100&_fetch_total=1&_sort=file_type:asc,file_name:asc';
    return httpJson({ url: detailUrl, method: 'GET', headers: baseHeaders(DESKTOP_UA, cookie, FAST_ORIGIN, FAST_REFERER) });
  }
  var detRes = fetchShareDetail(stoken);
  var ur = detRes.data || {};
  if ((ur.status !== 200 && ur.status !== 0 && ur.status !== undefined) || !ur.data || !ur.data.list) {
    if (args.shareToken || args.stoken) {
      stoken = fetchShareToken();
      detRes = fetchShareDetail(stoken);
      ur = detRes.data || {};
    }
  }
  if (ur.status !== 200 && ur.status !== 0 && ur.status !== undefined) {
    throw new Error('UC 分享解析失败：' + friendlyUCMessage(ur.message));
  }
  var list = (ur.data && ur.data.list) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    items.push({
      id: String(f.fid || ''),
      name: sanitizeFileName(f.file_name || ''),
      size: Number(f.size || 0),
      isDir: Boolean(f.dir),
      platform: 'uc',
      fidToken: String(f.share_fid_token || ''),
      shareId: info.shareId,
      shareToken: stoken,
      parentId: pdirFid
    });
  }
  return { title: title, shareId: info.shareId, shareToken: stoken, items: items };
}

function getDownloadUrl(args) {
  args = args || {};
  var item = args.item || args;
  var targetFid = String(item.id || item.fid || '').trim();
  if (!targetFid) throw new Error('UC 文件缺少 fid');
  var shareId = String(item.shareId || item.pwd_id || '').trim();
  var shareToken = String(item.shareToken || item.stoken || '').trim();
  var fidToken = String(item.fidToken || item.share_fid_token || '').trim();
  var cookie = resolveCookie(args);
  var cleanupBaseDirFid = '';
  var cleanupSubDirFid = '';
  var savedTempFid = '';

  if (shareId && shareToken) {
    if (!cookie) throw new Error('下载 UC 分享文件请先登录 UC 网盘账号');
    try {
      var dirs = ensureTempDir(cookie);
      if (dirs.baseDirFid && dirs.baseDirFid !== '0') cleanupBaseDirFid = dirs.baseDirFid;
      if (dirs.subDirFid) cleanupSubDirFid = dirs.subDirFid;
      var taskId = saveShareFile(cookie, shareId, shareToken, targetFid, fidToken, dirs.subDirFid || dirs.baseDirFid || '0');
      savedTempFid = pollTask(cookie, taskId);
      targetFid = savedTempFid;
    } catch (e) {
      var msg = e && e.message ? e.message : String(e);
      deleteTempDir(cookie, cleanupSubDirFid || savedTempFid, cleanupBaseDirFid);
      if (isSpaceFullMessage(msg)) {
        throw new Error('UC 网盘空间不足，请先清理 UC 网盘空间后重试：' + msg);
      }
      throw new Error('UC 临时转存分享文件失败：' + msg);
    }
  }

  var dlHeaders = baseHeaders(UC_DOWNLOAD_UA, cookie);
  dlHeaders['Content-Type'] = 'application/json';
  var r = httpJson({
    url: DOWNLOAD_ENDPOINT,
    method: 'POST',
    headers: dlHeaders,
    body: JSON.stringify({ fids: [targetFid] })
  });
  var qr = r.data || {};
  var mergedCookie = mergeSetCookies(cookie, getSetCookies(r.resp));
  var first = qr.data && qr.data.length > 0 ? qr.data[0] : null;
  var dlUrl = first && first.download_url ? String(first.download_url) : '';
  if ((qr.status !== 0 && qr.status !== 200 && qr.status !== undefined) || qr.code !== 0 || !isAllowedHttps(dlUrl)) {
    if (cleanupSubDirFid || savedTempFid) {
      deleteTempDir(mergedCookie || cookie, cleanupSubDirFid || savedTempFid, cleanupBaseDirFid);
    }
    throw new Error('UC 取链失败（code=' + (qr.code || 0) + ' ' + friendlyUCMessage(qr.message) + '）');
  }

  if (panelState.autoCleanupTemp && (cleanupSubDirFid || savedTempFid)) {
    var cleanCookie = mergedCookie || cookie;
    var cleanSub = cleanupSubDirFid || savedTempFid;
    var cleanBase = cleanupBaseDirFid;
    scheduleTempCleanup(function () {
      deleteTempDir(cleanCookie, cleanSub, cleanBase);
    });
  }

  var outHdrs = { 'User-Agent': UC_DOWNLOAD_UA, 'Referer': SITE_REFERER };
  if (mergedCookie) outHdrs['Cookie'] = mergedCookie;
  return { url: dlUrl, headers: outHdrs, size: Number((first && first.size) || item.size || 0), mode: 'account' };
}

function verifyAccount(args) {
  var cookie = resolveCookie(args || {});
  if (!hasPlausibleCookie(cookie)) {
    var missingMsg = '缺少有效的 __pus / __puus 登录凭证';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: missingMsg, reason: missingMsg };
  }
  var r = httpJson({
    url: SITE_ORIGIN + '/account/info?fr=pc&platform=pc',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': SITE_REFERER, 'User-Agent': DESKTOP_UA }
  });
  var out = r.data || {};
  var d = out.data || {};
  var okCode = out.success === true || String(out.code || '').toUpperCase() === 'OK';
  if (!okCode) {
    var failMsg = 'UC 登录态校验未通过';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
  }
  var nick = String(d.nickname || '').trim();
  var hasId = Boolean(d.uid || d.user_id || d.userId || d.openid || d.mobile);
  var usedBytes = Number(d.use_capacity || d.useCapacity || 0);
  var totalBytes = Number(d.total_capacity || d.totalCapacity || 0);
  var hasCap = totalBytes > 0 || usedBytes > 0;
  if (!nick && !hasId && !hasCap) {
    var emptyMsg = '未获取到 UC 账号信息';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: emptyMsg, reason: emptyMsg };
  }
  return {
    ok: true,
    valid: true,
    nickname: nick || 'UC 网盘账号',
    usedBytes: usedBytes,
    totalBytes: totalBytes,
    error: ''
  };
}

function fetchQuota(args) {
  var cookie = resolveCookie(args || {});
  if (!cookie) throw new Error('未登录 UC 网盘');
  var r = httpJson({
    url: SITE_ORIGIN + '/account/info?fr=pc&platform=pc',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': SITE_REFERER, 'User-Agent': DESKTOP_UA }
  });
  var d = (r.data && r.data.data) || {};
  return {
    usedBytes: Number(d.use_capacity || d.useCapacity || 0),
    totalBytes: Number(d.total_capacity || d.totalCapacity || 0)
  };
}

function listDir(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录 uc 后再浏览或搜索文件');
  var pdir = String(args.dirId || args.parentId || args.path || '0').trim() || '0';
  var kw = String(args.keyword || '').trim();
  var u = kw
    ? API_BASE + '/1/clouddrive/file/search?pr=' + PR + '&fr=pc&q=' + encodeURIComponent(kw) + '&_page=1&_size=100'
    : API_BASE + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(pdir) + '&_page=1&_size=100&_fetch_total=1';
  var r = httpJson({
    url: u,
    method: 'GET',
    headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER }
  });
  var ur = r.data || {};
  if (ur.code !== 0) {
    throw new Error('UC 云盘接口异常（code=' + (ur.code || 0) + ' ' + friendlyUCMessage(ur.message) + '）');
  }
  var list = (ur.data && ur.data.list) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    items.push({
      id: String(f.fid || ''),
      name: String(f.file_name || ''),
      size: Number(f.size || 0),
      isDir: Boolean(f.dir),
      modTime: String(f.updated_at || f.created_at || ''),
      path: '',
      platform: 'uc',
      fidToken: '',
      parentId: pdir
    });
  }
  return { items: items };
}

function createFolderOp(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 UC 网盘');
  var pdir = String(args.parentId || args.dirId || '0').trim() || '0';
  var name = String(args.name || '').trim();
  if (!name) throw new Error('目录名称不能为空');
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/file?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ pdir_fid: pdir, file_name: name, dir_path: '', dir_init_lock: false })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('UC 新建目录失败（HTTP ' + r.resp.status + '）');
  }
  var fid = (r.data && r.data.data && r.data.data.fid) ? String(r.data.data.fid) : '';
  return { ok: true, id: fid, name: name };
}

function renameItem(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 UC 网盘');
  var fid = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!fid) throw new Error('UC 文件缺少 id');
  if (!newName) throw new Error('新名称不能为空');
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/file/rename?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ fid: fid, file_name: newName })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('UC 重命名失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function moveItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 UC 网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) throw new Error('请先选择要移动的文件或文件夹');
  var dest = String(args.targetDirId || args.parentId || '0').trim() || '0';
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/file/move?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ action_type: 1, to_pdir_fid: dest, filelist: ids })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('uc 移动失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function deleteItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录 UC 网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) return { ok: true };
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_BASE + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ action_type: 2, filelist: ids, exclude_fids: [] })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('UC 删除失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var stoken = String(ctx.stoken || ctx.shareToken || ref.stoken || ref.shareToken || '').trim();
  var fidToken = String(ctx.fidToken || ref.fidToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var size = Number(ctx.size || ref.size || 0);
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var cookie = resolveCookie({ accountId: accountId, cookie: ctx.cookie, secret: ctx.secret, token: ctx.token });
  if (!cookie) {
    throw new Error('UC 网盘续链需要登录 Cookie，请先登录账号');
  }
  if (shareId || shareUrl) {
    if (!stoken || !fidToken || !fid) {
      var targetShare = shareUrl || ('https://drive.uc.cn/s/' + shareId);
      var shareRes = resolveShare({ url: targetShare, password: pwd, cookie: cookie });
      if (!shareRes || !shareRes.shareToken) {
        throw new Error('UC 分享刷新未返回有效会话令牌');
      }
      stoken = String(shareRes.shareToken || '');
      if (!shareId) shareId = String(shareRes.shareId || '');
      var items = shareRes.items || [];
      var matched = null;
      for (var i = 0; i < items.length; i++) {
        if (items[i] && !items[i].isDir && ((fid && String(items[i].id) === fid) || (name && items[i].name === name) || items.length === 1)) {
          matched = items[i];
          break;
        }
      }
      if (!matched) {
        throw new Error('分享中未找到目标文件，可能已被删除');
      }
      fid = String(matched.id || fid);
      fidToken = String(matched.fidToken || fidToken);
    }
    var shareLink = getDownloadUrl({
      item: { id: fid, fid: fid, shareId: shareId, shareToken: stoken, fidToken: fidToken, size: size },
      cookie: cookie,
      accountId: accountId
    });
    var sUrl = shareLink && shareLink.url ? String(shareLink.url).trim() : '';
    if (!sUrl || (oldUrl && sUrl === oldUrl)) {
      throw new Error('未获取到新的有效直链，已停止重试');
    }
    return {
      url: sUrl,
      downloadUrl: sUrl,
      fileName: name,
      size: Number(shareLink.size || size || 0),
      headers: shareLink.headers || {},
      stoken: stoken,
      fidToken: fidToken,
      refreshed: true
    };
  }
  var driveLink = getDownloadUrl({
    item: { id: fid, fid: fid, size: size },
    cookie: cookie,
    accountId: accountId
  });
  var dUrl = driveLink && driveLink.url ? String(driveLink.url).trim() : '';
  if (!dUrl || (oldUrl && dUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: dUrl,
    downloadUrl: dUrl,
    fileName: name,
    size: Number(driveLink.size || size || 0),
    headers: driveLink.headers || {},
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'uc',
  name: 'UC网盘',
  matchPatterns: ['https://drive.uc.cn/s/*', 'http://drive.uc.cn/s/*'],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'tempTransfer', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['webLogin', 'cookie'],
    webLoginUrl: 'https://drive.uc.cn/',
    credentialLabel: 'UC Cookie（需包含 __pus 与 __puus）'
  },
  resolveShare: resolveShare,
  listShareDir: resolveShare,
  getDownloadUrl: getDownloadUrl,
  getDownloadLink: getDownloadUrl,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  createFolder: createFolderOp,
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
        var digest = host.crypto.digest('SHA-256', 'uc:' + it.id + ':' + info.shareId);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          stableKey: 'uc-' + digest.hex.slice(0, 16),
          tags: { provider: 'uc', plugin: 'provider.uc' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.warn('uc parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.uc.panel',
    slot: 'settings',
    title: 'UC网盘选项',
    render: function () {
      return [
        { key: 'h_uc', kind: 'heading', props: { text: 'UC 下载策略' } },
        { key: 'kv_uc_mode', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / transfer_share' } },
        { key: 'sw_uc_cleanup', kind: 'switch', props: { label: '取链后清理临时转存', checked: panelState.autoCleanupTemp, actionId: 'toggle_cleanup' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_cleanup') {
        panelState.autoCleanupTemp = val !== undefined ? Boolean(val) : !panelState.autoCleanupTemp;
        savePanelState();
        return { autoCleanupTemp: panelState.autoCleanupTemp };
      }
      return null;
    }
  });
}
