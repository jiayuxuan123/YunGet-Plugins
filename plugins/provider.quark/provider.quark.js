plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.quark', name: '夸克网盘', version: '2.1.1', author: 'YunGet' });

var API_SHARE = 'https://drive-h.quark.cn';
var API_PC = 'https://drive-pc.quark.cn';
var SITE_ORIGIN = 'https://pan.quark.cn';
var SITE_REFERER = 'https://pan.quark.cn/';
var PR = 'ucpro';
var DOWNLOAD_ENDPOINT = API_PC + '/1/clouddrive/file/download?pr=ucpro&fr=pc&sys=win32&ve=3.23.2';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36';
var QUARK_DOWNLOAD_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) quark-cloud-drive/2.5.20 Chrome/100.0.4896.160 Electron/18.3.5.4-b478491100 Safari/537.36 Channel/pckk_other_ch';
var TEMP_SAVE_DIR = 'YunGet临时转存';
var GUEST_FALLBACK_MAX_BYTES = 50 * 1024 * 1024;
var RE_SHARE = /pan\.quark\.cn\/s\/([A-Za-z0-9]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;

var STORAGE_KEY = 'provider.quark.panel';
var panelState = {
  noSaveDirect: true,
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
        if (saved.noSaveDirect !== undefined) panelState.noSaveDirect = Boolean(saved.noSaveDirect);
        if (saved.autoCleanupTemp !== undefined) panelState.autoCleanupTemp = Boolean(saved.autoCleanupTemp);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        noSaveDirect: panelState.noSaveDirect,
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
  if (cleaned === '') return 'quark_file.bin';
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
  return { shareId: m[1], password: pwd, rawUrl: 'https://pan.quark.cn/s/' + m[1] };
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
      if (k.toLowerCase() === 'set-cookie' && resp.headersList[k]) {
        return resp.headersList[k];
      }
    }
  }
  if (resp.headers) {
    for (var hk in resp.headers) {
      if (hk.toLowerCase() === 'set-cookie' && resp.headers[hk]) {
        return [String(resp.headers[hk])];
      }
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

function extractPugsCookie(setCookies) {
  for (var i = 0; i < setCookies.length; i++) {
    var first = String(setCookies[i] || '').split(';')[0].trim();
    if (first.indexOf('__pugs=') === 0 && first.length > 7) return first;
  }
  return '';
}

function resolveBoundCookie(args, strict) {
  if (args && args.cookie) return String(args.cookie).trim();
  if (args && args.token) return String(args.token).trim();
  if (args && args.secret) return String(args.secret).trim();
  if (!hasPermission('account')) return '';
  var boundId = args && args.accountId ? String(args.accountId).trim() : '';
  if (boundId) {
    try {
      var boundSecret = String(host.account.getSecret(boundId, 'cookie') || '').trim();
      if (!boundSecret && strict) {
        throw new Error('AUTH_REQUIRED: 绑定账号已退出或无有效凭据 (' + boundId + ')');
      }
      return boundSecret;
    } catch (e) {
      if (strict) throw e;
      return '';
    }
  }
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || '').trim();
  } catch (e) {
    return '';
  }
}

function resolveCookie(args) {
  return resolveBoundCookie(args, false);
}

function isAllowedHttps(url) {
  return typeof url === 'string' && url.slice(0, 8).toLowerCase() === 'https://';
}

function isSpaceFullMessage(msg) {
  var low = String(msg || '').toLowerCase();
  var kws = ['32003', '空间不足', '空间已满', '容量不足', '容量已满', 'not enough space', 'space full', 'capacity'];
  for (var i = 0; i < kws.length; i++) {
    if (low.indexOf(kws[i]) >= 0) return true;
  }
  return false;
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

function baseHeaders(ua, cookie) {
  var h = {
    'User-Agent': ua,
    'Referer': SITE_REFERER,
    'Origin': SITE_ORIGIN
  };
  if (cookie) h['Cookie'] = cookie;
  return h;
}

function deleteTempDir(cookie, fidToClean, baseDirFid) {
  if (!cookie || !fidToClean) return;
  var delUrl = API_PC + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc&uc_param_str=';
  var delHeaders = baseHeaders(QUARK_DOWNLOAD_UA, cookie);
  delHeaders['Content-Type'] = 'application/json';
  try {
    httpJson({
      url: delUrl,
      method: 'POST',
      headers: delHeaders,
      body: JSON.stringify({ action_type: 2, filelist: [fidToClean], exclude_fids: [] })
    });
    if (baseDirFid && baseDirFid !== fidToClean) {
      var chkUrl = API_PC + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(baseDirFid) + '&_page=1&_size=10';
      var chk = httpJson({ url: chkUrl, method: 'GET', headers: baseHeaders(QUARK_DOWNLOAD_UA, cookie) });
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
  var h = baseHeaders(QUARK_DOWNLOAD_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/file?pr=' + PR + '&fr=pc',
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
    var chkUrl = API_PC + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(baseDirFid) + '&_page=1&_size=100';
    var chk = httpJson({ url: chkUrl, method: 'GET', headers: baseHeaders(QUARK_DOWNLOAD_UA, cookie) });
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
      var delHeaders = baseHeaders(QUARK_DOWNLOAD_UA, cookie);
      delHeaders['Content-Type'] = 'application/json';
      httpJson({
        url: API_PC + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc',
        method: 'POST',
        headers: delHeaders,
        body: JSON.stringify({ action_type: 2, filelist: staleFids, exclude_fids: [] })
      });
    }
  } catch (e) {}
}

function ensureTempDir(cookie) {
  var listUrl = API_PC + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=0&_page=1&_size=100&_sort=file_type:asc,updated_at:desc';
  var baseDirFid = '';
  try {
    var lr = httpJson({ url: listUrl, method: 'GET', headers: baseHeaders(QUARK_DOWNLOAD_UA, cookie) });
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
    var ts = String(new Date().getTime());
    subDirFid = createFolder(cookie, baseDirFid, 'tr_' + ts);
  }
  return { baseDirFid: baseDirFid, subDirFid: subDirFid };
}

function saveShareFile(cookie, shareId, stoken, fid, fidToken, toPdirFid) {
  var h = baseHeaders(QUARK_DOWNLOAD_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/share/sharepage/save?pr=' + PR + '&fr=pc',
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
  if (!taskId) {
    throw new Error('code=' + (d.code || 0) + ' ' + (d.message || '未返回 task_id'));
  }
  return String(taskId);
}

function pollTask(cookie, taskId) {
  var url = API_PC + '/1/clouddrive/task?pr=' + PR + '&fr=pc&task_id=' + encodeURIComponent(taskId) + '&retry_index=0';
  for (var i = 0; i < 15; i++) {
    var r = httpJson({ url: url, method: 'GET', headers: baseHeaders(QUARK_DOWNLOAD_UA, cookie) });
    var tr = r.data || {};
    var td = tr.data || {};
    var finished = (td.finished_at && td.finished_at > 0) || td.status === 2 || td.task_status === 2;
    var topFids = td.save_as && td.save_as.save_as_top_fids;
    if (finished && topFids && topFids.length > 0 && topFids[0]) {
      return String(topFids[0]);
    }
    if (td.status === 3 || td.task_status === 3) {
      throw new Error('转存任务失败：' + (tr.message || 'unknown'));
    }
    if (hasPermission('time')) {
      try { host.time.sleep(600); } catch (e) {}
    }
  }
  throw new Error('等待夸克转存超时');
}

function requestDownload(payload, cookie, isGuest) {
  var h = baseHeaders(QUARK_DOWNLOAD_UA, isGuest ? '' : cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: DOWNLOAD_ENDPOINT,
    method: 'POST',
    headers: h,
    body: JSON.stringify(payload)
  });
  var qr = r.data || {};
  var setCookies = getSetCookies(r.resp);
  var outCookie = isGuest ? extractPugsCookie(setCookies) : mergeSetCookies(cookie, setCookies);
  var first = qr.data && qr.data.length > 0 ? qr.data[0] : null;
  var dlUrl = first && first.download_url ? String(first.download_url) : '';
  var okStatus = (qr.status === 0 || qr.status === 200 || qr.status === undefined);
  return {
    ok: okStatus && qr.code === 0 && isAllowedHttps(dlUrl),
    code: qr.code || 0,
    message: qr.message || '',
    url: dlUrl,
    size: first && first.size ? Number(first.size) : 0,
    cookie: outCookie
  };
}

function resolveShare(args) {
  args = args || {};
  var info = extractShareInfo(args.url || args.shareId || '', args.password || args.passcode || args.pwd || '');
  if (!info && args.shareId) {
    info = { shareId: String(args.shareId).trim(), password: String(args.password || args.passcode || args.pwd || '').trim(), rawUrl: 'https://pan.quark.cn/s/' + String(args.shareId).trim() };
  }
  if (!info) throw new Error('未识别到有效的夸克分享链接');
  var cookie = resolveCookie(args);
  var stoken = String(args.shareToken || args.stoken || '').trim();
  var title = '';
  function fetchShareToken() {
    var tokHeaders = { 'Content-Type': 'application/json', 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER, 'Origin': SITE_ORIGIN };
    if (cookie) tokHeaders['Cookie'] = cookie;
    var tokRes = httpJson({
      url: API_SHARE + '/1/clouddrive/share/sharepage/token?pr=' + PR + '&fr=pc',
      method: 'POST',
      headers: tokHeaders,
      body: JSON.stringify({ pwd_id: info.shareId, passcode: info.password })
    });
    var tr = tokRes.data || {};
    var nextTok = tr.data && tr.data.stoken ? String(tr.data.stoken) : '';
    if (!nextTok) {
      throw new Error('夸克提取分享令牌失败：' + (tr.message || '请核对提取码'));
    }
    title = tr.data && tr.data.title ? String(tr.data.title) : '';
    return nextTok;
  }
  if (!stoken) {
    stoken = fetchShareToken();
  }
  var pdirFid = args.parentId ? String(args.parentId) : (args.dirId ? String(args.dirId) : '0');
  function fetchShareDetail(tok) {
    var detailUrl = API_SHARE + '/1/clouddrive/share/sharepage/detail?pr=' + PR + '&fr=pc&pwd_id=' +
      encodeURIComponent(info.shareId) + '&stoken=' + encodeURIComponent(tok) +
      '&pdir_fid=' + encodeURIComponent(pdirFid) + '&force=0&_page=1&_size=100';
    var detailHeaders = { 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER, 'Origin': SITE_ORIGIN };
    if (cookie) detailHeaders['Cookie'] = cookie;
    return httpJson({ url: detailUrl, method: 'GET', headers: detailHeaders });
  }
  var detRes = fetchShareDetail(stoken);
  var dd = detRes.data || {};
  if ((dd.code && dd.code !== 0) || !dd.data || !dd.data.list) {
    if (args.shareToken || args.stoken) {
      stoken = fetchShareToken();
      detRes = fetchShareDetail(stoken);
      dd = detRes.data || {};
    }
  }
  var list = (dd.data && dd.data.list) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f) continue;
    items.push({
      id: String(f.fid || ''),
      name: sanitizeFileName(f.file_name || ''),
      size: Number(f.size || 0),
      isDir: Boolean(f.dir),
      platform: 'quark',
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
  if (!targetFid) throw new Error('夸克文件缺少 fid');
  var shareId = String(item.shareId || item.pwd_id || '').trim();
  var shareToken = String(item.shareToken || item.stoken || '').trim();
  var fidToken = String(item.fidToken || item.share_fid_token || '').trim();
  var size = Number(item.size || 0);
  var cookie = resolveCookie(args);
  var useNoSave = args.noSaveDirect !== undefined ? Boolean(args.noSaveDirect) : panelState.noSaveDirect;

  var isGuestShare = false;
  var savedTempFid = '';
  var cleanupSubDirFid = '';
  var cleanupBaseDirFid = '';
  var transferFallbackErr = '';

  if (shareId && shareToken) {
    if (!cookie) {
      isGuestShare = true;
    } else {
      if (useNoSave && fidToken) {
        var directRes = requestDownload({
          fids: [targetFid],
          fids_token: [fidToken],
          pwd_id: shareId,
          stoken: shareToken,
          speedup_session: '',
          token: ''
        }, cookie, false);
        if (directRes.ok) {
          var dh = { 'User-Agent': QUARK_DOWNLOAD_UA, 'Referer': SITE_REFERER };
          if (directRes.cookie) dh['Cookie'] = directRes.cookie;
          return { url: directRes.url, headers: dh, size: directRes.size || size, mode: 'noSaveDirect' };
        }
        if (directRes.code === 31001) {
          throw new Error('夸克登录态已失效，请重新登录夸克网盘后再试');
        }
      }
      try {
        var dirs = ensureTempDir(cookie);
        if (dirs.baseDirFid && dirs.baseDirFid !== '0') cleanupBaseDirFid = dirs.baseDirFid;
        if (dirs.subDirFid) cleanupSubDirFid = dirs.subDirFid;
        var saveParent = dirs.subDirFid || dirs.baseDirFid || '0';
        var taskId = saveShareFile(cookie, shareId, shareToken, targetFid, fidToken, saveParent);
        savedTempFid = pollTask(cookie, taskId);
        targetFid = savedTempFid;
      } catch (e) {
        var msg = e && e.message ? e.message : String(e);
        if (size > 0 && size <= GUEST_FALLBACK_MAX_BYTES) {
          isGuestShare = true;
          transferFallbackErr = msg;
        } else {
          deleteTempDir(cookie, cleanupSubDirFid || savedTempFid, cleanupBaseDirFid);
          if (isSpaceFullMessage(msg)) {
            throw new Error('夸克网盘空间不足，请先清理空间或使用未登录游客模式下载 50MB 以内文件：' + msg);
          }
          throw new Error('夸克临时转存分享文件失败：' + msg);
        }
      }
    }
  }

  var payload = isGuestShare
    ? { fids: [targetFid], fids_token: [fidToken], pwd_id: shareId, stoken: shareToken, speedup_session: '', token: '' }
    : { fids: [targetFid] };
  var res = requestDownload(payload, cookie, isGuestShare);
  if (!res.ok) {
    if (cleanupSubDirFid || savedTempFid) {
      deleteTempDir(res.cookie || cookie, cleanupSubDirFid || savedTempFid, cleanupBaseDirFid);
    }
    if (isGuestShare) {
      var errMsg = res.code === 23018
        ? '该文件超出夸克游客可获取的大小上限（约 50MB），请先登录夸克网盘再下载'
        : res.code === 31001
          ? '该分享需要登录夸克网盘后才能下载'
          : '夸克取链失败（code=' + res.code + ' ' + res.message + '）';
      if (transferFallbackErr) errMsg += '（转存亦失败：' + transferFallbackErr + '）';
      throw new Error(errMsg);
    }
    throw new Error('夸克取链失败（code=' + res.code + ' ' + res.message + '）');
  }

  if (panelState.autoCleanupTemp && (cleanupSubDirFid || savedTempFid)) {
    var cleanCookie = res.cookie || cookie;
    var cleanSub = cleanupSubDirFid || savedTempFid;
    var cleanBase = cleanupBaseDirFid;
    scheduleTempCleanup(function () {
      deleteTempDir(cleanCookie, cleanSub, cleanBase);
    });
  }

  var hdrs = { 'User-Agent': QUARK_DOWNLOAD_UA, 'Referer': SITE_REFERER };
  if (res.cookie) hdrs['Cookie'] = res.cookie;
  return { url: res.url, headers: hdrs, size: res.size || size, mode: isGuestShare ? 'guest' : 'account' };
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
    var failMsg = '夸克登录态校验未通过';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
  }
  var nick = String(d.nickname || '').trim();
  var hasId = Boolean(d.uid || d.user_id || d.userId || d.openid || d.mobile);
  var usedBytes = Number(d.use_capacity || d.useCapacity || 0);
  var totalBytes = Number(d.total_capacity || d.totalCapacity || 0);
  var hasCap = totalBytes > 0 || usedBytes > 0;
  if (!nick && !hasId && !hasCap) {
    var emptyMsg = '未获取到夸克账号信息';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: emptyMsg, reason: emptyMsg };
  }
  return {
    ok: true,
    valid: true,
    nickname: nick || '夸克网盘账号',
    usedBytes: usedBytes,
    totalBytes: totalBytes,
    error: ''
  };
}

function fetchQuota(args) {
  var cookie = resolveCookie(args || {});
  if (!cookie) throw new Error('未登录夸克网盘');
  var r = httpJson({
    url: API_PC + '/1/clouddrive/member?pr=' + PR + '&fr=pc&fetch_subscribe=true&_ch=home',
    method: 'GET',
    headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER }
  });
  var d = (r.data && r.data.data) || {};
  return {
    usedBytes: Number(d.use_capacity || 0),
    totalBytes: Number(d.total_capacity || 0)
  };
}

function listDir(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录 quark 后再浏览或搜索文件');
  var pdir = String(args.dirId || args.parentId || args.path || '0').trim() || '0';
  var kw = String(args.keyword || '').trim();
  var u = kw
    ? API_PC + '/1/clouddrive/file/search?pr=' + PR + '&fr=pc&q=' + encodeURIComponent(kw) + '&_page=1&_size=100'
    : API_PC + '/1/clouddrive/file/sort?pr=' + PR + '&fr=pc&pdir_fid=' + encodeURIComponent(pdir) + '&_page=1&_size=100&_fetch_total=1';
  var r = httpJson({
    url: u,
    method: 'GET',
    headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': SITE_REFERER }
  });
  var qr = r.data || {};
  if (qr.code !== 0) {
    throw new Error('夸克目录加载失败（code=' + (qr.code || 0) + ' ' + (qr.message || '') + '）');
  }
  var list = (qr.data && qr.data.list) || [];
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
      platform: 'quark',
      fidToken: '',
      parentId: pdir
    });
  }
  return { items: items };
}

function createFolderOp(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录夸克网盘');
  var pdir = String(args.parentId || args.dirId || '0').trim() || '0';
  var name = String(args.name || '').trim();
  if (!name) throw new Error('目录名称不能为空');
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/file?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ pdir_fid: pdir, file_name: name, dir_path: '', dir_init_lock: false })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('夸克新建目录失败（HTTP ' + r.resp.status + '）');
  }
  var fid = (r.data && r.data.data && r.data.data.fid) ? String(r.data.data.fid) : '';
  return { ok: true, id: fid, name: name };
}

function renameItem(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录夸克网盘');
  var fid = String(args.id || args.fileId || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!fid) throw new Error('夸克文件缺少 id');
  if (!newName) throw new Error('新名称不能为空');
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/file/rename?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ fid: fid, file_name: newName })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('夸克重命名失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function moveItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录夸克网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) throw new Error('请先选择要移动的文件或文件夹');
  var dest = String(args.targetDirId || args.parentId || '0').trim() || '0';
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/file/move?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ action_type: 1, to_pdir_fid: dest, filelist: ids })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('夸克移动失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function deleteItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录夸克网盘');
  var ids = args.ids || [];
  if (!ids || ids.length === 0) return { ok: true };
  var h = baseHeaders(DESKTOP_UA, cookie);
  h['Content-Type'] = 'application/json';
  var r = httpJson({
    url: API_PC + '/1/clouddrive/file/delete?pr=' + PR + '&fr=pc',
    method: 'POST',
    headers: h,
    body: JSON.stringify({ action_type: 2, filelist: ids, exclude_fids: [] })
  });
  if (r.resp && r.resp.status >= 300) {
    throw new Error('夸克删除失败（HTTP ' + r.resp.status + '）');
  }
  return { ok: true };
}

function isQuarkPermanentMessage(msg) {
  var low = String(msg || '').toLowerCase();
  return low.indexOf('已删除') !== -1 ||
    low.indexOf('分享已失效') !== -1 ||
    low.indexOf('不存在') !== -1 ||
    low.indexOf('提取码') !== -1 ||
    low.indexOf('封禁') !== -1 ||
    low.indexOf('无权限') !== -1 ||
    low.indexOf('deleted') !== -1 ||
    low.indexOf('expired') !== -1 ||
    low.indexOf('banned') !== -1 ||
    low.indexOf('41008') !== -1 ||
    low.indexOf('41009') !== -1 ||
    low.indexOf('41010') !== -1;
}

function onRefreshDownloadLink(args) {
  args = args || {};
  var ref = args.refreshReference && typeof args.refreshReference === 'object' ? args.refreshReference : {};
  var prevUrl = String(args.url || '').trim();
  var fid = String(args.fid || args.fileId || ref.fileId || ref.fid || '').trim();
  var shareId = String(args.shareId || args.pwd_id || ref.shareId || '').trim();
  var shareUrl = String(args.shareUrl || ref.shareUrl || '').trim();
  if (!shareId && shareUrl) {
    var extracted = extractShareInfo(shareUrl, '');
    if (extracted && extracted.shareId) shareId = extracted.shareId;
  }
  var passCode = String(args.passCode || args.pwd || ref.password || ref.passCode || '').trim();
  var stoken = String(args.stoken || args.shareToken || ref.stoken || ref.shareToken || '').trim();
  var fidToken = String(args.fidToken || ref.fidToken || '').trim();
  var accountId = String(args.accountId || ref.accountId || '').trim();
  var httpStatus = Number(args.httpStatus || 0);
  var expectedSize = Number(args.size || ref.expectedSize || 0);

  if (!fid && !shareId) {
    throw new Error('MISSING_REFRESH_CONTEXT: 夸克续链缺少 fid 与 shareId');
  }

  var cookie = resolveBoundCookie({
    accountId: accountId,
    cookie: args.cookie,
    token: args.token,
    secret: args.secret
  }, Boolean(accountId));
  if (!shareId && !cookie) {
    throw new Error('AUTH_REQUIRED: 夸克个人盘续链缺少可用账号登录态');
  }

  if (shareId) {
    var needRefreshShare = !stoken || !fidToken || httpStatus === 401 || httpStatus === 403 || httpStatus === 410 || httpStatus === 412;
    if (needRefreshShare) {
      var targetShareUrl = shareUrl || ('https://pan.quark.cn/s/' + shareId);
      var shareRes;
      try {
        shareRes = resolveShare({ url: targetShareUrl, password: passCode, cookie: cookie });
      } catch (se) {
        var smsg = se && se.message ? se.message : String(se);
        if (isQuarkPermanentMessage(smsg)) {
          throw new Error('PERMANENT_REJECT: ' + smsg);
        }
        throw se;
      }
      if (!shareRes || !shareRes.shareToken) {
        throw new Error('MISSING_REFRESH_CONTEXT: 夸克分享会话刷新未返回 stoken');
      }
      stoken = String(shareRes.shareToken || '');
      var items = shareRes.items || [];
      var matched = null;
      for (var i = 0; i < items.length; i++) {
        if (items[i] && String(items[i].id || '') === fid) {
          matched = items[i];
          break;
        }
      }
      if (!matched && !fid && items.length === 1 && !items[0].isDir) {
        matched = items[0];
        fid = String(matched.id || '');
      }
      if (!matched) {
        throw new Error('PERMANENT_REJECT: 分享中已找不到目标文件，可能已被删除');
      }
      fidToken = String(matched.fidToken || fidToken || '');
    }
    var shareLink;
    try {
      shareLink = getDownloadUrl({
        item: {
          id: fid,
          fid: fid,
          shareId: shareId,
          shareToken: stoken,
          fidToken: fidToken,
          size: expectedSize
        },
        cookie: cookie,
        accountId: accountId,
        noSaveDirect: args.noSaveDirect
      });
    } catch (de) {
      var dmsg = de && de.message ? de.message : String(de);
      if (isQuarkPermanentMessage(dmsg)) {
        throw new Error('PERMANENT_REJECT: ' + dmsg);
      }
      throw de;
    }
    if (!shareLink || !shareLink.url) {
      throw new Error('夸克分享续链未返回有效直链');
    }
    return {
      url: String(shareLink.url),
      downloadUrl: String(shareLink.url),
      headers: shareLink.headers || {},
      size: Number(shareLink.size || expectedSize || 0),
      stoken: stoken,
      fidToken: fidToken,
      refreshed: String(shareLink.url) !== prevUrl
    };
  }

  var driveLink;
  try {
    driveLink = getDownloadUrl({
      item: { id: fid, fid: fid, size: expectedSize },
      cookie: cookie,
      accountId: accountId
    });
  } catch (ge) {
    var gmsg = ge && ge.message ? ge.message : String(ge);
    if (gmsg.indexOf('31001') !== -1 || gmsg.indexOf('登录态已失效') !== -1) {
      throw new Error('AUTH_REQUIRED: ' + gmsg);
    }
    if (isQuarkPermanentMessage(gmsg)) {
      throw new Error('PERMANENT_REJECT: ' + gmsg);
    }
    throw ge;
  }
  if (!driveLink || !driveLink.url) {
    throw new Error('夸克个人盘续链未返回有效直链');
  }
  return {
    url: String(driveLink.url),
    downloadUrl: String(driveLink.url),
    headers: driveLink.headers || {},
    size: Number(driveLink.size || expectedSize || 0),
    refreshed: String(driveLink.url) !== prevUrl
  };
}

plugin.registerCloudProvider({
  id: 'quark',
  name: '夸克网盘',
  matchPatterns: ['https://pan.quark.cn/s/*', 'http://pan.quark.cn/s/*'],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'noSaveDirect', 'guestSmallFile', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['webLogin', 'cookie'],
    webLoginUrl: 'https://pan.quark.cn/',
    credentialLabel: '夸克 Cookie（需包含 __pus 与 __puus）'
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
        var digest = host.crypto.digest('SHA-256', 'quark:' + it.id + ':' + info.shareId);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          stableKey: 'quark-' + digest.hex.slice(0, 16),
          tags: { provider: 'quark', plugin: 'provider.quark' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.warn('quark parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.quark.panel',
    slot: 'settings',
    title: '夸克网盘选项',
    render: function () {
      return [
        { key: 'h_quark', kind: 'heading', props: { text: '夸克下载策略' } },
        { key: 'kv_mode', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / pc-direct' } },
        { key: 'sw_nosave', kind: 'switch', props: { label: '优先免保存直链', checked: panelState.noSaveDirect, actionId: 'toggle_no_save' } },
        { key: 'sw_cleanup', kind: 'switch', props: { label: '取链后清理临时转存', checked: panelState.autoCleanupTemp, actionId: 'toggle_cleanup' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_no_save') {
        panelState.noSaveDirect = val !== undefined ? Boolean(val) : !panelState.noSaveDirect;
        savePanelState();
        return { noSaveDirect: panelState.noSaveDirect };
      }
      if (id === 'toggle_cleanup') {
        panelState.autoCleanupTemp = val !== undefined ? Boolean(val) : !panelState.autoCleanupTemp;
        savePanelState();
        return { autoCleanupTemp: panelState.autoCleanupTemp };
      }
      return null;
    }
  });
}
