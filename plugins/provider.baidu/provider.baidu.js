plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.baidu', name: '百度网盘', version: '2.1.1', author: 'YunGet' });

var BAIDU_APP_VERSION = '13.15.4';
var BAIDU_APP_UA = 'netdisk;13.15.4;piano;android-android;16;JSbridge4.4.0;jointBridge;1.1.0;';
var BAIDU_SAPI_UA = 'tpl:netdisk;android_sapi_v9.0.0.0.3';
var BAIDU_SAPI_KEY = '0c2d71b9d3aee3947c59a7480df05e85';
var DESKTOP_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/134.0.0.0 Safari/537.36';
var TEMP_DIR = '/YunGet_Temp';
var RE_BAIDU = /pan\.baidu\.com\/s\/([A-Za-z0-9_-]+)/i;
var RE_BAIDU_SURL = /pan\.baidu\.com\/[^?\s]*[?&]surl=([A-Za-z0-9_-]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;
var RE_FRAG_PATH = /(?:^|[#?&\/])path=([^&#]+)/i;

var STORAGE_KEY = 'provider.baidu.panel';
var panelState = {
  maxConnections: 4,
  usePreviewTier: true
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
        if (saved.maxConnections !== undefined) {
          var mc = parseInt(saved.maxConnections, 10);
          if (!isNaN(mc) && mc >= 1 && mc <= 16) panelState.maxConnections = mc;
        }
        if (saved.usePreviewTier !== undefined) panelState.usePreviewTier = Boolean(saved.usePreviewTier);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        maxConnections: panelState.maxConnections,
        usePreviewTier: panelState.usePreviewTier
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
  if (cleaned === '') return 'baidu_file.bin';
  if (cleaned.length <= 80) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 80 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 80);
}

function md5Hex(s) {
  return host.crypto.digest('MD5', String(s)).hex.toLowerCase();
}

function sha1Hex(s) {
  return host.crypto.digest('SHA-1', String(s)).hex.toLowerCase();
}

function b64ToBytes(b64) {
  var clean = String(b64 || '').replace(/\s+/g, '');
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var out = [];
  var i = 0;
  while (i < clean.length) {
    var c1 = chars.indexOf(clean.charAt(i++));
    var c2 = chars.indexOf(clean.charAt(i++));
    var ch3 = clean.charAt(i++);
    var ch4 = clean.charAt(i++);
    var c3 = ch3 === '=' ? -1 : chars.indexOf(ch3);
    var c4 = ch4 === '=' ? -1 : chars.indexOf(ch4);
    if (c1 < 0 || c2 < 0) break;
    out.push(((c1 << 2) | (c2 >> 4)) & 255);
    if (c3 >= 0) out.push((((c2 & 15) << 4) | (c3 >> 2)) & 255);
    if (c4 >= 0) out.push((((c3 & 3) << 6) | c4) & 255);
  }
  return out;
}

function utf8BytesToString(bytes) {
  var out = '';
  var i = 0;
  while (i < bytes.length) {
    var b1 = bytes[i++];
    if (b1 < 128) {
      out += String.fromCharCode(b1);
    } else if (b1 >= 192 && b1 < 224 && i < bytes.length) {
      out += String.fromCharCode(((b1 & 31) << 6) | (bytes[i++] & 63));
    } else if (b1 >= 224 && b1 < 240 && i + 1 < bytes.length) {
      var b2 = bytes[i++];
      var b3 = bytes[i++];
      out += String.fromCharCode(((b1 & 15) << 12) | ((b2 & 63) << 6) | (b3 & 63));
    } else {
      i += 3;
    }
  }
  return out;
}

function rc4DecryptBase64(b64, keyStr) {
  var data = b64ToBytes(b64);
  var key = [];
  for (var k = 0; k < keyStr.length; k++) key.push(keyStr.charCodeAt(k) & 255);
  if (key.length === 0) return '';
  var s = [];
  for (var i = 0; i < 256; i++) s[i] = i;
  var j = 0;
  for (var a = 0; a < 256; a++) {
    j = (j + s[a] + key[a % key.length]) & 255;
    var tmp = s[a]; s[a] = s[j]; s[j] = tmp;
  }
  var x = 0;
  var y = 0;
  var out = [];
  for (var n = 0; n < data.length; n++) {
    x = (x + 1) & 255;
    y = (y + s[x]) & 255;
    var t = s[x]; s[x] = s[y]; s[y] = t;
    out.push(data[n] ^ s[(s[x] + s[y]) & 255]);
  }
  return utf8BytesToString(out);
}

function baiduQueryEncode(s) {
  return encodeURIComponent(String(s))
    .replace(/%20/g, '%20')
    .replace(/%7E/gi, '~')
    .replace(/[!'()*]/g, function (c) {
      return '%' + c.charCodeAt(0).toString(16).toUpperCase();
    });
}

function baiduSortedForm(map) {
  var keys = [];
  for (var k in map) {
    if (Object.prototype.hasOwnProperty.call(map, k)) keys.push(k);
  }
  keys.sort();
  var parts = [];
  for (var i = 0; i < keys.length; i++) {
    var key = keys[i];
    parts.push(baiduQueryEncode(key) + '=' + baiduQueryEncode(map[key]));
  }
  return parts.join('&');
}

function baiduErrnoHint(errno) {
  if (errno === -6) return '登录已失效，请重新登录百度网盘';
  if (errno === -12) return '提取码错误';
  if (errno === 12) return '批量转存受限或目标位置已存在同名文件';
  if (errno === 8888) return '百度接口触发校验限制，请稍后重试或重新登录';
  if (errno === 9013) return '账号可能触发百度风控限制（建议保持并发 <= 4）';
  if (errno === 31023) return '参数校验失败（请更新到最新版）';
  if (errno === 31066) return '文件不存在或分享已失效';
  return '';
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

function replaceCookieKey(cookie, key, value) {
  var parts = [];
  var items = String(cookie || '').split(';');
  var lowKey = String(key).toLowerCase();
  for (var i = 0; i < items.length; i++) {
    var kv = items[i].trim();
    if (!kv) continue;
    var eq = kv.indexOf('=');
    if (eq > 0 && kv.slice(0, eq).trim().toLowerCase() === lowKey) continue;
    parts.push(kv);
  }
  if (value && String(value).trim()) {
    parts.push(key + '=' + String(value).trim());
  }
  return parts.join('; ');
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

function extractHost(url) {
  var m = /^https?:\/\/([^\/?#:@]+)/i.exec(String(url || '').trim());
  return m ? m[1].toLowerCase() : '';
}

function isAllowedBaiduDownloadURL(raw) {
  var s = String(raw || '').trim();
  if (!/^https?:\/\//i.test(s)) return false;
  if (s.indexOf('#') >= 0) return false;
  var h = extractHost(s);
  if (!h) return false;
  return h === 'baidu.com' || h.slice(-10) === '.baidu.com' ||
    h === 'baidupcs.com' || h.slice(-13) === '.baidupcs.com' ||
    h === 'baidubce.com' || h.slice(-13) === '.baidubce.com';
}

function extractInitialDir(rawUrl) {
  var idx = String(rawUrl || '').indexOf('#');
  if (idx < 0) return '';
  var m = RE_FRAG_PATH.exec(rawUrl.slice(idx + 1));
  if (!m) return '';
  var decoded = m[1];
  try { decoded = decodeURIComponent(m[1]); } catch (e) {}
  decoded = decoded.trim();
  if (!decoded || decoded === '/') return '';
  if (decoded.charAt(0) !== '/') decoded = '/' + decoded;
  return decoded.replace(/\/+$/, '');
}

function extractShareInfo(text, manualPwd) {
  var raw = String(text || '').trim();
  var sid = '';
  var m = RE_BAIDU.exec(raw);
  if (m) {
    sid = m[1];
    if (sid.length > 1 && sid.charAt(0) === '1') sid = sid.slice(1);
  } else {
    var ms = RE_BAIDU_SURL.exec(raw);
    if (ms) sid = ms[1];
  }
  if (!sid) return null;
  var pwd = manualPwd ? String(manualPwd).trim() : '';
  if (!pwd) {
    var mp = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (mp) pwd = mp[1];
  }
  return {
    shareId: sid,
    password: pwd,
    initialDir: extractInitialDir(raw),
    rawUrl: 'https://pan.baidu.com/s/1' + sid
  };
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

function copyMap(src) {
  var dst = {};
  for (var k in src) {
    if (Object.prototype.hasOwnProperty.call(src, k)) dst[k] = src[k];
  }
  return dst;
}

function getBdstoken(cookie) {
  var u = 'https://pan.baidu.com/api/gettemplatevariable?clienttype=0&app_id=250528&web=1&fields=' + encodeURIComponent('["bdstoken"]');
  try {
    var r = httpJson({ url: u, method: 'GET', headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA } });
    if (r.data && r.data.errno === 0 && r.data.result && r.data.result.bdstoken) {
      return String(r.data.result.bdstoken).trim();
    }
  } catch (e) {}
  var tok = parseCookieMap(cookie)['bdstoken'] || '';
  if (tok) return tok;
  throw new Error('获取百度 bdstoken 失败，请重新登录');
}

function ensureTempDir(cookie, bdstoken) {
  var listUrl = 'https://pan.baidu.com/api/list?channel=chunlei&clienttype=0&app_id=250528&order=time&desc=1&showempty=0&web=1&page=1&num=100&dir=%2F';
  try {
    var lr = httpJson({
      url: listUrl,
      method: 'GET',
      headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': 'https://pan.baidu.com/disk/main' }
    });
    var list = (lr.data && lr.data.list) || [];
    for (var i = 0; i < list.length; i++) {
      if (String(list[i].isdir) === '1' && list[i].path === TEMP_DIR) {
        lazyCleanupOldBaiduTemp(cookie, bdstoken);
        return TEMP_DIR;
      }
    }
  } catch (e) {}
  var createUrl = 'https://pan.baidu.com/api/create?a=commit&channel=chunlei&web=1&app_id=250528&clienttype=0&bdstoken=' + encodeURIComponent(bdstoken);
  var body = 'path=' + encodeURIComponent(TEMP_DIR) + '&isdir=1&size&block_list=%5B%5D&method=post&dataType=json';
  try {
    var cr = httpJson({
      url: createUrl,
      method: 'POST',
      headers: {
        'Cookie': cookie,
        'User-Agent': BAIDU_APP_UA,
        'Referer': 'https://yun.baidu.com/disk/main',
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
      },
      body: body
    });
    if (cr.data && cr.data.errno === 0) return TEMP_DIR;
  } catch (e) {}
  return '/';
}

function transferShare(cookie, bdstoken, shareId, uk, sekey, fsId, toDir) {
  var u = 'https://pan.baidu.com/share/transfer?shareid=' + encodeURIComponent(shareId) +
    '&from=' + encodeURIComponent(uk) + '&channel=chunlei&ondup=newcopy&web=1&app_id=250528&bdstoken=' +
    encodeURIComponent(bdstoken) + '&clienttype=0';
  if (sekey) u += '&sekey=' + sekey;
  var body = 'fsidlist=' + encodeURIComponent('["' + fsId + '"]') + '&path=' + encodeURIComponent(toDir);
  var r = httpJson({
    url: u,
    method: 'POST',
    headers: {
      'Cookie': replaceCookieKey(cookie, 'BDCLND', sekey),
      'User-Agent': DESKTOP_UA,
      'Origin': 'https://pan.baidu.com',
      'Referer': 'https://pan.baidu.com/s/',
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
    },
    body: body
  });
  var tr = r.data || {};
  if (tr.errno !== 0) {
    throw new Error('百度分享转存失败（errno=' + tr.errno + ' ' + baiduErrnoHint(tr.errno) + '）');
  }
  var first = tr.extra && tr.extra.list && tr.extra.list[0];
  if (!first || !first.to_fs_id) {
    throw new Error('百度分享转存失败：未返回新文件');
  }
  return {
    fsId: String(first.to_fs_id),
    path: String(first.to || (toDir.replace(/\/+$/, '') + '/'))
  };
}

function scheduleTempCleanup(_fn) {
  // 统一交由下次 ensureTempDir 惰性清理超过 30 分钟的旧临时文件，避免同步删除导致下载中直链 404/403
}

function lazyCleanupOldBaiduTemp(cookie, bdstoken) {
  if (!bdstoken) return;
  try {
    var nowSec = Math.floor(new Date().getTime() / 1000);
    var listUrl = 'https://pan.baidu.com/api/list?dir=' + encodeURIComponent(TEMP_DIR) + '&num=100&channel=chunlei&web=1&app_id=250528&clienttype=0';
    var lr = httpJson({
      url: listUrl,
      method: 'GET',
      headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': 'https://pan.baidu.com/disk/main' }
    });
    var list = (lr.data && lr.data.list) || [];
    var stalePaths = [];
    for (var i = 0; i < list.length; i++) {
      var it = list[i];
      if (!it || !it.path) continue;
      var mtime = Number(it.server_mtime || it.local_mtime || 0);
      if (mtime > 0 && (nowSec - mtime) >= 1800) {
        stalePaths.push(String(it.path));
      }
    }
    if (stalePaths.length > 0) {
      deleteTempPaths(cookie, bdstoken, stalePaths);
    }
  } catch (e) {}
}
function deleteTempPath(cookie, bdstoken, targetPath) {
  if (targetPath) deleteTempPaths(cookie, bdstoken, [targetPath]);
}
function deleteTempPaths(cookie, bdstoken, targetPaths) {
  if (!targetPaths || targetPaths.length === 0 || !bdstoken) return;
  try {
    var u = 'https://pan.baidu.com/api/filemanager?async=2&onnest=fail&opera=delete&bdstoken=' +
      encodeURIComponent(bdstoken) + '&newVerify=1&clienttype=0&app_id=250528&web=1';
    var body = 'filelist=' + encodeURIComponent(JSON.stringify(targetPaths));
    httpJson({
      url: u,
      method: 'POST',
      headers: {
        'Cookie': cookie,
        'User-Agent': BAIDU_APP_UA,
        'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8'
      },
      body: body
    });
  } catch (e) {}
}

function resolveShare(args) {
  args = args || {};
  var pwdArg = args.password || args.passcode || args.pwd || '';
  var info = extractShareInfo(args.url || args.shareId || '', pwdArg);
  if (!info && args.shareId) {
    var sid = String(args.shareId).trim();
    if (sid.length > 1 && sid.charAt(0) === '1') sid = sid.slice(1);
    info = { shareId: sid, password: String(pwdArg).trim(), initialDir: '', rawUrl: 'https://pan.baidu.com/s/1' + sid };
  }
  if (!info) throw new Error('未识别到有效的百度网盘分享链接');
  var cookie = resolveCookie(args);
  var sekey = '';
  if (info.password) {
    var vh = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': DESKTOP_UA,
      'Referer': 'https://pan.baidu.com/s/1' + info.shareId
    };
    if (cookie) vh['Cookie'] = cookie;
    var vr = httpJson({
      url: 'https://pan.baidu.com/share/verify?surl=' + encodeURIComponent(info.shareId),
      method: 'POST',
      headers: vh,
      body: 'pwd=' + encodeURIComponent(info.password) + '&vcode_str=&vcode='
    });
    var vd = vr.data || {};
    if (vd.errno !== 0) {
      var hint = baiduErrnoHint(vd.errno);
      throw new Error('百度校验提取码失败（errno=' + vd.errno + (hint ? '，' + hint : '') + '）');
    }
    sekey = String(vd.randsk || '');
  }

  var targetDir = args.parentId ? String(args.parentId) : (info.initialDir || '/');
  var rootFlag = (!targetDir || targetDir === '/') ? '1' : '0';
  if (!targetDir) targetDir = '/';
  var items = [];
  var shareIdStr = info.shareId;
  var ukStr = '';
  for (var page = 1; page <= 20; page++) {
    var listUrl = 'https://pan.baidu.com/rest/2.0/xpan/share?method=list&shorturl=' +
      encodeURIComponent(info.shareId) + '&page=' + page + '&num=100&root=' + rootFlag + '&dir=' + encodeURIComponent(targetDir);
    if (sekey) listUrl += '&sekey=' + sekey;
    var lh = { 'User-Agent': DESKTOP_UA, 'Referer': 'https://pan.baidu.com/s/1' + info.shareId };
    var authCookie = replaceCookieKey(cookie, 'BDCLND', sekey);
    if (authCookie) lh['Cookie'] = authCookie;
    var lr = httpJson({ url: listUrl, method: 'GET', headers: lh });
    var ld = lr.data || {};
    if (ld.errno !== 0) {
      var lhint = baiduErrnoHint(ld.errno);
      throw new Error('百度分享列表失败（errno=' + ld.errno + (lhint ? '，' + lhint : '') + '）');
    }
    if (ld.share_id !== undefined && ld.share_id !== null) shareIdStr = String(ld.share_id);
    if (ld.uk !== undefined && ld.uk !== null) ukStr = String(ld.uk);
    var list = ld.list || [];
    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      var fsId = String(f.fs_id);
      items.push({
        id: fsId,
        name: sanitizeFileName(f.server_filename || ''),
        size: Number(f.size || 0),
        isDir: String(f.isdir) === '1',
        path: String(f.path || ''),
        platform: 'baidu',
        fidToken: fsId,
        shareId: shareIdStr,
        shareToken: sekey,
        userId: ukStr,
        parentId: info.shareId
      });
    }
    if (list.length < 100) break;
  }
  return { title: '', shareId: shareIdStr, shareToken: sekey, items: items };
}

function getDownloadUrl(args) {
  args = args || {};
  var item = args.item || args;
  var cookie = resolveCookie(args);
  var bduss = parseCookieMap(cookie)['bduss'] || '';
  if (!bduss) throw new Error('请先登录百度网盘');

  var cleanupPath = '';
  var cleanupBdstoken = '';
  var itemId = String(item.id || '').trim();
  var itemPath = String(item.path || '').trim();
  var shareId = String(item.shareId || '').trim();

  if (shareId) {
    var tok = getBdstoken(cookie);
    var fsId = String(item.fidToken || itemId).trim();
    var uk = String(item.userId || '').trim();
    if (!fsId || !uk) throw new Error('百度分享项缺少转存所需的 share_id / uk / fs_id');
    var tempDir = ensureTempDir(cookie, tok);
    var moved = transferShare(cookie, tok, shareId, uk, String(item.shareToken || ''), fsId, tempDir);
    itemId = moved.fsId;
    itemPath = moved.path;
    cleanupPath = moved.path;
    cleanupBdstoken = tok;
  }

  var devId = md5Hex('yunx|' + bduss).toUpperCase() + '|0';
  var baseParams = {
    devuid: devId,
    cuid: devId,
    freeisp: '0',
    queryfree: '2',
    apn_id: '0_0',
    app_id: '250528',
    clienttype: '1',
    version: BAIDU_APP_VERSION,
    channel: '',
    bdstoken: md5Hex(bduss)
  };

  function doAppGet(endpoint, q, allowMissing) {
    var r = httpJson({
      url: endpoint + '?' + baiduSortedForm(q),
      method: 'GET',
      headers: { 'Cookie': cookie, 'User-Agent': BAIDU_APP_UA }
    });
    if (r.resp && r.resp.status === 401) throw new Error('百度登录已失效，请重新登录');
    var out = r.data;
    if (!out) throw new Error('百度接口响应解析失败');
    if (typeof out.errno === 'number' && out.errno !== 0) {
      throw new Error('百度取链失败（errno=' + out.errno + ' ' + baiduErrnoHint(out.errno) + '）');
    }
    if (typeof out.error_code === 'number' && out.error_code !== 0) {
      throw new Error('百度取链失败（errno=' + out.error_code + ' ' + baiduErrnoHint(out.error_code) + '）');
    }
    if (!allowMissing && out.errno === undefined && out.error_code === undefined) {
      throw new Error('百度接口响应缺少状态码');
    }
    return out;
  }

  var vipType = '';
  try {
    var uq = copyMap(baseParams);
    uq.method = 'uinfo';
    var member = doAppGet('https://pan.baidu.com/rest/2.0/xpan/nas', uq, false);
    var vt = String(member.vip_type);
    if (vt === '0' || vt === '1' || vt === '2') vipType = vt;
  } catch (e) {}

  function locateOnce(extra) {
    var q = copyMap(baseParams);
    q.method = 'locatedownload';
    q.ver = '2.0';
    q.check_blue = '1';
    q.esl = '1';
    q.dtype = '0';
    q.ehps = '1';
    q.path = itemPath;
    for (var k in extra) {
      if (Object.prototype.hasOwnProperty.call(extra, k)) q[k] = extra[k];
    }
    var res = doAppGet('https://d.pcs.baidu.com/rest/2.0/pcs/file', q, true);
    var arr = res.urls || [];
    var fallback = '';
    for (var i = 0; i < arr.length; i++) {
      var m = arr[i];
      if (!m) continue;
      if (m.encrypt !== undefined && String(m.encrypt) !== '0') continue;
      var u = String(m.url || '');
      if (!isAllowedBaiduDownloadURL(u)) continue;
      if (u.slice(0, 8).toLowerCase() === 'https://') return u;
      if (!fallback) fallback = u;
    }
    if (fallback) return fallback;
    throw new Error('百度未返回可用下载链接');
  }

  var dlHeaders = {
    'User-Agent': BAIDU_APP_UA,
    'Referer': 'https://pan.baidu.com/',
    'Accept-Encoding': 'identity',
    'Cookie': cookie
  };

  function buildPreviewParams() {
    var form = {
      bduss: bduss,
      client: 'android',
      tpl: 'netdisk',
      appid: '1',
      app_version: BAIDU_APP_VERSION,
      sdk_version: '9.0.0.0.3',
      sdkversion: '9.0.0.0.3',
      clientid: devId,
      cuid: devId
    };
    form.sig = md5Hex(baiduSortedForm(form) + '&sign_key=' + BAIDU_SAPI_KEY);
    var sr = httpJson({
      url: 'https://passport.baidu.com/v2/sapi/center/getuinfo',
      method: 'POST',
      headers: {
        'Cookie': cookie,
        'User-Agent': BAIDU_SAPI_UA,
        'Content-Type': 'application/x-www-form-urlencoded; charset=utf-8'
      },
      body: baiduSortedForm(form)
    });
    var idMap = sr.data || {};
    var uid = String(idMap.uid || idMap.userid || '').trim();
    if (!uid) throw new Error('SAPI 未返回 uid');
    var ch = 'android_16_piano_bd-netdisk_1';
    var rq = copyMap(baseParams);
    rq.channel = ch;
    rq.action = 'ANDROID_ACTIVE_FRONTDESK';
    rq.timestamp = String(new Date().getTime());
    if (vipType) rq.vip = vipType;
    var act = doAppGet('https://pan.baidu.com/api/report/user', rq, false);
    var encUinfo = String(act.uinfo || '').trim();
    if (!encUinfo) throw new Error('report/user 未返回 uinfo');
    var secret = rc4DecryptBase64(encUinfo, uid);
    if (!secret) throw new Error('uinfo 解密为空');
    var stamp = String(Math.floor(new Date().getTime() / 1000));
    var out = {
      channel: ch,
      time: stamp,
      rand: sha1Hex(sha1Hex(bduss) + uid + secret + stamp + devId),
      use: '1'
    };
    if (vipType) out.vip = vipType;
    return out;
  }

  var lastErr = null;
  var foundUrl = '';
  if (itemPath && itemPath.charAt(0) === '/') {
    if (panelState.usePreviewTier) {
      try {
        foundUrl = locateOnce(buildPreviewParams());
      } catch (e1) {
        lastErr = e1;
      }
    }
    if (!foundUrl) {
      try {
        var plainExtra = vipType ? { vip: vipType } : {};
        foundUrl = locateOnce(plainExtra);
      } catch (e2) {
        lastErr = e2;
      }
    }
  }

  if (!foundUrl && itemId) {
    try {
      var fq = copyMap(baseParams);
      fq.dlink = '1';
      fq.fsids = '["' + itemId + '"]';
      var fm = doAppGet('https://pan.baidu.com/api/filemetas', fq, false);
      var firstInfo = fm.info && fm.info[0];
      if (firstInfo && isAllowedBaiduDownloadURL(firstInfo.dlink)) {
        foundUrl = String(firstInfo.dlink);
      }
    } catch (e3) {
      lastErr = e3;
    }
  }

  if (cleanupPath) {
    var cleanCookie = cookie;
    var cleanTok = cleanupBdstoken;
    var cleanPath = cleanupPath;
    scheduleTempCleanup(function () {
      deleteTempPath(cleanCookie, cleanTok, cleanPath);
    });
  }
  if (foundUrl) {
    return { url: foundUrl, headers: dlHeaders, maxConnections: panelState.maxConnections };
  }
  throw lastErr || new Error('百度文件缺少路径，请先转存到个人网盘后再下载');
}

function verifyAccount(args) {
  var cookie = resolveCookie(args || {});
  var bduss = parseCookieMap(cookie)['bduss'] || '';
  if (bduss.length < 16) {
    var missingMsg = '缺少有效的 BDUSS 登录凭证';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: missingMsg, reason: missingMsg };
  }
  var r = httpJson({
    url: 'https://pan.baidu.com/api/quota?checkfree=1&checkexpire=1',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': 'https://pan.baidu.com/disk/main', 'User-Agent': DESKTOP_UA }
  });
  var out = r.data || {};
  if (out.errno !== 0 || !(Number(out.total || 0) > 0)) {
    var failMsg = baiduErrnoHint(out.errno) || '百度登录态校验未通过';
    return { ok: false, valid: false, nickname: '', usedBytes: 0, totalBytes: 0, error: failMsg, reason: failMsg };
  }
  return {
    ok: true,
    valid: true,
    nickname: '百度网盘账号',
    usedBytes: Number(out.used || 0),
    totalBytes: Number(out.total || 0),
    error: ''
  };
}

function fetchQuota(args) {
  var cookie = resolveCookie(args || {});
  if (!cookie) throw new Error('未登录百度网盘');
  var r = httpJson({
    url: 'https://pan.baidu.com/api/quota?checkfree=1&checkexpire=1',
    method: 'GET',
    headers: { 'Cookie': cookie, 'Referer': 'https://pan.baidu.com/disk/main', 'User-Agent': DESKTOP_UA }
  });
  var br = r.data || {};
  return {
    usedBytes: Number(br.used || 0),
    totalBytes: Number(br.total || 0)
  };
}

function listDir(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录 baidu 后再浏览或搜索文件');
  var dir = String(args.path || args.dirId || args.parentId || '/').trim() || '/';
  var kw = String(args.keyword || '').trim();
  var items = [];
  for (var page = 1; page <= 20; page++) {
    var u = kw
      ? 'https://pan.baidu.com/rest/2.0/xpan/file?method=search&recursion=1&key=' + encodeURIComponent(kw) + '&page=' + page + '&num=100'
      : 'https://pan.baidu.com/api/list?channel=chunlei&clienttype=0&app_id=250528&order=time&desc=1&showempty=0&web=1&page=' + page + '&num=100&dir=' + encodeURIComponent(dir);
    var r = httpJson({
      url: u,
      method: 'GET',
      headers: { 'Cookie': cookie, 'User-Agent': DESKTOP_UA, 'Referer': 'https://pan.baidu.com/disk/main' }
    });
    var br = r.data || {};
    if (br.errno !== 0) {
      throw new Error('百度目录加载失败（errno=' + br.errno + ' ' + baiduErrnoHint(br.errno) + '）');
    }
    var list = br.list || [];
    for (var i = 0; i < list.length; i++) {
      var f = list[i];
      if (!f) continue;
      items.push({
        id: String(f.fs_id !== undefined ? f.fs_id : ''),
        name: String(f.server_filename || ''),
        size: Number(f.size || 0),
        isDir: String(f.isdir) === '1',
        modTime: String(f.server_mtime || f.local_mtime || ''),
        path: String(f.path || ''),
        platform: 'baidu',
        fidToken: '',
        parentId: dir
      });
    }
    if (list.length < 100 || kw) break;
  }
  return { items: items };
}

function createFolder(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录百度网盘');
  var name = String(args.name || '').trim();
  if (!name) throw new Error('目录名称不能为空');
  var pdir = String(args.parentId || args.dirId || args.path || '').replace(/\/+$/, '');
  var fullPath = pdir + '/' + name;
  var body = 'path=' + encodeURIComponent(fullPath) + '&isdir=1&size=0&block_list=%5B%5D';
  var r = httpJson({
    url: 'https://pan.baidu.com/api/create?a=commit&channel=chunlei&web=1&app_id=250528&clienttype=0',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA
    },
    body: body
  });
  var br = r.data || {};
  if (br.errno !== 0) {
    throw new Error('百度新建目录失败（errno=' + br.errno + ' ' + baiduErrnoHint(br.errno) + '）');
  }
  return { ok: true, id: String(br.fs_id || fullPath), name: name };
}

function renameItem(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录百度网盘');
  var path = String(args.path || args.id || '').trim();
  var newName = String(args.newName || args.name || '').trim();
  if (!path) throw new Error('百度文件缺少原路径');
  if (!newName) throw new Error('新名称不能为空');
  var fl = JSON.stringify([{ path: path, newname: newName }]);
  var r = httpJson({
    url: 'https://pan.baidu.com/api/filemanager?async=2&onnest=fail&opera=rename&newVerify=1&clienttype=0&app_id=250528&web=1',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA
    },
    body: 'filelist=' + encodeURIComponent(fl)
  });
  var br = r.data || {};
  if (br.errno !== 0) {
    throw new Error('百度重命名失败（errno=' + br.errno + ' ' + baiduErrnoHint(br.errno) + '）');
  }
  return { ok: true };
}

function moveItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录百度网盘');
  var paths = args.paths || args.ids || [];
  if (!paths || paths.length === 0) throw new Error('请先选择要移动的文件或文件夹');
  var dest = String(args.targetDirId || args.dest || args.parentId || '/').trim() || '/';
  var list = [];
  for (var i = 0; i < paths.length; i++) {
    var p = String(paths[i] || '').trim();
    if (!p) continue;
    var parts = p.split('/');
    var baseName = parts[parts.length - 1] || p;
    list.push({ path: p, dest: dest, newname: baseName });
  }
  if (list.length === 0) throw new Error('百度所选文件缺少原路径信息');
  var r = httpJson({
    url: 'https://pan.baidu.com/api/filemanager?async=2&onnest=fail&opera=move&newVerify=1&clienttype=0&app_id=250528&web=1',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA
    },
    body: 'filelist=' + encodeURIComponent(JSON.stringify(list))
  });
  var br = r.data || {};
  if (br.errno !== 0) {
    throw new Error('百度移动失败（errno=' + br.errno + ' ' + baiduErrnoHint(br.errno) + '）');
  }
  return { ok: true };
}

function deleteItems(args) {
  args = args || {};
  var cookie = resolveCookie(args);
  if (!cookie) throw new Error('请先登录百度网盘');
  var paths = args.paths || args.ids || [];
  var cleanPaths = [];
  for (var i = 0; i < paths.length; i++) {
    var p = String(paths[i] || '').trim();
    if (p) cleanPaths.push(p);
  }
  if (cleanPaths.length === 0) return { ok: true };
  var r = httpJson({
    url: 'https://pan.baidu.com/api/filemanager?async=2&onnest=fail&opera=delete&newVerify=1&clienttype=0&app_id=250528&web=1',
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'User-Agent': DESKTOP_UA
    },
    body: 'filelist=' + encodeURIComponent(JSON.stringify(cleanPaths))
  });
  var br = r.data || {};
  if (br.errno !== 0) {
    throw new Error('百度删除失败（errno=' + br.errno + ' ' + baiduErrnoHint(br.errno) + '）');
  }
  return { ok: true };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var path = String(ctx.path || ref.path || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();
  var fidToken = String(ctx.fidToken || ref.fidToken || '').trim();
  var userId = String(ctx.userId || ref.userId || '').trim();
  var shareToken = String(ctx.shareToken || ref.shareToken || '').trim();
  var accountId = String(ctx.accountId || ref.accountId || '').trim();

  if (!fid && !path && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var cookie = resolveCookie({ accountId: accountId, cookie: ctx.cookie, secret: ctx.secret, token: ctx.token });
  if (!cookie) {
    throw new Error('百度网盘续链需要登录 Cookie，请先登录账号');
  }

  var targetItem = {
    id: fid,
    path: path,
    name: name,
    shareId: shareId,
    fidToken: fidToken,
    userId: userId,
    shareToken: shareToken
  };
  if ((shareUrl || shareId) && (!userId || !shareToken || !fidToken)) {
    var sUrl = shareUrl || ('https://pan.baidu.com/s/' + shareId);
    var shareRes = resolveShare({ url: sUrl, password: pwd, cookie: cookie });
    var items = (shareRes && shareRes.items) || [];
    var matched = null;
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      if (!it || it.isDir) continue;
      if ((fid && (String(it.id) === fid || String(it.fidToken) === fid)) || (name && it.name === name) || items.length === 1) {
        matched = it;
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
    cookie: cookie,
    accountId: accountId
  });
  var newUrl = fresh && fresh.url ? String(fresh.url).trim() : '';
  if (!newUrl || (oldUrl && newUrl === oldUrl)) {
    throw new Error('未获取到新的有效直链，已停止重试');
  }
  return {
    url: newUrl,
    downloadUrl: newUrl,
    fileName: name || targetItem.name || '',
    size: Number(ctx.size || ref.size || 0),
    headers: fresh.headers || {},
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'baidu',
  name: '百度网盘',
  matchPatterns: ['https://pan.baidu.com/s/*', 'https://pan.baidu.com/share/*', 'http://pan.baidu.com/s/*'],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'tempTransfer', 'dynamicLocate', 'verifyAccount', 'refresh_link'],
  loginSpec: {
    methods: ['webLogin', 'cookie'],
    webLoginUrl: 'https://pan.baidu.com/',
    credentialLabel: '百度网盘 Cookie（需包含 BDUSS）'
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
        var digest = host.crypto.digest('SHA-256', 'baidu:' + it.id + ':' + info.shareId);
        out.push({
          url: dl.url,
          fileName: sanitizeFileName(it.name),
          headers: dl.headers,
          connections: panelState.maxConnections,
          stableKey: 'baidu-' + digest.hex.slice(0, 16),
          tags: { provider: 'baidu', plugin: 'provider.baidu' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.warn('baidu parse failed:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.baidu.panel',
    slot: 'settings',
    title: '百度网盘选项',
    render: function () {
      return [
        { key: 'h_baidu', kind: 'heading', props: { text: '百度下载策略' } },
        { key: 'kv_baidu_ver', kind: 'kv', props: { label: '协议版本', value: 'ABI v2 / locate-3tier' } },
        { key: 'sw_preview', kind: 'switch', props: { label: '优先 SAPI 预览签名通道', checked: panelState.usePreviewTier, actionId: 'toggle_preview' } },
        { key: 'fd_conn', kind: 'field', props: { label: '安全并发上限', value: String(panelState.maxConnections), actionId: 'set_max_conn' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_preview') {
        panelState.usePreviewTier = val !== undefined ? Boolean(val) : !panelState.usePreviewTier;
        savePanelState();
        return { usePreviewTier: panelState.usePreviewTier };
      }
      if (id === 'set_max_conn') {
        var n = parseInt(val, 10);
        if (!isNaN(n) && n >= 1 && n <= 16) panelState.maxConnections = n;
        savePanelState();
        return { maxConnections: panelState.maxConnections };
      }
      return null;
    }
  });
}
