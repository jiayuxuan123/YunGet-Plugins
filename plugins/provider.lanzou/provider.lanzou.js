/*
 * provider.lanzou - 蓝奏云跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 完整对齐 YunGet Go 端 providers_remaining.go：
 *   - 逐跳手动跟随重定向并保留最终 URL（finalUrl）
 *   - 自动解算 acw_sc__v2 滑动挑战 Cookie
 *   - 分主机 CookieJar 捕获多值 Set-Cookie
 *   - 嵌套 <div class="foldername"> 子目录解析修复
 *   - 文件夹分页（filemoreajax.php）与 zt=3 提取码容错
 *   - 单文件 iframe / ajaxm.php / down_ip=1 / 验证并下载（ajax.php）全链路直链探测
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.lanzou', name: '蓝奏云', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_LANZOU_HOST = /^(?:[a-z0-9-]+\.)*(?:lanzou[a-z0-9-]*|lan[zs]o[ux]|lanzn|woozooo)\.(?:com|net|org|cn)$/i;
var RE_LANZOU_SHARE = /(?:^|[/.])(?:lanzou[a-z0-9-]*|lan[zs]o[ux]|lanzn)\.(?:com|net|org|cn)\/([A-Za-z0-9_-]+)/i;
var RE_PWD_URL = /[?&#](?:pwd|password|pass|passcode|code|p)=([A-Za-z0-9]{4,8})/i;
var RE_PWD_TEXT = /(?:提取码|访问码|密码)[：:\s]*([A-Za-z0-9]{4,8})/;
var RE_ARG1 = /\barg1\s*=\s*['"]([0-9A-Fa-f]{40})['"]/;
var RE_TITLE = /<title>([^<]+)<\/title>/i;
var RE_AJAX = /['"]?url['"]?\s*:\s*['"]([^'"]*ajaxm\.php[^'"]*)['"]/i;
var RE_SIGN = /['"]?sign['"]?\s*:\s*['"]([^'"]+)['"]/i;
var RE_SUB_DIR = /(?:folderlink|mbxfolder|pc-folderlink)[^>]*>[\s\S]{0,400}?<a[^>]+href=["']\/([^"'#?]+)["'][^>]*>([\s\S]{1,400}?)<\/a>/gi;
var RE_FOLDER_NAME_DIV = /class=["'][^"']*foldername[^"']*["'][^>]*>([\s\S]*?)<\//i;
var RE_FILE_MORE_PATH = /(\/filemoreajax\.php(?:\?file=\d+\b)?)/i;
var RE_SIZE_TEXT = /([\d.]+)\s*([KMGT]?)/i;
var RE_TAG_STRIP = /<[^>]+>/g;
var RE_IFRAME = /<iframe[^>]+src=["']([^"']+)["']/i;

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
  if (!cleaned) return '';
  if (cleaned.length <= 120) return cleaned;
  var dot = cleaned.lastIndexOf('.');
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 120 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 120);
}

function extractPassword(rawUrl, fullText, explicitPwd) {
  if (explicitPwd && String(explicitPwd).trim()) return String(explicitPwd).trim();
  var m = RE_PWD_URL.exec(rawUrl || '');
  if (m && m[1]) return m[1];
  m = RE_PWD_TEXT.exec(fullText || '');
  if (m && m[1]) return m[1];
  return '';
}

function parseUrlParts(rawUrl) {
  var m = /^(https?):\/\/([^/?#]+)([^?#]*)(?:\?([^#]*))?/i.exec(String(rawUrl || '').trim());
  if (!m) return null;
  var scheme = m[1].toLowerCase();
  var hostPort = m[2];
  var hostname = hostPort.split(':')[0].toLowerCase();
  return {
    scheme: scheme,
    host: hostPort.toLowerCase(),
    hostname: hostname,
    origin: scheme + '://' + hostPort,
    path: m[3] || '/',
    query: m[4] || ''
  };
}

function absolutizeUrl(baseUrl, target) {
  var t = String(target || '').trim();
  if (!t) return '';
  if (/^https?:\/\//i.test(t)) return t;
  var base = parseUrlParts(baseUrl);
  if (!base) return t;
  if (t.indexOf('//') === 0) return base.scheme + ':' + t;
  if (t.charAt(0) === '/') return base.origin + t;
  var dir = base.path;
  var slash = dir.lastIndexOf('/');
  dir = slash >= 0 ? dir.slice(0, slash + 1) : '/';
  return base.origin + dir + t;
}

function getQueryParam(rawUrl, key) {
  var parts = parseUrlParts(rawUrl);
  if (!parts || !parts.query) return '';
  var pairs = parts.query.split('&');
  for (var i = 0; i < pairs.length; i++) {
    var kv = pairs[i];
    if (!kv) continue;
    var eq = kv.indexOf('=');
    var k = eq < 0 ? kv : kv.slice(0, eq);
    var v = eq < 0 ? '' : kv.slice(eq + 1);
    try { k = decodeURIComponent(k); } catch (e) {}
    if (k.toLowerCase() === key.toLowerCase()) {
      try { return decodeURIComponent(v.replace(/\+/g, ' ')); } catch (e) { return v; }
    }
  }
  return '';
}

function encodeForm(obj) {
  var parts = [];
  for (var k in obj) {
    if (!Object.prototype.hasOwnProperty.call(obj, k)) continue;
    parts.push(encodeURIComponent(k) + '=' + encodeURIComponent(obj[k] === undefined || obj[k] === null ? '' : String(obj[k])));
  }
  return parts.join('&');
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

function getHeaderList(resp, name) {
  if (!resp) return [];
  var lower = name.toLowerCase();
  if (resp.headersList) {
    for (var k in resp.headersList) {
      if (Object.prototype.hasOwnProperty.call(resp.headersList, k) && k.toLowerCase() === lower) {
        var arr = resp.headersList[k];
        if (Object.prototype.toString.call(arr) === '[object Array]') return arr;
        if (arr) return [String(arr)];
      }
    }
  }
  var single = getHeader(resp, name);
  return single ? [single] : [];
}

function createCookieJar() {
  var store = {};
  return {
    set: function (host, k, v) {
      host = String(host || '').toLowerCase().trim();
      k = String(k || '').trim();
      v = String(v || '').trim();
      if (!host || !k || !v) return;
      if (!store[host]) store[host] = {};
      store[host][k] = v;
    },
    capture: function (host, resp) {
      var list = getHeaderList(resp, 'set-cookie');
      for (var i = 0; i < list.length; i++) {
        var pair = String(list[i] || '').split(';')[0].trim();
        var eq = pair.indexOf('=');
        if (eq > 0) this.set(host, pair.slice(0, eq), pair.slice(eq + 1));
      }
    },
    header: function (host, extra) {
      host = String(host || '').toLowerCase().trim();
      var map = {};
      var order = [];
      function add(k, v) {
        if (!k || !v) return;
        if (!Object.prototype.hasOwnProperty.call(map, k)) order.push(k);
        map[k] = v;
      }
      var bucket = store[host];
      if (bucket) {
        for (var k in bucket) {
          if (Object.prototype.hasOwnProperty.call(bucket, k)) add(k, bucket[k]);
        }
      }
      if (extra) {
        var parts = String(extra).split(';');
        for (var i = 0; i < parts.length; i++) {
          var p = parts[i].trim();
          var eq = p.indexOf('=');
          if (eq > 0) add(p.slice(0, eq).trim(), p.slice(eq + 1).trim());
        }
      }
      var out = [];
      for (var j = 0; j < order.length; j++) out.push(order[j] + '=' + map[order[j]]);
      return out.join('; ');
    }
  };
}

function lanzouAcwScV2(arg1) {
  var pos = [
    15, 35, 29, 24, 33, 16, 1, 38, 10, 9, 19, 31, 40, 27, 22, 23, 25, 13, 6, 11,
    39, 18, 20, 8, 14, 21, 32, 26, 2, 30, 7, 4, 17, 5, 3, 28, 34, 37, 12, 36
  ];
  var mask = '3000176000856006061501533003690027800375';
  var q = [];
  for (var i = 0; i < pos.length; i++) q.push('');
  for (var x = 0; x < arg1.length && x < pos.length; x++) {
    for (var z = 0; z < pos.length; z++) {
      if (pos[z] === x + 1) q[z] = arg1.charAt(x);
    }
  }
  var u = q.join('');
  var out = '';
  for (var k = 0; k + 2 <= u.length && k + 2 <= mask.length; k += 2) {
    var av = parseInt(u.slice(k, k + 2), 16);
    var bv = parseInt(mask.slice(k, k + 2), 16);
    if (isNaN(av) || isNaN(bv)) continue;
    var hx = (av ^ bv).toString(16);
    out += hx.length < 2 ? '0' + hx : hx;
  }
  return out;
}

function lanzouChallengeCookie(html) {
  var m = RE_ARG1.exec(html || '');
  return m && m[1] ? lanzouAcwScV2(m[1]) : '';
}

function isLanzouLockedPage(html) {
  var s = String(html || '');
  return s.indexOf('请输入密码') >= 0 ||
    s.indexOf('id="pwbox"') >= 0 ||
    s.indexOf('input_password') >= 0 ||
    s.indexOf('密码不正确') >= 0;
}

function isLanzouSharePageUrl(raw) {
  return RE_LANZOU_SHARE.test(String(raw || '')) && String(raw || '').indexOf('/file/') < 0;
}

function parseDisplaySize(text) {
  var m = RE_SIZE_TEXT.exec(String(text || '').trim());
  if (!m) return 0;
  var val = parseFloat(m[1]);
  if (isNaN(val) || val < 0) return 0;
  var unit = (m[2] || '').toUpperCase();
  var factor = 1;
  if (unit === 'K') factor = 1024;
  else if (unit === 'M') factor = 1024 * 1024;
  else if (unit === 'G') factor = 1024 * 1024 * 1024;
  else if (unit === 'T') factor = 1024 * 1024 * 1024 * 1024;
  return Math.floor(val * factor);
}

function stripLanzouNotes(html) {
  var s = String(html || '')
    .replace(/<!--[\s\S]*?-->/g, '\n')
    .replace(/\/\*[\s\S]*?\*\//g, '\n');
  var out = '';
  var quote = '';
  var escaped = false;
  for (var i = 0; i < s.length; i++) {
    var c = s.charAt(i);
    if (quote) {
      out += c;
      if (escaped) {
        escaped = false;
      } else if (c === '\\') {
        escaped = true;
      } else if (c === quote || c === '\n') {
        quote = '';
      }
      continue;
    }
    if (c === '\'' || c === '"') {
      quote = c;
      out += c;
      continue;
    }
    if (c === '/' && i + 1 < s.length && s.charAt(i + 1) === '/') {
      while (i < s.length && s.charAt(i) !== '\n') i++;
      if (i < s.length) out += '\n';
      continue;
    }
    out += c;
  }
  return out;
}

function escapeRegExp(s) {
  return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isAllDigits(s) {
  return /^\d+$/.test(String(s || ''));
}

function lanzouJSVarValue(html, name) {
  var re = new RegExp('(?:(?:var|let|const)\\s+)?' + escapeRegExp(name) + '\\s*=\\s*(?:\'([^\']*)\'|"([^"]*)"|([^;\\s]+))\\s*;?', 'g');
  var last = '';
  var m;
  while ((m = re.exec(html || '')) !== null) {
    for (var j = 1; j <= 3; j++) {
      if (m[j] !== undefined && m[j] !== '') {
        last = m[j];
        break;
      }
    }
  }
  return last;
}

function lanzouJSParam(html, key) {
  var re = new RegExp('[\'"]' + escapeRegExp(key) + '[\'"]\\s*:\\s*(?:\'([^\']*)\'|"([^"]*)"|([^,}\\s]+))', 'g');
  var lastMatch = null;
  var m;
  while ((m = re.exec(html || '')) !== null) lastMatch = m;
  if (lastMatch) {
    var val = lastMatch[1] || lastMatch[2] || lastMatch[3] || '';
    var bare = String(val).replace(/^['"]|['"]$/g, '').trim();
    if (bare) {
      if (!isAllDigits(bare)) {
        var resolved = lanzouJSVarValue(html, bare);
        if (resolved) return resolved;
      }
      return bare;
    }
  }
  return lanzouJSVarValue(html, key);
}

function decodeHtmlEntities(s) {
  return String(s || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, '\'')
    .replace(/&nbsp;/g, ' ');
}

function parseLanzouSubFolders(html) {
  var out = [];
  var seen = {};
  RE_SUB_DIR.lastIndex = 0;
  var m;
  while ((m = RE_SUB_DIR.exec(html || '')) !== null) {
    var fid = String(m[1] || '').replace(/^\/+/, '').trim();
    if (!fid || fid.toLowerCase().indexOf('javascript:') >= 0 || seen[fid]) continue;
    seen[fid] = true;
    var inner = m[2] || '';
    var nm = RE_FOLDER_NAME_DIV.exec(inner);
    if (nm && nm[1]) inner = nm[1];
    var clean = decodeHtmlEntities(inner.replace(RE_TAG_STRIP, ' ')).replace(/\s+/g, ' ').trim();
    if (!clean) clean = fid;
    out.push({ fid: fid, name: sanitizeFileName(clean) || fid });
  }
  return out;
}

function extractLanzouFolderDataObject(source) {
  var s = String(source || '');
  var idx = s.toLowerCase().indexOf('filemoreajax');
  var win = idx >= 0 ? s.slice(idx, idx + 2500) : s;
  var dm = /data\s*:\s*(\{[^}]+\})/.exec(win);
  if (!dm || !dm[1]) return null;
  var reEntry = /['"]?([A-Za-z0-9_]+)['"]?\s*:\s*('[^']*'|"[^"]*"|[A-Za-z0-9_.$]+)/g;
  var out = {};
  var count = 0;
  var em;
  while ((em = reEntry.exec(dm[1])) !== null) {
    var k = String(em[1] || '').trim();
    var raw = String(em[2] || '').trim();
    if (!k) continue;
    var v;
    if (raw.length >= 2 && ((raw.charAt(0) === '\'' && raw.charAt(raw.length - 1) === '\'') || (raw.charAt(0) === '"' && raw.charAt(raw.length - 1) === '"'))) {
      v = raw.slice(1, -1);
    } else if (isAllDigits(raw)) {
      v = raw;
    } else {
      v = lanzouJSVarValue(s, raw) || raw;
    }
    out[k] = v;
    count++;
  }
  return count > 0 ? out : null;
}

function extractLanzouFolderParams(html, fallbackFid) {
  var clean = stripLanzouNotes(html);
  var ajaxPath = '/filemoreajax.php';
  var mp = RE_FILE_MORE_PATH.exec(clean) || RE_FILE_MORE_PATH.exec(html || '');
  if (mp && mp[1]) ajaxPath = mp[1];
  var data = extractLanzouFolderDataObject(clean) || extractLanzouFolderDataObject(html);
  function pick(key) {
    if (data && data[key] !== undefined && String(data[key]).trim() !== '') return String(data[key]).trim();
    return String(lanzouJSParam(clean, key) || lanzouJSParam(html, key) || '').trim();
  }
  var extra = {};
  var reserved = { lx: 1, fid: 1, uid: 1, pg: 1, rep: 1, t: 1, k: 1, up: 1, ls: 1, pwd: 1 };
  if (data) {
    for (var dk in data) {
      if (Object.prototype.hasOwnProperty.call(data, dk) && !reserved[dk]) extra[dk] = data[dk];
    }
  }
  return {
    lx: pick('lx') || '2',
    fid: pick('fid') || fallbackFid,
    uid: pick('uid'),
    t: pick('t'),
    k: pick('k'),
    rep: pick('rep') || '0',
    up: pick('up') || '1',
    ls: pick('ls') || '1',
    ajaxPath: ajaxPath,
    extra: extra
  };
}

function lanzouDataObject(html) {
  var reData = /data[:\s]+(\{[^}]+\})/g;
  var best = '';
  var m;
  while ((m = reData.exec(html || '')) !== null) {
    if (m[1].length > best.length) best = m[1];
  }
  if (!best) return null;
  var reField = /['"]([^'"]+)['"]\s*:\s*('?[^' },]*)/g;
  var out = {};
  var count = 0;
  var fm;
  while ((fm = reField.exec(best)) !== null) {
    var k = String(fm[1] || '').trim();
    if (!k) continue;
    var raw = String(fm[2] || '').trim();
    if (!raw) {
      out[k] = '';
    } else if (raw.indexOf('\'') >= 0 || raw.indexOf('"') >= 0) {
      out[k] = raw.replace(/^['"]|['"]$/g, '');
    } else if (isAllDigits(raw)) {
      out[k] = raw;
    } else {
      out[k] = lanzouJSVarValue(html, raw) || raw;
    }
    count++;
  }
  return count > 0 ? out : null;
}

function isGenericTitle(s) {
  var t = String(s || '').trim();
  if (!t) return true;
  if (t.indexOf('密码') >= 0 || t.indexOf('提取码') >= 0) return true;
  var low = t.toLowerCase();
  var dot = low.lastIndexOf('.');
  var stem = dot > 0 ? low.slice(0, dot) : low;
  if (low === '文件' || low === '文件下载' || low === '蓝奏云' || low === '蓝奏分享' || low === '蓝奏云分享' || low === 'file' || low === 'download' || low === '0' || low === '1' || low === 'null' || low === 'undefined') {
    return true;
  }
  return stem === '文件' || stem === '文件下载' || stem === 'file';
}

function extractHtmlFileName(html) {
  var pats = [
    /<div[^>]+class=["']b["'][^>]*>([^<]+)</i,
    /<div[^>]+style=["'][^"']*font-size:\s*30px[^"']*["'][^>]*>([^<]+)</i,
    /<div[^>]+class=["']md["'][^>]*>([^<]+)</i,
    /id=["']filenajax["'][^>]*>([^<]+)</i,
    /class=["']filethetext["'][^>]*>([^<]+)</i,
    /class=["']n["']>([^<]+)</i,
    /var\s+filename\s*=\s*['"]([^'"]+)['"]/
  ];
  for (var i = 0; i < pats.length; i++) {
    var m = pats[i].exec(html || '');
    if (m && m[1]) {
      var cand = String(m[1]).trim();
      if (!isGenericTitle(cand)) return cand;
    }
  }
  return '';
}

function extractNameFromHeaderOrUrl(cdHeader, rawUrl) {
  if (cdHeader) {
    var m = /filename\*\s*=\s*(?:UTF-8)?''([^;]+)/i.exec(cdHeader);
    if (m && m[1]) {
      try {
        var dec = decodeURIComponent(String(m[1]).trim().replace(/^["']|["']$/g, ''));
        if (!isGenericTitle(dec)) return dec.trim();
      } catch (e) {}
    }
    m = /filename\s*=\s*"([^"]+)"/i.exec(cdHeader) || /filename\s*=\s*([^;\s]+)/i.exec(cdHeader);
    if (m && m[1]) {
      var raw = String(m[1]).trim().replace(/^["']|["']$/g, '');
      try { raw = decodeURIComponent(raw); } catch (e) {}
      if (!isGenericTitle(raw)) return raw.trim();
    }
  }
  var fn = getQueryParam(rawUrl, 'fn');
  if (fn && !isGenericTitle(fn)) return fn;
  return '';
}

function pickBestName(shareId, candidates) {
  var cleaned = [];
  for (var i = 0; i < candidates.length; i++) {
    var s = sanitizeFileName(candidates[i]);
    if (s) cleaned.push(s);
  }
  for (var j = 0; j < cleaned.length; j++) {
    if (cleaned[j] !== shareId && !isGenericTitle(cleaned[j]) && cleaned[j].indexOf('.') >= 0) return cleaned[j];
  }
  for (var k = 0; k < cleaned.length; k++) {
    if (cleaned[k] !== shareId && !isGenericTitle(cleaned[k])) return cleaned[k];
  }
  return cleaned.length > 0 ? cleaned[0] : (shareId || 'lanzou_file');
}

function fetchLanzouPageFollowing(rawUrl, jar) {
  var cur = rawUrl;
  var challenged = {};
  for (var hop = 0; hop < 8; hop++) {
    var parts = parseUrlParts(cur);
    if (!parts) throw new Error('蓝奏分享链接无效');
    var headers = { 'User-Agent': UA_DESKTOP, 'Referer': cur };
    var ck = jar.header(parts.hostname);
    if (ck) headers['Cookie'] = ck;
    var resp = host.http.request({
      url: cur,
      method: 'GET',
      headers: headers,
      followRedirects: false,
      timeoutMillis: 15000,
      maxBytes: 2097152,
      as: 'text'
    });
    jar.capture(parts.hostname, resp);
    if (resp && resp.status >= 300 && resp.status < 400) {
      var loc = getHeader(resp, 'location');
      if (!loc) throw new Error('蓝奏页面跳转异常');
      var next = absolutizeUrl(cur, loc);
      var nu = parseUrlParts(next);
      if (!nu || !RE_LANZOU_HOST.test(nu.hostname)) throw new Error('蓝奏分享链接无效');
      cur = next;
      continue;
    }
    if (!resp || resp.status !== 200) {
      throw new Error('蓝奏云页面请求失败（HTTP ' + (resp ? resp.status : 0) + '）');
    }
    var body = String(resp.body || '');
    var finalUrl = resp.finalUrl || resp.url || cur;
    var finalParts = parseUrlParts(finalUrl) || parts;
    var ch = lanzouChallengeCookie(body);
    if (ch) {
      if (challenged[finalParts.hostname]) throw new Error('蓝奏需要进一步验证，请在分享页完成验证后重试');
      challenged[finalParts.hostname] = true;
      jar.set(finalParts.hostname, 'acw_sc__v2', ch);
      cur = finalUrl;
      continue;
    }
    if (body.indexOf('文件已取消') >= 0 || body.indexOf('不存在') >= 0) {
      throw new Error('蓝奏文件已取消分享或不存在');
    }
    if (body.indexOf('请求过于频繁') >= 0 || body.indexOf('稍后再试') >= 0) {
      throw new Error('蓝奏请求过于频繁，请稍后再试');
    }
    return { html: body, finalUrl: finalUrl };
  }
  throw new Error('蓝奏页面跳转次数过多，请重新解析');
}

function unlockLanzouSharePage(shareUrl, pwd, jar) {
  var cur = shareUrl;
  var formBody = encodeForm({ pwd: pwd });
  for (var hop = 0; hop < 4; hop++) {
    var parts = parseUrlParts(cur);
    if (!parts) return '';
    var headers = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': UA_DESKTOP,
      'Referer': shareUrl,
      'Origin': parts.origin
    };
    var ck = jar.header(parts.hostname);
    if (ck) headers['Cookie'] = ck;
    var resp = host.http.request({
      url: cur,
      method: 'POST',
      headers: headers,
      body: formBody,
      followRedirects: false,
      timeoutMillis: 15000,
      maxBytes: 2097152,
      as: 'text'
    });
    jar.capture(parts.hostname, resp);
    if (resp && resp.status >= 300 && resp.status < 400) {
      var loc = getHeader(resp, 'location');
      if (!loc) return '';
      cur = absolutizeUrl(cur, loc);
      continue;
    }
    var html = String((resp && resp.body) || '');
    return isLanzouLockedPage(html) ? '' : html;
  }
  return '';
}

function lanzouFormPost(targetUrl, formObj, referer, origin, jar) {
  var bodyStr = encodeForm(formObj);
  function doOnce(uStr) {
    var parts = parseUrlParts(uStr);
    var headers = {
      'Content-Type': 'application/x-www-form-urlencoded',
      'User-Agent': UA_DESKTOP,
      'Referer': referer,
      'X-Requested-With': 'XMLHttpRequest'
    };
    if (origin) headers['Origin'] = origin;
    if (parts) {
      var ck = jar.header(parts.hostname);
      if (ck) headers['Cookie'] = ck;
    }
    var resp = host.http.request({
      url: uStr,
      method: 'POST',
      headers: headers,
      body: bodyStr,
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 2097152,
      as: 'text'
    });
    if (parts) jar.capture(parts.hostname, resp);
    return resp;
  }
  var resp = doOnce(targetUrl);
  var raw = String((resp && resp.body) || '');
  var ch = lanzouChallengeCookie(raw);
  if (ch) {
    var parts = parseUrlParts(targetUrl);
    if (parts) {
      jar.set(parts.hostname, 'acw_sc__v2', ch);
      resp = doOnce(targetUrl);
      raw = String((resp && resp.body) || '');
    }
  }
  var status = resp ? resp.status : 0;
  if (status === 404 || status === 405 || status === 407) {
    var alt = '';
    if (targetUrl.indexOf('ajaxfiles.php') >= 0) alt = targetUrl.replace(/ajaxfiles\.php/g, 'ajaxm.php');
    else if (targetUrl.indexOf('ajaxfile.php') >= 0) alt = targetUrl.replace(/ajaxfile\.php/g, 'ajaxm.php');
    else if (targetUrl.indexOf('ajaxm.php') >= 0) alt = targetUrl.replace(/ajaxm\.php/g, 'ajaxfile.php');
    if (alt) {
      resp = doOnce(alt);
      status = resp ? resp.status : 0;
      raw = String((resp && resp.body) || '');
    }
  }
  if (status < 200 || status >= 300) {
    throw new Error('蓝奏接口请求失败（HTTP ' + status + '）');
  }
  try {
    return JSON.parse(raw);
  } catch (e) {
    if (raw.trim().charAt(0) === '<') throw new Error('蓝奏返回了验证页面，请稍后重试或在分享页完成验证');
    throw new Error('蓝奏解析服务响应异常，请稍后重试');
  }
}

function submitLanzouVerify(nodeUrl, html, jar) {
  var parts = parseUrlParts(nodeUrl);
  if (!parts) return '';
  var reData = /data\s*:\s*\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}/g;
  var fileVal = '';
  var signVal = '';
  var m;
  while ((m = reData.exec(html || '')) !== null) {
    var b = m[1];
    if (b.indexOf('\'file\'') >= 0 || b.indexOf('"file"') >= 0) {
      var fm = /['"]?file['"]?\s*:\s*['"]([^'"]+)['"]/.exec(b);
      if (fm && fm[1]) fileVal = fm[1];
      var sm = /['"]?sign['"]?\s*:\s*['"]([^'"]+)['"]/.exec(b);
      if (sm && sm[1]) signVal = sm[1];
      break;
    }
  }
  if (!signVal) signVal = lanzouJSVarValue(html, 'sign');
  if (!fileVal || !signVal) return '';
  try {
    var out = lanzouFormPost(parts.origin + '/ajax.php', { file: fileVal, el: '2', sign: signVal }, nodeUrl, parts.origin, jar);
    var dl = out && typeof out.url === 'string' ? out.url : '';
    if (!out || Number(out.zt) !== 1 || !dl || dl === '?SignError') return '';
    return dl;
  } catch (e) {
    return '';
  }
}

function probeLanzouDownload(jumpUrl, shareOrigin, jar) {
  var cur = jumpUrl;
  var detectedName = extractNameFromHeaderOrUrl('', cur);
  var jp = parseUrlParts(jumpUrl);
  if (jp) jar.set(jp.hostname, 'down_ip', '1');
  var seen = {};
  var challenges = {};
  var confirmed = {};
  for (var hop = 0; hop < 8; hop++) {
    var parts = parseUrlParts(cur);
    if (!parts) throw new Error('蓝奏下载地址暂时不可用，请稍后重试');
    var n0 = extractNameFromHeaderOrUrl('', cur);
    if (n0) detectedName = n0;
    var ck = jar.header(parts.hostname, 'down_ip=1');
    var key = cur + '|' + ck;
    if (seen[key]) throw new Error('蓝奏下载地址循环跳转，请重新解析');
    seen[key] = true;
    var headers = { 'User-Agent': UA_DESKTOP, 'Referer': shareOrigin + '/' };
    if (ck) headers['Cookie'] = ck;
    var resp = host.http.request({
      url: cur,
      method: 'HEAD',
      headers: headers,
      followRedirects: false,
      timeoutMillis: 15000,
      as: 'none'
    });
    jar.capture(parts.hostname, resp);
    var code = resp ? resp.status : 0;
    var loc = getHeader(resp, 'location');
    var ct = getHeader(resp, 'content-type').toLowerCase();
    var cr = getHeader(resp, 'content-range');
    var n1 = extractNameFromHeaderOrUrl(getHeader(resp, 'content-disposition'), cur);
    if (n1) detectedName = n1;
    var sz = parseInt(getHeader(resp, 'content-length'), 10);
    if (isNaN(sz) || sz < 0) sz = 0;
    if (cr) {
      var slash = cr.lastIndexOf('/');
      if (slash >= 0) {
        var total = parseInt(cr.slice(slash + 1).trim(), 10);
        if (!isNaN(total) && total > 0) sz = total;
      }
    }
    if (code >= 300 && code < 400) {
      if (!loc) throw new Error('蓝奏下载地址暂时不可用，请稍后重试');
      cur = absolutizeUrl(cur, loc);
      var n2 = extractNameFromHeaderOrUrl('', cur);
      if (n2) detectedName = n2;
      continue;
    }
    if (code === 200 || code === 206) {
      if (ct.indexOf('text/html') >= 0) {
        var gresp = host.http.request({
          url: cur,
          method: 'GET',
          headers: headers,
          followRedirects: true,
          timeoutMillis: 15000,
          maxBytes: 1048576,
          as: 'text'
        });
        jar.capture(parts.hostname, gresp);
        var body = String((gresp && gresp.body) || '');
        var ch = lanzouChallengeCookie(body);
        if (ch) {
          if (challenges[parts.hostname]) throw new Error('蓝奏需要进一步验证，请在分享页完成验证后重试');
          challenges[parts.hostname] = true;
          jar.set(parts.hostname, 'acw_sc__v2', ch);
          continue;
        }
        if (body.indexOf('验证并下载') >= 0 && !confirmed[parts.hostname]) {
          confirmed[parts.hostname] = true;
          var next = submitLanzouVerify(cur, body, jar);
          if (next) {
            cur = next;
            continue;
          }
        }
        throw new Error('蓝奏下载节点触发风控验证页（请稍后重试或在浏览器打开分享页完成验证）');
      }
      return { url: cur, size: sz, name: detectedName };
    }
    if (code === 403 || code === 404 || code === 410) {
      throw new Error('蓝奏下载地址已失效，请稍后重新解析');
    }
    if (code === 429) {
      throw new Error('蓝奏下载请求过于频繁，请稍后再试');
    }
    throw new Error('蓝奏下载地址暂时不可用（HTTP ' + code + '）');
  }
  throw new Error('蓝奏下载地址暂时不可用，请稍后重试');
}

function resolveLanzouFilePage(origin, entryUrl, entryHtml, pwd, jar) {
  var html = entryHtml;
  var referer = entryUrl;
  var iframeUrl = '';
  var im = RE_IFRAME.exec(entryHtml || '');
  if (im && im[1]) {
    iframeUrl = absolutizeUrl(origin, im[1]);
    try {
      var ifPage = fetchLanzouPageFollowing(iframeUrl, jar);
      if (ifPage && ifPage.html) {
        html = ifPage.html;
        referer = ifPage.finalUrl;
      }
    } catch (e) {}
  }
  var cleanHtml = stripLanzouNotes(html);
  var pickHtml = cleanHtml;
  var declared = lanzouDataObject(cleanHtml);
  if (!declared) {
    declared = lanzouDataObject(html);
    if (declared) pickHtml = html;
  }
  var fileId = '';
  var fidPats = [
    /(?:ajaxm|ajaxfile)\.php\?file=(\d+)/,
    /\b(?:f_id|fid)\s*=\s*['"]?(\d+)['"]?/i,
    /file=(\d+)/
  ];
  for (var i = 0; i < fidPats.length; i++) {
    var fm = fidPats[i].exec(pickHtml);
    if (fm && fm[1]) { fileId = fm[1]; break; }
  }
  var ajaxUrl = '';
  var dNames = ['domain1', 'domain2'];
  for (var j = 0; j < dNames.length; j++) {
    var dv = lanzouJSVarValue(pickHtml, dNames[j]);
    if (dv && dv.indexOf('/ajax') >= 0) { ajaxUrl = dv; break; }
  }
  if (!ajaxUrl) {
    var am = /https?:\/\/[^'"\s]+\/(?:ajaxm|ajaxfiles?)\.php\?file=\d+/.exec(pickHtml);
    if (am) ajaxUrl = am[0];
  }
  if (!ajaxUrl) {
    var rm = /(\/ajax(?:m|files?)\.php(?:\?file=\d+\b)?)/i.exec(pickHtml) || RE_AJAX.exec(pickHtml);
    if (rm && rm[1]) ajaxUrl = absolutizeUrl(origin, rm[1]);
  }
  if (!ajaxUrl && fileId) ajaxUrl = origin + '/ajaxm.php?file=' + fileId;
  if (!ajaxUrl) throw new Error('蓝奏分享页缺少下载参数，请重新解析');

  var form = {};
  var sendPwd = Boolean(pwd && String(pwd).trim()) && !iframeUrl;
  if (declared) {
    for (var k in declared) {
      if (!Object.prototype.hasOwnProperty.call(declared, k)) continue;
      if (sendPwd && (k === 'p' || k === 'kd')) continue;
      form[k] = declared[k];
    }
    if (sendPwd) {
      form.p = pwd;
      form.kd = '1';
    }
  } else {
    var sign = lanzouJSParam(pickHtml, 'wp_sign') || lanzouJSParam(pickHtml, 'sign');
    if (!sign) {
      var sm = RE_SIGN.exec(pickHtml);
      if (sm && sm[1]) sign = sm[1];
    }
    if (!sign) throw new Error('蓝奏分享页缺少下载参数，请重新解析');
    form.action = 'downprocess';
    form.sign = sign;
    if (sendPwd) {
      form.p = pwd;
      form.kd = '1';
    } else {
      var key = lanzouJSParam(pickHtml, 'ajaxdata') || lanzouJSParam(pickHtml, 'websignkey');
      form.signs = lanzouJSParam(pickHtml, 'signs') || key || '?ctdf';
      form.websignkey = key;
      form.websign = lanzouJSParam(pickHtml, 'websign');
      form.kd = lanzouJSParam(pickHtml, 'kdns') || '1';
      form.ves = '1';
    }
  }

  var ar = lanzouFormPost(ajaxUrl, form, referer, origin, jar);
  var zt = ar ? Number(ar.zt) : 0;
  var dom = ar && typeof ar.dom === 'string' ? ar.dom : '';
  var rel = ar && typeof ar.url === 'string' ? ar.url : '';
  var inf = ar && typeof ar.inf === 'string' ? ar.inf : '';
  if (zt !== 1 || !dom || !rel) {
    if (inf) throw new Error('蓝奏解析失败：' + inf);
    throw new Error('蓝奏解析失败，请确认分享链接和提取码后重试');
  }
  var du = parseUrlParts(dom);
  if (!du) throw new Error('蓝奏解析失败，请确认分享链接和提取码后重试');
  var jump = du.origin + '/file/' + rel.replace(/^\/+/, '');
  var probed = probeLanzouDownload(jump, origin, jar);
  var bestName = pickBestName('', [probed.name, inf, extractHtmlFileName(entryHtml)]);
  return { url: probed.url, size: probed.size, name: bestName, origin: origin };
}

function resolveLanzouShare(args) {
  var rawInput = readText(args);
  var m = RE_LANZOU_SHARE.exec(rawInput);
  if (!m || !m[1]) throw new Error('未识别到蓝奏云分享链接');
  var shareId = m[1];
  var normUrl = rawInput.match(/https?:\/\/[^\s<>"'\u4e00-\u9fff]+/i);
  var urlStr = normUrl ? normUrl[0] : ('https://www.lanzoux.com/' + shareId);
  if (urlStr.slice(0, 7).toLowerCase() === 'http://') urlStr = 'https://' + urlStr.slice(7);
  urlStr = urlStr.split('#')[0].replace(/\/+$/, '');
  var pwd = extractPassword(urlStr, rawInput, args && (args.password || args.pwd));

  var jar = createCookieJar();
  var page = fetchLanzouPageFollowing(urlStr, jar);
  var html = page.html;
  var finalUrl = page.finalUrl;
  if (pwd && isLanzouLockedPage(html)) {
    var unlocked = unlockLanzouSharePage(urlStr, pwd, jar);
    if (unlocked) html = unlocked;
  }

  var title = extractHtmlFileName(html);
  if (!title) {
    var tm = RE_TITLE.exec(html);
    if (tm && tm[1]) {
      var t = String(tm[1]).replace(/ - 蓝奏云/g, '').replace(/蓝奏云/g, '').trim();
      if (!isGenericTitle(t)) title = t;
    }
  }
  if (!title) title = shareId;

  var fu = parseUrlParts(finalUrl);
  var origin = fu ? fu.origin : 'https://www.lanzoux.com';
  var shareKey = fu ? fu.path.replace(/^\/+/, '') : shareId;
  var lastSlash = shareKey.lastIndexOf('/');
  if (lastSlash >= 0) shareKey = shareKey.slice(lastSlash + 1);

  var isFolder = html.indexOf('filemoreajax') >= 0 ||
    html.indexOf('class="filemore"') >= 0 ||
    html.indexOf('file_more') >= 0 ||
    shareKey.charAt(0) === 'b';

  if (isFolder) {
    var items = [];
    var seen = {};
    var subs = parseLanzouSubFolders(html);
    for (var s = 0; s < subs.length; s++) {
      var sub = subs[s];
      if (!sub.fid || seen[sub.fid]) continue;
      seen[sub.fid] = true;
      items.push({
        id: sub.fid,
        name: sanitizeFileName(sub.name) || sub.fid,
        size: 0,
        isDir: true,
        platform: 'lanzou',
        path: origin + '/' + sub.fid,
        shareId: shareId,
        shareToken: pwd
      });
    }
    var fp = extractLanzouFolderParams(html, shareKey);
    if (!(fp.t && fp.k)) {
      if (isLanzouLockedPage(html) && !pwd) {
        throw new Error('该蓝奏云文件夹需要提取码');
      }
      if (items.length === 0) {
        throw new Error('蓝奏云页面结构变更或触发访问验证，请在浏览器打开确认后重试');
      }
    }
    if (fp.t && fp.k) {
      var ajaxUrl = absolutizeUrl(origin, fp.ajaxPath);
      var pwdToSend = pwd;
      for (var pg = 1; pg <= 50; pg++) {
        var form = {
          lx: fp.lx,
          fid: fp.fid,
          pg: String(pg),
          rep: fp.rep,
          t: fp.t,
          k: fp.k,
          up: fp.up,
          ls: fp.ls,
          pwd: pwdToSend
        };
        if (fp.uid) form.uid = fp.uid;
        for (var ek in fp.extra) {
          if (Object.prototype.hasOwnProperty.call(fp.extra, ek) && !Object.prototype.hasOwnProperty.call(form, ek)) {
            form[ek] = fp.extra[ek];
          }
        }
        var body;
        try {
          body = lanzouFormPost(ajaxUrl, form, finalUrl, origin, jar);
        } catch (e) {
          if (pg === 1 && items.length === 0) throw e;
          break;
        }
        var zt = body ? Number(body.zt) : 0;
        if (zt === 3) {
          if (pwdToSend) {
            pwdToSend = '';
            pg--;
            continue;
          }
          if (pg > 1) break;
          if (pwd) throw new Error('蓝奏提取码错误，请检查后重新解析');
          var infoMsg = (body && (body.info || body.inf)) ? String(body.info || body.inf).trim() : '';
          throw new Error(infoMsg ? ('蓝奏文件夹解析失败：' + infoMsg) : '蓝奏文件夹解析失败（zt=3）');
        }
        if (zt === 2) break;
        if (zt !== 1) {
          if (pg === 1 && items.length === 0) throw new Error('蓝奏文件夹解析失败（zt=' + zt + '）');
          break;
        }
        if (!body || Object.prototype.toString.call(body.text) !== '[object Array]') {
          if (pg === 1 && items.length === 0) {
            throw new Error('蓝奏云页面结构变更或触发访问验证，请在浏览器打开确认后重试');
          }
          break;
        }
        var arr = body.text;
        if (arr.length === 0) break;
        var added = 0;
        for (var i = 0; i < arr.length; i++) {
          var it = arr[i];
          if (!it || typeof it !== 'object') continue;
          var id = String(it.id || '');
          if (!id || seen[id]) continue;
          seen[id] = true;
          var fname = String(it.name_all || it.name || id).trim();
          items.push({
            id: id,
            name: sanitizeFileName(fname) || id,
            size: parseDisplaySize(it.size),
            isDir: false,
            platform: 'lanzou',
            path: origin + '/' + id,
            modTime: String(it.time || ''),
            shareId: shareId,
            shareToken: pwd
          });
          added++;
        }
        if (added === 0) break;
      }
    }
    if (items.length === 0 && isLanzouLockedPage(html) && !pwd) {
      throw new Error('该蓝奏云文件夹需要提取码');
    }
    return {
      title: sanitizeFileName(title) || title,
      shareId: shareId,
      isDir: true,
      items: items
    };
  }

  if (isLanzouLockedPage(html) && !pwd) throw new Error('该蓝奏云分享需要提取码');
  var fileRes = resolveLanzouFilePage(origin, finalUrl, html, pwd, jar);
  var bestName = pickBestName(shareId, [fileRes.name, title]);
  return {
    title: bestName,
    shareId: shareId,
    isDir: false,
    items: [{
      id: shareId,
      name: bestName,
      size: fileRes.size,
      isDir: false,
      url: fileRes.url,
      platform: 'lanzou',
      headers: { 'User-Agent': UA_DESKTOP, 'Referer': origin + '/' }
    }]
  };
}

function getDownloadUrl(args) {
  if (!args) throw new Error('缺少下载参数');
  var direct = args.url ? String(args.url) : '';
  var forceRefresh = Boolean(args.refresh);
  if (!forceRefresh && direct && /^https?:\/\//i.test(direct) && !isLanzouSharePageUrl(direct) && !args.shareId) {
    return { url: direct, headers: args.headers || { 'User-Agent': UA_DESKTOP } };
  }
  var pageUrl = String(args.shareUrl || args.path || (isLanzouSharePageUrl(direct) ? direct : '') || '').trim();
  if (!/^https?:\/\//i.test(pageUrl)) {
    var cleanId = String(args.id || args.fileId || '').replace(/^f:/, '');
    if (!cleanId) throw new Error('蓝奏文件缺少 id');
    var cookie = getLanzouCookie(args);
    if (!args.shareId && cookie && hasPlausibleLanzouCookie(cookie)) {
      var params = fetchLanzouLoginParams(cookie);
      var shareOut = lanzouDoupload(cookie, params.uid, params.vei, { task: '22', file_id: cleanId }, false);
      var info = shareOut && shareOut.info;
      if (!info || !info.f_id || !info.is_newd) {
        throw new Error('蓝奏未返回有效分享地址');
      }
      var sharePwd = String(info.pwd || '');
      var onof = String(info.onof === undefined || info.onof === null ? '' : info.onof).toLowerCase().trim();
      if (onof === '0' || onof === 'false') sharePwd = '';
      var builtShareUrl = String(info.is_newd).replace(/\/+$/, '') + '/' + String(info.f_id).replace(/^\/+/, '');
      var resolved = resolveLanzouShare({ input: builtShareUrl, password: sharePwd });
      if (!resolved || !resolved.items || !resolved.items[0] || !resolved.items[0].url) {
        throw new Error('蓝奏个人网盘取链失败');
      }
      return {
        url: resolved.items[0].url,
        fileName: resolved.items[0].name,
        size: resolved.items[0].size || 0,
        headers: resolved.items[0].headers || { 'User-Agent': UA_DESKTOP }
      };
    }
    pageUrl = 'https://www.lanzoux.com/' + cleanId;
  }
  var pwd = String(args.shareToken || args.password || args.pwd || '');
  var jar = createCookieJar();
  var page = fetchLanzouPageFollowing(pageUrl, jar);
  var html = page.html;
  if (pwd && isLanzouLockedPage(html)) {
    var unlocked = unlockLanzouSharePage(pageUrl, pwd, jar);
    if (unlocked) html = unlocked;
  }
  var fu = parseUrlParts(page.finalUrl);
  var origin = fu ? fu.origin : 'https://www.lanzoux.com';
  var res = resolveLanzouFilePage(origin, page.finalUrl, html, pwd, jar);
  return {
    url: res.url,
    fileName: res.name,
    size: res.size,
    headers: { 'User-Agent': UA_DESKTOP, 'Referer': origin + '/' }
  };
}

// =========================================================================
// 个人网盘完整管理与账号验证（对齐 login_verify.go / providers_remaining.go /
// drive_ops_complete.go / drive_ops_upload_move_sms.go）
// =========================================================================

var RE_LANZOU_VERIFY_UID = /uid['"]?\s*[=:]\s*['"]?(\d{1,20})/;
var RE_LANZOU_VERIFY_VEI = /vei['"]?\s*[=:]\s*['"]?([A-Za-z0-9_\-+/=]{1,256})/;

function hasCapability(name) {
  try {
    if (typeof host === 'undefined' || !host || typeof host.capabilities !== 'function') return false;
    var caps = host.capabilities();
    var list = (caps && (caps.granted || caps.permissions)) || [];
    var target = String(name).toLowerCase();
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === target) return true;
    }
  } catch (e) {}
  return false;
}

function getLanzouCookie(args, strict) {
  if (args) {
    if (args.cookie) return String(args.cookie).trim();
    if (args.secret) return String(args.secret).trim();
    if (args.token) return String(args.token).trim();
  }
  if (!hasCapability('account') || !host.account) return '';
  var boundId = args && args.accountId ? String(args.accountId).trim() : '';
  if (boundId) {
    try {
      var bound = String(host.account.getSecret(boundId, 'cookie') || host.account.getSecret(boundId, 'token') || '').trim();
      if (!bound && strict) {
        throw new Error('AUTH_REQUIRED: 绑定蓝奏账号已退出或无有效凭据 (' + boundId + ')');
      }
      return bound;
    } catch (e) {
      if (strict) throw e;
      return '';
    }
  }
  if (typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return String(host.account.getSecret(active.id, 'cookie') || host.account.getSecret(active.id, 'token') || '').trim();
  } catch (e) {
    return '';
  }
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

function hasPlausibleLanzouCookie(cookie) {
  var m = parseCookieMap(cookie);
  return (m['phpdisk_info'] || '').length >= 16;
}

var cachedLanzouAuth = { cookie: '', uid: '', vei: '', ts: 0 };

function fetchLanzouLoginParams(cookie) {
  if (!cookie) throw new Error('请先登录蓝奏云账号');
  var now = Date.now();
  if (cachedLanzouAuth.cookie === cookie && cachedLanzouAuth.uid && cachedLanzouAuth.vei && (now - cachedLanzouAuth.ts) < 600000) {
    return { uid: cachedLanzouAuth.uid, vei: cachedLanzouAuth.vei };
  }
  var resp = host.http.request({
    url: 'https://pc.woozooo.com/mydisk.php?item=files&action=index',
    method: 'GET',
    headers: {
      'Cookie': cookie,
      'User-Agent': UA_DESKTOP,
      'Referer': 'https://pc.woozooo.com/mydisk.php',
      'Origin': 'https://pc.woozooo.com'
    },
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 2097152,
    as: 'text'
  });
  if (!resp) throw new Error('蓝奏登录态校验无响应');
  if (resp.status === 401 || resp.status === 403) {
    cachedLanzouAuth = { cookie: '', uid: '', vei: '', ts: 0 };
    throw new Error('蓝奏登录态无效，请重新登录');
  }
  var html = String(resp.body || '');
  var um = RE_LANZOU_VERIFY_UID.exec(html);
  var vm = RE_LANZOU_VERIFY_VEI.exec(html);
  if (!um || !um[1] || !vm || !vm[1]) {
    cachedLanzouAuth = { cookie: '', uid: '', vei: '', ts: 0 };
    throw new Error('蓝奏登录态无效，请重新登录');
  }
  cachedLanzouAuth = { cookie: cookie, uid: um[1], vei: vm[1], ts: now };
  return { uid: um[1], vei: vm[1] };
}

function lanzouDoupload(cookie, uid, vei, fieldsObj, allowEnd) {
  var u = 'https://pc.woozooo.com/doupload.php?uid=' + encodeURIComponent(uid) + '&vei=' + encodeURIComponent(vei);
  var resp = host.http.request({
    url: u,
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Cookie': cookie,
      'User-Agent': UA_DESKTOP,
      'Referer': 'https://pc.woozooo.com/mydisk.php',
      'Origin': 'https://pc.woozooo.com',
      'X-Requested-With': 'XMLHttpRequest'
    },
    body: encodeForm(fieldsObj || {}),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp) throw new Error('蓝奏个人网盘请求无响应');
  if (resp.status === 401 || resp.status === 403) {
    throw new Error('蓝奏登录已过期，请重新登录');
  }
  var out;
  try {
    out = JSON.parse(String(resp.body || ''));
  } catch (e) {
    throw new Error('蓝奏个人网盘响应解析失败');
  }
  var zt = out && out.zt !== undefined ? Number(out.zt) : -1;
  if (zt === 1 || (zt === 2 && allowEnd)) return out;
  if (zt === 4) throw new Error('蓝奏请求频繁，请稍后重试');
  if (zt === 9) throw new Error('蓝奏登录已过期，请重新登录');
  throw new Error('蓝奏文件操作失败（zt=' + zt + '）');
}

function verifyAccount(args) {
  var cookie = getLanzouCookie(args);
  if (!hasPlausibleLanzouCookie(cookie)) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '蓝奏云 Cookie 缺少有效的 phpdisk_info' };
  }
  try {
    fetchLanzouLoginParams(cookie);
    return { ok: true, nickname: '蓝奏云账号', usedBytes: 0, totalBytes: 0, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  return { usedBytes: 0, totalBytes: 0 };
}

function listDir(args) {
  var cookie = getLanzouCookie(args);
  if (!cookie) throw new Error('请先在「网盘」页登录蓝奏云后再浏览或搜索文件');
  var rawDir = args ? String(args.dirId || args.parentId || args.path || '').trim() : '';
  var folderId = rawDir.replace(/^d:/, '') || '-1';
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var params = fetchLanzouLoginParams(cookie);
  var items = [];

  var fRes = lanzouDoupload(cookie, params.uid, params.vei, { task: '47', folder_id: folderId }, true);
  var dirs = fRes && Object.prototype.toString.call(fRes.text) === '[object Array]' ? fRes.text : [];
  for (var i = 0; i < dirs.length; i++) {
    var d = dirs[i];
    if (!d || typeof d !== 'object') continue;
    var fid = String(d.fol_id !== undefined && d.fol_id !== null && String(d.fol_id).trim() !== '' ? d.fol_id : (d.id || '')).trim();
    if (!fid) continue;
    var dName = String(d.name || d.name_all || fid).trim();
    if (kw && dName.toLowerCase().indexOf(kw) < 0) continue;
    items.push({
      id: 'd:' + fid,
      name: dName,
      size: 0,
      isDir: true,
      modTime: String(d.time || ''),
      path: '',
      platform: 'lanzou'
    });
  }

  var seen = {};
  for (var pg = 1; pg <= 10; pg++) {
    var res = lanzouDoupload(cookie, params.uid, params.vei, {
      task: '5',
      folder_id: folderId,
      pg: String(pg)
    }, true);
    var arr = res && Object.prototype.toString.call(res.text) === '[object Array]' ? res.text : [];
    if (arr.length === 0) break;
    var added = 0;
    for (var j = 0; j < arr.length; j++) {
      var it = arr[j];
      if (!it || typeof it !== 'object') continue;
      var id = String(it.id || '').trim();
      if (!id || seen[id]) continue;
      seen[id] = true;
      added++;
      var fname = String(it.name_all || it.name || id).trim();
      if (kw && fname.toLowerCase().indexOf(kw) < 0) continue;
      items.push({
        id: 'f:' + id,
        name: fname,
        size: parseDisplaySize(it.size),
        isDir: false,
        modTime: String(it.time || ''),
        path: '',
        platform: 'lanzou'
      });
    }
    if (added === 0 || arr.length < 18) break;
  }

  return { items: items };
}

function createFolder(args) {
  var cookie = getLanzouCookie(args);
  var name = args && args.name ? String(args.name).trim() : '';
  if (!name) return { ok: false, error: '目录名称不能为空' };
  if (!cookie) return { ok: false, error: '请先登录蓝奏云账号' };
  var rawPid = args ? String(args.parentId || args.dirId || '').trim() : '';
  var pid = rawPid.replace(/^d:/, '') || '-1';
  try {
    var params = fetchLanzouLoginParams(cookie);
    lanzouDoupload(cookie, params.uid, params.vei, {
      task: '2',
      parent_id: pid,
      folder_name: name,
      folder_description: ''
    }, false);
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function renameItem(args) {
  var cookie = getLanzouCookie(args);
  var newName = args && (args.newName || args.name) ? String(args.newName || args.name).trim() : '';
  if (!newName) return { ok: false, error: '新名称不能为空' };
  if (!cookie) return { ok: false, error: '请先登录蓝奏云账号' };
  var item = (args && args.item) || args || {};
  var itemId = String(item.id || item.fileId || '').trim();
  if (!itemId) return { ok: false, error: '缺少文件或目录 ID' };
  var isDir = Boolean(item.isDir) || itemId.indexOf('d:') === 0;
  try {
    var params = fetchLanzouLoginParams(cookie);
    if (isDir) {
      lanzouDoupload(cookie, params.uid, params.vei, {
        task: '4',
        folder_id: itemId.replace(/^d:/, ''),
        folder_name: newName,
        folder_description: ''
      }, false);
    } else {
      lanzouDoupload(cookie, params.uid, params.vei, {
        task: '46',
        file_id: itemId.replace(/^f:/, ''),
        file_name: newName,
        type: '2'
      }, false);
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function moveItems(args) {
  var cookie = getLanzouCookie(args);
  if (!cookie) return { ok: false, error: '请先登录蓝奏云账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: false, error: '请先选择要移动的文件' };
  var dest = args ? String(args.destParentId || args.destDirId || args.targetDirId || '').trim() : '';
  dest = dest.replace(/^d:/, '') || '-1';
  try {
    var params = fetchLanzouLoginParams(cookie);
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var fid = String(typeof it === 'string' ? it : (it && it.id) || '').replace(/^f:/, '');
      if (!fid) continue;
      lanzouDoupload(cookie, params.uid, params.vei, { task: '20', folder_id: dest, file_id: fid }, false);
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function deleteItems(args) {
  var cookie = getLanzouCookie(args);
  if (!cookie) return { ok: false, error: '请先登录蓝奏云账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: true, error: '' };
  try {
    var params = fetchLanzouLoginParams(cookie);
    for (var i = 0; i < items.length; i++) {
      var it = items[i];
      var id = String(typeof it === 'string' ? it : (it && it.id) || '').trim();
      if (!id) continue;
      var isDir = (it && typeof it === 'object' && Boolean(it.isDir)) || id.indexOf('d:') === 0;
      if (isDir) {
        lanzouDoupload(cookie, params.uid, params.vei, { task: '3', folder_id: id.replace(/^d:/, '') }, false);
      } else {
        lanzouDoupload(cookie, params.uid, params.vei, { task: '6', file_id: id.replace(/^f:/, '') }, false);
      }
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function isLanzouPermanentMessage(msg) {
  var low = String(msg || '').toLowerCase();
  return low.indexOf('已取消') !== -1 ||
    low.indexOf('不存在') !== -1 ||
    low.indexOf('已删除') !== -1 ||
    low.indexOf('密码错误') !== -1 ||
    low.indexOf('提取码') !== -1 ||
    low.indexOf('deleted') !== -1 ||
    low.indexOf('banned') !== -1;
}

function onRefreshDownloadLink(args) {
  args = args || {};
  var ref = args.refreshReference && typeof args.refreshReference === 'object' ? args.refreshReference : {};
  var prevUrl = String(args.url || '').trim();
  var shareId = String(args.shareId || ref.shareId || '').replace(/^\/+/, '').trim();
  var shareUrl = String(args.shareUrl || ref.shareUrl || '').trim();
  if (!shareUrl && isLanzouSharePageUrl(prevUrl)) shareUrl = prevUrl;
  var fileId = String(args.fileId || args.id || ref.fileId || ref.id || '').replace(/^f:/, '').trim();
  var pwd = String(args.passCode || args.pwd || args.password || ref.passCode || ref.password || '').trim();
  var accountId = String(args.accountId || ref.accountId || '').trim();

  // 严禁在缺少 shareId/shareUrl 与 fileId 时回吐旧直链
  if (!shareId && !shareUrl && !fileId) {
    throw new Error('MISSING_REFRESH_CONTEXT: 蓝奏续链缺少 shareId/shareUrl/fileId，拒绝回吐旧直链');
  }

  var refreshed;
  try {
    if (shareUrl || shareId) {
      var targetPage = shareUrl || ('https://www.lanzoux.com/' + shareId);
      refreshed = getDownloadUrl({
        shareUrl: targetPage,
        shareId: shareId,
        password: pwd,
        pwd: pwd,
        refresh: true
      });
    } else {
      var cookie = getLanzouCookie({
        accountId: accountId,
        cookie: args.cookie,
        token: args.token,
        secret: args.secret
      }, Boolean(accountId));
      if (!cookie || !hasPlausibleLanzouCookie(cookie)) {
        throw new Error('AUTH_REQUIRED: 蓝奏个人盘续链缺少有效登录态');
      }
      refreshed = getDownloadUrl({
        id: fileId,
        fileId: fileId,
        cookie: cookie,
        accountId: accountId,
        refresh: true
      });
    }
  } catch (e) {
    var msg = e && e.message ? e.message : String(e);
    if (msg.indexOf('AUTH_REQUIRED:') === 0 || msg.indexOf('MISSING_REFRESH_CONTEXT:') === 0) throw e;
    if (isLanzouPermanentMessage(msg)) {
      throw new Error('PERMANENT_REJECT: ' + msg);
    }
    throw e;
  }

  if (!refreshed || !refreshed.url) {
    throw new Error('蓝奏续链未返回有效直链');
  }
  return {
    url: String(refreshed.url),
    downloadUrl: String(refreshed.url),
    fileName: refreshed.fileName || '',
    size: Number(refreshed.size || 0),
    headers: refreshed.headers || { 'User-Agent': UA_DESKTOP },
    refreshed: String(refreshed.url) !== prevUrl
  };
}

plugin.registerCloudProvider({
  id: 'lanzou',
  name: '蓝奏云',
  matchPatterns: [
    'https://*.lanzou*.com/*',
    'https://*.lanzou*.net/*',
    'https://*.lanzou*.org/*',
    'https://*.lanzou*.cn/*',
    'https://*.lanzoux.com/*',
    'https://*.lanzous.com/*',
    'https://*.lanzn.com/*',
    'https://*.woozooo.com/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'noSaveDirect', 'folderList', 'refresh_link'],
  loginSpec: {
    methods: ['cookie', 'webLogin'],
    loginUrl: 'https://pc.woozooo.com/mydisk.php',
    cookieKeys: ['phpdisk_info'],
    hint: '登录后自动提取 phpdisk_info Cookie'
  },
  resolveShare: resolveLanzouShare,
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
    if (!RE_LANZOU_SHARE.test(text)) return null;
    try {
      var res = resolveLanzouShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var out = [];
      var maxInline = 12;
      for (var i = 0; i < res.items.length && out.length < maxInline; i++) {
        var it = res.items[i];
        if (!it || it.isDir) continue;
        var dlUrl = it.url || '';
        var dlHeaders = it.headers || { 'User-Agent': UA_DESKTOP };
        var dlName = it.name || 'lanzou_file';
        var dlSize = it.size || 0;
        if (!dlUrl) {
          try {
            var resolved = getDownloadUrl({
              id: it.id,
              path: it.path,
              shareId: it.shareId || res.shareId,
              shareToken: it.shareToken || ''
            });
            if (resolved && resolved.url) {
              dlUrl = resolved.url;
              dlHeaders = resolved.headers || dlHeaders;
              dlName = resolved.fileName || dlName;
              dlSize = resolved.size || dlSize;
            }
          } catch (subErr) {
            host.log.debug('lanzou folder item resolve error:', subErr && subErr.message ? subErr.message : String(subErr));
          }
        }
        if (!dlUrl) continue;
        var digest = host.crypto.digest('SHA-256', dlUrl);
        out.push({
          url: dlUrl,
          fileName: sanitizeFileName(dlName) || 'lanzou_file',
          size: dlSize,
          headers: dlHeaders,
          stableKey: 'lanzou-' + digest.hex.slice(0, 16),
          tags: { provider: 'lanzou', plugin: 'provider.lanzou' }
        });
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('lanzou parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
