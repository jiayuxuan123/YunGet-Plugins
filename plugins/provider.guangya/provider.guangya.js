/*
 * provider.guangya - 光鸭网盘跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐 YunGet Go 端 providers_remaining.go：
 *   - POST api.guangyapan.com/userres/v1/get_share_access_token
 *   - POST api.guangyapan.com/userres/v1/get_share_page_files_list
 *   - POST api.guangyapan.com/userres/v1/get_share_download_url
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account'] });
plugin.defineMeta({ id: 'provider.guangya', name: '光鸭网盘', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var RE_GUANGYA = /guangyapan\.com\/s\/([A-Za-z0-9_-]+)/i;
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

function postGY(endpoint, bodyObj) {
  var resp = host.http.request({
    url: endpoint,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': UA_DESKTOP,
      'Referer': 'https://www.guangyapan.com/'
    },
    body: JSON.stringify(bodyObj),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 2097152,
    as: 'text'
  });
  if (!resp || !resp.body) throw new Error('光鸭网盘接口无响应');
  return JSON.parse(String(resp.body));
}

function resolveGuangYaShare(args) {
  var raw = readText(args);
  var m = RE_GUANGYA.exec(raw);
  if (!m || !m[1]) throw new Error('未识别到光鸭网盘分享链接');
  var shareId = m[1];
  var pwd = '';
  if (args && (args.password || args.pwd || args.code)) pwd = String(args.password || args.pwd || args.code).trim();
  if (!pwd) {
    var pm = RE_PWD_URL.exec(raw) || RE_PWD_TEXT.exec(raw);
    if (pm && pm[1]) pwd = pm[1];
  }

  var tokResp = postGY('https://api.guangyapan.com/userres/v1/get_share_access_token', {
    shareId: shareId,
    code: pwd
  });
  var tData = (tokResp && tokResp.data) || {};
  var accessTok = String(tData.accessToken || tData.access_token || '');
  if (!accessTok) throw new Error('光鸭分享验证失败（请检查链接或提取码）');

  var parentId = (args && args.parentId) ? String(args.parentId) : '';
  var listResp = postGY('https://api.guangyapan.com/userres/v1/get_share_page_files_list', {
    parentId: parentId,
    pageSize: 100,
    orderBy: 0,
    sortType: 0,
    accessToken: accessTok
  });
  var lData = (listResp && listResp.data) || {};
  var arr = lData.list || lData.files || [];
  var items = [];
  for (var i = 0; i < arr.length; i++) {
    var it = arr[i];
    if (!it || typeof it !== 'object') continue;
    var fid = String(it.fileId || it.id || '');
    if (!fid) continue;
    var name = String(it.name || it.fileName || fid);
    var isDir = String(it.type) === 'folder' || String(it.isDir) === 'true' || String(it.fileType) === '1';
    items.push({
      id: fid,
      name: sanitizeFileName(name) || fid,
      size: Number(it.size) || 0,
      isDir: isDir,
      platform: 'guangya',
      shareId: shareId,
      shareToken: accessTok
    });
  }
  return {
    title: sanitizeFileName(lData.title || shareId) || shareId,
    shareId: shareId,
    shareToken: accessTok,
    isDir: true,
    items: items
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId)) throw new Error('光鸭网盘缺少文件 id');
  var fileId = String(args.id || args.fileId);
  var accessToken = String(args.shareToken || args.accessToken || '');

  // 分享文件取链
  if (accessToken) {
    var gr = postGY('https://api.guangyapan.com/userres/v1/get_share_download_url', {
      fileId: fileId,
      accessToken: accessToken
    });
    if (gr && String(gr.code) === '207') {
      throw new Error('该光鸭分享文件受限，需登录账号转存后下载');
    }
    var data = (gr && gr.data) || {};
    var dl = String(data.signedURL || data.downloadUrl || data.url || '');
    if (!dl) throw new Error('光鸭分享未返回有效下载地址');
    return {
      url: dl,
      fileName: sanitizeFileName(args.name || args.fileName || ''),
      headers: { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.guangyapan.com/' }
    };
  }

  // 个人网盘文件取链
  var tok = getGuangYaToken(args);
  if (!tok) throw new Error('光鸭个人网盘取链需要登录账号 Token');
  var resp = host.http.request({
    url: 'https://api.guangyapan.com/userres/v1/file/download',
    method: 'POST',
    headers: guangyaAuthedHeaders(tok),
    body: JSON.stringify({ fileId: fileId }),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 1048576,
    as: 'text'
  });
  var out = JSON.parse(String((resp && resp.body) || '{}'));
  var pdata = (out && out.data) || {};
  var pdl = String(pdata.signedURL || pdata.downloadUrl || pdata.url || '').trim();
  if (!pdl) throw new Error('光鸭个人网盘取链失败：' + ((out && out.msg) || (out && out.message) || ('HTTP ' + (resp ? resp.status : 0))));
  return {
    url: pdl,
    fileName: sanitizeFileName(args.name || args.fileName || ''),
    headers: { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.guangyapan.com/' }
  };
}

// =========================================================================
// 个人网盘完整管理、账号验证与短信登录（对齐 baidu_xunlei_helpers.go /
// login_verify.go / providers_remaining.go / drive_ops_complete.go /
// drive_ops_upload_move_sms.go）
// =========================================================================

var GUANGYA_CLIENT_ID = 'aMe-8VSlkrbQXpUR';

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

function getGuangYaToken(args) {
  var raw = '';
  if (args) {
    raw = String(args.token || args.cookie || args.secret || '').trim();
  }
  if (!raw && hasCapability('account') && host.account && typeof host.account.getActive === 'function') {
    try {
      var active = host.account.getActive();
      if (active && active.id) {
        raw = String(host.account.getSecret(active.id, 'token') || host.account.getSecret(active.id, 'accessToken') || '').trim();
      }
    } catch (e) {}
  }
  if (raw.slice(0, 7).toLowerCase() === 'bearer ') raw = raw.slice(7).trim();
  return raw;
}

function hasPlausibleGuangYaToken(tok) {
  var t = String(tok || '').trim();
  if (t.charAt(0) === '{' && t.charAt(t.length - 1) === '}' && t.length >= 20) return true;
  return t.length >= 20 && t.indexOf(';') < 0 && t.indexOf(' ') < 0 && t.indexOf('=') < 0;
}

function md5Hex(s) {
  var r = host.crypto.digest('MD5', String(s));
  return r && r.hex ? String(r.hex).toLowerCase() : '';
}

function normalizeGuangYaPhone(phone) {
  var p = String(phone || '').trim();
  if (p.charAt(0) === '+') return p;
  var digits = p.indexOf('86') === 0 ? p.slice(2) : p;
  if (digits.length === 11) return '+86 ' + digits;
  return p;
}

function guangyaAuthedHeaders(tok) {
  return {
    'Content-Type': 'application/json',
    'Authorization': 'Bearer ' + tok,
    'User-Agent': UA_DESKTOP,
    'Origin': 'https://www.guangyapan.com',
    'Referer': 'https://www.guangyapan.com/',
    'dt': '4',
    'did': md5Hex('yunget-guangya:' + tok)
  };
}

function verifyAccount(args) {
  var tok = getGuangYaToken(args);
  if (!hasPlausibleGuangYaToken(tok)) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请提供有效的光鸭网盘 access_token' };
  }
  try {
    var resp = host.http.request({
      url: 'https://api.guangyapan.com/userres/v1/file/get_file_list',
      method: 'POST',
      headers: guangyaAuthedHeaders(tok),
      body: JSON.stringify({ parentId: '', page: 0, pageSize: 1, orderBy: 0, sortType: 0 }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status < 200 || resp.status >= 300) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '光鸭登录态已失效（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, nickname: '光鸭网盘账号', usedBytes: 0, totalBytes: 0, error: '' };
  } catch (e) {
    return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: e && e.message ? e.message : String(e) };
  }
}

function fetchQuota(args) {
  return { usedBytes: 0, totalBytes: 0 };
}

function listDir(args) {
  var tok = getGuangYaToken(args);
  if (!tok) throw new Error('请先在「网盘」页登录光鸭网盘后再浏览文件');
  var parentId = args ? String(args.dirId || args.parentId || '').trim() : '';
  var kw = args && args.keyword ? String(args.keyword).trim().toLowerCase() : '';
  var resp = host.http.request({
    url: 'https://api.guangyapan.com/userres/v1/file/get_file_list',
    method: 'POST',
    headers: guangyaAuthedHeaders(tok),
    body: JSON.stringify({ parentId: parentId, page: 0, pageSize: 100, orderBy: 0, sortType: 0 }),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || resp.status >= 300) {
    throw new Error('光鸭目录读取失败（HTTP ' + (resp ? resp.status : 0) + '）');
  }
  var gr = JSON.parse(String(resp.body || '{}'));
  var list = (gr.data && gr.data.list) || [];
  var items = [];
  for (var i = 0; i < list.length; i++) {
    var f = list[i];
    if (!f || !f.fileId) continue;
    var name = String(f.name || f.fileId);
    if (kw && name.toLowerCase().indexOf(kw) < 0) continue;
    items.push({
      id: String(f.fileId),
      name: name,
      size: Number(f.size) || 0,
      isDir: String(f.type) === 'folder' || String(f.resType) === '2',
      modTime: String(f.updatedAt || ''),
      path: '',
      platform: 'guangya'
    });
  }
  return { items: items };
}

function createFolder(args) {
  return { ok: false, error: '光鸭网盘新建目录暂未支持' };
}

function renameItem(args) {
  var tok = getGuangYaToken(args);
  if (!tok) return { ok: false, error: '请先登录光鸭网盘账号' };
  var newName = args && (args.newName || args.name) ? String(args.newName || args.name).trim() : '';
  if (!newName) return { ok: false, error: '新名称不能为空' };
  var item = (args && args.item) || args || {};
  var fileId = String(item.id || item.fileId || '').trim();
  if (!fileId) return { ok: false, error: '缺少文件 ID' };
  try {
    var resp = host.http.request({
      url: 'https://api.guangyapan.com/userres/v1/file/rename',
      method: 'POST',
      headers: guangyaAuthedHeaders(tok),
      body: JSON.stringify({ fileId: fileId, newName: newName }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '光鸭重命名失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function moveItems(args) {
  var tok = getGuangYaToken(args);
  if (!tok) return { ok: false, error: '请先登录光鸭网盘账号' };
  var items = (args && Object.prototype.toString.call(args.items) === '[object Array]') ? args.items : [];
  if (items.length === 0) return { ok: false, error: '请先选择要移动的文件或文件夹' };
  var dest = args ? String(args.destParentId || args.destDirId || args.targetDirId || '').trim() : '';
  var ids = [];
  for (var i = 0; i < items.length; i++) {
    var it = items[i];
    var id = String(typeof it === 'string' ? it : (it && it.id) || '').trim();
    if (id) ids.push(id);
  }
  try {
    var resp = host.http.request({
      url: 'https://api.guangyapan.com/userres/v1/file/move_file',
      method: 'POST',
      headers: guangyaAuthedHeaders(tok),
      body: JSON.stringify({ fileIds: ids, parentId: dest }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    if (!resp || resp.status >= 300) {
      return { ok: false, error: '光鸭移动失败（HTTP ' + (resp ? resp.status : 0) + '）' };
    }
    return { ok: true, error: '' };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function deleteItems(args) {
  return { ok: false, error: '光鸭网盘批量删除暂未支持' };
}

function sendSmsCode(args) {
  var rawPhone = args && args.phone ? String(args.phone).trim() : '';
  if (rawPhone.length < 6) return { ok: false, error: '请输入正确的手机号' };
  var phone = normalizeGuangYaPhone(rawPhone);
  var devId = md5Hex(phone + 'yunget-guangya');
  try {
    var capResp = host.http.request({
      url: 'https://account.guangyapan.com/v1/shield/captcha/init',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Client-Id': GUANGYA_CLIENT_ID,
        'X-Device-Id': devId
      },
      body: JSON.stringify({
        client_id: GUANGYA_CLIENT_ID,
        device_id: devId,
        action: 'POST:/v1/auth/verification',
        meta: { phone_number: phone }
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var capOut = JSON.parse(String((capResp && capResp.body) || '{}'));
    if (capOut && capOut.url) {
      return { ok: false, error: '光鸭触发了网页人机验证，请改用内嵌网页登录或账号密码登录' };
    }

    var vResp = host.http.request({
      url: 'https://account.guangyapan.com/v1/auth/verification',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Client-Id': GUANGYA_CLIENT_ID,
        'X-Device-Id': devId,
        'X-Captcha-Token': String((capOut && capOut.captcha_token) || '')
      },
      body: JSON.stringify({
        client_id: GUANGYA_CLIENT_ID,
        phone_number: phone,
        target: 'ANY'
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var vOut = JSON.parse(String((vResp && vResp.body) || '{}'));
    if (!vOut || !vOut.verification_id) {
      return { ok: false, error: '光鸭发送验证码失败：' + ((vOut && (vOut.error_description || vOut.message)) || '') };
    }
    return {
      ok: true,
      challenge: {
        platform: 'guangya',
        phone: phone,
        deviceId: devId,
        verificationId: String(vOut.verification_id),
        isUser: Boolean(vOut.is_user),
        message: '光鸭短信验证码已发送'
      },
      message: '光鸭短信验证码已发送'
    };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function verifySmsLogin(args) {
  var ch = (args && args.challenge) || args || {};
  var code = args && (args.code || args.smsCode) ? String(args.code || args.smsCode).trim() : '';
  if (code.length < 4) return { ok: false, error: '请输入收到的短信验证码' };
  var phone = normalizeGuangYaPhone(String(ch.phone || (args && args.phone) || ''));
  var devId = String(ch.deviceId || md5Hex(phone + 'yunget-guangya'));
  var verificationId = String(ch.verificationId || ch.verification_id || '').trim();
  if (!verificationId) return { ok: false, error: '请先发送短信验证码' };
  try {
    var vResp = host.http.request({
      url: 'https://account.guangyapan.com/v1/auth/verification/verify',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Client-Id': GUANGYA_CLIENT_ID,
        'X-Device-Id': devId
      },
      body: JSON.stringify({
        client_id: GUANGYA_CLIENT_ID,
        verification_id: verificationId,
        verification_code: code
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var vOut = JSON.parse(String((vResp && vResp.body) || '{}'));
    if (!vOut || !vOut.verification_token) {
      return { ok: false, error: '光鸭短信验证码错误或已过期：' + ((vOut && vOut.error_description) || '') };
    }

    var sResp = host.http.request({
      url: 'https://account.guangyapan.com/v1/auth/signin',
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Client-Id': GUANGYA_CLIENT_ID,
        'X-Device-Id': devId
      },
      body: JSON.stringify({
        client_id: GUANGYA_CLIENT_ID,
        username: phone,
        verification_code: code,
        verification_token: String(vOut.verification_token)
      }),
      followRedirects: true,
      timeoutMillis: 15000,
      maxBytes: 1048576,
      as: 'text'
    });
    var sOut = JSON.parse(String((sResp && sResp.body) || '{}'));
    if (!sOut || !sOut.access_token) {
      return { ok: false, error: '光鸭短信登录失败：' + ((sOut && sOut.error_description) || '') };
    }
    return {
      ok: true,
      secret: String(sOut.access_token),
      token: String(sOut.access_token),
      nickname: phone,
      error: ''
    };
  } catch (e) {
    return { ok: false, error: e && e.message ? e.message : String(e) };
  }
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var pwd = String(ctx.password || ctx.pwd || ctx.passCode || ref.password || ref.pwd || '').trim();
  var shareToken = String(ctx.shareToken || ctx.accessToken || ref.shareToken || ref.accessToken || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  if ((shareUrl || shareId) && !shareToken) {
    var targetShare = shareUrl || ('https://www.guangyapan.com/s/' + shareId);
    var shareRes = resolveGuangYaShare({ input: targetShare, password: pwd });
    shareToken = String((shareRes && shareRes.shareToken) || '');
    var items = (shareRes && shareRes.items) || [];
    if (!fid) {
      for (var i = 0; i < items.length; i++) {
        if (items[i] && !items[i].isDir && (!name || items[i].name === name || items.length === 1)) {
          fid = String(items[i].id || '');
          if (!name) name = String(items[i].name || '');
          break;
        }
      }
    }
  }
  if (!fid) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh = getDownloadUrl({
    id: fid,
    fileId: fid,
    shareToken: shareToken,
    name: name,
    token: ctx.token,
    secret: ctx.secret,
    cookie: ctx.cookie,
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
    headers: fresh.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.guangyapan.com/' },
    shareToken: shareToken,
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'guangya',
  name: '光鸭网盘',
  matchPatterns: [
    'https://www.guangyapan.com/s/*',
    'https://guangyapan.com/s/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'sms', 'folderList', 'noSaveDirect', 'refresh_link'],
  loginSpec: {
    methods: ['sms', 'password', 'token', 'webLogin'],
    loginUrl: 'https://www.guangyapan.com/',
    hint: '支持短信验证码登录、账号密码登录或粘贴 access_token'
  },
  resolveShare: resolveGuangYaShare,
  getDownloadUrl: getDownloadUrl,
  getDownloadLink: getDownloadUrl,
  onRefreshDownloadLink: onRefreshDownloadLink,
  verifyAccount: verifyAccount,
  fetchQuota: fetchQuota,
  listDir: listDir,
  createFolder: createFolder,
  renameItem: renameItem,
  moveItems: moveItems,
  deleteItems: deleteItems,
  sendSmsCode: sendSmsCode,
  verifySmsLogin: verifySmsLogin
});

plugin.registerParser({
  priority: 50,
  parse: function (input) {
    var text = readText(input).trim();
    if (!RE_GUANGYA.test(text)) return null;
    try {
      var res = resolveGuangYaShare({ input: text });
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
            fileName: sanitizeFileName(it.name) || 'guangya_file',
            size: it.size || 0,
            headers: dl.headers || { 'User-Agent': UA_DESKTOP, 'Referer': 'https://www.guangyapan.com/' },
            stableKey: 'guangya-' + digest.hex.slice(0, 16),
            tags: { provider: 'guangya', plugin: 'provider.guangya' }
          });
        } catch (e) {}
      }
      return out.length > 0 ? out : null;
    } catch (e) {
      host.log.debug('guangya parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});
