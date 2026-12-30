/*
 * provider.mega - MEGA 跨平台 ABI v2 CloudProvider 插件（Windows / Android 通用）
 *
 * 对齐官方 MEGA JSON-RPC 接口（https://g.api.mega.co.nz/cs）：
 *   - 单文件：POST /cs?id=1 [{ a: "g", g: 1, p: fileId }]
 *   - 文件夹：POST /cs?id=1&n=folderId [{ a: "f", c: 1, r: 1 }]
 *   - 保留 URL fragment 中的解密密钥（key）供宿主端 AES-128-CTR 流式解密
 */

plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'log', 'account', 'ui', 'storage'] });
plugin.defineMeta({ id: 'provider.mega', name: 'MEGA', version: '2.1.0', author: 'YunGet' });

var UA_DESKTOP = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
var MEGA_API = 'https://g.api.mega.co.nz/cs';
var RE_MEGA_FILE = /mega\.(?:nz|co\.nz)\/(?:file\/([A-Za-z0-9_-]+)#([A-Za-z0-9_-]+)|#!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+))/i;
var RE_MEGA_FOLDER = /mega\.(?:nz|co\.nz)\/(?:folder\/([A-Za-z0-9_-]+)#([A-Za-z0-9_-]+)|#F!([A-Za-z0-9_-]+)!([A-Za-z0-9_-]+))/i;

var megaReqSeq = 1;
var STORAGE_KEY = 'provider.mega.panel';
var panelState = {
  streamCipherLabel: 'AES-128-CTR',
  includeEncryptedMeta: true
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
        if (saved.includeEncryptedMeta !== undefined) panelState.includeEncryptedMeta = Boolean(saved.includeEncryptedMeta);
      }
    }
  } catch (e) {}
}

function savePanelState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability('storage')) && hasPermission('storage') && typeof host.storage.set === 'function') {
      host.storage.set(STORAGE_KEY, {
        includeEncryptedMeta: panelState.includeEncryptedMeta
      });
    }
  } catch (e) {}
}

loadPanelState();

function parseSidValue(raw) {
  var s = String(raw || '').trim();
  if (!s) return '';
  if (s.charAt(0) === '{') {
    try {
      var m = JSON.parse(s);
      if (m && typeof m === 'object') {
        return String(m.sid || m.session || m.token || '').trim();
      }
    } catch (e) {}
  }
  return s;
}

function getActiveSid(args) {
  if (args) {
    var direct = args.sid || args.token || args.secret || '';
    if (direct) return parseSidValue(direct);
  }
  if (!hasPermission('account') || !host.account || typeof host.account.getActive !== 'function') return '';
  try {
    var active = host.account.getActive();
    if (!active || !active.id) return '';
    return parseSidValue(
      host.account.getSecret(active.id, 'sid') ||
      host.account.getSecret(active.id, 'session') ||
      host.account.getSecret(active.id, 'token') || ''
    );
  } catch (e) {
    return '';
  }
}

function normalizeIdList(args) {
  var raw = [];
  if (args && Object.prototype.toString.call(args.ids) === '[object Array]') raw = args.ids;
  else if (args && Object.prototype.toString.call(args.items) === '[object Array]') raw = args.items;
  else if (args && (args.id || args.fileId)) raw = [args.id || args.fileId];
  var out = [];
  for (var i = 0; i < raw.length; i++) {
    var it = raw[i];
    var id = (it && typeof it === 'object') ? String(it.id || it.fileId || '') : String(it || '');
    if (id.trim()) out.push(id.trim());
  }
  return out;
}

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

function megaRpc(payload, extraQuery) {
  var seq = megaReqSeq++;
  var url = MEGA_API + '?id=' + seq + (extraQuery || '');
  var resp = host.http.request({
    url: url,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'User-Agent': UA_DESKTOP
    },
    body: JSON.stringify(payload),
    followRedirects: true,
    timeoutMillis: 15000,
    maxBytes: 4194304,
    as: 'text'
  });
  if (!resp || !resp.body) throw new Error('MEGA API 无响应');
  var data = JSON.parse(String(resp.body));
  if (typeof data === 'number' && data < 0) {
    throw new Error('MEGA API 返回错误码：' + data);
  }
  if (Object.prototype.toString.call(data) === '[object Array]' && typeof data[0] === 'number' && data[0] < 0) {
    throw new Error('MEGA 文件不存在或已失效（code=' + data[0] + '）');
  }
  return data;
}

function resolveMegaShare(args) {
  var raw = readText(args).trim();
  var fm = RE_MEGA_FOLDER.exec(raw);
  if (fm) {
    var folderId = fm[1] || fm[3];
    var folderKey = fm[2] || fm[4];
    var fRes = megaRpc([{ a: 'f', c: 1, r: 1 }], '&n=' + encodeURIComponent(folderId));
    var nodes = (fRes && fRes[0] && fRes[0].f) || [];
    var items = [];
    for (var i = 0; i < nodes.length; i++) {
      var n = nodes[i];
      if (!n || !n.h) continue;
      items.push({
        id: String(n.h),
        name: sanitizeFileName('mega_' + n.h) || String(n.h),
        size: Number(n.s) || 0,
        isDir: Number(n.t) === 1,
        platform: 'mega',
        shareId: folderId,
        shareToken: folderKey,
        encryptedAttr: String(n.a || '')
      });
    }
    return {
      title: 'mega_folder_' + folderId,
      shareId: folderId,
      shareToken: folderKey,
      isDir: true,
      items: items
    };
  }

  var m = RE_MEGA_FILE.exec(raw);
  if (!m) throw new Error('未识别到有效的 MEGA 分享链接（需包含 # 密钥片段）');
  var fileId = m[1] || m[3];
  var fileKey = m[2] || m[4];
  var gRes = megaRpc([{ a: 'g', g: 1, p: fileId }], '');
  var entry = gRes && gRes[0];
  if (!entry || typeof entry !== 'object' || !entry.g) {
    throw new Error('MEGA 未返回有效下载地址');
  }
  var name = sanitizeFileName('mega_' + fileId + '.bin') || ('mega_' + fileId);
  return {
    title: name,
    shareId: fileId,
    shareToken: fileKey,
    isDir: false,
    items: [{
      id: fileId,
      name: name,
      size: Number(entry.s) || 0,
      isDir: false,
      url: String(entry.g),
      platform: 'mega',
      shareId: fileId,
      shareToken: fileKey,
      encryptedAttr: String(entry.at || ''),
      headers: { 'User-Agent': UA_DESKTOP }
    }]
  };
}

function getDownloadUrl(args) {
  if (!args || (!args.id && !args.fileId && !args.shareId)) throw new Error('MEGA 缺少文件 id');
  var fileId = String(args.id || args.fileId || args.shareId);
  var req = args.shareId && args.id && args.id !== args.shareId
    ? [{ a: 'g', g: 1, n: fileId }]
    : [{ a: 'g', g: 1, p: fileId }];
  var extra = args.shareId && args.id && args.id !== args.shareId ? ('&n=' + encodeURIComponent(String(args.shareId))) : '';
  var res = megaRpc(req, extra);
  var entry = res && res[0];
  if (!entry || typeof entry !== 'object' || !entry.g) {
    throw new Error('MEGA 未返回有效下载地址');
  }
  return {
    url: String(entry.g),
    fileName: sanitizeFileName(args.name || args.fileName || ('mega_' + fileId)),
    size: Number(entry.s) || 0,
    headers: { 'User-Agent': UA_DESKTOP },
    meta: {
      encrypted: true,
      cipher: 'aes-128-ctr',
      megaKey: String(args.shareToken || args.key || ''),
      encryptedAttr: String(entry.at || '')
    }
  };
}

function fetchQuota(args) {
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 查询容量需要登录会话 sid');
  var res = megaRpc([{ a: 'uq', strg: 1 }], '&sid=' + encodeURIComponent(sid));
  var q = (res && res[0]) || {};
  return {
    usedBytes: Number(q.cstrg) || 0,
    totalBytes: Number(q.mstrg) || 0
  };
}

function verifyAccount(args) {
  try {
    var sid = getActiveSid(args);
    if (!sid) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: '请填写 MEGA 会话 sid 或会话 JSON' };
    }
    var sidQuery = '&sid=' + encodeURIComponent(sid);
    var res = megaRpc([{ a: 'ug' }, { a: 'uq', strg: 1 }], sidQuery);
    var u = (res && res[0]) || {};
    var q = (res && res[1]) || {};
    if (typeof u === 'number' && u < 0) {
      return { ok: false, nickname: '', usedBytes: 0, totalBytes: 0, error: 'MEGA 会话无效或已过期（code=' + u + '）' };
    }
    return {
      ok: true,
      nickname: String(u.name || u.email || 'MEGA 账号'),
      usedBytes: Number(q.cstrg) || 0,
      totalBytes: Number(q.mstrg) || 0,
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
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 浏览个人网盘需要登录会话 sid');
  var fRes = megaRpc([{ a: 'f', c: 1, r: 1 }], '&sid=' + encodeURIComponent(sid));
  var nodes = (fRes && fRes[0] && fRes[0].f) || [];
  var rootHandle = '';
  for (var r = 0; r < nodes.length; r++) {
    if (nodes[r] && Number(nodes[r].t) === 2 && nodes[r].h) {
      rootHandle = String(nodes[r].h);
      break;
    }
  }
  var parentId = String(args.dirId !== undefined ? args.dirId : (args.parentId !== undefined ? args.parentId : '')).trim();
  if (!parentId || parentId === '/' || parentId === '0' || parentId === 'root') {
    parentId = rootHandle;
  }
  var kw = String(args.keyword || '').trim().toLowerCase();
  var items = [];
  for (var i = 0; i < nodes.length; i++) {
    var n = nodes[i];
    if (!n || !n.h) continue;
    var nodeType = Number(n.t);
    if (nodeType !== 0 && nodeType !== 1) continue;
    if (parentId && String(n.p || '') !== parentId) continue;
    var displayName = 'mega_' + String(n.h);
    if (kw && displayName.toLowerCase().indexOf(kw) < 0) continue;
    var item = {
      id: String(n.h),
      name: displayName,
      size: Number(n.s) || 0,
      isDir: nodeType === 1,
      modTime: Number(n.ts) || 0,
      path: String(n.p || ''),
      platform: 'mega'
    };
    if (panelState.includeEncryptedMeta) {
      item.encryptedAttr = String(n.a || '');
      item.encryptedKey = String(n.k || '');
    }
    items.push(item);
  }
  return { items: items, rootId: rootHandle };
}

function createFolder(args) {
  args = args || {};
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 创建文件夹需要登录会话 sid');
  var encAttr = String(args.encryptedAttr || '').trim();
  var encKey = String(args.encryptedKey || '').trim();
  var parentId = String(args.parentId !== undefined ? args.parentId : (args.dirId !== undefined ? args.dirId : '')).trim();
  if (!encAttr || !encKey || !parentId) {
    throw new Error('MEGA 创建文件夹需提供端到端加密的 encryptedAttr、encryptedKey 与目标 parentId（主密钥加密需由宿主端完成）');
  }
  var res = megaRpc([{ a: 'p', t: parentId, n: [{ t: 1, a: encAttr, k: encKey }] }], '&sid=' + encodeURIComponent(sid));
  var created = (res && res[0] && res[0].f && res[0].f[0]) || {};
  return {
    ok: true,
    id: String(created.h || ''),
    name: String(args.name || ('mega_' + String(created.h || '')))
  };
}

function renameItem(args) {
  args = args || {};
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 重命名需要登录会话 sid');
  var id = String(args.id || args.fileId || '').trim();
  var encAttr = String(args.encryptedAttr || '').trim();
  if (!id) throw new Error('MEGA 缺少文件 id');
  if (!encAttr) {
    throw new Error('MEGA 重命名需提供端到端加密的 encryptedAttr（主密钥加密需由宿主端完成）');
  }
  megaRpc([{ a: 'a', n: id, attr: encAttr }], '&sid=' + encodeURIComponent(sid));
  return { ok: true, id: id, name: String(args.newName || args.name || ('mega_' + id)) };
}

function deleteItems(args) {
  args = args || {};
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 删除文件需要登录会话 sid');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要删除的文件');
  var cmds = [];
  for (var i = 0; i < ids.length; i++) {
    cmds.push({ a: 'd', n: ids[i] });
  }
  megaRpc(cmds, '&sid=' + encodeURIComponent(sid));
  return { ok: true, count: ids.length };
}

function moveItems(args) {
  args = args || {};
  var sid = getActiveSid(args);
  if (!sid) throw new Error('MEGA 移动文件需要登录会话 sid');
  var ids = normalizeIdList(args);
  if (ids.length === 0) throw new Error('请选择要移动的文件');
  var targetId = String(args.targetId !== undefined ? args.targetId : (args.targetDirId !== undefined ? args.targetDirId : (args.dest || ''))).trim();
  if (!targetId) throw new Error('MEGA 移动文件缺少目标文件夹 id');
  var cmds = [];
  for (var i = 0; i < ids.length; i++) {
    cmds.push({ a: 'm', n: ids[i], t: targetId });
  }
  megaRpc(cmds, '&sid=' + encodeURIComponent(sid));
  return { ok: true, count: ids.length, targetId: targetId };
}

function onRefreshDownloadLink(ctx) {
  ctx = ctx || {};
  var ref = ctx.refreshReference && typeof ctx.refreshReference === 'object' ? ctx.refreshReference : {};
  var oldUrl = String(ctx.oldUrl || ctx.previousUrl || ctx.url || '').trim();
  var fid = String(ctx.fid || ctx.fileId || ctx.id || ref.fid || ref.fileId || ref.id || '').trim();
  var shareId = String(ctx.shareId || ref.shareId || '').trim();
  var shareUrl = String(ctx.shareUrl || ref.shareUrl || '').trim();
  var shareToken = String(ctx.shareToken || ctx.fidToken || ctx.key || ref.shareToken || ref.key || '').trim();
  var name = String(ctx.name || ctx.fileName || ref.name || ref.fileName || '').trim();

  if (!fid && !shareId && !shareUrl) {
    throw new Error('缺少原始分享或文件上下文，无法自动续链');
  }
  var fresh;
  if (fid || shareId) {
    fresh = getDownloadUrl({
      id: fid,
      fileId: fid,
      shareId: shareId,
      shareToken: shareToken,
      name: name
    });
  } else {
    var shareRes = resolveMegaShare({ input: shareUrl });
    var it = (shareRes && shareRes.items && shareRes.items[0]) || null;
    if (it && it.url) {
      fresh = {
        url: it.url,
        fileName: it.name || name,
        size: it.size || 0,
        headers: it.headers || { 'User-Agent': UA_DESKTOP }
      };
    }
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
    meta: fresh.meta,
    refreshed: true
  };
}

plugin.registerCloudProvider({
  id: 'mega',
  name: 'MEGA',
  matchPatterns: [
    'https://mega.nz/file/*',
    'https://mega.nz/folder/*',
    'https://mega.co.nz/*'
  ],
  capabilities: ['share', 'drive', 'account', 'file_ops', 'folderList', 'encryptedStream', 'refresh_link'],
  loginSpec: {
    methods: ['session', 'token', 'sessionJson'],
    secretKeys: ['sid', 'session', 'token'],
    placeholder: '粘贴 MEGA 会话 sid 或会话 JSON',
    helpUrl: 'https://mega.nz/'
  },
  resolveShare: resolveMegaShare,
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
    if (!RE_MEGA_FILE.test(text)) return null;
    try {
      var res = resolveMegaShare({ input: text });
      if (!res || !res.items || res.items.length === 0) return null;
      var it = res.items[0];
      if (!it || !it.url) return null;
      var digest = host.crypto.digest('SHA-256', it.url);
      return [{
        url: it.url,
        fileName: sanitizeFileName(it.name) || 'mega_file.bin',
        size: it.size || 0,
        headers: it.headers || { 'User-Agent': UA_DESKTOP },
        stableKey: 'mega-' + digest.hex.slice(0, 16),
        tags: { provider: 'mega', plugin: 'provider.mega', encrypted: 'aes-128-ctr' }
      }];
    } catch (e) {
      host.log.debug('mega parse error:', e && e.message ? e.message : String(e));
      return null;
    }
  }
});

if (hasPermission('ui') && typeof plugin.registerUiPanel === 'function') {
  plugin.registerUiPanel({
    id: 'provider.mega.panel',
    slot: 'settings',
    title: 'MEGA 选项',
    render: function () {
      return [
        { key: 'h_mega', kind: 'heading', props: { text: 'MEGA 加密传输策略' } },
        { key: 'kv_cipher', kind: 'kv', props: { label: '流解密算法', value: panelState.streamCipherLabel } },
        { key: 'sw_meta', kind: 'switch', props: { label: '列目录附带加密属性与节点密钥', checked: panelState.includeEncryptedMeta, actionId: 'toggle_meta' } }
      ];
    },
    onAction: function (ev) {
      ev = ev || {};
      var id = String(ev.actionId || ev.fieldId || ev.eventId || '');
      var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);
      if (id === 'toggle_meta') {
        panelState.includeEncryptedMeta = val !== undefined ? Boolean(val) : !panelState.includeEncryptedMeta;
        savePanelState();
        return { includeEncryptedMeta: panelState.includeEncryptedMeta };
      }
      return null;
    }
  });
}
