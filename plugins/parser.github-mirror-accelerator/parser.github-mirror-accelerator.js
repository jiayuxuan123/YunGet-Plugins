/*
 * parser.github-mirror-accelerator - YunGet ABI v2 ResolverLayer + RequestLayer 插件。
 *
 * 将 GitHub Release 下载链接与 raw.githubusercontent.com 链接重写到可配置的 HTTPS 镜像前缀，
 * 并保留源地址用于失败自动回退。UI 面板仅在宿主授予 `ui` 权限时注册（YunUI 0.7.0 RenderIR）。
 */

plugin.requires({ permissions: ['http', 'log', 'strategy', 'ui', 'storage'], abiMajor: 2 });

plugin.defineMeta({
  id: "parser.github-mirror-accelerator",
  name: "GitHub 镜像加速",
  version: "2.1.0",
  author: "YunGet"
});

var DEFAULT_CONFIG = {
  enabled: true,
  includeRaw: true,
  fallbackToOrigin: true,
  mirrorPrefix: "https://gh-proxy.com/",
  fallbackMirrorPrefix: ""
};

var state = {
  enabled: DEFAULT_CONFIG.enabled,
  includeRaw: DEFAULT_CONFIG.includeRaw,
  fallbackToOrigin: DEFAULT_CONFIG.fallbackToOrigin,
  mirrorPrefix: DEFAULT_CONFIG.mirrorPrefix,
  fallbackMirrorPrefix: DEFAULT_CONFIG.fallbackMirrorPrefix,
  rewriteCount: 0
};

var GITHUB_RELEASE_RE = /^https:\/\/github\.com\/[^\/\s]+\/[^\/\s]+\/releases\/download\/[^\s]+$/i;
var GITHUB_RAW_RE = /^https:\/\/raw\.githubusercontent\.com\/[^\/\s]+\/[^\/\s]+\/[^\s]+$/i;

var STORAGE_KEY = "parser.github-mirror-accelerator.config";

function hasCapability(name) {
  try {
    if (!host) return false;
    if (typeof host.hasCapability === "function") return Boolean(host.hasCapability(name));
    var caps = host.capabilities();
    if (!caps) return false;
    var list = Object.prototype.toString.call(caps.granted) === "[object Array]"
      ? caps.granted
      : (Object.prototype.toString.call(caps.permissions) === "[object Array]" ? caps.permissions : []);
    for (var i = 0; i < list.length; i++) {
      if (String(list[i]).toLowerCase() === name) return true;
    }
    return false;
  } catch (e) {
    return false;
  }
}

function loadConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.get === "function") {
      var saved = host.storage.get(STORAGE_KEY);
      if (saved && typeof saved === "object") {
        if (saved.enabled !== undefined) state.enabled = Boolean(saved.enabled);
        if (saved.includeRaw !== undefined) state.includeRaw = Boolean(saved.includeRaw);
        if (saved.fallbackToOrigin !== undefined) state.fallbackToOrigin = Boolean(saved.fallbackToOrigin);
        if (typeof saved.mirrorPrefix === "string" && saved.mirrorPrefix.trim()) state.mirrorPrefix = saved.mirrorPrefix.trim();
        if (typeof saved.fallbackMirrorPrefix === "string") state.fallbackMirrorPrefix = saved.fallbackMirrorPrefix.trim();
      }
    }
  } catch (e) {}
}

function saveConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.set === "function") {
      host.storage.set(STORAGE_KEY, {
        enabled: state.enabled,
        includeRaw: state.includeRaw,
        fallbackToOrigin: state.fallbackToOrigin,
        mirrorPrefix: state.mirrorPrefix,
        fallbackMirrorPrefix: state.fallbackMirrorPrefix
      });
    }
  } catch (e) {}
}

function toBool(val, fallback) {
  if (typeof val === "boolean") return val;
  if (typeof val === "string") {
    var s = val.toLowerCase();
    if (s === "true" || s === "1") return true;
    if (s === "false" || s === "0") return false;
  }
  return fallback;
}

function isPrivateOrReservedHost(hostname) {
  var h = String(hostname || "").toLowerCase();
  if (!h) return true;
  if (h === "localhost" || h === "0.0.0.0" || h === "::1" || h.indexOf("[::") === 0) return true;
  if (h.slice(-6) === ".local" || h.slice(-10) === ".localhost") return true;
  var m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    var a = parseInt(m[1], 10);
    var b = parseInt(m[2], 10);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
  }
  return false;
}

function normalizeMirrorPrefix(raw) {
  if (typeof raw !== "string") return "";
  var trimmed = raw.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!trimmed) return "";
  var m = trimmed.match(/^https:\/\/([^\/?#:]+)(?::\d+)?(\/[^?#]*)?$/i);
  if (!m) return "";
  if (isPrivateOrReservedHost(m[1])) return "";
  return trimmed.slice(-1) === "/" ? trimmed : (trimmed + "/");
}

function matchGithubUrl(rawUrl) {
  if (typeof rawUrl !== "string") return false;
  var url = rawUrl.trim();
  if (GITHUB_RELEASE_RE.test(url)) return true;
  if (state.includeRaw && GITHUB_RAW_RE.test(url)) return true;
  return false;
}

function extractOriginFromMirrored(url) {
  var prefixes = [
    normalizeMirrorPrefix(state.mirrorPrefix),
    normalizeMirrorPrefix(state.fallbackMirrorPrefix)
  ];
  for (var i = 0; i < prefixes.length; i++) {
    var p = prefixes[i];
    if (p && url.indexOf(p) === 0) {
      var tail = url.slice(p.length);
      if (matchGithubUrl(tail)) return tail;
    }
  }
  return "";
}

function safeFileNameFromUrl(url) {
  var clean = String(url).split("?")[0].split("#")[0];
  var idx = clean.lastIndexOf("/");
  var raw = idx >= 0 ? clean.slice(idx + 1) : "download.bin";
  try { raw = decodeURIComponent(raw); } catch (e) {}
  raw = raw.replace(/[\u0000-\u001F\u007F]/g, "")
    .replace(/[<>:"\/\\|?*]/g, "_")
    .replace(/^[.\s]+/, "")
    .replace(/[.\s]+$/, "");
  if (!raw || raw === "." || raw === "..") return "download.bin";
  while (raw.indexOf("..") >= 0) raw = raw.replace("..", "_");
  return raw;
}

function resolveGithub(input) {
  if (!state.enabled || typeof input !== "string") return null;
  var raw = input.trim();
  if (!matchGithubUrl(raw)) return null;

  var primary = normalizeMirrorPrefix(state.mirrorPrefix);
  if (!primary) return null;

  var secondary = normalizeMirrorPrefix(state.fallbackMirrorPrefix);
  var mirroredUrl = primary + raw;
  var fallbackUrl = secondary ? (secondary + raw) : (state.fallbackToOrigin ? raw : "");
  state.rewriteCount++;

  return [{
    url: mirroredUrl,
    fileName: safeFileNameFromUrl(raw),
    tags: {
      "mirror.origin": raw,
      "mirror.primary": primary,
      "mirror.fallback": fallbackUrl
    }
  }];
}

function refreshGithubUrl(ctx) {
  if (!ctx || typeof ctx !== "object") return null;
  var tags = ctx.tags && typeof ctx.tags === "object" ? ctx.tags : {};
  var status = Number(ctx.httpStatus) || 0;
  var curUrl = String(ctx.url || "");
  if (status < 400 && status !== 0) return null;

  var fallback = typeof tags["mirror.fallback"] === "string" ? tags["mirror.fallback"] : "";
  var origin = typeof tags["mirror.origin"] === "string" ? tags["mirror.origin"] : extractOriginFromMirrored(curUrl);

  if (fallback && fallback !== curUrl) {
    return {
      url: fallback,
      fileName: safeFileNameFromUrl(origin || fallback),
      tags: {
        "mirror.origin": origin,
        "mirror.fallback": state.fallbackToOrigin && origin !== fallback ? origin : ""
      }
    };
  }
  if (state.fallbackToOrigin && origin && origin !== curUrl) {
    return {
      url: origin,
      fileName: safeFileNameFromUrl(origin),
      tags: {
        "mirror.origin": origin,
        "mirror.fallback": ""
      }
    };
  }
  return null;
}

function rewriteRequest(ctx) {
  if (!state.enabled || !ctx || typeof ctx !== "object") return null;
  var rawUrl = String(ctx.url || "").trim();
  if (!matchGithubUrl(rawUrl)) return null;

  var attempt = Number(ctx.attempt) || 0;
  var primary = normalizeMirrorPrefix(state.mirrorPrefix);
  var secondary = normalizeMirrorPrefix(state.fallbackMirrorPrefix);

  if (attempt <= 0 && primary) {
    state.rewriteCount++;
    return { url: primary + rawUrl };
  }
  if (attempt === 1 && secondary) {
    state.rewriteCount++;
    return { url: secondary + rawUrl };
  }
  if (state.fallbackToOrigin) {
    return { url: rawUrl };
  }
  return null;
}

function renderPanel() {
  var primary = normalizeMirrorPrefix(state.mirrorPrefix);
  return [
    { key: "h-title", kind: "heading", props: { text: "GitHub 镜像加速" } },
    {
      key: "sw-enabled",
      kind: "switch",
      props: { fieldId: "enabled", label: "启用镜像重写", checked: state.enabled }
    },
    {
      key: "sw-raw",
      kind: "switch",
      props: { fieldId: "includeRaw", label: "同时加速 raw.githubusercontent.com", checked: state.includeRaw }
    },
    {
      key: "sw-fallback",
      kind: "switch",
      props: { fieldId: "fallbackToOrigin", label: "镜像失败自动回退源地址", checked: state.fallbackToOrigin }
    },
    {
      key: "f-primary",
      kind: "field",
      props: { fieldId: "mirrorPrefix", label: "主镜像前缀 (HTTPS)", value: state.mirrorPrefix }
    },
    {
      key: "f-secondary",
      kind: "field",
      props: { fieldId: "fallbackMirrorPrefix", label: "备用镜像前缀（可选，HTTPS）", value: state.fallbackMirrorPrefix }
    },
    { key: "r-sep", kind: "rule", props: {} },
    {
      key: "kv-status",
      kind: "kv",
      props: {
        label: "重写次数",
        value: String(state.rewriteCount),
        detail: primary ? primary : "镜像前缀无效"
      }
    },
    {
      key: "btn-reset",
      kind: "button",
      props: { actionId: "reset_defaults", label: "恢复默认" }
    }
  ];
}

function handlePanelAction(ev) {
  if (!ev || typeof ev !== "object") return { ok: false };
  var id = String(ev.actionId || ev.fieldId || ev.eventId || "");
  var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);

  if (id === "enabled") { state.enabled = toBool(val, state.enabled); saveConfigState(); return { ok: true }; }
  if (id === "includeRaw") { state.includeRaw = toBool(val, state.includeRaw); saveConfigState(); return { ok: true }; }
  if (id === "fallbackToOrigin") { state.fallbackToOrigin = toBool(val, state.fallbackToOrigin); saveConfigState(); return { ok: true }; }
  if (id === "mirrorPrefix") {
    var p = normalizeMirrorPrefix(String(val || ""));
    if (!p) return { ok: false, error: "仅允许公网 HTTPS 镜像前缀" };
    state.mirrorPrefix = p;
    saveConfigState();
    return { ok: true, mirrorPrefix: p };
  }
  if (id === "fallbackMirrorPrefix") {
    var s = String(val || "").trim();
    if (!s) { state.fallbackMirrorPrefix = ""; saveConfigState(); return { ok: true }; }
    var sp = normalizeMirrorPrefix(s);
    if (!sp) return { ok: false, error: "仅允许公网 HTTPS 镜像前缀" };
    state.fallbackMirrorPrefix = sp;
    saveConfigState();
    return { ok: true, fallbackMirrorPrefix: sp };
  }
  if (id === "reset_defaults") {
    state.enabled = DEFAULT_CONFIG.enabled;
    state.includeRaw = DEFAULT_CONFIG.includeRaw;
    state.fallbackToOrigin = DEFAULT_CONFIG.fallbackToOrigin;
    state.mirrorPrefix = DEFAULT_CONFIG.mirrorPrefix;
    state.fallbackMirrorPrefix = DEFAULT_CONFIG.fallbackMirrorPrefix;
    saveConfigState();
    return { ok: true, reset: true };
  }
  return { ok: false };
}

loadConfigState();

plugin.registerResolverLayer({
  priority: 150,
  matchPatterns: [
    "https://github.com/*/releases/download/*",
    "https://raw.githubusercontent.com/*"
  ],
  resolve: resolveGithub,
  refreshUrl: refreshGithubUrl
});

plugin.registerRequestLayer({
  priority: 150,
  matchDomains: ["github.com", "raw.githubusercontent.com"],
  domains: ["github.com", "raw.githubusercontent.com"],
  beforeRequest: rewriteRequest,
  prepare: rewriteRequest
});

if (hasCapability("ui")) {
  plugin.registerUiPanel({
    id: "config",
    slot: "settings",
    title: "GitHub 镜像加速",
    render: renderPanel,
    onAction: handlePanelAction
  });
}

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("parser.github-mirror-accelerator 2.0.0 ready");
  }
});
