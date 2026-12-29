/*
 * engine.ytdlp-bridge - YunGet ABI v2 Windows 外部引擎 yt-dlp 桥接插件。
 *
 * 注册引擎元信息与 YunUI 0.7.0 RenderIR 配置面板（画质格式、封装容器、字幕与并发分片）。
 * 参数仅通过结构化数组传递，不做 shell 字符串拼接。
 */

plugin.requires({ permissions: ['log', 'ui', 'storage'], abiMajor: 2 });

plugin.defineMeta({
  id: "engine.ytdlp-bridge",
  name: "yt-dlp 引擎桥接",
  version: "2.1.0",
  author: "YunGet"
});

var ALLOWED_CONTAINERS = { mp4: true, mkv: true, webm: true, m4a: true };

var DEFAULT_CONFIG = {
  enabled: false,
  formatExpr: "bv*+ba/best",
  container: "mp4",
  writeSubs: true,
  writeAutoSubs: false,
  embedSubs: false,
  subLangs: "zh-Hans,zh,en",
  embedMetadata: true,
  concurrentFragments: 4
};

var state = {
  enabled: DEFAULT_CONFIG.enabled,
  formatExpr: DEFAULT_CONFIG.formatExpr,
  container: DEFAULT_CONFIG.container,
  writeSubs: DEFAULT_CONFIG.writeSubs,
  writeAutoSubs: DEFAULT_CONFIG.writeAutoSubs,
  embedSubs: DEFAULT_CONFIG.embedSubs,
  subLangs: DEFAULT_CONFIG.subLangs,
  embedMetadata: DEFAULT_CONFIG.embedMetadata,
  concurrentFragments: DEFAULT_CONFIG.concurrentFragments,
  lastSummary: "bv*+ba/best · mp4"
};

var STORAGE_KEY = "engine.ytdlp-bridge.config";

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
        if (typeof saved.formatExpr === "string" && saved.formatExpr.trim()) state.formatExpr = saved.formatExpr.trim();
        if (typeof saved.container === "string" && ALLOWED_CONTAINERS[saved.container]) state.container = saved.container;
        if (saved.writeSubs !== undefined) state.writeSubs = Boolean(saved.writeSubs);
        if (saved.writeAutoSubs !== undefined) state.writeAutoSubs = Boolean(saved.writeAutoSubs);
        if (saved.embedSubs !== undefined) state.embedSubs = Boolean(saved.embedSubs);
        if (typeof saved.subLangs === "string") state.subLangs = saved.subLangs;
        if (saved.embedMetadata !== undefined) state.embedMetadata = Boolean(saved.embedMetadata);
        if (saved.concurrentFragments !== undefined) state.concurrentFragments = clampInt(saved.concurrentFragments, 1, 16, state.concurrentFragments);
        updateSummary();
      }
    }
  } catch (e) {}
}

function saveConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.set === "function") {
      host.storage.set(STORAGE_KEY, {
        enabled: state.enabled,
        formatExpr: state.formatExpr,
        container: state.container,
        writeSubs: state.writeSubs,
        writeAutoSubs: state.writeAutoSubs,
        embedSubs: state.embedSubs,
        subLangs: state.subLangs,
        embedMetadata: state.embedMetadata,
        concurrentFragments: state.concurrentFragments
      });
    }
  } catch (e) {}
}

function clampInt(val, min, max, fallback) {
  var n = parseInt(val, 10);
  if (isNaN(n)) return fallback;
  if (n < min) return min;
  if (n > max) return max;
  return n;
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

function sanitizeFormatExpr(raw) {
  var s = String(raw || "").replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!s || s.length > 160) return "";
  if (s.charAt(0) === "-") return "";
  if (!/^[a-zA-Z0-9+*/\[\]=<>,._:\-\s]+$/.test(s)) return "";
  return s;
}

function sanitizeContainer(raw) {
  var s = String(raw || "").trim().toLowerCase();
  return ALLOWED_CONTAINERS[s] ? s : "";
}

function sanitizeSubLangs(raw) {
  var parts = String(raw || "").split(/[\s,;]+/);
  var out = [];
  for (var i = 0; i < parts.length; i++) {
    var lang = parts[i].trim();
    if (lang && /^[a-zA-Z]{2,3}(?:-[a-zA-Z0-9]{2,8})*$/.test(lang)) {
      out.push(lang);
    }
  }
  return out.join(",");
}

function buildYtDlpArgs() {
  var args = [
    "-f", state.formatExpr,
    "--merge-output-format", state.container,
    "-N", String(clampInt(state.concurrentFragments, 1, 16, 4))
  ];
  if (state.writeSubs) {
    args.push("--write-subs");
    if (state.writeAutoSubs) args.push("--write-auto-subs");
    if (state.subLangs) {
      args.push("--sub-langs", state.subLangs);
    }
    if (state.embedSubs && state.container !== "m4a") {
      args.push("--embed-subs");
    }
  }
  if (state.embedMetadata) {
    args.push("--embed-metadata");
  }
  return args;
}

function updateSummary() {
  state.lastSummary = state.formatExpr + " · " + state.container + (state.writeSubs && state.subLangs ? (" · " + state.subLangs) : "");
}

function renderPanel() {
  updateSummary();
  return [
    { key: "h-title", kind: "heading", props: { text: "yt-dlp 引擎桥接" } },
    {
      key: "t-hint",
      kind: "text",
      props: { text: "插件已加载待命；默认关闭桥接，打开下方开关后才将支持的媒体链接交由 yt-dlp 参数配置处理。" }
    },
    {
      key: "sw-enabled",
      kind: "switch",
      props: { fieldId: "enabled", label: "启用 yt-dlp 桥接配置", checked: state.enabled }
    },
    {
      key: "f-format",
      kind: "field",
      props: { fieldId: "formatExpr", label: "首选格式表达式", value: state.formatExpr }
    },
    {
      key: "f-container",
      kind: "field",
      props: { fieldId: "container", label: "封装容器 (mp4/mkv/webm/m4a)", value: state.container }
    },
    {
      key: "sl-fragments",
      kind: "slider",
      props: { fieldId: "concurrentFragments", label: "并发分片数", min: 1, max: 16, numValue: state.concurrentFragments }
    },
    { key: "r-subs", kind: "rule", props: {} },
    {
      key: "sw-subs",
      kind: "switch",
      props: { fieldId: "writeSubs", label: "下载字幕", checked: state.writeSubs }
    },
    {
      key: "sw-auto-subs",
      kind: "switch",
      props: { fieldId: "writeAutoSubs", label: "包含自动生成字幕", checked: state.writeAutoSubs }
    },
    {
      key: "sw-embed-subs",
      kind: "switch",
      props: { fieldId: "embedSubs", label: "内嵌字幕到容器", checked: state.embedSubs }
    },
    {
      key: "f-sub-langs",
      kind: "field",
      props: { fieldId: "subLangs", label: "字幕语言（逗号分隔）", value: state.subLangs }
    },
    {
      key: "sw-meta",
      kind: "switch",
      props: { fieldId: "embedMetadata", label: "写入媒体元数据", checked: state.embedMetadata }
    },
    { key: "r-stat", kind: "rule", props: {} },
    {
      key: "kv-summary",
      kind: "kv",
      props: { label: "当前预设", value: state.lastSummary }
    },
    {
      key: "btn-preview",
      kind: "button",
      props: { actionId: "preview_args", label: "校验参数" }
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
  if (id === "formatExpr") {
    var f = sanitizeFormatExpr(val);
    if (!f) return { ok: false, error: "格式表达式不合法" };
    state.formatExpr = f;
    updateSummary();
    saveConfigState();
    return { ok: true, formatExpr: f };
  }
  if (id === "container") {
    var c = sanitizeContainer(val);
    if (!c) return { ok: false, error: "仅支持 mp4/mkv/webm/m4a" };
    state.container = c;
    updateSummary();
    saveConfigState();
    return { ok: true, container: c };
  }
  if (id === "concurrentFragments") {
    state.concurrentFragments = clampInt(val, 1, 16, state.concurrentFragments);
    saveConfigState();
    return { ok: true };
  }
  if (id === "writeSubs") { state.writeSubs = toBool(val, state.writeSubs); updateSummary(); saveConfigState(); return { ok: true }; }
  if (id === "writeAutoSubs") { state.writeAutoSubs = toBool(val, state.writeAutoSubs); saveConfigState(); return { ok: true }; }
  if (id === "embedSubs") { state.embedSubs = toBool(val, state.embedSubs); saveConfigState(); return { ok: true }; }
  if (id === "subLangs") { state.subLangs = sanitizeSubLangs(val); updateSummary(); saveConfigState(); return { ok: true, subLangs: state.subLangs }; }
  if (id === "embedMetadata") { state.embedMetadata = toBool(val, state.embedMetadata); saveConfigState(); return { ok: true }; }
  if (id === "preview_args") {
    return { ok: true, args: buildYtDlpArgs() };
  }
  if (id === "reset_defaults") {
    state.enabled = DEFAULT_CONFIG.enabled;
    state.formatExpr = DEFAULT_CONFIG.formatExpr;
    state.container = DEFAULT_CONFIG.container;
    state.writeSubs = DEFAULT_CONFIG.writeSubs;
    state.writeAutoSubs = DEFAULT_CONFIG.writeAutoSubs;
    state.embedSubs = DEFAULT_CONFIG.embedSubs;
    state.subLangs = DEFAULT_CONFIG.subLangs;
    state.embedMetadata = DEFAULT_CONFIG.embedMetadata;
    state.concurrentFragments = DEFAULT_CONFIG.concurrentFragments;
    updateSummary();
    saveConfigState();
    return { ok: true, reset: true };
  }
  return { ok: false };
}

loadConfigState();

if (hasCapability("ui")) {
  plugin.registerUiPanel({
    id: "config",
    slot: "settings",
    title: "yt-dlp 引擎桥接",
    render: renderPanel,
    onAction: handlePanelAction
  });
}

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("engine.ytdlp-bridge 2.0.0 ready (windows)");
  }
});
