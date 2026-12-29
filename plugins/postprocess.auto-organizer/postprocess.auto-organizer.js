/*
 * postprocess.auto-organizer - YunGet ABI v2 PostProcessLayer 插件。
 *
 * 将下载完成的文件按类型路由到相对子目录（Videos/Audio/Archives/Documents/Installers），
 * 并清理文件名末尾常见追踪后缀。UI 面板仅在宿主授予 `ui` 权限时注册（YunUI 0.7.0 RenderIR）。
 */

plugin.requires({ permissions: ['log', 'strategy', 'fs', 'ui', 'storage'], abiMajor: 2 });

plugin.defineMeta({
  id: "postprocess.auto-organizer",
  name: "自动分类整理",
  version: "2.1.0",
  author: "YunGet"
});

var CATEGORY_EXTENSIONS = {
  Videos: ["mp4", "mkv", "avi", "mov", "wmv", "flv", "webm", "m4v", "ts", "mpg", "mpeg"],
  Audio: ["mp3", "flac", "wav", "aac", "m4a", "ogg", "opus", "wma", "ape"],
  Archives: ["zip", "7z", "rar", "tar", "gz", "bz2", "xz", "zst", "iso"],
  Documents: ["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md", "csv", "epub", "rtf"],
  Installers: ["exe", "msi", "msix", "apk", "aab", "dmg", "pkg", "deb", "rpm", "appimage"]
};

var TRACKING_SUFFIX_PATTERNS = [
  /([._\-\s](download|downloaded|track|tracking|share|shared|final|copy))+$/i,
  /([._\-\s](utm_[a-z0-9_]+|from_[a-z0-9_]+|ref_[a-z0-9_]+))+$/i,
  /\s*[\(\[](downloaded|download|copy)[\)\]]$/i
];

var DEFAULT_CONFIG = {
  enabled: true,
  stripTrackingSuffix: true,
  routeVideos: true,
  routeAudio: true,
  routeArchives: true,
  routeDocuments: true,
  routeInstallers: true
};

var state = {
  enabled: DEFAULT_CONFIG.enabled,
  stripTrackingSuffix: DEFAULT_CONFIG.stripTrackingSuffix,
  routeVideos: DEFAULT_CONFIG.routeVideos,
  routeAudio: DEFAULT_CONFIG.routeAudio,
  routeArchives: DEFAULT_CONFIG.routeArchives,
  routeDocuments: DEFAULT_CONFIG.routeDocuments,
  routeInstallers: DEFAULT_CONFIG.routeInstallers,
  processedCount: 0,
  lastResult: "无记录"
};

var STORAGE_KEY = "postprocess.auto-organizer.config";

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
        if (saved.stripTrackingSuffix !== undefined) state.stripTrackingSuffix = Boolean(saved.stripTrackingSuffix);
        if (saved.routeVideos !== undefined) state.routeVideos = Boolean(saved.routeVideos);
        if (saved.routeAudio !== undefined) state.routeAudio = Boolean(saved.routeAudio);
        if (saved.routeArchives !== undefined) state.routeArchives = Boolean(saved.routeArchives);
        if (saved.routeDocuments !== undefined) state.routeDocuments = Boolean(saved.routeDocuments);
        if (saved.routeInstallers !== undefined) state.routeInstallers = Boolean(saved.routeInstallers);
      }
    }
  } catch (e) {}
}

function saveConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.set === "function") {
      host.storage.set(STORAGE_KEY, {
        enabled: state.enabled,
        stripTrackingSuffix: state.stripTrackingSuffix,
        routeVideos: state.routeVideos,
        routeAudio: state.routeAudio,
        routeArchives: state.routeArchives,
        routeDocuments: state.routeDocuments,
        routeInstallers: state.routeInstallers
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

function extractBaseName(fileName, filePath) {
  var raw = fileName ? String(fileName) : "";
  if (!raw && filePath) {
    var normalized = String(filePath).replace(/\\/g, "/");
    var idx = normalized.lastIndexOf("/");
    raw = idx >= 0 ? normalized.slice(idx + 1) : normalized;
  }
  return raw;
}

function splitExt(name) {
  var dot = name.lastIndexOf(".");
  if (dot <= 0 || dot === name.length - 1) {
    return { stem: name, ext: "" };
  }
  var stem = name.slice(0, dot);
  var ext = name.slice(dot + 1);
  if (stem.slice(-4).toLowerCase() === ".tar" && (ext.toLowerCase() === "gz" || ext.toLowerCase() === "bz2" || ext.toLowerCase() === "xz" || ext.toLowerCase() === "zst")) {
    return { stem: stem.slice(0, stem.length - 4), ext: "tar." + ext.toLowerCase(), rawExt: stem.slice(stem.length - 3) + "." + ext };
  }
  return { stem: stem, ext: ext.toLowerCase(), rawExt: ext };
}

function sanitizeFileName(name) {
  var cleaned = String(name || "")
    .replace(/[\u0000-\u001F\u007F]/g, "")
    .replace(/[<>:"\/\\|?*]/g, "_")
    .replace(/^[.\s]+/, "")
    .replace(/[.\s]+$/, "");
  if (!cleaned || cleaned === "." || cleaned === "..") return "";
  while (cleaned.indexOf("..") >= 0) {
    cleaned = cleaned.replace("..", "_");
  }
  if (cleaned.length <= 120) return cleaned;
  var dot = cleaned.lastIndexOf(".");
  if (dot > 0 && dot < cleaned.length - 1 && (cleaned.length - dot) <= 16) {
    var ext = cleaned.slice(dot);
    var baseLen = 120 - ext.length;
    if (baseLen > 0) return cleaned.slice(0, baseLen) + ext;
  }
  return cleaned.slice(0, 120);
}

function stripTracking(stem) {
  var cur = String(stem || "");
  var changed = true;
  while (changed && cur.length > 0) {
    changed = false;
    for (var i = 0; i < TRACKING_SUFFIX_PATTERNS.length; i++) {
      var next = cur.replace(TRACKING_SUFFIX_PATTERNS[i], "");
      if (next !== cur && next.trim().length > 0) {
        cur = next.replace(/[._\-\s]+$/, "");
        changed = true;
      }
    }
  }
  return cur;
}

function categoryEnabled(cat) {
  if (cat === "Videos") return state.routeVideos;
  if (cat === "Audio") return state.routeAudio;
  if (cat === "Archives") return state.routeArchives;
  if (cat === "Documents") return state.routeDocuments;
  if (cat === "Installers") return state.routeInstallers;
  return false;
}

function detectCategory(ext) {
  if (!ext) return "";
  var checkExt = ext.indexOf("tar.") === 0 ? "tar" : ext.toLowerCase();
  var categories = ["Videos", "Audio", "Archives", "Documents", "Installers"];
  for (var i = 0; i < categories.length; i++) {
    var cat = categories[i];
    var list = CATEGORY_EXTENSIONS[cat];
    for (var j = 0; j < list.length; j++) {
      if (list[j] === checkExt) return cat;
    }
  }
  return "";
}

function organizeFile(ctx) {
  if (!state.enabled || !ctx || typeof ctx !== "object") return null;
  var originalName = extractBaseName(ctx.fileName, ctx.filePath);
  if (!originalName) return null;

  var parts = splitExt(originalName);
  var category = detectCategory(parts.ext);
  var targetDir = category && categoryEnabled(category) ? category : "";

  var renameTo = "";
  if (state.stripTrackingSuffix && parts.stem) {
    var strippedStem = stripTracking(parts.stem);
    if (strippedStem && strippedStem !== parts.stem) {
      var candidate = parts.rawExt ? (strippedStem + "." + parts.rawExt) : strippedStem;
      var safeCandidate = sanitizeFileName(candidate);
      if (safeCandidate && safeCandidate !== originalName) {
        renameTo = safeCandidate;
      }
    }
  }

  if (!targetDir && !renameTo) return null;

  var directive = {
    metadata: {
      category: category || "Other",
      originalFileName: originalName
    }
  };
  if (targetDir) directive.moveToRelativeDir = targetDir;
  if (renameTo) directive.renameTo = renameTo;

  state.processedCount++;
  state.lastResult = (targetDir ? targetDir + "/" : "") + (renameTo || originalName);
  return directive;
}

function renderPanel() {
  return [
    { key: "h-title", kind: "heading", props: { text: "自动分类整理" } },
    {
      key: "sw-enabled",
      kind: "switch",
      props: {
        fieldId: "enabled",
        label: "启用完成后自动整理",
        checked: state.enabled
      }
    },
    {
      key: "sw-strip",
      kind: "switch",
      props: {
        fieldId: "stripTrackingSuffix",
        label: "清理末尾追踪后缀",
        checked: state.stripTrackingSuffix
      }
    },
    { key: "r-cats", kind: "rule", props: {} },
    {
      key: "sw-videos",
      kind: "switch",
      props: { fieldId: "routeVideos", label: "视频 -> Videos", checked: state.routeVideos }
    },
    {
      key: "sw-audio",
      kind: "switch",
      props: { fieldId: "routeAudio", label: "音频 -> Audio", checked: state.routeAudio }
    },
    {
      key: "sw-archives",
      kind: "switch",
      props: { fieldId: "routeArchives", label: "压缩包 -> Archives", checked: state.routeArchives }
    },
    {
      key: "sw-docs",
      kind: "switch",
      props: { fieldId: "routeDocuments", label: "文档 -> Documents", checked: state.routeDocuments }
    },
    {
      key: "sw-installers",
      kind: "switch",
      props: { fieldId: "routeInstallers", label: "安装包 -> Installers", checked: state.routeInstallers }
    },
    { key: "r-stat", kind: "rule", props: {} },
    {
      key: "kv-stat",
      kind: "kv",
      props: {
        label: "已整理",
        value: String(state.processedCount),
        detail: state.lastResult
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
  if (id === "stripTrackingSuffix") { state.stripTrackingSuffix = toBool(val, state.stripTrackingSuffix); saveConfigState(); return { ok: true }; }
  if (id === "routeVideos") { state.routeVideos = toBool(val, state.routeVideos); saveConfigState(); return { ok: true }; }
  if (id === "routeAudio") { state.routeAudio = toBool(val, state.routeAudio); saveConfigState(); return { ok: true }; }
  if (id === "routeArchives") { state.routeArchives = toBool(val, state.routeArchives); saveConfigState(); return { ok: true }; }
  if (id === "routeDocuments") { state.routeDocuments = toBool(val, state.routeDocuments); saveConfigState(); return { ok: true }; }
  if (id === "routeInstallers") { state.routeInstallers = toBool(val, state.routeInstallers); saveConfigState(); return { ok: true }; }
  if (id === "reset_defaults") {
    state.enabled = DEFAULT_CONFIG.enabled;
    state.stripTrackingSuffix = DEFAULT_CONFIG.stripTrackingSuffix;
    state.routeVideos = DEFAULT_CONFIG.routeVideos;
    state.routeAudio = DEFAULT_CONFIG.routeAudio;
    state.routeArchives = DEFAULT_CONFIG.routeArchives;
    state.routeDocuments = DEFAULT_CONFIG.routeDocuments;
    state.routeInstallers = DEFAULT_CONFIG.routeInstallers;
    state.lastResult = "已恢复默认";
    saveConfigState();
    return { ok: true, reset: true };
  }
  return { ok: false };
}

loadConfigState();

plugin.registerPostProcessLayer({
  priority: 150,
  matchExtensions: [],
  afterDownload: organizeFile,
  process: organizeFile
});

if (hasCapability("ui")) {
  plugin.registerUiPanel({
    id: "settings",
    slot: "settings",
    title: "自动分类整理",
    render: renderPanel,
    onAction: handlePanelAction
  });
}

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("postprocess.auto-organizer 2.0.0 ready");
  }
});
