/*
 * strategy.smart-cloud-tuning - YunGet ABI v2 StrategyLayer 插件。
 *
 * 自动在 HTTP 429/503 时降级并发连接并增加退避延迟，在尾片停滞（slow_tail）时
 * 触发尾片回收与温和降并发，并支持按域名切换 HTTP/1.1。
 * UI 面板仅在宿主授予 `ui` 权限时注册（YunUI 0.7.0 RenderIR）。
 */

plugin.requires({ permissions: ['strategy', 'log', 'ui', 'storage'], abiMajor: 2 });

plugin.defineMeta({
  id: "strategy.smart-cloud-tuning",
  name: "智能云调优策略",
  version: "2.1.0",
  author: "YunGet"
});

var DEFAULT_CONFIG = {
  autoDownshift: true,
  tailRecovery: true,
  minConnections: 2,
  retryDelayMs: 3000,
  tailReclaimMs: 4000,
  http1Hosts: ""
};

var state = {
  autoDownshift: DEFAULT_CONFIG.autoDownshift,
  tailRecovery: DEFAULT_CONFIG.tailRecovery,
  minConnections: DEFAULT_CONFIG.minConnections,
  retryDelayMs: DEFAULT_CONFIG.retryDelayMs,
  tailReclaimMs: DEFAULT_CONFIG.tailReclaimMs,
  http1Hosts: DEFAULT_CONFIG.http1Hosts,
  adjustCount: 0,
  lastAction: "未触发"
};

var STORAGE_KEY = "strategy.smart-cloud-tuning.config";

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
        if (saved.autoDownshift !== undefined) state.autoDownshift = Boolean(saved.autoDownshift);
        if (saved.tailRecovery !== undefined) state.tailRecovery = Boolean(saved.tailRecovery);
        if (saved.minConnections !== undefined) state.minConnections = clampInt(saved.minConnections, 1, 16, state.minConnections);
        if (saved.retryDelayMs !== undefined) state.retryDelayMs = clampInt(saved.retryDelayMs, 1000, 15000, state.retryDelayMs);
        if (saved.tailReclaimMs !== undefined) state.tailReclaimMs = clampInt(saved.tailReclaimMs, 1000, 15000, state.tailReclaimMs);
        if (typeof saved.http1Hosts === "string") state.http1Hosts = saved.http1Hosts;
      }
    }
  } catch (e) {}
}

function saveConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.set === "function") {
      host.storage.set(STORAGE_KEY, {
        autoDownshift: state.autoDownshift,
        tailRecovery: state.tailRecovery,
        minConnections: state.minConnections,
        retryDelayMs: state.retryDelayMs,
        tailReclaimMs: state.tailReclaimMs,
        http1Hosts: state.http1Hosts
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

function parseHostList(raw) {
  var result = [];
  if (!raw) return result;
  var parts = String(raw).split(/[\s,;]+/);
  for (var i = 0; i < parts.length; i++) {
    var h = parts[i].trim().toLowerCase();
    if (h && h.length <= 253 && /^[a-z0-9.*-]+$/.test(h)) {
      result.push(h);
    }
  }
  return result;
}

function hostMatchesHttp1(targetHost) {
  if (!targetHost) return false;
  var hostLower = String(targetHost).toLowerCase();
  var list = parseHostList(state.http1Hosts);
  for (var i = 0; i < list.length; i++) {
    var rule = list[i];
    if (rule === hostLower) return true;
    if (rule.indexOf("*.") === 0) {
      var suffix = rule.slice(1);
      if (hostLower.length > suffix.length && hostLower.slice(hostLower.length - suffix.length) === suffix) {
        return true;
      }
    }
  }
  return false;
}

function currentConnectionsOf(ctx) {
  var active = Number(ctx && ctx.activeConnections) || 0;
  var configured = Number(ctx && ctx.configuredConnections) || 0;
  return active > 0 ? active : (configured > 0 ? configured : 8);
}

function handleInit(ctx) {
  var targetHost = ctx && ctx.host ? String(ctx.host) : "";
  if (hostMatchesHttp1(targetHost)) {
    state.adjustCount++;
    state.lastAction = targetHost + " -> HTTP/1.1";
    return { forceHttp1: true };
  }
  return null;
}

function handleHttpError(ctx) {
  if (!state.autoDownshift) return null;
  var status = Number(ctx && ctx.httpStatus) || 0;
  if (status !== 429 && status !== 503) return null;

  var cur = currentConnectionsOf(ctx);
  var floor = clampInt(state.minConnections, 1, 16, 2);
  var next = Math.floor(cur / 2);
  if (next < floor) next = floor;
  if (next < 1) next = 1;

  var delayMs = clampInt(state.retryDelayMs, 500, 60000, 3000);
  if (status === 429 && delayMs < 2000) delayMs = 2000;

  var directive = {
    maxConnections: next,
    retryDelayMs: delayMs
  };
  if (cur <= 1 || next === 1) {
    directive.downgradeSingleConn = true;
  }
  var targetHost = ctx && ctx.host ? String(ctx.host) : "";
  if (hostMatchesHttp1(targetHost) || status === 429) {
    directive.forceHttp1 = true;
  }

  state.adjustCount++;
  state.lastAction = "HTTP " + status + " -> " + next + " 并发, 退避 " + delayMs + "ms";
  return directive;
}

function handleSlowTail(ctx) {
  if (!state.tailRecovery) return null;
  var total = Number(ctx && ctx.totalBytes) || -1;
  var done = Number(ctx && ctx.downloadedBytes) || 0;
  var speed = Number(ctx && ctx.speedBytesPerSec) || 0;
  var cur = currentConnectionsOf(ctx);
  var floor = clampInt(state.minConnections, 1, 16, 2);
  var reclaimMs = clampInt(state.tailReclaimMs, 500, 60000, 4000);

  var directive = {
    tailReclaimMs: reclaimMs
  };
  if (total > 0 && done >= total * 0.8 && speed > 0 && speed < 65536 && cur > floor) {
    directive.maxConnections = Math.max(floor, Math.floor(cur * 0.75));
  }
  if (hostMatchesHttp1(ctx && ctx.host ? ctx.host : "")) {
    directive.forceHttp1 = true;
  }

  state.adjustCount++;
  state.lastAction = "尾片回收 " + reclaimMs + "ms";
  return directive;
}

function evaluateStrategy(ctx) {
  if (!ctx || typeof ctx !== "object") return null;
  var phase = String(ctx.phase || "");
  if (phase === "init") return handleInit(ctx);
  if (phase === "http_error") return handleHttpError(ctx);
  if (phase === "slow_tail") return handleSlowTail(ctx);
  if (Number(ctx.httpStatus) === 429 || Number(ctx.httpStatus) === 503) {
    return handleHttpError(ctx);
  }
  return null;
}

function renderPanel() {
  return [
    { key: "h-title", kind: "heading", props: { text: "智能云调优" } },
    {
      key: "sw-downshift",
      kind: "switch",
      props: {
        fieldId: "autoDownshift",
        label: "HTTP 429/503 自动降并发",
        checked: state.autoDownshift
      }
    },
    {
      key: "sw-tail",
      kind: "switch",
      props: {
        fieldId: "tailRecovery",
        label: "尾片停滞自动回收",
        checked: state.tailRecovery
      }
    },
    {
      key: "sl-min-conn",
      kind: "slider",
      props: {
        fieldId: "minConnections",
        label: "最小保留并发",
        min: 1,
        max: 16,
        numValue: state.minConnections
      }
    },
    {
      key: "sl-retry-delay",
      kind: "slider",
      props: {
        fieldId: "retryDelayMs",
        label: "限流退避延迟 (ms)",
        min: 1000,
        max: 15000,
        numValue: state.retryDelayMs
      }
    },
    {
      key: "sl-tail-reclaim",
      kind: "slider",
      props: {
        fieldId: "tailReclaimMs",
        label: "尾片回收阈值 (ms)",
        min: 1000,
        max: 15000,
        numValue: state.tailReclaimMs
      }
    },
    {
      key: "f-http1-hosts",
      kind: "field",
      props: {
        fieldId: "http1Hosts",
        label: "强制 HTTP/1.1 域名（逗号分隔，支持 *.example.com）",
        value: state.http1Hosts
      }
    },
    { key: "r-sep", kind: "rule", props: {} },
    {
      key: "kv-status",
      kind: "kv",
      props: {
        label: "调优次数",
        value: String(state.adjustCount),
        detail: state.lastAction
      }
    },
    {
      key: "btn-reset",
      kind: "button",
      props: {
        actionId: "reset_defaults",
        label: "恢复默认"
      }
    }
  ];
}

function handlePanelAction(ev) {
  if (!ev || typeof ev !== "object") return { ok: false };
  var id = String(ev.actionId || ev.fieldId || ev.eventId || "");
  var val = ev.checked !== undefined ? ev.checked : (ev.value !== undefined ? ev.value : ev.payload);

  if (id === "autoDownshift") {
    state.autoDownshift = toBool(val, state.autoDownshift);
    saveConfigState();
    return { ok: true };
  }
  if (id === "tailRecovery") {
    state.tailRecovery = toBool(val, state.tailRecovery);
    saveConfigState();
    return { ok: true };
  }
  if (id === "minConnections") {
    state.minConnections = clampInt(val, 1, 16, state.minConnections);
    saveConfigState();
    return { ok: true };
  }
  if (id === "retryDelayMs") {
    state.retryDelayMs = clampInt(val, 1000, 15000, state.retryDelayMs);
    saveConfigState();
    return { ok: true };
  }
  if (id === "tailReclaimMs") {
    state.tailReclaimMs = clampInt(val, 1000, 15000, state.tailReclaimMs);
    saveConfigState();
    return { ok: true };
  }
  if (id === "http1Hosts") {
    state.http1Hosts = parseHostList(val).join(", ");
    saveConfigState();
    return { ok: true };
  }
  if (id === "reset_defaults") {
    state.autoDownshift = DEFAULT_CONFIG.autoDownshift;
    state.tailRecovery = DEFAULT_CONFIG.tailRecovery;
    state.minConnections = DEFAULT_CONFIG.minConnections;
    state.retryDelayMs = DEFAULT_CONFIG.retryDelayMs;
    state.tailReclaimMs = DEFAULT_CONFIG.tailReclaimMs;
    state.http1Hosts = DEFAULT_CONFIG.http1Hosts;
    state.lastAction = "已恢复默认";
    saveConfigState();
    return { ok: true, reset: true };
  }
  return { ok: false };
}

loadConfigState();

plugin.registerStrategyLayer({
  priority: 150,
  matchDomains: [],
  domains: [],
  onInit: handleInit,
  onHttpError: handleHttpError,
  onSlowTail: handleSlowTail,
  evaluate: evaluateStrategy
});

if (hasCapability("ui")) {
  plugin.registerUiPanel({
    id: "settings",
    slot: "settings",
    title: "智能云调优",
    render: renderPanel,
    onAction: handlePanelAction
  });
}

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("strategy.smart-cloud-tuning 2.0.0 ready");
  }
});
