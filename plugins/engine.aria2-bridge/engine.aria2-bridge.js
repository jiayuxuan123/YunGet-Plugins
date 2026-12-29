/*
 * engine.aria2-bridge - YunGet ABI v2 Windows 外部引擎 aria2 JSON-RPC 2.0 桥接插件。
 *
 * 注册引擎元信息与 YunUI 0.7.0 RenderIR 配置面板（RPC 端点、密钥令牌、最大连接数）。
 * 默认处于未启用状态，仅在用户主动启用并授予所需权限时通过 JSON-RPC 2.0 通信。
 * 密钥令牌绝不写入日志。
 */

plugin.requires({ permissions: ['http', 'log', 'ui', 'storage', 'secrets'], abiMajor: 2 });

plugin.defineMeta({
  id: "engine.aria2-bridge",
  name: "aria2 引擎桥接",
  version: "2.1.0",
  author: "YunGet"
});

var DEFAULT_CONFIG = {
  enabled: false,
  rpcEndpoint: "http://127.0.0.1:6800/jsonrpc",
  rpcSecret: "",
  maxConnections: 8
};

var STORAGE_KEY = "engine.aria2-bridge.config";
var SECRET_KEY = "aria2.rpcSecret";
var state = {
  enabled: DEFAULT_CONFIG.enabled,
  rpcEndpoint: DEFAULT_CONFIG.rpcEndpoint,
  rpcSecret: DEFAULT_CONFIG.rpcSecret,
  maxConnections: DEFAULT_CONFIG.maxConnections,
  rpcSeq: 1,
  lastStatus: "未连接",
  lastVersion: "-"
};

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
        if (typeof saved.rpcEndpoint === "string" && saved.rpcEndpoint.trim()) state.rpcEndpoint = saved.rpcEndpoint.trim();
        if (saved.maxConnections !== undefined) state.maxConnections = clampInt(saved.maxConnections, 1, 16, state.maxConnections);
      }
    }
  } catch (e) {}
  try {
    if (host && host.secrets && hasCapability("secrets") && typeof host.secrets.get === "function") {
      var sec = host.secrets.get(SECRET_KEY);
      if (typeof sec === "string") state.rpcSecret = sec;
    }
  } catch (e) {}
}

function saveConfigState() {
  try {
    if (host && host.storage && (!host.hasCapability || host.hasCapability("storage")) && hasCapability("storage") && typeof host.storage.set === "function") {
      // 绝不将 rpcSecret 明文写入 host.storage；非敏感配置单独持久化
      host.storage.set(STORAGE_KEY, {
        enabled: state.enabled,
        rpcEndpoint: state.rpcEndpoint,
        maxConnections: state.maxConnections
      });
    }
  } catch (e) {}
  try {
    if (host && host.secrets && hasCapability("secrets") && typeof host.secrets.set === "function") {
      if (state.rpcSecret) {
        host.secrets.set(SECRET_KEY, state.rpcSecret);
      } else if (typeof host.secrets.delete === "function") {
        host.secrets.delete(SECRET_KEY);
      }
    } else if (state.rpcSecret) {
      state.lastStatus = "未授予 secrets 权限：RPC 密钥仅本次内存有效，重启后需重新填写";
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

function normalizeRpcEndpoint(raw) {
  if (typeof raw !== "string") return "";
  var trimmed = raw.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!trimmed || trimmed.length > 512) return "";
  if (trimmed.indexOf("@") >= 0) return "";
  var m = trimmed.match(/^(https?):\/\/([^\/?#:]+)(?::(\d{1,5}))?(\/[^?#]*)?$/i);
  if (!m) return "";
  if (m[3]) {
    var port = parseInt(m[3], 10);
    if (isNaN(port) || port < 1 || port > 65535) return "";
  }
  return trimmed;
}

function buildRpcPayload(method, extraParams) {
  var params = [];
  if (state.rpcSecret) {
    params.push("token:" + state.rpcSecret);
  }
  if (Object.prototype.toString.call(extraParams) === "[object Array]") {
    for (var i = 0; i < extraParams.length; i++) {
      params.push(extraParams[i]);
    }
  }
  return {
    jsonrpc: "2.0",
    id: "yunget-" + String(state.rpcSeq++),
    method: String(method),
    params: params
  };
}

function callAria2Rpc(method, extraParams) {
  var endpoint = normalizeRpcEndpoint(state.rpcEndpoint);
  if (!endpoint) {
    return { ok: false, error: "RPC 端点格式无效" };
  }
  var payload = buildRpcPayload(method, extraParams);
  var resp = host.http.request({
    url: endpoint,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    timeoutMillis: 4000,
    maxBytes: 65536,
    followRedirects: false,
    as: "text"
  });
  var bodyText = resp && typeof resp.body === "string" ? resp.body : "";
  var parsed = null;
  try { parsed = JSON.parse(bodyText); } catch (e) { parsed = null; }
  if (!parsed || typeof parsed !== "object") {
    return { ok: false, error: "响应非有效 JSON-RPC" };
  }
  if (parsed.error) {
    var msg = parsed.error.message ? String(parsed.error.message) : "RPC 错误";
    return { ok: false, error: msg };
  }
  return { ok: true, result: parsed.result };
}

function formatAria2Error(msg) {
  var raw = String(msg || "请求失败");
  var low = raw.toLowerCase();
  if (low.indexOf("loopback") >= 0 || low.indexOf("private") >= 0 || low.indexOf("ssrf") >= 0 ||
      low.indexOf("reserved") >= 0 || low.indexOf("forbidden host") >= 0 || raw.indexOf("回环") >= 0 ||
      raw.indexOf("内网") >= 0 || raw.indexOf("私有") >= 0) {
    return "安全策略已拦截插件访问本机回环/内网地址（" + state.rpcEndpoint + "）。桌面端请在「设置 → 下载引擎」中直接原生挂载本机 aria2。";
  }
  return raw;
}

function probeRpcVersion() {
  try {
    var res = callAria2Rpc("aria2.getVersion", []);
    if (res.ok && res.result && res.result.version) {
      state.lastVersion = String(res.result.version);
      state.lastStatus = "已连接";
      return { ok: true, version: state.lastVersion };
    }
    state.lastStatus = formatAria2Error(res.error || "连接失败");
    return { ok: false, error: state.lastStatus };
  } catch (e) {
    state.lastStatus = formatAria2Error(e && e.message ? String(e.message) : "请求失败");
    return { ok: false, error: state.lastStatus };
  }
}

function buildAddUriOptions(maxConn) {
  var conns = clampInt(maxConn, 1, 16, 8);
  return {
    "max-connection-per-server": String(conns),
    "split": String(conns)
  };
}

function renderPanel() {
  return [
    { key: "h-title", kind: "heading", props: { text: "aria2 引擎桥接" } },
    {
      key: "t-hint",
      kind: "text",
      props: { text: "插件已加载待命；默认关闭桥接以避免接管内置 TurboDL，打开下方开关后才转发至本机 aria2 RPC。" }
    },
    {
      key: "sw-enabled",
      kind: "switch",
      props: { fieldId: "enabled", label: "启用 aria2 JSON-RPC 桥接", checked: state.enabled }
    },
    {
      key: "f-endpoint",
      kind: "field",
      props: { fieldId: "rpcEndpoint", label: "RPC 端点", value: state.rpcEndpoint }
    },
    {
      key: "f-secret",
      kind: "field",
      props: { fieldId: "rpcSecret", label: "Secret 令牌（可选）", value: state.rpcSecret }
    },
    {
      key: "sl-max-conn",
      kind: "slider",
      props: { fieldId: "maxConnections", label: "最大连接数", min: 1, max: 16, numValue: state.maxConnections }
    },
    { key: "r-sep", kind: "rule", props: {} },
    {
      key: "kv-status",
      kind: "kv",
      props: { label: "状态", value: state.lastStatus, detail: "版本 " + state.lastVersion }
    },
    {
      key: "btn-test",
      kind: "button",
      props: { actionId: "test_connection", label: "测试连接" }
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

  if (id === "enabled") {
    state.enabled = toBool(val, state.enabled);
    saveConfigState();
    return { ok: true, enabled: state.enabled };
  }
  if (id === "rpcEndpoint") {
    var ep = normalizeRpcEndpoint(String(val || ""));
    if (!ep) return { ok: false, error: "仅支持不含凭据的 http(s) RPC 端点" };
    state.rpcEndpoint = ep;
    saveConfigState();
    return { ok: true, rpcEndpoint: ep };
  }
  if (id === "rpcSecret") {
    state.rpcSecret = String(val || "").replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 256);
    saveConfigState();
    return { ok: true };
  }
  if (id === "maxConnections") {
    state.maxConnections = clampInt(val, 1, 16, state.maxConnections);
    saveConfigState();
    return { ok: true, options: buildAddUriOptions(state.maxConnections) };
  }
  if (id === "test_connection") {
    return probeRpcVersion();
  }
  if (id === "reset_defaults") {
    state.enabled = DEFAULT_CONFIG.enabled;
    state.rpcEndpoint = DEFAULT_CONFIG.rpcEndpoint;
    state.rpcSecret = DEFAULT_CONFIG.rpcSecret;
    state.maxConnections = DEFAULT_CONFIG.maxConnections;
    state.lastStatus = "已恢复默认";
    state.lastVersion = "-";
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
    title: "aria2 引擎桥接",
    render: renderPanel,
    onAction: handlePanelAction
  });
}

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("engine.aria2-bridge 2.0.0 ready (windows)");
  }
});
