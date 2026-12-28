/*
 * engine.aria2-bridge - YunGet ABI v2 Windows 外部引擎 aria2 JSON-RPC 2.0 桥接插件。
 *
 * 注册引擎元信息与 YunUI 0.7.0 RenderIR 配置面板（RPC 端点、密钥令牌、最大连接数）。
 * 默认处于未启用状态，仅在用户主动启用并授予所需权限时通过 JSON-RPC 2.0 通信。
 * 密钥令牌绝不写入日志。
 */

plugin.requires({ permissions: ['http', 'log'], abiMajor: 2 });

plugin.defineMeta({
  id: "engine.aria2-bridge",
  name: "aria2 引擎桥接",
  version: "2.0.0",
  author: "YunGet"
});

var DEFAULT_CONFIG = {
  enabled: false,
  rpcEndpoint: "http://127.0.0.1:6800/jsonrpc",
  rpcSecret: "",
  maxConnections: 8
};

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

function probeRpcVersion() {
  try {
    var res = callAria2Rpc("aria2.getVersion", []);
    if (res.ok && res.result && res.result.version) {
      state.lastVersion = String(res.result.version);
      state.lastStatus = "已连接";
      return { ok: true, version: state.lastVersion };
    }
    state.lastStatus = res.error || "连接失败";
    return { ok: false, error: state.lastStatus };
  } catch (e) {
    state.lastStatus = e && e.message ? String(e.message) : "请求失败";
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
  var val = ev.value !== undefined ? ev.value : ev.payload;

  if (id === "enabled") { state.enabled = toBool(val, state.enabled); return { ok: true }; }
  if (id === "rpcEndpoint") {
    var ep = normalizeRpcEndpoint(String(val || ""));
    if (!ep) return { ok: false, error: "仅支持不含凭据的 http(s) RPC 端点" };
    state.rpcEndpoint = ep;
    return { ok: true, rpcEndpoint: ep };
  }
  if (id === "rpcSecret") {
    state.rpcSecret = String(val || "").replace(/[\u0000-\u001F\u007F]/g, "").slice(0, 256);
    return { ok: true };
  }
  if (id === "maxConnections") {
    state.maxConnections = clampInt(val, 1, 16, state.maxConnections);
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
    return { ok: true, reset: true };
  }
  return { ok: false };
}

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
