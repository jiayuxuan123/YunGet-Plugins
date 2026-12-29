/*
 * userscript.web-media-helper - YunGet ABI v2 受控 WebView UserScript 插件。
 *
 * 在公开 https 页面中采集 <video>/<source>/.m3u8/.mpd 媒体地址并通过
 * window.yungetBridge.postMessage 回传宿主，遵循宿主浏览器顶层总开关。
 */

plugin.requires({ permissions: ['webview', 'log'], abiMajor: 2 });

plugin.defineMeta({
  id: "userscript.web-media-helper",
  name: "网页媒体嗅探助手",
  version: "2.1.0",
  author: "YunGet"
});

var MAX_CAPTURED_ITEMS = 30;
var capturedItems = [];
var capturedSeen = {};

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

function sanitizeMediaUrl(raw) {
  if (typeof raw !== "string") return "";
  var url = raw.replace(/[\u0000-\u001F\u007F]/g, "").trim();
  if (!url || url.length > 2048) return "";
  var m = url.match(/^(https?):\/\/([^\/?#:]+)(?::\d+)?(?:[\/?#]|$)/i);
  if (!m) return "";
  if (isPrivateOrReservedHost(m[2])) return "";
  return url;
}

function inferMediaKind(url, declaredKind) {
  if (declaredKind === "hls" || declaredKind === "dash" || declaredKind === "video") {
    return declaredKind;
  }
  var clean = String(url).split("?")[0].split("#")[0].toLowerCase();
  if (clean.slice(-5) === ".m3u8") return "hls";
  if (clean.slice(-4) === ".mpd") return "dash";
  return "video";
}

function sanitizeTitle(raw) {
  if (typeof raw !== "string") return "";
  return raw.replace(/[\u0000-\u001F\u007F]/g, "").trim().slice(0, 120);
}

var USER_SCRIPT = [
  "(function() {",
  "  if (window.__yungetWebMediaHelperInstalled) return;",
  "  window.__yungetWebMediaHelperInstalled = true;",
  "  if (!window.yungetBridge || typeof window.yungetBridge.postMessage !== 'function') return;",
  "  var sent = {};",
  "  var sentCount = 0;",
  "  var MAX_SEND = 50;",
  "  var MEDIA_RE = /\\.(m3u8|mpd|mp4|webm|mov|m4v)(\\?|#|$)/i;",
  "  function absUrl(raw) {",
  "    if (!raw || typeof raw !== 'string') return '';",
  "    var trimmed = raw.trim();",
  "    if (!trimmed || /^(blob|data|javascript|about):/i.test(trimmed)) return '';",
  "    try { return new URL(trimmed, location.href).href; } catch (e) { return ''; }",
  "  }",
  "  function kindOf(url) {",
  "    var path = url.split('?')[0].split('#')[0].toLowerCase();",
  "    if (path.slice(-5) === '.m3u8') return 'hls';",
  "    if (path.slice(-4) === '.mpd') return 'dash';",
  "    return 'video';",
  "  }",
  "  function emit(raw, hintKind) {",
  "    if (sentCount >= MAX_SEND) return;",
  "    var full = absUrl(raw);",
  "    if (!full || !/^https?:\\/\\//i.test(full) || sent[full]) return;",
  "    sent[full] = true;",
  "    sentCount++;",
  "    var payload = {",
  "      type: 'media_detected',",
  "      url: full,",
  "      kind: hintKind || kindOf(full),",
  "      pageUrl: location.href,",
  "      title: (document.title || '').slice(0, 120)",
  "    };",
  "    try {",
  "      var msgStr = JSON.stringify(payload);",
  "      if (window.yungetBridge.postMessage.length >= 2) window.yungetBridge.postMessage('web-media-helper', msgStr);",
  "      else window.yungetBridge.postMessage(msgStr);",
  "    } catch (e) {",
  "      try { window.yungetBridge.postMessage('web-media-helper', JSON.stringify(payload)); } catch (e2) {}",
  "    }",
  "  }",
  "  function scan() {",
  "    var videos = document.querySelectorAll('video');",
  "    for (var i = 0; i < videos.length; i++) {",
  "      var v = videos[i];",
  "      if (v.currentSrc) emit(v.currentSrc, 'video');",
  "      if (v.getAttribute('src')) emit(v.getAttribute('src'), 'video');",
  "    }",
  "    var sources = document.querySelectorAll('video source, source');",
  "    for (var j = 0; j < sources.length; j++) {",
  "      var s = sources[j];",
  "      var src = s.getAttribute('src') || s.src;",
  "      var typeAttr = (s.getAttribute('type') || '').toLowerCase();",
  "      if (!src) continue;",
  "      if (typeAttr.indexOf('mpegurl') >= 0) emit(src, 'hls');",
  "      else if (typeAttr.indexOf('dash+xml') >= 0) emit(src, 'dash');",
  "      else if (typeAttr.indexOf('video/') >= 0 || MEDIA_RE.test(src)) emit(src);",
  "    }",
  "    var links = document.querySelectorAll('a[href]');",
  "    for (var k = 0; k < links.length; k++) {",
  "      var href = links[k].getAttribute('href');",
  "      if (href && /\\.(m3u8|mpd)(\\?|#|$)/i.test(href)) emit(href);",
  "    }",
  "    if (window.performance && typeof window.performance.getEntriesByType === 'function') {",
  "      try {",
  "        var entries = window.performance.getEntriesByType('resource') || [];",
  "        for (var r = 0; r < entries.length; r++) {",
  "          var name = entries[r] && entries[r].name;",
  "          if (name && /\\.(m3u8|mpd)(\\?|#|$)/i.test(name)) emit(name);",
  "        }",
  "      } catch (e) {}",
  "    }",
  "  }",
  "  scan();",
  "  if (window.MutationObserver && document.documentElement) {",
  "    var timer = null;",
  "    var observer = new MutationObserver(function() {",
  "      if (timer) return;",
  "      timer = setTimeout(function() { timer = null; scan(); }, 600);",
  "    });",
  "    observer.observe(document.documentElement, { childList: true, subtree: true });",
  "  }",
  "})();"
].join("\n");

function recordItem(raw) {
  if (!raw || typeof raw !== "object") return null;
  var url = sanitizeMediaUrl(raw.url);
  if (!url) return null;
  if (capturedSeen[url]) return null;
  var entry = {
    url: url,
    kind: inferMediaKind(url, raw.kind),
    pageUrl: sanitizeMediaUrl(raw.pageUrl),
    title: sanitizeTitle(raw.title)
  };
  capturedSeen[url] = true;
  capturedItems.push(entry);
  if (capturedItems.length > MAX_CAPTURED_ITEMS) {
    var removed = capturedItems.shift();
    if (removed && removed.url) delete capturedSeen[removed.url];
  }
  return entry;
}

function handleBridgeMessage(scriptIdOrPayload, maybePayload) {
  var payload = maybePayload !== undefined ? maybePayload : scriptIdOrPayload;
  var msg = payload;
  if (typeof msg === "string") {
    try { msg = JSON.parse(msg); } catch (e) { return { ok: false, accepted: 0 }; }
  }
  if (!msg || typeof msg !== "object") return { ok: false, accepted: 0 };

  var accepted = 0;
  var items = Object.prototype.toString.call(msg.items) === "[object Array]" ? msg.items : [msg];
  for (var i = 0; i < items.length; i++) {
    if (recordItem(items[i])) accepted++;
  }
  return {
    ok: true,
    accepted: accepted,
    totalCaptured: capturedItems.length,
    latest: capturedItems.length > 0 ? capturedItems[capturedItems.length - 1] : null
  };
}

plugin.registerWebViewScript({
  id: "web-media-helper",
  matches: ["https://*/*"],
  runAt: "document_end",
  script: USER_SCRIPT,
  onBridgeMessage: handleBridgeMessage
});

plugin.onInit(function () {
  if (hasCapability("log")) {
    host.log.info("userscript.web-media-helper 2.0.0 ready");
  }
});
