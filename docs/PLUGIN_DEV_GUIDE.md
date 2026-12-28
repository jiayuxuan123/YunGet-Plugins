# YunGet 3.0 插件与模组开发指南（ABI v2 · Windows / Android 通用）

一份符合 ABI v2 规范的纯 JS 插件可以**同时运行在 Windows（Goja）和 Android（QuickJS）**，无需针对平台重写代码。本指南同样面向 AI 编程助手（Claude / Cursor / Codex / Antigravity），配合 `yunget-cli.exe` / MCP 可直接完成脚手架生成、校验、安装与实机接口验证。

---

## 1. 目录结构与清单规范

```text
plugins/
└── provider.my-cloud/
    ├── turbodl-plugin.json   # 插件清单（schemaVersion: 2）
    └── provider.my-cloud.js  # ES5/ES6 同步脚本（无 Node API、无 fetch、无 async/await）
```

`turbodl-plugin.json` 示例：

```json
{
  "schemaVersion": 2,
  "id": "provider.my-cloud",
  "name": "示例网盘",
  "version": "1.0.0",
  "author": "your-name",
  "description": "支持分享解析与个人网盘管理",
  "abiMajor": 2,
  "entry": {
    "language": "js",
    "pluginClass": "provider.my-cloud.js"
  }
}
```

---

## 2. 最小权限声明（`plugin.requires`）

脚本顶部必须声明 ABI 主版本与最小必需权限：

```js
plugin.requires({ abiMajor: 2, permissions: ['http', 'crypto', 'time', 'log'] });
plugin.defineMeta({ id: 'provider.my-cloud', name: '示例网盘', version: '1.0.0', author: 'your-name' });
```

| 权限名 | 默认授予 | 用途说明 |
| --- | --- | --- |
| `http` | 是（默认） | 同步出站 HTTP/HTTPS 请求（宿主强制拦截回环/内网地址） |
| `crypto` | 是（默认） | MD5 / SHA-1 / SHA-256 / HMAC / Base64 |
| `time` | 是（默认） | `host.time.now()` 毫秒时间戳 |
| `log` | 是（默认） | `host.log.debug/info/warn/error(...)` |
| `account` | 需用户逐项授权 | 仅读写**本插件隔离加密凭证库** `host.account.*`（跨插件零可见） |
| `ui` | 需用户逐项授权 | 注册 YunUI 0.7.0 `RenderIR` 原生面板 |
| `strategy` | 需用户逐项授权 | 注册下载请求层 / 策略层（并发/429退避/限速） |
| `webview` | 需用户逐项授权 | 注册类油猴 `@match` 网页增强脚本与受限桥接 |
| `storage` | 需用户逐项授权 | 插件隔离 KV 持久化存储 |
| `fs` | 需用户逐项授权 | 后处理文件访问（限定下载目录） |

> **最佳实践**：`account` / `ui` 属于可选逐项授权能力，不要硬写进 `plugin.requires`（避免匿名分享解析场景无法加载），而应在运行期通过 `host.capabilities()` 动态探测后按需启用。

---

## 3. 宿主 API 速查（`host.*`）

- `host.capabilities()` → `{ abiMajor, abiVersion, platform, granted: [...] }`
- `host.http.request({ url, method, headers, body, followRedirects, timeoutMillis, maxBytes, as })` → `{ status, url, finalUrl, headers, headersList, body }`（**同步调用**，支持多值 `Set-Cookie` 读取 `headersList['set-cookie']`）
- `host.crypto.digest(algo, text)` → `{ hex, base64 }`（`MD5` / `SHA-1` / `SHA-256`）
- `host.time.now()` → `number`（Unix 毫秒）
- `host.log.info(msg)` / `host.log.warn(msg)` / `host.log.debug(msg)`
- `host.account.getActive()` / `host.account.getSecret(accountId, key)` / `host.account.saveAccount(id, meta, secrets)`（严格按插件 ID 隔离）

---

## 4. 六大扩展点完整契约

### 4.1 网盘提供者（`plugin.registerCloudProvider`）

```js
plugin.registerCloudProvider({
  id: 'my-cloud',
  name: '示例网盘',
  matchPatterns: ['*://*.example-cloud.com/*'],
  capabilities: ['share', 'drive', 'account', 'file_ops'],
  loginSpec: { methods: ['cookie', 'webLogin'], loginUrl: 'https://example-cloud.com/' },

  // 分享解析（必须）
  resolveShare: function (args) {
    // args: { url, input, password, pwd, cookie, token, secret }
    return {
      title: '分享名称',
      shareId: 's123',
      shareToken: 'tok',
      isDir: true,
      items: [{ id: 'f1', name: 'demo.zip', size: 1024, isDir: false, platform: 'my-cloud', url: '' }]
    };
  },

  // 获取文件高速直链（同时兼容分享文件与个人网盘文件；宿主自动别名 getDownloadLink <-> getDownloadUrl）
  getDownloadUrl: function (args) {
    // args: { id, fileId, fid, name, path, shareId, shareToken, cookie, token, secret }
    return { url: 'https://cdn.example-cloud.com/demo.zip', headers: { 'User-Agent': 'Mozilla/5.0' } };
  },

  // 账号校验与容量
  verifyAccount: function (args) { return { ok: true, nickname: '用户名', usedBytes: 0, totalBytes: 0, error: '' }; },
  fetchQuota: function (args) { return { usedBytes: 0, totalBytes: 0 }; },

  // 个人网盘目录浏览与文件管理
  listDir: function (args) { return { items: [/* 同上 ResolvedItem 结构 */] }; },
  createFolder: function (args) { return { ok: true, id: 'dir1', name: args.name }; },
  renameItem: function (args) { return { ok: true }; },
  moveItems: function (args) { return { ok: true }; },
  deleteItems: function (args) { return { ok: true }; },

  // 可选：短信/二维码登录
  sendSmsCode: function (args) { return { ok: true, challengeId: '...' }; },
  verifySmsLogin: function (args) { return { ok: true, token: '...', nickname: '...' }; }
});
```

### 4.2 链接解析器（`plugin.registerLinkParser`）
返回 `[{ url, fileName, size, headers, stableKey, tags }]` 或 `null`。

### 4.3 引擎四层扩展（`registerResolverLayer` / `registerRequestLayer` / `registerStrategyLayer` / `registerPostProcessLayer`）
返回策略指令：`{ maxConnections, retryBackoffMs, rateLimitBps, headers, rewriteUrl, postActions }`。
> **硬解耦保证**：插件在任何时刻崩溃、停用或更新失败，都不会影响 TurboDL 已接管的下载任务暂停、续传与完成。

### 4.4 网页增强脚本（`plugin.registerWebViewScript`）
支持 `@match` 通配规则、`runAt`（`document_start` / `document_end` / `document_idle`）及受限消息桥 `window.yungetBridge.postMessage(scriptId, payload)`。

### 4.5 YunUI 0.7.0 原生声明式面板（`plugin.registerUiPanel`）
`render()` 必须返回 **RenderIR JSON 数组**（两端原生渲染，零 WebView）：

```js
plugin.registerUiPanel({
  id: 'my-cloud.panel',
  slot: 'settings',
  title: '示例网盘选项',
  render: function () {
    return [
      { key: 'h1', kind: 'heading', props: { text: '下载策略' } },
      { key: 'kv1', kind: 'kv', props: { label: '模式', value: '直链优先' } },
      { key: 'sw1', kind: 'switch', props: { label: '自动清理临时目录', checked: true, actionId: 'toggle_clean' } },
      { key: 'btn1', kind: 'button', props: { label: '立即测试', actionId: 'test' } }
    ];
  },
  onAction: function (ev) {
    // ev: { actionId, checked, value }
    return { ok: true };
  }
});
```

---

## 5. 本地校验、签名与发布

```powershell
# 1. 一键生成脚手架
yunget-cli.exe plugin scaffold cloudProvider provider.my-cloud .\my-cloud

# 2. 独立沙盒校验语法与 ABI v2
yunget-cli.exe plugin validate .\my-cloud\provider.my-cloud.js

# 3. 安装到本机云取并实测账号/目录/取链
yunget-cli.exe plugin install .\my-cloud\provider.my-cloud.js
yunget-cli.exe plugin verify my-cloud
yunget-cli.exe plugin drive-list my-cloud
yunget-cli.exe plugin drive-dl my-cloud <fileId>

# 4. 签发 Ed25519 插件源索引（自建源 / 官方源）
python tools/sign_plugin.py index --key keys/official-2026.key --key-id official-2026 --allow-rebuild
```
