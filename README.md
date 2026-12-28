# YunGet-Plugins —— 云取官方插件源

这个仓库就是云取的「插件市场」。没有服务器、没有后台：**一份 JSON 索引 + 插件源码 + 公钥**，
App 拉索引、对比版本、下载脚本、验签，装完就能用。

- **索引文件（App 要拉的那个）**：[`plugins.json`](plugins.json)
- **App 里添加源时填的 URL**：
  ```
  https://raw.githubusercontent.com/jiayuxuan123/YunGet-Plugins/main/plugins.json
  ```
- **公钥**：[`keys/official-2026.pub`](keys/official-2026.pub)（私钥不在仓库里，规则见 [keys/README.md](keys/README.md)）
- **插件源码**：[`plugins/`](plugins/) 一个目录一个插件

```
YunGet-Plugins/
├─ plugins.json                  # 市场索引：App 唯一要拉的文件
├─ plugins/
│  └─ parser.example-cloud/      # 一个插件一个目录，目录名 = 插件 id
│     ├─ parser.example-cloud.js # 插件本体（签名覆盖它的原始字节）
│     ├─ turbodl-plugin.json     # manifest（字段同 TurboDL 的 schema）
│     ├─ market.json             # 只放 manifest 没有的市场字段（简介/标签/最低宿主版本）
│     └─ README.md
├─ keys/
│  ├─ official-2026.pub          # 公钥（可进仓库）
│  └─ README.md                  # keyId 规则、轮换、吊销
└─ tools/
   └─ sign_plugin.py             # keygen / sign / verify / index（纯标准库可实现，签名零依赖）
```

## 一、用户怎么用（在 App 里）

云取 → 插件 → 添加插件源 → 粘贴上面那条 `plugins.json` 的 URL → 选信任级别。
之后 App 会：拉索引 → 列出插件 → 你点安装 → 校验通过才落盘。

装过之后**有新版本会提示更新**（判据见下一节）。更新走的是和首次安装**完全同一套校验**，
没有"更新就放松检查"这回事。

## 二、索引格式与更新判据（写给实现 App 的人）

`plugins.json` 的骨架：

```jsonc
{
  "schemaVersion": 1,                    // 索引格式版本，App 靠它判兼容；不认识的版本应拒绝解析
  "generatedAt": "2026-10-09T12:00:00Z", // 索引生成时间（**不参与**更新判断）
  "source": {
    "id": "official",
    "name": "云取官方插件源",
    "trustLevel": "official",            // official / verified / community / untrusted
    "homepage": "https://github.com/jiayuxuan123/YunGet-Plugins",
    "publicKeyUrl": "…/keys/official-2026.pub",  // 公钥在哪（App 可缓存，指纹要核对）
    "keyIds": ["official-2026"]          // 本源当前在用的 keyId 列表
  },
  "verification": {                      // 自描述块：说明签名怎么验（App 可忽略）
    "algorithm": "ed25519",
    "payload": "raw-script-bytes",
    "keyIdField": "keyId",
    "signatureField": "signature",
    "publicKeyUrl": "…/keys/official-2026.pub",
    "doc": "对下载到的脚本原始字节验签；sha256 与 signature 覆盖同一串字节；另需比对脚本自报的 defineMeta({id,version}) 与索引条目相等"
  },
  "plugins": [
    {
      "id": "parser.example-cloud",      // 与 manifest.id、脚本自报 id 三者必须一致
      "name": "Example Cloud Parser",
      "summary": "一句话简介（列表页显示）",
      "description": "较长描述（详情页显示，可含 Markdown）",
      "author": "YunGet",
      "license": "MIT",
      "category": "turbodl-parser",      // 取值同 manifest 的 category
      "protocols": ["example"],          // 这个插件声明能处理的协议（可用于"按协议筛选"）
      "capabilities": ["dev.turbodl.cap.parser.example"],
      "tags": ["示例", "解析"],
      "homepage": "https://github.com/…",
      "sourceUrl": "https://github.com/…/tree/main/plugins/parser.example-cloud",
      "manifestUrl": "https://raw.githubusercontent.com/…/turbodl-plugin.json",
      "versions": [
        {
          "version": "1.0.0",            // semver —— **更新判断只看它**
          "releasedAt": "2026-10-09T00:00:00Z",
          "downloadUrl": "https://raw.githubusercontent.com/…/parser.example-cloud.js",
          "sha256": "…",                 // 脚本原始字节的 SHA-256（小写十六进制）
          "sizeBytes": 8111,
          "minHostVersion": "2.6.22",    // 宿主 App 低于它就不给装
          "entryLanguage": "js",
          "permissions": ["http", "crypto"],   // 脚本声明的能力，详情页要显示给用户
          "signature": "…",              // base64 的 Ed25519 签名（64 字节）
          "keyId": "official-2026",      // 用哪把公钥验（→ keys/<keyId>.pub）
          "changelog": "首次发布…",
          "manifest": { /* 该版本的 turbodl-plugin.json 快照，App 可忽略并自行拉取 */ }
        }
        // …更旧的版本排在后面
      ]
    }
  ]
}
```

### 三条硬约定

1. **`versions` 按版本从新到旧排**（我们生成时按 semver 排，不按时间排）。
   App 取 `versions[0]` 就是最新版，不用自己排序；要自己排也必须按 semver。

2. **更新判据只有 semver，不看时间戳**：
   - 取本地已装插件的版本（脚本 `defineMeta({version})` 或库里记的版本）；
   - 与 `versions[0].version` 比 semver 大小：**索引更新才提示更新**；
   - 相等 → 没有更新；索引**更小** → 这是回滚，App 应当拒绝并提示（不要静默降级）；
   - `releasedAt`/`generatedAt` 只用于展示，**绝不能**用来判断"谁更新"。
   - 预发布版本比正式版小（`1.0.0-rc.1 < 1.0.0`），比较规则按 [semver 2.0.0 §11](https://semver.org/lang/zh-CN/)。

3. **`versions[0]` 必须同时带 `sha256` 与 `signature`；缺任何一个，App 一律拒绝更新**（不是"跳过校验继续装"）。
   这是防止有人用一条残缺条目把已装插件替换成未签名的东西。

### 安装与更新共用的一套校验（顺序照抄即可）

1. 取 `versions[0]`，检查 `sha256` + `signature` + `keyId` 齐全；
2. （仅更新时）semver 比大小，通过才继续；
3. 按 `keyId` 找公钥：App 内置的优先，其次 `source.publicKeyUrl`（首次要核对指纹，见 [keys/README.md](keys/README.md)）；**找不到公钥 → 拒绝**；
4. 下载 `downloadUrl`，拿到**原始字节**（不要转成字符串再转回来，别做任何"美化"）；
5. `sha256(bytes)` 必须等于条目里的 `sha256`；
6. 用公钥验 `base64decode(signature)` 对 **bytes** 的签名（载荷规范见下）；
7. 解析脚本自报的 `defineMeta({ id, version })`：**必须与索引条目的 `id`/`version` 逐字相等**，否则拒绝；
8. 校验 manifest（结构 + 字段取值，规则同 `turbodl-plugin.schema.json`）、
   `minHostVersion` ≤ 本机版本、`turbodl.apiMajor/requiredApiVersion` 与本机引擎匹配；
9. 全部通过才落盘：**先写新文件、再切库里的记录**，中途失败不覆盖已装版本。

第 7 步很关键，别省：签名只覆盖脚本字节，脚本自报的 `version` 就在这些字节里 ——
有了这条比对，"索引把旧脚本标成新版本""索引把权限写成空、脚本却偷偷要权限"都会在安装前暴露。
（注意分工：**引擎**的 `plugin.id` 由宿主装载时传入，脚本里的 `defineMeta({ id, version })` 是给你、
给市场和 App 的文本声明，所以这条比对必须由 App 来做，引擎不会替你做。）

### 签名载荷规范（唯一权威定义）

> **签名对象 = 脚本文件的原始字节（raw bytes）。一个字节都不多、一个字节都不少。**

- 不剥 BOM、不做行尾/Unicode 归一化、不重新编码、不追加换行、**不是**"先算 sha256 再签摘要"；
- `sha256` 与 `signature` 覆盖的是**同一串字节**，所以两条检查互相印证；
- 所以脚本文件必须：UTF-8、无 BOM、换行统一 LF（`.gitattributes` 里 `*.js -text` 强制 Git 不要碰行尾）；
- 发布后**不得**改写已发布版本的字节 —— 改了就必须升版本号（`tools/sign_plugin.py index` 会拦住你）。

App 侧参考实现（Kotlin；注意 Android 平台自带的 Ed25519 是 **API 33+**，
本 App `minSdk = 23`，所以要么引入 BouncyCastle，要么用轻量 Ed25519 库 +
直接从公钥里取那 32 字节）：

```kotlin
// 公钥 32 字节 = SPKI DER 的最后 32 字节（本仓库公钥文件就是标准 SPKI PEM）
val rawPublic: ByteArray = derBytes.copyOfRange(derBytes.size - 32, derBytes.size)
val signature = Base64.decode(entry.signature, Base64.DEFAULT) // 64 字节
// 用你选的库验：verify(rawPublic, scriptBytes, signature) —— scriptBytes 是下载到的原始字节
```

命令行的等价物（本仓库自带，退出码 0 = 通过）：

```bash
python tools/sign_plugin.py verify plugins/parser.example-cloud/parser.example-cloud.js \
    --signature "<plugins.json 里的 signature>" --key-id official-2026
```

## 三、信任等级

App 添加源时选，并且会**记进每个插件**（装完也能看到它来自哪里）：

| 级别 | 含义 | 谁来定 |
|---|---|---|
| `official` | 官方仓库、官方密钥签名，出问题由官方负责 | 本仓库（`source.trustLevel = "official"`） |
| `verified` | 第三方源，但作者身份与签名密钥经官方核对过 | 官方在 README/公告里登记 |
| `community` | 社区自建源，**没有任何核验**；能签名≠可信 | 默认值 |
| `untrusted` | 来路不明（手动粘贴/导入的文件），加载前要额外提醒 | App 自动标记 |

## 三之二、能力级别（level）

索引里每个条目还有一个 `level` 字段，它与信任等级**不是一回事**：

| `level` | 含义 | 生效时机 |
|---|---|---|
| `"js"`（L1） | 跑在应用内 JS 沙箱里 | 可热加载，装上或更新后**立即生效** |

**本仓库现在只收 `js` 插件。** 曾经有过一档 `"native"`（L2，宿主进程内的 Kotlin/JVM
原生代码，能力与宿主等同、没有沙箱），并发布过四个网盘 Provider；但 Android 高版本
对动态 dex 加载的限制越来越严（10+ 禁可写 dex、14+ 更严），那一档**在手机端已暂时禁用**，
那四个条目也一并从本仓库撤下。后续云取出 Windows 端时会在 Windows 端启用原生插件。

`sign_plugin.py index` 会从 manifest 的 `entry.language` 推导 `level`
（`js` → `"js"`），**不要手写** —— 手写的那份迟早会与 `entry` 对不上。
`kotlin` 的条目仍会被索引成 `"native"`，但**现在的手机端 App 装不上它**，提交会被拒。
权威措辞见 [插件安全模型](https://github.com/jiayuxuan123/YunGet/blob/main/docs/PLUGIN-SECURITY.md#能力级别手机上只有-l1)。

签名只回答"这个脚本有没有被改动、是不是那把钥匙发的"，**不回答"作者写得好不好、会不会偷数据"**。
所以：`community` 源的插件照样会被验签，但用户看到的应该是"未知来源"的提示。
装之前请把 `permissions` 看清楚 —— 声明了 `http` 就意味着它能上网、能把你的链接发出去。

## 四、提交插件（PR 流程）

欢迎往社区源提插件。流程：

1. **Fork 本仓库**，新建分支（如 `add-parser-mycloud`）。
2. 建目录 `plugins/<你的插件 id>/`，**目录名必须等于 manifest 的 `id`**，id 规则：
   `^[a-z0-9]+(\.[a-z0-9][a-z0-9-]*)+$`、全小写、长度 3–64、不能有 `..`
   （例：`parser.mycloud`、`parser.my-cloud`）。App 会用这个 id 当文件名，乱起会被拒。
3. 放三个文件：
   - `<id>.js` —— 插件本体。可参考 [`plugins/parser.example-cloud/`](plugins/parser.example-cloud/)：
     用 `plugin.requires({...})` 声明权限、`plugin.defineMeta({ id, name, version })` 自报身份、
     `plugin.registerParser({ parse })` 注册解析器，返回 `[{ url, fileName }]`（**是文件名，不是路径**）；
   - `turbodl-plugin.json` —— manifest，字段照 TurboDL 的 `turbodl-plugin.schema.json`
     （在 TurboDL 仓库的 `docs/plugins/` 下；别自己造字段，那个 schema 是 `additionalProperties: false`）；
   - `market.json` —— 市场字段：`summary`、`description`（可含 Markdown）、`tags`、
     `minHostVersion`（必填）、`changelog`、可选 `releasedAt`（固定它可让索引可复现）。
4. 在本仓库根目录跑一遍（用你自己的密钥；社区插件应当由**你自己**的 keyId 签）：
   ```bash
   python tools/sign_plugin.py keygen --key-id my-id-2026 --out-dir keys
   python tools/sign_plugin.py index --key keys/my-id-2026.key --key-id my-id-2026 \
       --source-id community --source-name "社区源" --trust-level community
   ```
   注意：本仓库的 `plugins.json` 由**官方密钥**签，所以 PR 里通常**不要**提交 `plugins.json` 的改动 ——
   合并后由维护者用自己的密钥重新生成，`keyId` 才会一致。
5. 提 PR，说明：插件做什么、支持哪些链接、声明了哪些权限、为什么需要这些权限。
6. 维护者审核后合并 → 重新生成 `plugins.json` → 用户在 App 里就能看到（更新）。

**PR 会被拒的情况**：manifest/id 不合规；脚本与 manifest 的 id/version 不一致；
声明了权限却看不出用在哪（或反之，偷偷用没声明的能力）；文件名/路径处理不洗输入；
带了混淆代码（礼貌即可读性要求：**不合并混淆过的脚本**）；与已有插件重复且无改进。

## 五、本地工具（签名者/维护者）

```bash
python tools/sign_plugin.py selftest                       # 自检：RFC 8032 向量、PEM 往返、与 cryptography 交叉验证、semver
python tools/sign_plugin.py keygen --key-id official-2026   # 生成密钥（私钥 0600，公钥进仓库）
python tools/sign_plugin.py sign <脚本> --key <私钥> --key-id <id>   # 输出 sha256/sizeBytes/signature/keyId 的 JSON
python tools/sign_plugin.py verify <脚本> --signature <b64> --key-id <id>  # 验签，退出码 0/1
python tools/sign_plugin.py index --key <私钥> --key-id <id> [--check]     # 扫 plugins/ 重新生成 plugins.json
```

**发布新版本的清单**：

1. 改脚本 → 同时改脚本里的 `defineMeta({ version })` **和** `turbodl-plugin.json` 的 `version`（两处必须相等）；
2. 在 `market.json` 写这次的 `changelog`（`releasedAt` 可留空 = 用当天时间）；
3. `python tools/sign_plugin.py index --key keys/official-2026.key --key-id official-2026`；
4. `git diff plugins.json` 看一眼：新版本排在 `versions` 最前面、带上了新的 sha256/signature；
5. 提交、推送。App 拉到新索引就会提示更新。

`index` 会拦住三类错误：manifest 不合规、脚本自报的 id/version 与 manifest 不一致、
**版本号没变但脚本字节变了**（已发布版本的字节不可改写；确实要返工加 `--allow-rebuild` 显式表态）。

依赖：Ed25519 **不在 Python 标准库**里。工具优先用 `cryptography`（若已安装），
没有就回退到内置的纯标准库 RFC 8032 实现 —— 两种方式产出的密钥与签名逐字节一致
（`selftest` 会交叉验证这一点）。所以签名/验签**零依赖可用**：`python tools/sign_plugin.py` 裸跑即可。

## 六、其它

- 索引结构版本是 `schemaVersion`；不兼容的改动会加 1，App 遇到不认识的版本应当拒绝解析并提示用户升级。
- 想下架某个插件：删掉 `plugins/<id>/` 再跑一次 `index`，条目与它的版本历史会一起消失；
  已经装过的用户不受影响（他们本地还有脚本），但不会再有更新。
- 索引是**静态文件**：所有兼容性判断都必须在 App 侧做完（见第二节）。
- 安全问题的报告方式与密钥泄露处理见 [keys/README.md](keys/README.md)；
  受理插件作者身份核验（想从 `community` 升到 `verified`）请开 issue 并附上你的公钥指纹。
