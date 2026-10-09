# Example Cloud Parser（`parser.example-cloud`）

一个**能真正跑起来**的示例插件：把 `example://` 开头的链接解析成一条可下载的 https 请求。
它的作用是当模板 —— 从权限声明、自报版本、清洗不可信文件名到返回请求描述符，整条链路都在
一个文件里，读一遍就知道一个市场插件长什么样。

## 它是怎么工作的

| 你输入的链接 | 插件返回的下载请求 |
|---|---|
| `example://share/hello.bin` | `https://example.com/share/hello.bin`，文件名 `hello.bin` |
| `example://share/hello.bin?name=a.txt` | 同上 URL，文件名 `a.txt` |
| `example://share/hello.bin?resolve=1` | 先请求供应商 API 换直链，失败就回退到上面的固定 URL |
| `https://…`、`magnet:…` 等其它链接 | `null`（不是它的链接，交给下一个解析器） |

`example` 不是真实协议，`example.com` 是 IANA 的文档域名，**它不会真的下载到东西**。
`?resolve=1` 那条网络请求注定拿不到合法 JSON（那个 API 不存在），所以线上实际走的是回退分支 ——
这正是真实解析器该有的样子：能解析就用解析结果，出任何问题都回退，绝不把解析失败变成"点了没反应"。

## 怎么装

**从市场装**（推荐）：

1. 云取 → 插件 → 添加插件源，填索引地址：
   `https://raw.githubusercontent.com/jiayuxuan123/YunGet-Plugins/main/plugins.json`
2. 在列表里找到「Example Cloud Parser」→ 安装。App 会依次校验 sha256、Ed25519 签名、
   脚本自报的 id/version、manifest 与 `minHostVersion`（本插件要求宿主 ≥ 2.6.22）。
3. 装完在插件页启用它，然后把 `example://share/hello.bin` 粘进下载框试试。

**手动装**：把 `parser.example-cloud.js` 直接导入（粘贴或选文件）也能用 —— 脚本里的
`defineMeta({ id, version })` 已经写全，App 不需要索引也能确定它是什么插件。
手动导入的记录信任级别是 `untrusted`，走市场装才会带上官方/已核验的来源。

## 它演示了哪些约定

- **权限只声明真正用的**：`plugin.requires({ permissions: ['http', 'crypto'], abiMajor: 1 })`。
  对象字面量保持**扁平**（不许嵌套对象），否则宿主的小扫描器读不到 `permissions`，
  安装前的权限预览会空着 —— 用户就没法在装之前知道这个插件能上网。
  `crypto` 用来给同一条链接算稳定的去重键（`stableKey`），`http` 只用在 `?resolve=1` 那条路径上。
- **自报版本必须与三处一致**：脚本 `defineMeta({ version })` = `turbodl-plugin.json` 的 `version`
  = `plugins.json` 里该版本的 `version`。三处不一致时 App 会拒绝安装：
  脚本字节受签名保护，所以"脚本自报的版本"是**不可伪造**的版本声明，索引改不了它。
- **文件名是文件名，不是路径**：返回 `{ fileName: 'a.bin' }`，落盘目录由宿主决定。
  想返回绝对路径的插件会被引擎拒绝（沙箱策略），这也是为了防止"插件往任意位置写文件"。
- **不可信输入要洗，但别洗掉用户看得懂的字**：`?name=` 里的内容原样来自链接，
  所以要扔掉路径分隔符、`<>:"|?*`、控制字符、首尾的点/空格、以及任何 `..`，并限制长度（80 字符）。
  但**中文、空格、括号都要留着** —— 用"只保留 `[A-Za-z0-9._-]`"那种白名单会把 `片子.mp4` 洗成 `mp4`，
  这类"看起来正常其实丢了信息"的清洗比不洗更难发现。

## 文件

| 文件 | 作用 |
|---|---|
| `parser.example-cloud.js` | 插件本体（市场签名的就是它的**原始字节**） |
| `turbodl-plugin.json` | manifest，字段与 TurboDL 的 `turbodl-plugin.schema.json` 一致 |
| `market.json` | 只放 manifest 里没有的**市场字段**（简介、标签、最低宿主版本、更新日志） |

改了 `parser.example-cloud.js` **必须同时**改两处版本号（脚本 `defineMeta` 与 manifest `version`），
然后回仓库根目录重新生成索引：

```bash
python tools/sign_plugin.py index --key keys/official-2026.key --key-id official-2026
```

只改了脚本内容却没升版本号，`index` 会直接报错拒绝 —— 已发布版本的字节不允许被改写。
