# 密钥目录（公钥在这里，私钥永远不在这里）

市场里的每个插件版本都带一段 Ed25519 签名，App 用这里面的**公钥**验签。
签名覆盖的东西、校验顺序、载荷规范，权威定义在
[`tools/sign_plugin.py`](../tools/sign_plugin.py) 顶部的文档字符串里（`签名载荷规范` 一节）。

## 目录里有什么

| 文件 | 内容 | 进仓库吗 |
|---|---|---|
| `official-2026.pub` | 公钥，PEM / `SubjectPublicKeyInfo`（标准 SPKI，Java、OpenSSL、Go 都直接能读） | **要**，就是给 App 用的 |
| `official-2026.key` | 私钥，PEM / `PKCS#8`，只在签名者本机 | **绝不**，已被仓库根的 `.gitignore` 拦住 |

> 私钥不在仓库里 —— 如果你在某个 clone 里看到了 `*.key`，那是有人搞错了，**立刻**当作已泄露处理（见下面「吊销」）。

当前公钥（`keyId = official-2026`）：

```
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAreoDyAm377RaS2C91NsidyEFwLO8KDjvW3WLkRx7DqE=
-----END PUBLIC KEY-----
```

| 项 | 值 |
|---|---|
| 公钥原始字节（32 字节，base64） | `reoDyAm377RaS2C91NsidyEFwLO8KDjvW3WLkRx7DqE=` |
| 公钥原始字节（hex） | `adea03c809b7efb45a4b60bdd4db22772105c0b3bc2838ef5b758b911c7b0ea1` |
| 指纹：SHA-256(公钥原始字节) | `8f0061ddbfa913b8a5b4050d3a0b246e5922b8383509c1879b1f4e9487902330` |
| 算法 | Ed25519（RFC 8032），签名 64 字节，base64 编码后写进 `plugins.json` |

指纹的用途：**核对"我拿到的公钥是不是原来那个"**。公钥本身没有签名保护，
所以 App 内置公钥时应该把指纹一起内置（或至少有独立渠道核对一次），
否则"换掉公钥再换掉插件"是一条完整的攻击链。

## keyId 命名规则

```
<用途>-<年份>[-<序号>]        例：official-2026、community-2027-2
```

- 只允许小写字母、数字、`.`、`_`、`-`（工具会校验；因为要当文件名用）；
- `用途` 说明这把钥匙的身份：`official`（官方源签名）/ `backup`（备用）/ 社区源自取名字；
- 年份是该密钥**开始生效**的年份，便于判断新旧；
- keyId 与文件一一对应：`keys/<keyId>.pub`。App 拿索引里的 `keyId` 字段找公钥，
  找不到就**拒绝安装**（不能"找不到就跳过验签"）。

## 签名者怎么用（私钥持有者）

```bash
# 1) 生成（已生成过就不必再跑；--force 会覆盖，覆盖等于换钥匙）
python tools/sign_plugin.py keygen --key-id official-2026

# 2) 签一个脚本，把输出的 JSON 贴进 plugins.json 的对应版本条目
python tools/sign_plugin.py sign plugins/parser.example-cloud/parser.example-cloud.js \
    --key keys/official-2026.key --key-id official-2026

# 3) 日常不用手抄：直接从 plugins/ 重新生成整个索引（含 sha256 + 签名）
python tools/sign_plugin.py index --key keys/official-2026.key --key-id official-2026
```

### 私钥怎么保管

- 私钥只是 32 字节的种子。**离线保存**：密码管理器 / 加密 U 盘 / 纸质备份都行，
  但不要放在任何会自动同步到云端且没有二次保护的地方；
- 文件权限 600（`keygen` 已按 0600 创建）。Windows 上 `chmod` 基本无效，
  要靠目录权限与磁盘加密（BitLocker）兜底；
- 别把它写进 CI 的仓库变量里长期存放；真要自动化发布，用一次性注入的 secret，
  并且给发布流程留下可审计的记录（谁在什么时候签了哪个版本）；
- 私钥**丢失 = 这个 keyId 再也签不出被信任的更新**（只能轮换，见下）。所以生成后第一件事是备份。

## 轮换密钥（一年一次，或怀疑泄露时）

轮换的目的是"换钥匙但用户不用做任何事"。做法是**新旧并存一段时间**：

1. 生成新密钥：`keygen --key-id official-2027`，公钥 `keys/official-2027.pub` 进仓库；
2. 用旧 keyId 把当前所有版本**再签一遍**（保持 `keyId: official-2026` 不变），
   保证还没更新的老 App 也能验签通过 —— 老 App 只认它内置/已缓存的旧公钥；
3. 之后的新版本用新 keyId 签名（`index --key-id official-2027`）；
4. 把 `plugins.json` 的 `source.keyIds` 写成 `["official-2027", "official-2026"]`
   （新的在前）；**每个版本条目只写它自己那一把** `keyId`；
5. 等用户基本都升级到认识新公钥的版本后（或旧密钥到期），
   把旧 keyId 从 `keyIds` 去掉，并停止用旧钥匙签名；
6. 存档：旧私钥不要立刻删，留一份离线归档（需要给历史版本做追溯验签时用得上）。

注意 `index` 会拒绝生成"条目里的 keyId 与本次签名用的 keyId 不一致"的索引，
所以"旧版本用旧钥匙、新版本用新钥匙"这种混合状态需要**分别**用两把钥匙跑两次
`index`，或者在这段过渡期里用旧钥匙继续签所有版本（推荐，简单且不破坏老 App）。
一次只轮换一把、每次都在 `keys/README.md` 里记一行（日期 + keyId + 指纹）是本仓库的约定。

## 吊销（私钥泄露 / 签名被滥用）

Ed25519 没有"撤销签名"这回事：**已经发出去的签名永远有效**，能做的只有让别人不再信任那把钥匙。

1. 立刻停止用泄露的 keyId 签名，并从 `plugins.json` 的 `source.keyIds` 里移除它；
2. 生成新密钥，用新 keyId 重签所有仍然有效的版本（`index --key-id <new>`），尽快发布；
3. 用**所有能用的渠道**公告：仓库 README 顶部、Release 说明、App 内公告 ——
   要写清"哪个 keyId 作废、从哪一刻起、应该换到哪个 keyId"；
4. 发布 App 更新，在**内置的吊销名单**里拉黑该 keyId。
   App 侧的位置：`YunGet/app/src/main/kotlin/com/yunget/app/data/plugin/PluginTrust.kt`
   里的 `REVOKED_KEYS`（`keyId` → 原因，**原因要写人话**：什么事件、什么时候、改用哪把）。
   名单随 App 版本发布、**不从网络更新** —— 运行时拉吊销名单等于把"谁能撤销谁的钥匙"
   交给一个网络端点，那既能让别人放行恶意签名，也能把官方 keyId 拉黑做拒绝服务。
   代价是吊销要等发版才生效；换来的是信任根不外移。
   > 轮换时记得把旧 keyId 从 `PluginTrust.BUILTIN_KEYS` 里**移走**。
   > `PluginTrust.selfCheck()` 会检查这件事（以及公钥与指纹是否还对得上），
   > `PluginTrustTest` 里有一条断言要求它返回空清单。
   > 这一步是唯一能挡住老版本用户的办法 —— 装了旧版 App 的用户收不到任何网络推送；
5. 把作废的公钥文件保留在 `keys/` 里**但改名标注**（如 `official-2026.revoked.pub`），
   并在这里补一条记录：谁泄露、怎么泄露、影响哪些版本。删掉它只会让历史审计变成一团雾。

> 判定标准很简单：**私钥文件离开了受控环境（进过 git、进过聊天记录、上过 CI 日志）= 已泄露**。
> 不要侥幸"应该没人看到"。

## 变更记录

| 日期 | keyId | 事件 | 指纹 |
|---|---|---|---|
| 2026-10-09 | `official-2026` | 创建，用于云取官方插件源签名 | `8f0061ddbfa913b8a5b4050d3a0b246e5922b8383509c1879b1f4e9487902330` |

> 这里的指纹必须与 `PluginTrust.kt` 里 `BuiltinKey.fingerprint` 写的一致 ——
> 两边对不上说明有人只改了一边，而公钥本身没有签名保护，"换掉公钥再换掉插件"
> 是一条完整的攻击链。`PluginTrustTest` 会直接读这个文件比对（CI 上跑得到）。
