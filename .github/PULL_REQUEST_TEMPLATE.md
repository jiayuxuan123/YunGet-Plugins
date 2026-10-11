<!--
  提交插件前先跑一遍（在仓库根目录）：
    python tools/sign_plugin.py selftest
    python tools/sign_plugin.py index --key keys/<你的私钥>.key --key-id <你的 keyId> --check
  完整流程见 App 官网「打包与发布」页或 YunGet/docs/PLUGIN-PUBLISH.md。
-->

## 这个插件是什么

<!-- 一段话说清：做什么、给谁用 -->

## 它认领什么 / 做什么

<!-- 链接形态（协议）、扩展点、category -->

## 权限声明与理由（必填）

<!-- 每一项 permissions 都要给出"为什么需要它"。声明了却用不上、或用了没声明的，都会被拒。 -->

| 权限 | 用在哪 | 为什么需要 |
|---|---|---|
| http | 例：向 example.com API 取直链 | 解析分享需要一次网络请求 |
| crypto | 例：计算 stableKey 摘要 | 任务去重 |

## 自查清单

- [ ] 目录名 = 清单里的 `id`，且 `plugins/<id>/` 下齐备 `<id>.js`、`turbodl-plugin.json`、`market.json`
- [ ] 脚本自报的 `defineMeta({id, version})` 与清单、与要发布的版本**逐字一致**
- [ ] `selftest` 与 `index --check` 通过；**没有**提交 `plugins.json` 的改动（官方索引由维护者用官方密钥重新生成）
- [ ] 脚本没有混淆、没有拉取额外远程代码；文件名/路径来自不可信输入的地方都做了清洗
- [ ] `minHostVersion` 与实际用到的宿主能力匹配（不写没依据的最低版本）
