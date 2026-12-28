# YunGet 3.0 整合包（`.ygpack`）制作、签名与分发指南

`.ygpack` 是基于标准 ZIP 的 YunGet 跨平台插件与配置整合包，支持 **全量 SHA-256 锁定、Ed25519 数字签名、跨平台智能子集导入（Windows / Android 自动过滤不兼容项）、严格剥离全部账号凭证，以及一键原子回滚**。

---

## 1. `.ygpack` 文件内部结构

```text
my-pack.ygpack (standard ZIP)
├── manifest.json        # 包元数据、目标平台、来源可信度、Ed25519 签名（对 lock.json 字节签发）
├── lock.json            # 每个插件的精确版本号、平台列表、权限列表与 SHA-256 摘要
├── config.json          # 可选：安全配置预设（主题、并发、加载顺序；强制剥离全部凭证）
└── plugins/
    ├── provider.quark.js
    └── strategy.smart-cloud-tuning.js
```

### 安全边界（强制执行）
1. **零凭证原则**：无论通过图形界面「整合包制作器」、`yunget-cli.exe modpack export` 还是 `build_modpack.py` 导出，均**严禁且自动剥离** `cookie`、`token`、`password`、`secret`、`authorization`、`webdav`、`sftp`、`relayToken`、`accounts` 等一切敏感字段。
2. **先校验后落盘**：导入前先对 `lock.json` 验签（若提供受信任公钥）并校验 ZIP 内全部文件的 SHA-256；任意一项不符直接中止，不修改已有插件。
3. **原子回滚**：导入前自动保存旧插件快照与新增/覆盖清单，随时可一键回滚到导入前运行态。

---

## 2. 三种制作方式

### 方式 A：图形界面制作（桌面端）
1. 点击左侧导航栏 **「插件与模组」 → 「整合包」 → 「制作与导出整合包」**；
2. 填写包名、包 ID、版本、作者、简介与适用平台（Windows / Android）；
3. 勾选要打包的已安装插件、可选携带的安全配置（主题/并发预设/加载顺序）；
4. 点击 **「生成整合包 (.ygpack)」**。

### 方式 B：命令行制作（`yunget-cli.exe`）
```powershell
# 打包指定插件
yunget-cli.exe modpack export .\my-pack.ygpack provider.quark,provider.baidu,strategy.smart-cloud-tuning

# 打包当前全部已装插件
yunget-cli.exe modpack export .\all-installed.ygpack all

# 校验与预览任意整合包（不改本机文件）
yunget-cli.exe modpack inspect .\all-cloud-drives.ygpack

# 验签导入
yunget-cli.exe modpack import .\all-cloud-drives.ygpack
```

### 方式 C：官方/社区源带 Ed25519 签名批量构建（`build_modpack.py`）
```powershell
python tools/build_modpack.py `
  --key keys/official-2026.key `
  --key-id official-2026 `
  --id yunget.all-cloud-drives `
  --name "云取全量网盘与实用插件测试包" `
  --version 26.12.28 `
  --author "YunGet" `
  --out packs/all-cloud-drives.ygpack `
  --plugins provider.quark provider.uc provider.baidu provider.lanzou ...
```

---

## 3. 国内镜像分发（Cloudflare Edge Cache）

云取客户端对官方仓库 `https://raw.githubusercontent.com/jiayuxuan123/YunGet-Plugins/main/...` 内置自动多通道回退链：
1. **官方国内 Cloudflare Edge 镜像**：`https://community.yunget.yunl.us.ci/plugins-mirror/...`（0 D1 消耗，Edge 300 秒缓存）
2. **公共国内 GitHub 镜像**：`https://ghfast.top/...`
3. **GitHub Raw 直连**

> 所有镜像仅负责传输字节，最终信任永远由客户端内置 Ed25519 公钥与 SHA-256 锁定保证，任何镜像篡改都会在本地直接拒绝。
