# YunGet CLI 与 MCP Server 使用指南（面向 AI 与自动化测试）

`yunget-cli.exe` 随 Windows 客户端一同安装（位于安装目录 `C:\Users\38476\AppData\Local\Programs\YunGet\yunget-cli.exe`），支持**命令行直接驱动云取核心能力**，并内置**标准 stdio MCP Server（JSON-RPC 2.0）**，可直接接入 Antigravity、Claude Desktop、Cursor、Codex 等 AI 工具，让 AI 自动帮你开发、校验、实测插件与制作整合包。

---

## 1. 常用 CLI 命令速查

```powershell
# 查看本机已装/已加载插件与网盘提供者矩阵
yunget-cli.exe plugin list
yunget-cli.exe plugin test-all

# 一键实测任意已登录网盘（账号校验 / 个人盘列目录 / 个人盘取直链 / 分享解析）
yunget-cli.exe plugin verify mobile139
yunget-cli.exe plugin drive-list mobile139
yunget-cli.exe plugin drive-dl mobile139 <fileId>
yunget-cli.exe plugin resolve "https://pan.quark.cn/s/xxxxxx" ab12

# 插件开发闭环：生成脚手架 -> 独立沙盒校验 -> 安装启用 -> 停用/卸载
yunget-cli.exe plugin scaffold cloudProvider provider.demo .\demo-plugin
yunget-cli.exe plugin validate .\demo-plugin\provider.demo.js
yunget-cli.exe plugin install .\demo-plugin\provider.demo.js
yunget-cli.exe plugin disable provider.demo
yunget-cli.exe plugin safe-mode on

# 整合包验签预览 / 导入 / 导出
yunget-cli.exe modpack inspect C:\Users\38476\AppData\Local\Programs\YunGet\all-cloud-drives.ygpack
yunget-cli.exe modpack import C:\Users\38476\AppData\Local\Programs\YunGet\all-cloud-drives.ygpack
yunget-cli.exe modpack export .\my-pack.ygpack all

# 查看下载引擎状态
yunget-cli.exe engine list
```

> 可通过 `--data-dir <目录>` 或环境变量 `YUNGET_DATA_DIR` 指定独立测试沙盒目录，避免影响日常数据。

---

## 2. 接入 AI（MCP Server 配置）

在任意支持 MCP 的客户端（Antigravity / Claude Desktop / Cursor / Codex）的 `mcp_config.json` 中加入：

```json
{
  "mcpServers": {
    "yunget": {
      "command": "C:\\Users\\38476\\AppData\\Local\\Programs\\YunGet\\yunget-cli.exe",
      "args": ["mcp"]
    }
  }
}
```

### 已暴露的 MCP 工具列表
| 工具名 | 作用 |
| --- | --- |
| `yunget_plugin_list` | 列出所有已安装/已加载插件、CloudProvider 与 RenderIR 面板 |
| `yunget_plugin_validate` | 在独立隔离沙盒校验一段 ABI v2 JS 插件代码 |
| `yunget_plugin_install` | 将校验通过的 JS 插件直接安装启用到本机云取 |
| `yunget_plugin_verify_account` | 调用指定网盘插件的 `verifyAccount` 校验本机账号 |
| `yunget_plugin_list_dir` | 调用指定网盘插件的 `listDir` 浏览个人网盘目录 |
| `yunget_plugin_get_download_url` | 调用指定网盘插件的 `getDownloadLink` 获取文件直链 |
| `yunget_plugin_resolve_share` | 调用匹配网盘插件的 `resolveShare` 解析分享链接 |
| `yunget_modpack_inspect` | 验签并预览 `.ygpack` 整合包清单与 SHA-256 |
| `yunget_modpack_export` | 将指定插件打包导出为无凭证 `.ygpack` 整合包 |
