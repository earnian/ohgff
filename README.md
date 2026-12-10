# VPN Gate SSTP 订阅

本仓库用于定期检测 SSTP 节点，并将检测成功且去重后的节点生成订阅文件，发布到 GitHub Pages。

## 工作方式

- 从 GitHub Actions Secrets 中读取数据源地址，不在公开代码、README 或运行日志中展示来源名称和地址。
- 并发检测节点，默认并发数为 5，单节点超时为 25 秒。
- 家宽、机房、未知类型的检测成功节点都会写入订阅，仅在名称中标注类型；不按国家设置数量上限。
- 每 5 天更新一次；也可以在 Actions 中手动运行。
- GitHub Pages 只发布带密钥路径的订阅文件；不生成或发布公开仪表盘、节点数据 JSON 或根目录订阅文件。部署所需的临时 Pages Artifact 会在发布后删除。
- 可选通过 Telegram 接收运行成功或失败通知。

## GitHub Secrets 配置

进入仓库 **Settings → Secrets and variables → Actions → New repository secret**。

| Secret 名称 | 用途 |
|---|---|
| `DOMAIN` | 检测服务域名，只填主机名 |
| `SUBSCRIPTION_KEY` | 64 位小写十六进制订阅密钥 |
| `VPNGATE_API` | 数据源地址之一 |
| `VPNGATE_WEB` | 数据源地址之一 |
| `VPNGATE_MIRROR` | 数据源地址之一 |
| `SSTP_API` | 数据源地址之一 |
| `OPTIMAL_API` | 优选入口数据接口 |
| `TELEGRAM_BOT_TOKEN` | Telegram Bot Token，可选 |
| `TELEGRAM_CHAT_ID` | Telegram 接收会话 ID，可选 |

以上数据源地址只保存在 Secrets 中。请勿把地址、密钥或 Bot Token 写进代码、提交记录或公开文档。

## 运行

1. 在 **Settings → Pages** 中将 Source 设置为 **GitHub Actions**。
2. 在 **Actions → VPN Gate Node Check** 中选择 **Run workflow**。
3. 工作流成功后，订阅文件由 Pages 部署步骤发布。

## Telegram 通知

同时配置 `TELEGRAM_BOT_TOKEN` 和 `TELEGRAM_CHAT_ID` 后，工作流会在任务结束时发送简短的成功或失败通知。成功通知仅发送一行状态；失败通知才附运行详情链接。通知不会包含数据源地址、检测服务地址、订阅密钥或节点 IP。

## 本地检查

```bash
pip install -r requirements.txt -r requirements-dev.txt
ruff check .
pytest
```
