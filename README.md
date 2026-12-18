# VPN Gate SSTP 订阅

本仓库用于定期检测 SSTP 节点，并将检测成功且去重后的节点生成订阅文件，发布到 GitHub Pages。

## 工作方式

- 从 GitHub Actions Secrets 中读取数据源地址，不在公开代码、README 或运行日志中展示来源名称和地址。
- 并发检测节点，默认并发数为 5，单节点超时为 25 秒。
- 六个数据来源合并并去重后，只把日本、新加坡、美国、加拿大、香港、台湾、韩国七个地区的 SSTP 候选节点送入 Cloudflare Worker 检测。
- 订阅仅保留 Worker 检测成功的家宽与类型未知节点；机房节点仍然排除。
- 不设置 3000ms 延迟淘汰线；Worker 返回成功的家宽/未知节点不会仅因响应时间较高而被剔除，延迟只用于排序和备用入口分配。
- 六个数据来源按 S1～S6 标记；跨源重复节点合并来源编号，并显示在订阅备注中，来源表现汇总在 Actions 运行摘要与 Telegram 通知中。
- 家宽节点与低延迟节点默认分配 2 条不同 Cloudflare 优选入口作为备份（备1/备2）；其余节点至少保留 1 条入口。
- 不对 SSTP 节点额外执行 Runner 侧 TCP 端口诊断；仍保留原作者的 Cloudflare 优选入口 TCP/TLS 与 /cdn-cgi/trace 探活，用于排除失效的入口域名。
- 每 5 天更新一次；也可以在 Actions 中手动运行。
- GitHub Pages 只发布带密钥路径的订阅文件；不生成或发布公开仪表盘、节点数据 JSON 或根目录订阅文件。
- 默认 Cloudflare 优选入口采用教程第六步列出的 7 个域名；Runner 只负责探活过滤并保留配置顺序，不用 Runner 的延迟替代你的实际网络排序。部署所需的临时 Pages Artifact 会在发布后删除。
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
