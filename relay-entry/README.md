# relay-entry — 中转入口 app

一个极简的 VLESS-over-WebSocket 中转入口：跑在免费 PaaS 上，把客户端的 VLESS TCP 流量经 WebSocket 收进来，再用 TLS + HTTP CONNECT 拨号到上游 HTTPS 代理（住宅出口），双向转发。纯 Node + `ws`，无构建步骤。

## 工作方式

```
客户端 ──VLESS+WS+TLS──▶ relay-entry（PaaS） ──TLS+CONNECT──▶ 上游 HTTPS 代理 ──▶ 目标站
                              ▲
                              │ 每 5 分钟拉取
                         CONFIG_URL（线路配置 JSON）
```

- 根路径 `/` 返回一张无害静态页（伪装面），平台健康检查也走它。
- WebSocket 按 path 路由：每条线一个 path（如 `/ws-us`），VLESS 头里的 uuid 与配置不匹配直接断开。
- 只转 TCP（VLESS command=1）；UDP 请在客户端侧拒绝 443 回落 TCP，或走直连线。

## 配置

环境变量：

| 变量 | 说明 |
|---|---|
| `PORT` | 监听端口，平台分配优先，默认 3000 |
| `CONFIG_URL` | 线路配置 JSON 的 HTTPS 地址（必填；含上游令牌主机名，视同凭据保管，用 secret 托管） |

`CONFIG_URL` 的 JSON 结构：

```json
{
  "lines": {
    "us":  {"uuid": "<uuid-1>", "path": "/ws-us",  "ur_host": "<proxy-host-1>", "ur_port": 443},
    "sg4": {"uuid": "<uuid-2>", "path": "/ws-sg4", "ur_host": "<proxy-host-2>", "ur_port": 443}
  }
}
```

上游出口轮换时只改 JSON，app 每 5 分钟自动热加载，不用重新部署。每条线用独立 uuid，外泄只吊销一条。

## 部署

任意 Node 运行时 PaaS：

- Install/build：`npm install`
- Start：`node index.js`
- 设环境变量 `CONFIG_URL`

Dockerfile 平台直接用本目录 `Dockerfile`（node:22-alpine）。

`package.json` 带 `"overrides": {"cross-spawn": "7.1.0"}`：某些 PaaS 的部署安全扫描会因 cross-spawn 高危 CVE 卡住发布，钉修复版可过门。若扫描卡的是其他依赖，按同样方法钉修复版。

## 验收

1. 打开根路径确认 200。
2. 本地 sing-box 客户端连一条线，`generate_204` 三测全通。
3. 挂出口查 IP，确认是上游住宅出口的 IP。
4. 25MB 下载测速记基线。
5. 手机导入订阅实测打开网页。

## 边界

- 这是入口层，不是出口：出口成色由上游代理决定（住宅或机房）。
- 免费 PaaS 会休眠、会限流、会改政策：至少双平台互备，保活探活 10 分钟一次。
- 日志只打线路 id 与目标 host:port，不打 uuid 与上游令牌。
