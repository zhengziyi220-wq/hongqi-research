# 架构：App SDK、BFF 与 T-Box TSP 替换

## 1. 三条链路不要混淆

```text
路径 A：官方 App / 我们自己客户端 → 官方 TSP2 → T-Box（T-Box 不改）
路径 B：Web/CLI → 我们的 Go TSP 服务端 → T-Box（T-Box 改 telematics.ini/rootkey）
路径 C：3048 车机 → fawivi-*（IVI TSP）——与手机/T-Box 链路不同
```

- **手机 App / 控车**（`sdk/`）使用 HTTPS + mTLS 访问 `fawtsp-appgw.faw.cn` 等官方网关；不直接连接 T-Box。
- **T-Box 云替换**（`tbox/`）使用裸 TCP 1088 + 自定义 TSP 协议（rootkey 握手 + session AES），T-Box 作为客户端主动连接我们的服务端。
- **3048 车机**是另一条 IVI 链路（`fawivi-*`），不要把它和 T-Box TSP 混为一谈。

## 2. 路径 A：不改 T-Box 的稳妥路线（推荐用于日常控车）

```text
[我们的 App/CLI] --HTTPS--> [BFF 服务端] --mTLS/HTTPS--> [官方 TSP2] --> [T-Box] --> [车辆]
```

需要：

- 我们自己的 BFF（管理 token 刷新、认证/授权、审计、限流）；
- 我们自己的客户端（Web/App/CLI）；
- 用户自己的账号、证书/用户证书/安全码；
- **不需要** T-Box rootkey，也不需要改 T-Box。

`sdk/hq_sdk.js` 可以直接作为 BFF 的内部调用库/参考实现；但**不要**把 mTLS 客户端私钥/用户 token 下发到前端。

## 3. 路径 B：T-Box 直连我们的 TSP（研究/台架）

```text
[Web 控制台 / tboxctl] --HTTP(S)--> [Go TSP 服务端 + HTTP API]
                                         ^
                                         | TCP 1088
                                         | 自定义 TSP 帧：SHA1 + AES + 握手
                                         |
                                    [T-Box Telematics]
                                         |
                                      [车辆 CAN/执行]
```

组件：

- **T-Box 现有 `Telematics`**：已有 TSP 客户端，不需要重写；只需改 `telematics.ini` 指向本服务，并解决 rootkey；
- **Go 服务端**（`tbox/server`）：监听 1088，处理 `AuthApplyUp/AKeyDown/CTUp/CSDown/RSUp/SKeyDown/AuthReadyUp/AuthReadyACKDown`，管理会话 key/AuthToken，下发 `RtCtrl` 等命令，自动 ACK；提供 Web/CLI API；
- **控制客户端**（`web/` + `cmd/tboxctl`）：只访问 HTTP API；不与 T-Box 直接通信；
- **Docker**：`tbox/server/Dockerfile` + `docker-compose.yml`；TSP 1088 对外，控制 API 默认只映射到宿主机 `127.0.0.1`。

关键安全资产：

- rootkey（T-Box → AES key；`rootkey.conf`）；
- session key / AuthToken（每次握手生成）；
- 控制 API Key（`CONTROL_API_KEY`）；
- rootkey 与证书不得进入仓库/日志/聊天。

详见 [`replace-official-cloud.md`](./replace-official-cloud.md)、[`../tbox/server/README.md`](../tbox/server/README.md)、[`../tbox/docs/tbox-tsp-protocol.md`](../tbox/docs/tbox-tsp-protocol.md)。

## 4. 路径 C：3048 车机

- 3048 包里的 IVI TSP（`fawivi-*`）使用 HMAC/Bearer，和 T-Box 的 rootkey/TSP 协议不同；
- 3048 包中发现的 GWM 证书不是红旗 T-Box 密钥；
- 3048 车机与 H5 的 T-Box 是否匹配需实车确认；本仓库不包含刷机/改包步骤。

见 [`headunit-3048.md`](./headunit-3048.md)。

## 5. 信任边界

| 边界 | 要点 |
|---|---|
| 用户 → 我们的控制 API | 默认绑 `127.0.0.1`；远程使用必须 HTTPS + 强 API Key + 反向代理/访问控制 |
| 我们的控制 API → TSP 服务端 | 同一进程（当前实现）；API Key 校验 |
| 我们的 TSP 服务端 ↔ T-Box | 裸 TCP 自定义协议；rootkey 派生 key + HMAC/AES；无 TLS |
| T-Box ↔ 车辆 | 车辆安全关键；命令可能触发真实动作；仅限授权/安全环境 |
| 我们的服务器 ↔ 官方云 | 路径 A 的 mTLS/token 属于账号凭证，必须在服务端保管 |

## 6. 为什么 T-Box 替换需要 rootkey

`AuthApplyUp → AKeyDown → CTUp → CSDown → RSUp → SKeyDown → AuthReadyUp → AuthReadyACKDown` 中：

- 服务端需用 rootkey 派生出的 16B key 解出 T-Box 的 K1；
- T-Box 会验证服务端下发的 challenge/响应；
- 若 rootkey 不匹配，T-Box 不会认证成功。

rootkey 不在 T-Box 升级包内，需从设备读取或写入。详见协议文档与替换方法。
