# 自有车辆/实验台架：把 T-Box 指向自建 TSP（替换官方云）的方法

> **高风险、仅限自有车辆/实验台架/授权研究。**  
> 不要在公共道路、非授权车辆或日常用车上一上来就做；不要用于规避安全机制或他人车辆。  
> 先读 [`../DISCLAIMER.md`](../DISCLAIMER.md)。替换 T-Box 的 TSP 可能影响 eCall、OTA、远程诊断、防盗/定位、保修和保险；必须准备回滚。

## 0. 先选路线

| 目标 | 推荐路线 |
|---|---|
| 只想让自己的 App/服务器远程控车，**尽量不动 T-Box** | 走官方 TSP2 代理（BFF，路径 A，见 [`architecture.md`](./architecture.md)） |
| 研究/台架验证“T-Box 直连自建 TSP” | 本文方法（路径 B）；先在隔离实验 T-Box 上做 |
| 要“完整替换官方云”（eCall/OTA/诊断等全部服务） | 本文不足以覆盖；需要完整业务实现、证书/PKI、合规/运营评估，不建议直接上车 |

本文只解决**协议/台架层面**：T-Box 连到自建 Go TSP 服务端并执行我们已经实现的控车/查询；**不是生产云**。

## 1. 前置条件（缺一不可）

1. **设备**：你拥有或获明确授权的 T-Box / 实验台架；车辆/台架处于安全状态（驻车、熄火、周围无人/障碍）。
2. **写权限**：能修改 T-Box 的：
   - `/data/app/etc/telematics/telematics*.ini`
   - `/data/app/etc/telematics/rootkey.conf`（或等价写入通道）
   - 能重启 `Telematics` 或 T-Box
   入口可能是 root shell、telnet/ssh、USB 串口、DBus、工厂工具等，按你的设备情况选择。
3. **rootkey**：
   - 方案 A：读取你设备当前的 `rootkey.conf`，交给服务端使用；
   - 方案 B：生成新的 rootkey，写入设备的 `rootkey.conf`（并确认 QSEE 行为）。
   - **不要使用仓库测试里的合成 rootkey（`dc0161...`）或任何公开值作为真实设备 rootkey。**
4. **网络**：T-Box 的 4G/APN 或实验网能访问服务器的 `1088/tcp`。
5. **备份/恢复**：原 `telematics.ini`、`rootkey.conf`、证书/持久分区备份，以及 T-Box 失联后的恢复路径。
6. **服务端**：Go 服务端 + Docker（或直接二进制），见 [`../tbox/server/README.md`](../tbox/server/README.md)。

## 2. 先备份、先记录

在改任何东西之前：

```bash
# 在 T-Box 上（按你的权限/工具）
cp -a /data/app/etc/telematics /data/telematics.backup.$(date +%Y%m%d%H%M%S)

# 记录版本
cat /app/version 2>/dev/null || true
cat /data/app/version 2>/dev/null || true

# 备份 rootkey（若可读）
cp -a /data/app/etc/telematics/rootkey.conf /data/rootkey.conf.backup
```

把备份复制到你的电脑/离线介质。不要在未确认恢复方案前重启或覆盖关键文件。

## 3. 准备 rootkey

### 3.1 方案 A：使用设备原有 rootkey

1. 从自有 T-Box 读取 `/data/app/etc/telematics/rootkey.conf`（64 hex，无换行；或通过你已授权的设备备份）；
2. 用该值启动服务端：

```bash
cd tbox/server
go run . --rootkey-file ./rootkey.conf --tsp-addr :1088 --http-addr 127.0.0.1:8080 --api-key '<long-random-key>'
# 或 Docker：把 rootkey.conf 放进 /data 卷后启动（见下方 §4）
```

### 3.2 方案 B：生成我们自己的 rootkey 并写入 T-Box

1. 让服务端首次运行时生成（或指定空的新文件）：

```bash
cd tbox/server
go run . --rootkey-file ./data/rootkey.conf --hints-only
```

服务端会生成 `rootkey.conf`（64 hex，无换行）并打印/写入文件。  
2. 把该文件写入 T-Box 的 `/data/app/etc/telematics/rootkey.conf`（文件长度必须正好 64 字节，无换行/空格）；  
3. 重启/重新加载 `Telematics`；  
4. 也可用 `TboxDbusCore` 的 `UpdateRootKey` 或 `TboxProductHelp` 的 `writeRootKey`（如果设备/工厂工具支持），但参数/权限/行为需你自行验证。

> **QSEE 注意事项**：T-Box 可能还会比对 QSEE 安全存储的 rootkey；`readRootKey` 在文件与 QSEE 不一致时存在文件 key 分支（静态逆向结论），但**未在真实 T-Box 上验证**。如果设备仍使用 QSEE 的旧值，可能需要同步 QSEE 或走工厂流程。

## 4. 部署 Go TSP 服务端

### 4.1 推荐：Docker Compose

```bash
cd tbox/server
cp .env.example .env
# 编辑 .env：
#   CONTROL_API_KEY=<长随机字符串>
#   OUR_HOST=<T-Box 可达的服务器域名>
#   OUR_IP=<T-Box 可达的服务器 IP>
#   PKI_MODE=none
docker compose up -d --build
docker compose logs -f tbox-tsp
```

端口：

- `1088/tcp`：T-Box → TSP（必须在 T-Box 网络可达；不要把管理接口暴露）；
- `127.0.0.1:8080`：控制 API + Web 控制台（本机）；远程访问请加 HTTPS 反向代理 + API Key。

rootkey 持久化：

```bash
# 首次启动后导出 rootkey.conf（64 hex，无换行）
docker compose cp tbox-tsp:/data/rootkey.conf ./rootkey.conf

# 或者把你已有的 rootkey 放进去
docker compose cp ./rootkey.conf tbox-tsp:/data/rootkey.conf
docker compose restart tbox-tsp
```

### 4.2 生成 telematics.ini 的加密值

服务端可以打印 `[remote]` 三项的加密值：

```bash
docker compose run --rm tbox-tsp --hints-only \
  --our-host your.server.example --our-ip 203.0.113.10 --our-port 1088
```

输出 `server`/`ip`/`port` 三行（`AES-128-ECB` + Base64）。  
也可以使用旧 JS 工具：

```bash
node ../legacy-js/tbox_telematics_crypt.js set telematics.ini <host> <ip> <port> telematics.new.ini
```

把值写入 T-Box 的 `/data/app/etc/telematics/telematics.ini`（先备份；注意 T-Box 可能按环境读取 `telematicsPRODUCT.ini` 等，需确认实际生效文件）。

## 5. 把 T-Box 切到我们的服务端

1. T-Box 有网络（4G/APN 或实验网）能到 `OUR_IP:1088`；先在 T-Box 上验证 `nc`/`ping` 或防火墙。
2. 写入修改后的 `telematics.ini`（`server`/`ip`/`port`），保存。
3. 重启 `Telematics` 或 T-Box。
4. 观察服务端日志：

```text
AuthApplyUp manufacturer=3 tuid=...
CTUp hmac=...
RSUp hmac=...
AuthReadyUp vin=... imei=... iccid=... iviSn=... tboxSn=...
authenticated session_key=... auth_token=...
```

如果看不到 `AuthApplyUp`：先排查配置/网络/重启，不要先怀疑 rootkey。

## 6. 握手与 PKI

### 6.1 首次先 `PKI_MODE=none`

- 默认只记录 PKI 报文，不回复；
- 如果 T-Box 在认证/启动后发送 `CertReqIdVerifUp`（AID20 MID1）等 PKI 消息，日志会显示；
- 先判断 T-Box 是否必须走 PKI，再决定 `PKI_MODE=accept`。

### 6.2 如必须走 PKI：`PKI_MODE=accept`

```bash
PKI_MODE=accept docker compose up -d
```

- 服务端对 `CertReqIdVerifUp` 回 `CertReqIdVerifResultDown(error=0)`，对 `CertReqUp` 回 `CertReqResultDown(error=0, data=[0])`，对 `CertIdVerifUp` 回 `CertIdVerifResultDown(error=0)`；
- **这是最小应答，不包含真实证书/PFX**；`Default-Tbox-D357.pfx` 只是 T-Box 默认证书校验的日志标签（不是包内文件）；
- 真实 T-Box 在 `CertReqResultDown(error=0, Data_Response 非空)` 后可能关闭 TSP 连接并重连；如果观察到断开，属于当前实现下的预期行为之一，需根据日志判断；
- 若 T-Box 要求真实证书内容/安装，当前 mock 不足以完成；需要补 PKI/证书流程。

## 7. 验证控制

先确认：

```bash
curl -s http://127.0.0.1:8080/status -H "X-API-Key: $CONTROL_API_KEY"
```

或打开 Web 控制台：`http://127.0.0.1:8080/ui/`（API Key 在右侧“访问设置”填写）。

### 7.1 低风险优先

```bash
./bin/tboxctl find                  # 寻车/定位
./bin/tboxctl cond base             # 基础车况
./bin/tboxctl light 1               # 闪灯（部分车型可能受限）
```

观察 `GET /status` 的 `lastNotify` / `lastCond`，以及车辆/台架的实际反应。

### 7.2 再考虑高风险命令

- 锁/解锁、后备箱、空调、发动机、座椅；
- 这些动作会真实影响车辆；必须确认车辆处于安全状态且已获车主许可；
- Web 控制台/CLI 会二次确认，但**确认框不等于安全评估**；
- 首次实车测试建议只做寻车/查询，高风险命令先在台架/模拟器验证。

> 自建 TSP 服务端的控制授权仅靠 `CONTROL_API_KEY`（以及你的网络隔离）；它不会替代官方云的用户安全码/PIN 校验流程。**不要把控制 API 暴露到公网。**

## 8. 回滚

替换前准备好以下步骤：

1. 恢复原始 `telematics.ini`（改回官方 `server`/`ip`/`port`）；
2. 恢复原始 `rootkey.conf`（如你改过 rootkey；QSEE 若已同步也需恢复/按工厂流程处理）；
3. 重启 `Telematics`/T-Box；
4. 验证 T-Box 能重新连回官方 TSP（官方 App 可查询/控车，或日志显示官方地址连接）；
5. 关闭/下线自建服务端；删除测试用 rootkey/证书/日志；
6. 如果 T-Box 失联，使用你的串口/USB/telnet/恢复镜像方案恢复。

## 9. 常见问题

| 现象 | 优先排查 |
|---|---|
| 日志无 `AuthApplyUp` | telematics.ini 未生效/env 文件不对、T-Box 网络不通、1088 防火墙/安全组、DNS/IP、T-Box 未重启 |
| `AuthApplyUp` 反复出现，无后续 | rootkey 不匹配、AKeyDown 被拒绝、PKI 要求、帧/头细节、需要 `PKI_MODE=accept` |
| 认证成功但立刻断开 | PKI 结果导致关闭（当前实现预期之一）、rootkey/QSEE、T-Box 还要求其它业务/证书流程、网络中断 |
| 命令 `200` 但无 `lastNotify` | T-Box 未认证、TLV 类型/值被拒绝、车辆状态限制、连接已断；看服务端日志 |
| SDK 登录返回 `12025228` / `12025243` | 校时、验证码/密码、证书、deviceId；SDK 会自动校时；不要用占位 deviceId |
| SDK 登录报缺证书/密码/deviceId | 按 [`assets-and-credentials.md`](./assets-and-credentials.md) 提供自己的合法资产 |
| 控制 API `401` | `CONTROL_API_KEY` 未设置/不匹配；用 `X-API-Key` 或 Bearer |
| 控制 API `409` | T-Box 尚未认证/未连接；先看 `/status` 和服务端日志 |

## 10. 当前实现没有覆盖的部分

- 真实证书/PFX 生成、签发、安装、`UserCertApply*` 流程；
- `RootKeyRequestUp/RootKeyCmdDown` 轮换（仅报文 helper）；
- `Upgrade`/OTA、远程诊断、车辆告警/位置/车况的完整业务语义；
- T-Box 所有可能下发的业务消息与重试/时序；
- 生产级高可用、审计、限流、监控、密钥管理、HTTPS 终止、正式证书；
- eCall/OTA/防盗等官方云服务的替代；
- 完整的真实 T-Box 实机验证。

## 11. 生产/正式使用警示

- 本方法用于自有车辆/实验台架研究，**不是生产级替换方案**；
- 不要用它替代 eCall/紧急呼叫、OTA 安全更新、防盗定位等关键服务；
- 替换官方云可能违反厂商条款、保险/保修/法规；请自行评估；
- 如果只是要自己的服务器控车，优先考虑官方 TSP2 BFF 代理路线（不改 T-Box、风险低）。
