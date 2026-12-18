# tbox-tsp-server（Go + Docker）

红旗 T-Box ↔ TSP 协议 mock 服务端的 **Go 实现**，替代原 `tbox/legacy-js/tbox_mock_tsp.js`，并增加 Docker 部署。

> **仅用于自有车辆/实验台架。** 不要用于非授权车辆、公共道路车辆，不要连接一汽生产服务。
> 这是协议研究/台架 mock，不是生产云：PKI 证书签发、RootKey 轮换、Upgrade/OTA、完整业务消息与生产级安全/高可用尚未实现。
> 测试中的 VIN/rootkey 是**合成值**（不是任何真实 T-Box 的 rootkey）；真实台架请生成新的 rootkey，并阅读 [`../../docs/assets-and-credentials.md`](../../docs/assets-and-credentials.md) 与 [`../../DISCLAIMER.md`](../../DISCLAIMER.md)。

协议逆向报告：

- [T-Box 协议逆向](../docs/tbox-tsp-protocol.md)
- [证书/PKI 与业务消息](../docs/tbox-pki-business.md)
- [JS mock 说明/协议背景](../docs/tbox-tsp-mock.md)（JS 版说明/协议背景）

## 1. 目录

| 文件 | 说明 |
|---|---|
| `main.go` | 启动参数/环境变量、rootkey 加载/生成、日志、优雅退出 |
| `crypto.go` | AES-128-ECB/PKCS7、rootkey↔AES key、HMAC-MD5、telematics.ini 配置加解密 |
| `protocol.go` | 帧/SHA1/ApplicationHeader、Time_Stamp、鉴权握手、RtCtrl/Cond/RtSet/Location/Diag、PKI、RootKey 报文 |
| `server.go` | TCP 1088 状态机、自动 ACK、HTTP 控制 API |
| `web/` + `web.go` | 内嵌 Web 控制台（`/ui/`）：状态、控车、空调、查询、原始 TLV、API Key 设置、日志 |
| `cmd/tboxctl/` | Go CLI 控制客户端（`tboxctl`），调用同一套 HTTP API |
| `*_test.go` | 协议单元测试 + 模拟 T-Box 集成测试（含 PKI、业务通道、HTTP API、加密下行） |
| `Dockerfile` / `docker-compose.yml` | 多阶段构建、非 root 运行、数据卷、健康检查 |
| `.env.example` | compose 环境变量示例 |

## 2. 本地运行

需要 Go 1.23+（本机验证用 Go 1.27.5；无第三方依赖）。

```bash
cd tbox/server

# 单元测试 + 集成测试（不需要真实 T-Box）
go test -v ./...

# 启动；首次运行会在 ./rootkey.conf 生成 rootkey（64 hex，无换行）
go run . \
  --rootkey-file ./rootkey.conf \
  --tsp-addr :1088 \
  --http-addr 127.0.0.1:8080 \
  --api-key "$CONTROL_API_KEY" \
  --pki none
```

启动日志会打印：

- `rootkey.conf (exactly 64 hex chars, no newline): ...`
- `rootkey -> AES key: ...`
- `TSP listening addr=:1088`
- `HTTP control API listening addr=127.0.0.1:8080`

首次生成 rootkey 后：

1. 把该 64 hex 写入 T-Box 的 `/data/app/etc/telematics/rootkey.conf`（**恰好 64 字节，不能有换行/空格**）；
2. 或者把 T-Box 上已有的 `rootkey.conf` 拿来，用 `--rootkey-file` / `--rootkey` 启动；
3. 修改 T-Box 的 `telematics.ini` 指向本服务（见 §5）。

## 3. Docker 部署

### 3.1 快速启动

```bash
cd tbox/server
cp .env.example .env
# 编辑 .env：至少设置 CONTROL_API_KEY、OUR_HOST/OUR_IP
docker compose up -d --build
docker compose logs -f tbox-tsp
```

如果 Docker Hub 上没有对应的 Go/Alpine 标签，可用构建参数覆盖：

```bash
docker build --build-arg GO_VERSION=1.24 --build-arg ALPINE_VERSION=3.20 -t hq/tbox-tsp-server:0.1.0 .
```

（或直接修改 Dockerfile 顶部 `ARG`。）

部署后：

- T-Box TSP：宿主机 `1088/tcp`（`0.0.0.0:1088`，需从 T-Box 的 4G/APN 或实验网可达）；
- 控制 API：宿主机 `127.0.0.1:8080`（只绑本机；如要远程访问，前面加 HTTPS 反向代理 + API Key）；
- Web 控制台：`http://127.0.0.1:8080/ui/`（与 API 同端口，内嵌在二进制里）；
- rootkey 文件：Docker named volume `tbox-data` 的 `/data/rootkey.conf`；
- 日志：`docker compose logs -f tbox-tsp`（JSON 结构化日志）。

### 3.2 rootkey 的查看/导入/替换

首次启动时，容器在 `/data/rootkey.conf` 自动生成 rootkey，并打印到日志。也可以直接导出文件：

```bash
# 导出 rootkey.conf 到当前目录（用于写入 T-Box）
docker compose cp tbox-tsp:/data/rootkey.conf ./rootkey.conf
cat ./rootkey.conf        # 应该是 64 个 hex 字符、无换行
```

使用 T-Box 已有的 rootkey：

```bash
# 覆盖卷里的 rootkey（然后重启容器）
docker compose cp ./rootkey.conf tbox-tsp:/data/rootkey.conf
docker compose restart tbox-tsp
```

或者在 `.env` 里设置 `ROOTKEY=<64hex>`（优先于文件）。**不要把 rootkey 提交到仓库或发给他人。**

### 3.3 Docker 结构说明

- 多阶段构建：`golang:1.27-alpine` 编译静态二进制，`alpine:3.22` 运行；
- 运行用户：`tbox`（UID 10001，非 root）；
- `tzdata` + `TZ=Asia/Shanghai`：保证 Time_Stamp 按中国本地时间编码；
- `HEALTHCHECK`：`wget -qO- http://127.0.0.1:8080/healthz`；
- 数据卷：`tbox-data:/data`（rootkey 持久化；`docker compose down -v` 会删除卷）；
- 控制 API 端口只映射到宿主机 `127.0.0.1`，TSP 端口 `1088` 对外。

> Docker 镜像构建/运行需在安装 Docker 的主机上执行；本机只有 Go 工具链，已做本地 `go test`、Linux 交叉编译与 Node 模拟 T-Box 互通测试。

## 4. 配置：参数与环境变量

优先级：命令行参数（显式传入） > 环境变量 > 默认值。

| 参数 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--rootkey` | `ROOTKEY` | 空 | 直接指定 64 hex rootkey；优先于 `--aes-key`/文件 |
| `--aes-key` | `AES_KEY` | 空 | 直接指定 32 hex rootkey AES key（自动生成 rootkey.conf 值） |
| `--rootkey-file` | `ROOTKEY_FILE` | `rootkey.conf` | 读取/生成 rootkey 文件；空字符串=不持久化（临时随机） |
| `--session-key` | `SESSION_KEY` | 空 | 固定 16B 会话 key（32 hex）；空=每次握手随机 |
| `--tsp-addr` | `TSP_LISTEN` | `:1088` | T-Box TSP 监听地址 |
| `--http-addr` | `HTTP_BIND` | `127.0.0.1:8080` | 控制 API 地址；空=禁用 HTTP |
| `--api-key` | `CONTROL_API_KEY` | 空 | 控制 API 鉴权；空=不校验（仅限本机/台架） |
| `--pki` | `PKI_MODE` | `none` | `none` 只记录；`accept` 回成功；`reject` 回 error=2 |
| `--encrypt-downlink` | `ENCRYPT_DOWNLINK` | `false` | 认证后下行是否加 sessionKey 加密（T-Box 两种都支持） |
| `--auto-ack`（默认 true） | `AUTO_ACK` | `true` | 自动回 RtCtrl/Cond/RtSet/Location/Diag ACK |
| `--no-auto-ack` | — | `false` | 关闭自动 ACK |
| `--on-auth` | `ON_AUTH` | 空 | 认证成功后自动发命令，如 `lock,ac_on,ac_temp 24` |
| `--our-host` | `OUR_HOST` | 空 | 打印 telematics.ini `server=` 的加密值 |
| `--our-ip` | `OUR_IP` | 空 | 打印 `ip=` 的加密值 |
| `--our-port` | `OUR_PORT` | `1088` | 打印 `port=` 的加密值 |
| `--hints-only` | — | `false` | 只打印 rootkey/telematics.ini 提示并退出（不启动服务） |
| `--log-level` | `LOG_LEVEL` | `info` | `debug|info|warn|error` |
| `--log-format` | `LOG_FORMAT` | `json` | `json|text` |

> `--rootkey`/`--aes-key`/`--rootkey-file` 的优先级：`--rootkey` > `--aes-key` > `--rootkey-file`。
> 若只设置 `--aes-key`，服务端会反算出对应的 rootkey.conf 值并打印，便于写入 T-Box。

## 5. 让 T-Box 连到本服务

### 5.1 生成 telematics.ini 值

本服务会打印 telematics.ini `[remote]` 的加密值（AES-128-ECB，key=`HSAEYZ20H5000000`）：

```bash
go run . --rootkey-file ./rootkey.conf --our-host your.server.example --our-ip 203.0.113.10 --our-port 1088

# 或 Docker：
docker compose run --rm tbox-tsp --hints-only --our-host your.server.example --our-ip 203.0.113.10 --our-port 1088
```

输出示例：

```ini
[remote]
server = <base64>
ip = <base64>
port = <base64>
```

把这三项写入 T-Box 的 `/data/app/etc/telematics/telematics.ini`（先备份；注意 T-Box 可能按 env 读取 `telematicsPRODUCT.ini` 等）。
也可以使用 `tbox/legacy-js/tbox_telematics_crypt.js set telematics.ini <host> <ip> <port> out.ini` 生成。

### 5.2 网络

- TSP 端口 **1088/tcp，裸 TCP，无 TLS**；
- T-Box 通过自己的 4G/APN 或实验网访问本服务；服务器必须有 T-Box 可达的地址；
- Docker 宿主机需要放行 1088（云安全组/防火墙）；建议只允许 T-Box 来源 IP/网段；
- 控制 API 不要直接对公网开放；如需远程，使用 HTTPS 反向代理 + `CONTROL_API_KEY`。

### 5.3 首次联调建议

1. **先备份** T-Box 的 `telematics.ini`、`rootkey.conf`、证书/持久分区；
2. `PKI_MODE=none` 启动，观察日志是否出现 `AuthApplyUp`、`CTUp`、`RSUp`、`AuthReadyUp`；
3. 若 T-Box 发 PKI 报文且卡住，再试 `PKI_MODE=accept`；
4. 认证成功（日志 `authenticated`）后，先用 `GET /status` 确认车辆信息；
5. 先发无风险命令（如 `{"command":"find"}` 或 `{"cond":"base"}`），再考虑锁车/空调等；
6. 实车动作前确认车辆处于安全状态；不要在公共道路/非授权车辆测试。

## 6. HTTP 控制 API

默认只监听 `127.0.0.1:8080`。如果设置了 `CONTROL_API_KEY`，`/status` 与 `/control` 需要：

```http
Authorization: Bearer <CONTROL_API_KEY>
```

或：

```http
X-API-Key: <CONTROL_API_KEY>
```

`/healthz` 不需要鉴权。

### 6.1 GET /status

```bash
curl -s http://127.0.0.1:8080/status -H "X-API-Key: $CONTROL_API_KEY" | jq .
```

返回示例（节选）：

```json
{
  "state": "authenticated",
  "authenticated": true,
  "vehicle": {"vin": "TESTVIN0000000001", "imei": "...", "iccid": "...", "iviSn": "...", "tboxSn": "..."},
  "lastNotify": {"source": 1, "error": 0, "timestampHex": "0693...", "dataHex": "00"},
  "lastCond": {"source": 1, "error": 0, "dataHex": "0000000100000000"},
  "certState": "cert-req",
  "pkiMode": "accept",
  "uptimeSeconds": 12.3
}
```

### 6.2 POST /control

支持以下任一 body（`Content-Type: application/json`）：

| body | 说明 |
|---|---|
| `{"tlv":[[type,value],...]}` | 原始 RtCtrl TLV；`source`/`serviceType` 可选（默认 1） |
| `{"command":"lock","value":1}` | 具名命令，见下表 |
| `{"cond":"base"}` 或 `{"cond":"<hex>"}` | 条件查询；`base` = `[00 00 00 01 00 00]` |
| `{"rtset":[[type,value],...]}` | 远程设置 |
| `{"location":"base"}` 或 `{"location":"<hex>"}` | 位置查询；`base` = `[00 00 00 01 00 01 00]` |
| `{"diag":"<hex>"}` | 诊断请求原始 payload |

具名命令：

| command | TLV |
|---|---|
| `lock` / `unlock` | `01:01` / `01:00` |
| `trunk` | `06:value` |
| `find` | `04:01` |
| `light` | `05:value` |
| `ac_on` / `ac_off` | `14:01` / `15:00` |
| `ac_temp` | `16:value` |
| `engine_on` / `engine_off` | `1e:01` / `1e:00` |
| `seat_driver` / `seat_passenger` | `28:value` / `29:value` |

示例：

```bash
curl -s -X POST http://127.0.0.1:8080/control \
  -H "X-API-Key: $CONTROL_API_KEY" -H 'Content-Type: application/json' \
  -d '{"tlv":[[1,1]]}'

curl -s -X POST http://127.0.0.1:8080/control \
  -H "X-API-Key: $CONTROL_API_KEY" -H 'Content-Type: application/json' \
  -d '{"command":"ac_on"}'

curl -s -X POST http://127.0.0.1:8080/control \
  -H "X-API-Key: $CONTROL_API_KEY" -H 'Content-Type: application/json' \
  -d '{"cond":"base"}'
```

响应：

- `200 {"ok":true}`：已编码发送（不代表车辆动作成功；车辆结果看 `/status` 的 `lastNotify`）；
- `400`：JSON/payload/命令错误；
- `401`：API Key 错误；
- `409`：T-Box 尚未认证。

## 7. 控制客户端（Web + CLI）

Go 服务端自带两个控制客户端，均通过 HTTP API 操作，不直接连接 T-Box。

### 7.1 Web 控制台

启动服务后打开：

```text
http://127.0.0.1:8080/ui/
```

![Web 控制台](docs/ui-screenshot.png)

功能：

- 车辆与连接状态（VIN/IMEI/ICCID/IVI_SN/TBox_SN、认证状态、证书状态、PKI 模式、心跳、运行时长）；
- 锁车/解锁、寻车/定位、灯光、后备箱、空调/温度、发动机、主/副驾座椅；
- 基础车况查询、位置查询；
- 高级：原始 TLV、RtSet、Cond hex、Location hex、Diag hex；
- 最近上行结果（RtCtrl/Cond/RtSet/Location/Diag）；
- 操作日志、自动刷新（2 秒）；
- API Key 设置：保存在当前标签页 `sessionStorage`，不写入服务端。

如果服务端设置了 `CONTROL_API_KEY`，先打开右侧“访问设置”填写；否则 `/status` 返回 401，页面会自动提示。
危险操作（解锁、后备箱、发动机、座椅）会弹出确认框；首次实车测试仍建议先发“寻车/定位”或查询。

Web 资源通过 `//go:embed web` 内嵌在二进制中，Docker 镜像不需要额外挂载静态文件。

### 7.2 CLI：tboxctl

```bash
cd tbox/server
go build -o bin/tboxctl ./cmd/tboxctl
# 或 make client
```

环境变量（也可用参数）：

```bash
export TBOX_SERVER=http://127.0.0.1:8080
export TBOX_API_KEY=<CONTROL_API_KEY>
# 也兼容 CONTROL_API_KEY 环境变量
```

常用命令：

```bash
./bin/tboxctl status                 # 状态/车辆/最近上行
./bin/tboxctl --json status          # 原始 JSON
./bin/tboxctl watch                  # 每 2 秒轮询
./bin/tboxctl health                 # /healthz

./bin/tboxctl lock
./bin/tboxctl unlock
./bin/tboxctl find
./bin/tboxctl light 1
./bin/tboxctl light 0
./bin/tboxctl trunk open             # 也支持 close / 0 / 1
./bin/tboxctl ac on                  # 或 ac off
./bin/tboxctl ac-temp 24
./bin/tboxctl engine on              # 或 engine off
./bin/tboxctl seat driver 1          # 或 seat passenger 0

./bin/tboxctl cond base              # 基础车况查询
./bin/tboxctl cond 000000010000       # 原始 hex
./bin/tboxctl rtset 12,32 0,16       # [type,value] 对
./bin/tboxctl location base
./bin/tboxctl tlv 1,1 20,1 22,24     # 原始 RtCtrl TLV
./bin/tboxctl diag 010203
./bin/tboxctl raw '{"command":"ac_on"}'
```

选项：

| 选项 | 环境变量 | 默认 | 说明 |
|---|---|---|---|
| `--server` | `TBOX_SERVER` | `http://127.0.0.1:8080` | 服务端控制 API |
| `--api-key` | `TBOX_API_KEY` / `CONTROL_API_KEY` | 空 | API Key |
| `--json` | — | false | `status`/`watch` 输出 JSON；也可放在 `status`/`watch` 后 |
| `--timeout` | — | `8s` | 单次请求超时 |
| `--interval` | — | `2s` | `watch` 刷新间隔 |

退出码：`0` 成功；非 0 表示请求失败/未认证/参数错误。`401` 会提示设置 API Key；`409` 表示 T-Box 尚未认证。

> `tboxctl` 和 Web 控制台只是 HTTP 客户端；真正下发到 T-Box 的是 Go 服务端。若 T-Box 未连接/未认证，客户端会收到 `409`。

## 8. 协议实现范围

已实现：

- TSP 裸 TCP 帧：`prefix + SHA1 + ApplicationHeader + AES(可选) + payload + trailer`；
- 鉴权：`AuthApplyUp → AKeyDown → CTUp → CSDown → RSUp → SKeyDown → AuthReadyUp(enc) → AuthReadyACKDown`；
- rootkey→AES key 派生、`rootkey.conf` 生成；
- `RtCtrlCmdDown` TLV、`RtCtrlNotifyUp`、`RtCtrlAckDown`；
- `Cond`（基础查询`[00 00 00 01 00 00]`）、`RtSet`、`Location`（`[00 00 00 01 00 01 00]`）、`Diag` 公共信封与 ACK；
- `HeartBeatUp`、`VehicleCondUp`、`VehicleAlarmUp`、`EmergencyUp` 解码记录；
- PKI：`CertReqIdVerifUp/ResultDown`、`CertReqUp/ResultDown`、`CertIdVerifUp/ResultDown`（`--pki none|accept|reject`）。

未实现/台架限制：

- 真实证书/PFX 签发与安装、`Default-Tbox-D357.pfx` 真实内容；
- `RootKeyRequestUp/CmdDown` 轮换流程（只有报文编解码 helper，未接入 server）；
- `Upgrade`（AID6）/OTA 状态机；
- `Cond` 除 base 外的查询、`Location` 返回字段、`RtSet` 各 type 语义、`Diag` payload 语义、`VehicleCondUp` 各 MID 内容；
- 真实 T-Box 联调（rootkey/QSEE 行为、T-Box 4G/APN 可达、PKI 触发时机、断连重连）；
- 生产级：高可用、权限/审计、HTTPS 终止、证书管理、限流、告警等。

## 9. 测试与验证

```bash
go test -v ./...
go vet ./...
```

覆盖：

- rootkey 向量（`dc0161...` ↔ `001122...`）、rootkey 文件生命周期；
- telematics.ini 配置解密/加密回环；
- 时间戳/帧/Data_Response/鉴权消息/RtCtrl/Cond/RtSet/Cert 编解码；
- 模拟 T-Box 完整握手、PKI 流程、Cond/RtSet/Location/Diag、RtCtrl + ACK、HTTP API、加密下行、鉴权失败。
- Web 控制台 `/ui/` 路由与静态资源；`tboxctl` 参数/输出辅助函数。

已验证与 `tbox/legacy-js/tbox_tsp_proto.js` 的 `TBoxClientSim` **字节级互通**（Go server ↔ Node 模拟 T-Box：握手、PKI、`/control`、ACK 均通过）。

交叉编译（用于 Docker 构建验证）：

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /tmp/tbox-tsp-server .
```

## 10. 安全提示

- 仅用于你自己的车辆/台架；需遵守当地法律与授权范围；
- TSP 是明文裸 TCP 自定义协议，**不要**在不可信网络长期使用；T-Box 侧建议用独立实验 APN/网段/VPN；
- 控制 API 默认绑 `127.0.0.1`；Web 控制台/CLI 走同一 API。对外提供必须加 HTTPS 反向代理和强 API Key；
- Web 控制台的 API Key 只存 `sessionStorage`；不要在公共电脑上保存；
- rootkey、session key、authToken 属于敏感材料；日志会打印 rootkey/AES key/会话 key（便于台架配置），不要把生产日志发给无关人员；
- 替换官方云可能使 eCall/OTA/远程诊断/保修/防盗等功能受影响；不要在公共道路或非自有车辆上使用。
