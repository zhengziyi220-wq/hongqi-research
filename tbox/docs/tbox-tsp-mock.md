# T-Box mock TSP 服务端使用说明

> **仓库路径说明**：本文中 `re\...`、`D:\桌面\...` 等为原始分析工作区路径，未随本仓库发布；可运行代码见仓库 `sdk/`、`tbox/`，原始反编译/Ghidra 工程不在仓库内。

> 用途：在**自有车辆/实验台架 T-Box** 上验证“T-Box 直连自建 TSP”的协议可行性。
> 仅用于授权实验/研究；不要对公共道路车辆或非自有设备使用，不要连接一汽生产服务做未授权测试。
> 协议逆向报告见 [tbox-tsp-protocol-reverse.md](./tbox-tsp-protocol.md)。
> 证书/PKI 与其它业务消息见 [tbox-pki-business-reverse.md](./tbox-pki-business.md)。
> **服务端已提供 Go + Docker 版（推荐）**：[tbox-tsp-server/README.md](../server/README.md)。本文档作为 JS 版 mock 与协议背景保留。

## 1. 文件

| 文件 | 作用 |
|---|---|
| `tbox/legacy-js/tbox_tsp_proto.js` | 协议库：帧/SHA1/AES、时间戳、鉴权握手消息、RtCtrl、RootKey、配置/rootkey 编解码、`TBoxMockServer`、`TBoxClientSim` |
| `tbox/legacy-js/tbox_mock_tsp.js` | CLI mock TSP 服务端（TCP + 可选本地 HTTP 控制） |
| `tbox/legacy-js/tbox_tsp_selftest.js` | 离线自测（模拟 T-Box 握手 + 控车 + ACK） |
| `tbox/legacy-js/tbox_telematics_crypt.js` | `telematics*.ini` 的 server/ip/port 加解密与替换 |
| `tbox/legacy-js/emulate_nts.py` | Unicorn 模拟 `libnts_crypt.so`，验证 rootkey→AES key 派生 |

## 2. 快速自测

```bash
node tbox/legacy-js/tbox_tsp_selftest.js
```

预期：20 组单元测试 + 集成测试全部 PASS。它会：

- 生成测试用 rootkey（AES key = `00112233445566778899aabbccddeeff`）；
- 启动 `TBoxMockServer`，用 `TBoxClientSim` 模拟 T-Box；
- 跑完 `AuthApplyUp → AKeyDown → CTUp → CSDown → RSUp → SKeyDown → AuthReadyUp(enc) → AuthReadyACKDown`；
- 跑 PKI 报名流程（`CertReqIdVerifUp → CertReqIdVerifResultDown → CertReqUp → CertReqResultDown`）；
- 跑 Cond/RtSet/Location/Diag 业务通道并校验 ACK；
- 发送 3 条 `RtCtrlCmdDown`（锁车 / 空调 / 后备箱 TLV），校验 `RtCtrlNotifyUp(enc)` 与 `RtCtrlAckDown`。

## 3. 关键前提：rootkey

T-Box 的鉴权依赖 `/data/app/etc/telematics/rootkey.conf`（**恰好 64 个 hex 字符，无换行**）。它不在 T-Box 升级包内，需要从 T-Box 读取或向 T-Box 写入。

### 3.1 已知 T-Box 的 rootkey

```bash
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --rootkey <64hex>
```

服务端会用 `rootkey.conf` 导出 16B AES key。

### 3.2 想用我们自己生成的 rootkey（需要能写 T-Box 文件）

```bash
# 不带 --rootkey/--aes-key 启动时，服务端会随机生成 rootkey 并打印：
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --http 8080
# 输出示例：
# rootkey.conf (write exactly 64 hex chars, no newline): dc0161...
# rootkey -> AES key: 001122...
```

把打印的 64 hex **写入 T-Box** 的 `/data/app/etc/telematics/rootkey.conf`（文件长度必须正好 64 字节，不要换行/空格），然后重启 T-Box/`Telematics`。注意：

- T-Box 可能还会比对 QSEE 中保存的 rootkey；`readRootKey` 在不一致时走文件 key 分支（需实机确认）。
- 若 QSEE 覆盖或校验导致失败，可改用 `TboxDbusCore` 的 `UpdateRootKey` 或 `TboxProductHelp` 的 `writeRootKey`。
- 也可以直接给服务端传 `--aes-key <32hex>`（跳过 rootkey 解密），适合你先在台架确认 AES key 时。

### 3.3 rootkey 派生算法（已验证）

```
rootkey.conf(64 hex = 32B)
  -- AES-128-ECB decrypt, key=8bcef0cb8d9806285bb2a54dfd3d538c --> 
  PKCS#7 unpad --> 16B rootkey AES key
```

逆过程：16B key + PKCS#7 填充到 32B，用同一固定 key 加密，hex 输出。
`tbox_tsp_proto.js` 提供 `deriveRootkeyAesKey(hex)` / `makeRootkeyHex(key16)`；`emulate_nts.py` 用 Unicorn 实测过该关系。

## 4. 让 T-Box 连到 mock 服务端

### 4.1 生成 T-Box 配置

T-Box 的 `telematics*.ini` 服务器字段加密方式：

```
AES-128-ECB(key='HSAEYZ20H5000000', zero-padded str) -> base64
```

两种方式：

```bash
# 让 mock 服务端直接打印加密后的 server/ip/port
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --our-host your.server.example --our-ip 203.0.113.10

# 或在现有 telematics.ini 副本上替换
node tbox/legacy-js/tbox_telematics_crypt.js set telematics.ini your.server.example 203.0.113.10 1088 telematics.new.ini
```

把结果放到 T-Box 的 `/data/app/etc/telematics/telematics.ini`（注意：T-Box 实际可能按 `env` 选择 `telematicsPRODUCT.ini` / `telematicsSIT.ini` / `telematicsUAT.ini`，实机需确认；`init_var` 读取的是 `telematics.ini`）。

### 4.2 网络

- 端口 `1088`，**裸 TCP**（没有 TLS）。
- T-Box 通过自己的 4G/APN 或实验网络访问 `server`/`ip`；mock 服务端必须在 T-Box 可达的位置（同一实验网、VPN、或公网主机）。
- 如果 `server` 主机名无法解析/不可用，T-Box 可能回退到 `ip`；建议两者都填正确。

### 4.3 启动服务端

```bash
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --rootkey <64hex> --http 8080
```

（可选 `--pki accept|reject|none` 控制证书流程应答；默认 `none` 只记录不回复。）

日志会打印：
- `T-Box connected`
- `AuthApplyUp manufacturer=... tuid=...`
- `CTUp hmac=...`
- `RSUp hmac=...`
- `AuthReadyUp vehicle: VIN=... IMEI=... ICCID=...`
- `authenticated; session key=... authToken=...`

如果卡在 `AuthApplyUp` 反复重发：优先核对 rootkey 是否一致、`telematics.ini` 是否被 T-Box 真正读取、时间戳/帧前缀是否被接受；可先用 `--encrypt-downlink` 对比。

## 5. 发控车命令

### 5.1 HTTP API（只绑 127.0.0.1）

```bash
curl -s http://127.0.0.1:8080/status

# 原始 TLV（推荐，直接对应 T-Box rtCtrlRequest）
curl -s -X POST http://127.0.0.1:8080/control \
  -H 'Content-Type: application/json' \
  -d '{"tlv":[[1,1]]}'

# 具名命令
curl -s -X POST http://127.0.0.1:8080/control \
  -H 'Content-Type: application/json' \
  -d '{"command":"ac_on"}'

# 条件查询（基础车况）
curl -s -X POST http://127.0.0.1:8080/control \
  -H 'Content-Type: application/json' -d '{"cond":"base"}'

# 远程设置（[type,value] 对）
curl -s -X POST http://127.0.0.1:8080/control \
  -H 'Content-Type: application/json' -d '{"rtset":[[12,32]]}'
```

### 5.2 交互式（服务端前台运行时）

```
lock | unlock | trunk | find | light | ac_on | ac_off | ac_temp 24 |
engine_on | engine_off | seat_driver 1 | seat_passenger 1 |
tlv 1,1 20,1 | cond | rtset 0,16 12,32 | status | quit
```

### 5.3 TLV 类型（来自 `TaskManager::rtCtrlRequest`）

| type | 动作 |
|---|---|
| 0x01 | 车锁（value：0/1，具体锁/解锁语义需实车确认；mock 里 `lock=1`/`unlock=0`） |
| 0x02 / 0x03 | 车灯（`vehLampControl(0/1, value)`） |
| 0x04 | 车辆定位 |
| 0x05 | 灯光控制 |
| 0x06 | 后备箱 |
| 0x14 / 0x15 | 空调开/关（`ACControl(0/1,...)`） |
| 0x16 | 空调温度（`temp = 0x9b + 5*(value&0x7f)`） |
| 0x17–0x1b | 风量/模式/除霜等（`ACControl(3..7,...)`） |
| 0x1e | 发动机（启动时间 + 发动机控制） |
| 0x28 / 0x29 | 主/副驾座椅 |

> 不要把“mock 里命令被 T-Box 执行”等同于“车辆动作一定安全/正确”；首次实车测试建议先从查询/无风险动作开始，并确认车辆处于安全状态。

### 5.4 证书/PKI 与其它业务消息

- PKI：`--pki accept` 时对 `CertReqIdVerifUp` 回 `error=0`，对 `CertReqUp` 回 `CertReqResultDown(error=0, data=[0])`，对 `CertIdVerifUp` 回 `error=0`；`reject` 回 `error=2`；`none` 只记录。
- 业务：
  - Cond：`sendCondBaseQuery()` / HTTP `{"cond":"base"}`，payload 为 `[00 00 00 01 00 00]`；
  - RtSet：`sendRtSet([[type,value],...])` / HTTP `{"rtset":[...]}`；
  - Location / Diag：`sendLocationQuery(payload)` / `sendDiagRequest(payload)`，或 HTTP `{"location":"<hex>"}` / `{"diag":"<hex>"}`；
  - 收到 Cond/RtSet/Location/Diag 的 `*NotifyUp` 后自动回对应 `*AckDown`；
  - `HeartBeatUp`、`VehicleCondUp`、`VehicleAlarmUp`、`EmergencyUp` 等只解码/记录。
- 详细报文格式与已知语义见 [tbox-pki-business-reverse.md](./tbox-pki-business.md)。

## 6. 离线自测/调试命令

```bash
# 查看协议库导出
node -e "const P=require('./tbox/legacy-js/tbox_tsp_proto'); console.log(Object.keys(P).join('\n'))"

# 仅跑某个解码/编码
node -e "const P=require('./tbox/legacy-js/tbox_tsp_proto'); console.log(P.decodeTimeStamp(Buffer.from('0693246cb703d3','hex')).toString())"

# 解 telematics.ini
node tbox/legacy-js/tbox_telematics_crypt.js decrypt <telematics.ini>

# 用 Unicorn 验证 rootkey→AES
python tbox/legacy-js/emulate_nts.py decrypt <64hex>
```

## 7. 已知限制 / 待实机验证

1. **尚未与真实 T-Box 联调**：当前只验证了协议编解码与模拟 T-Box 全流程；真实 T-Box 可能有额外检查（证书/PKI、QSEE rootkey、时间同步、重试/时序、帧前缀/SHA1 细节）。
2. **证书/PKI 只实现了“成功/失败应答 + 最小数据”**：真实 `CertReqResultDown` 的证书/PFX 数据、`Default-Tbox-D357.pfx` 的证书来源/内容、T-Box 在 PKI 成功后是否断开重连，均需实机验证；`UserCertApply*` 未找到 handler/触发点。
3. **其它业务消息只完成信封/基础 payload**：`Cond` 基础查询 `[0,0,0,1,0,0]`、`RtSet` 的 `[N][type,value]` 已确认；Cond 其它查询组合、Location 有效 payload、RtSet type 语义、Diag/Upgrade/VehicleCond 各 MID 的业务内容未完全展开；mock 只做收发/ACK/记录。
4. **`Service_Request` 的 type、Source 值、锁/解锁 value 语义**部分为推断，需抓包/实车确认。
5. **`rootkey.conf` 与 QSEE 的优先级/覆盖行为**未实机验证；`TboxDbusCore` `UpdateRootKey` / `TboxProductHelp` `writeRootKey` 的调用参数和权限也待验证。
6. **安全**：mock 服务端有意弱化（默认明文下行、HTTP 控制仅本机、日志打印 payload）；不要把它暴露到公网或用于非授权设备。rootkey/session key 属于敏感材料，分享日志前请脱敏。
7. **车辆安全**：`lock/unlock/trunk/engine` 等实车动作有风险；仅在安全环境、满足法规和授权的前提下测试。

## 8. 下一步

1. 拿到/设置 T-Box rootkey（文件或 DBus/工厂工具），确认 `readRootKey` 行为；
2. 台架 T-Box 改 `telematics.ini` 指向 mock，跑通握手；
3. 发送 `RtCtrlCmdDown` 并观察 `RtCtrlNotifyUp`/实车动作（先低风险）；
4. 根据实机日志补证书/PKI 或其它消息；
5. 若要量产/长期稳定，仍推荐官方 TSP2 代理（BFF）方案，T-Box 不动。
