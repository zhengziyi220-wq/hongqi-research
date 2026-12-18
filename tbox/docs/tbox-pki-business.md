# T-Box 证书/PKI 与其它业务消息逆向（第二轮）

> **仓库路径说明**：本文中 `re\...`、`D:\桌面\...` 等为原始分析工作区路径，未随本仓库发布；可运行代码见仓库 `sdk/`、`tbox/`，原始反编译/Ghidra 工程不在仓库内。

> 分析日期：2026-12-18；对象：`D:\桌面\TBOX\update.zip`（= `D:\GongJu\.tmp\tbox_fw\`）
> 前置报告：[tbox-tsp-protocol-reverse.md](./tbox-tsp-protocol.md)
> 代码：`tbox/legacy-js/tbox_tsp_proto.js`、`tbox/legacy-js/tbox_mock_tsp.js`、`tbox/legacy-js/tbox_tsp_selftest.js`

## 0. 摘要

1. **证书/PKI 流程已还原到“报文 + 状态机”级别**：
   - `CertReqIdVerifUp`（AID20 MID1）→ `CertReqIdVerifResultDown`（MID2）→ `CertReqUp`（MID3）→ `CertReqResultDown`（MID4）；
   - `CertIdVerifUp`（AID21 MID1）→ `CertIdVerifResultDown`（MID2）；
   - `UserCertApplyUp` / `UserCertApplyResultDown` 的报文格式也已还原，但**未在 Telematics 中找到 TaskManager handler**，可能未启用或由其它组件处理。
2. **`Default-Tbox-D357.pfx` 不是包内证书文件**：它只出现在 `certificateReqIdVerificationResultDown` 的日志里，是 T-Box **默认证书**在 TSP 证书申请流程中的名称/标签；`Error_Element` 含义：
   - `0`：`Default-Tbox-D357.pfx verify success.` → 继续 `certificateReqUp`（发 `CertReqUp`）；
   - `1`：`Default-Tbox-D357.pfx CN verify failed.` → 中止；
   - `2`：另一错误 → 中止。
   - 包内没有 `Default-Tbox-D357.pfx`、`tsp.cer` 或 TSP 客户端私钥；证书由 T-Box 的 JIT/SE 流程生成/申请/保存。
3. **其它业务消息已按“公共信封 + 私有 payload”整理**：
   - `CondInquiryCmdDown` / `CondInquiryNotifyUp` / `CondAckDown`（AID3）
   - `RtSetCmdDown` / `RtSetNotifyUp` / `RtSetAckDown`（AID4）
   - `LocationCmdDown` / `LocationNotifyUp` / `LocationAckDown`（AID9）
   - `DiagRequestDown` / `DiagResponseUp` / `DiagAckDown`（AID11）
   - `HeartBeatUp`（AID1）、`EmergencyUp`（AID7）、`VehicleCondUp`（AID8）、`VehicleAlarmUp`（AID10）等
   - 其中 Cond/RtSet/Location/Diag 的公共信封与 RtCtrl 完全一致（见 §2）；payload 细节（尤其 Location/部分 Cond/RtSet 子类型）尚有未完全映射处，已明确标注。
4. mock 服务端已扩展并通过自测：
   - 新默认支持 `HeartBeatUp`、Cond/RtSet/Diag 业务通道并自动回 ACK；
   - 新增 `--pki none|accept|reject` 控制证书流程响应；离线模拟 T-Box 的 PKI 流程（CertReqIdVerifUp→CertReqUp→CertReqResultDown）通过；
   - 自测从 15 组增加到 **20 组 + 集成测试**，全部通过。

## 1. 证书/PKI 消息与流程

### 1.1 消息表（AID 20 / 21）

来源：`MsgContext::initMsgCtx` 注册表 + 各 `IElement::encode/decode` + `TaskManager::certificate*` handler。

| AID | MID | 消息 | 方向 | 线上格式 |
|---|---|---|---|---|
| 20 (0x14) | 1 | `CertReqIdVerifUp` | T-Box → TSP | `Time_Stamp(7)` + `Data_Response( VIN[17] + activeInfo[26] + extra[0] )` = 52B |
| 20 | 2 | `CertReqIdVerifResultDown` | TSP → T-Box | `Time_Stamp(7)` + `Error_Element(2)` = 9B |
| 20 | 3 | `CertReqUp` | T-Box → TSP | `Time_Stamp(7)` + `Data_Response(empty)` = 8B（当前 T-Box 发送为空数据） |
| 20 | 4 | `CertReqResultDown` | TSP → T-Box | `Time_Stamp(7)` + `Error_Element(2)` + `Data_Response`（≥11B；数据可能是证书/结果） |
| 21 (0x15) | 1 | `CertIdVerifUp` | T-Box → TSP | 同 `CertReqIdVerifUp` = 52B |
| 21 | 2 | `CertIdVerifResultDown` | TSP → T-Box | `Time_Stamp(7)` + `Error_Element(2)` = 9B |

`UserCertApply*` 类存在于二进制（构造/析构/encode/decode 符号），但未出现在 `initMsgCtx` 注册表，也未找到对应 TaskManager handler：

| 消息 | 方向 | 线上格式 |
|---|---|---|
| `UserCertApplyUp` | T-Box → TSP | `Time_Stamp(7)` |
| `UserCertApplyResultDown` | TSP → T-Box | `Time_Stamp(7)` + `Error_Element(2)` + `Data_Response`（≥11B） |

### 1.2 触发与状态机

从 handler 反推（`certificateReqIdVerificationUp` / `certificateReqUp` / `certificateReqIdVerificationResultDown` / `certificateReqResultDown` / `certficateIdVerificationUp` / `certficateIdVerificationResultDown`）：

```
[触发点未在静态路径中定位；可能由 TSP/初始化流程调用]
   │
   ├─ certificateReqIdVerificationUp()
   │     └─ 发送 CertReqIdVerifUp(AID20 MID1)：VIN[17] + activeInfo[26]
   │        （数据来自 confMMapClass::getTspConfig 取出的 this+0xcf6 / this+0xc94）
   │        启动 30s timer (this+0xb98)
   │
   ├─ 收到 CertReqIdVerifResultDown(AID20 MID2)
   │     ├─ Error=0: 日志 "Default-Tbox-D357.pfx verify success."
   │     │            → 调用 certificateReqUp()
   │     ├─ Error=1: 日志 "Default-Tbox-D357.pfx CN verify failed." → 停 timer + TspClient::close
   │     └─ Error=2: 另一错误 → 停 timer + TspClient::close
   │
   ├─ certificateReqUp()
   │     └─ 发送 CertReqUp(AID20 MID3)：Time_Stamp + Data_Response(empty)
   │        重启 timer (30s)
   │
   └─ 收到 CertReqResultDown(AID20 MID4)
         ├─ Error=0:
         │     ├─ Data_Response == null: 停 timer，返回（不关闭连接）
         │     └─ Data_Response != null: 停 timer + TspClient::close（触发重连/后续流程）
         ├─ Error=1: 记录错误 → 停 timer + close
         ├─ Error=2: 记录错误 → 停 timer + close
         └─ Error=3: 记录错误 → 停 timer + close

另：
  certificateReqIdVerificationUp / certficateIdVerificationUp 均发送 VIN[17]+activeInfo[26]；
  certficateIdVerificationUp 对应 CertIdVerifUp(AID21 MID1)，timer 10s；
  CertIdVerifResultDown(AID21 MID2) 的 handler 只记录日志，未做进一步动作。
```

> 触发点：`certificateReqIdVerificationUp` / `certficateIdVerificationUp` 在当前已反编译的 TaskManager 代码中未找到直接调用者（可能由 TSP 状态机/外部事件/未分析的函数调用）；因此**实际 T-Box 在什么条件下进入 PKI 流程、是否必须完成 PKI 才能远控**，需要实机验证。

> 补充（Ghidra 引用检查 `re\out\tbox-xrefs-pki.txt`）：`certificateReqIdVerificationUp`（0x5d50c）、`certficateIdVerificationUp`（0x5d1a0）除导出表/Entry Point 外**没有内部引用**；`certificateReqUp` 唯一内部调用者是 `certificateReqIdVerificationResultDown` 的 Error=0 分支；`certificateReqResultDown`、`authReadyACKDown` 在 `init_down_msg_map` 注册。结论：这两个 “Up” 入口在本 build 中可能是导出给外部/预留/未启用的，PKI 流程可能仅在特定条件/外部触发时才会走，远控不必依赖它；实机可先以 `--pki none` 观察是否出现 PKI 报文。

### 1.3 `Default-Tbox-D357.pfx` 的真实含义

- 字符串在 `Telematics` 中只有两处引用，均在 `TaskManager::certificateReqIdVerificationResultDown`（ELF `0x4d03c`）的错误分支：
  - 0x4d10c → `"Default-Tbox-D357.pfx verify success."`（Error=0 分支）
  - 0x4d14c → `"Default-Tbox-D357.pfx CN verify failed."`（Error=1 分支）
- **它不是本地读取的文件**：函数里没有 `fopen("Default-Tbox-D357.pfx")`；只是对 T-Box 默认证书（项目/设备默认标识）校验结果的日志。
- 包内没有 `Default-Tbox-D357.pfx`、`tsp.cer`、`*.pfx/*.p12` 的 TSP 客户端私钥；`jitconfig.ini` 的 `org=tsp.cer` 指向 T-Box 侧证书名，实际证书/密钥由 `libJITIVI`/SE 在运行时申请/保存。
- 因此：**mock TSP 如果只想接管远控，不必提供真实 PFX**；但若 T-Box 在实机中强制先完成证书申请，需要按 §1.4 处理，并可能需要真实证书内容。

### 1.4 mock 服务端的 PKI 行为

`tbox_mock_tsp.js --pki accept|reject|none`（默认 `none`）：

- `none`：只记录收到的 PKI 消息，不回复（便于观察实机是否/何时发起证书流程）。
- `accept`：
  - 收到 `CertReqIdVerifUp` → 回 `CertReqIdVerifResultDown(error=0)`；
  - 收到 `CertReqUp` → 回 `CertReqResultDown(error=0, data=[0])`（最小可解码 Data_Response；真实 T-Box 的 handler 会因 Data_Response 非空而关闭 TspClient，见 §1.2）；
  - 收到 `CertIdVerifUp` → 回 `CertIdVerifResultDown(error=0)`。
- `reject`：对应结果回 `error=2`。

> 注意：`certificateReqResultDown` 在成功且 Data_Response 非空时关闭 TSP 连接；真实 T-Box 可能因此断开重连。mock 的模拟 T-Box 不强制关闭，以便在同一连接上继续自测；实机如出现“PKI 成功后断开”，属于预期行为，需观察重连后的状态。

## 2. 其它业务消息

### 2.1 公共信封

从 `RtSet*` / `CondInquiry*` / `Location*` / `Diag*` 的 handler 与消息类 decode 可见，它们与 RtCtrl 使用同一套信封：

| 方向 | 格式 | 说明 |
|---|---|---|
| 下行 `*CmdDown` / `*RequestDown` | `Time_Stamp(7)` + `AuthToken(5)` + `Source(2)` + `Service_Request(type, payload)` | 与 `RtCtrlCmdDown` 相同；`Service_Request` type 目前未在 T-Box handler 中校验；mock 用 type=1 |
| 上行 `*NotifyUp` / `*ResponseUp` | `Time_Stamp(7)` + `AuthToken(5)` + `Source(2)` + `Error_Element(2)` + `Data_Response` | 与 `RtCtrlNotifyUp` 相同；`source` 回显下行 source |
| 下行 `*AckDown` | `Time_Stamp(7)` + `AuthToken(5)` + `Source(2)` | 14B；与 `RtCtrlAckDown` / `RootKeyAckDown` 相同 |

### 2.2 消息与 payload 语义

#### A. Cond（AID 3）

- `CondInquiryCmdDown`（MID1）：`Service_Request.payload` = 条件查询请求，传给 `TaskManager::condRequest`：
  - 至少 6 字节：`[b0 b1][b2 b3][len_hi len_lo][data...]`；`len` 为后续 data 长度；
  - `b0-b1 == 0` 且 `b2-b3 == 1` 且 `len == 0` → `getBaseVehCondResults`（**基础车况查询**，即 `[00 00 00 01 00 00]`）；
- **当前实现只支持这一种查询**：`condRequest` 中只有 base 分支，其它组合会记录错误并返回空；数据不足/长度不符同样返回空。
- `CondInquiryNotifyUp`（MID2）：`Data_Response` 为 `condRequest` 生成的查询结果（`getVehCondResults` / `getBaseVehCondResults` 等）。
- `CondAckDown`（MID3）：14B。
- mock：`sendCondBaseQuery()` 发送 `[0,0,0,1,0,0]`；模拟 T-Box 返回示例条件数据并触发 ACK。

#### B. RtSet（AID 4）

- `RtSetCmdDown`（MID1）：`Service_Request.payload` = `[N][type,value]...`（`rtSetRequest` 解析）：
  - 第 1 字节 N = 条目数；随后 N 对 `(type, value)`；
  - `N == 0` → `bookAC(this)`（预约空调）；
  - 每对调用 `rtSetParams(type, ...)`；`rtSetParams` switch 覆盖 0x00..0x14；已知动作名称：
    - `0x00` / `0x0c`：`engineStartTime`（EngineRemoteStartTime1/2）；
    - `0x0d` / `0x0e`：ACSchedule1/2；
    - `0x0f..0x13`：ACBookSet / ACBookCancel / ACBookTempSet 等预约空调操作；
    - `0x14`：另一初始化/设置分支；
    - 其余 type 分支具体语义未逐项展开（可结合 `RtSet_*` 日志字符串进一步核对）。
  - 长度不足会报错。
- `RtSetNotifyUp`（MID2）：`Data_Response` = 执行结果（`rtSetRequest` 的输出）。
- `RtSetAckDown`（MID3）：14B。
- mock：`sendRtSet([[type,value],...])`；`encodeRtSetPairs` / `decodeRtSetPairs` 已实现。

#### C. Location（AID 9）

- `LocationCmdDown`（MID1）：`Service_Request.payload` 传给 `locationRequest`：
- `locationRequest` 接受 7 字节 `[00 00 00 01 00 01 00]`（内部判断 `b0..1=0`、`b2..3=1`、`b4..5=1`、`b6=0`），随后用 `getVehCondResults([0])` 取数据；其它长度/内容直接返回空；
- mock 默认使用 `[00 00 00 01 00 01 00]`。
- `LocationNotifyUp`（MID2）：`Data_Response` 为位置/状态结果。
- `LocationAckDown`（MID3）：14B。
- `LocationAndSpeedUp`（AID8 MID1）：`Time_Stamp + AuthToken + Data_Response`；数据由 `locationAndSpeedData` 生成。
- mock：`sendLocationQuery(payload)` 原样发送，模拟 T-Box 只回空结果并 ACK；真实位置 payload 待补。

#### D. Diag（AID 11）

- `DiagRequestDown`（MID1） = `ts + AuthToken + Source + Service_Request`（与 RtCtrl 同信封）；
- `DiagResponseUp`（MID2） = `ts + AuthToken + Source + Error_Element + Data_Response`；
- `DiagAckDown`（MID3） = 14B。
- 诊断 payload 的具体语义（诊断请求/响应内容）未进一步拆解；mock 仅回显/回 ACK，`sendDiagRequest(payload)` 可发原始 payload。

#### E. 上行状态/事件消息

| 消息 | AID | MID | 格式 | 说明 |
|---|---|---|---|---|
| `HeartBeatUp` | 1 | 1 | `Time_Stamp(7)` + `AuthToken(5)` = 12B | 心跳 |
| `EmergencyUp` | 7 | 1 | `Time_Stamp + AuthToken + Data_Response` | 紧急上报 |
| `VehicleCondUp` | 8 | 1..0x14、0x1a、0x1b | `Time_Stamp + AuthToken + Data_Response` | 车况数据；MID 对应不同条件集（payload 由 `tspCommMatrixData`/`getVehCondResults` 生成，未逐项展开） |
| `LocationAndSpeedUp` | 8 | 1 | `Time_Stamp + AuthToken + Data_Response` | 位置/速度 |
| `VehFaultUp` | 8 | 0x12 | `Time_Stamp + AuthToken + Data_Response` | 车辆故障 |
| `VehicleAlarmUp` | 10 | 1..8 | `Time_Stamp + AuthToken + Data_Response` | 车辆告警（8 类 MID） |

> 这些上行消息在 mock 服务端中按 `parseTokenDataUp` 解码并 emit；不要求服务端 ACK（T-Box 侧未找到对应 Ack 逻辑）。

#### F. Upgrade（AID 6，未实现）

- `UpgradeLocationDown`（MID1）、`UpgradeNotifyUp`（MID2）、`UpgradeAckDown`（MID3）、`UpgradeProNotifyUp`（MID4）、`UpgradeDemandUp`（MID5）、`UpgradeRemindDown`（MID6）已在消息表登记；本轮未展开 payload/状态机。远控不依赖该组。

## 3. mock 服务端与自测更新

### 3.1 新增能力

- `--pki none|accept|reject`（默认 none）；
- 自动响应/处理：
  - `HeartBeatUp` → 记录/emit；
  - `CondInquiryNotifyUp` → 回 `CondAckDown`；
  - `RtSetNotifyUp` → 回 `RtSetAckDown`；
  - `LocationNotifyUp` → 回 `LocationAckDown`；
  - `DiagResponseUp` → 回 `DiagAckDown`；
  - `VehicleCondUp` / `VehicleAlarmUp` / `EmergencyUp` → 记录/emit；
  - PKI：`CertReqIdVerifUp` / `CertReqUp` / `CertIdVerifUp` 按 `--pki` 回复。
- 新方法：
  - `sendCondBaseQuery()` / `sendCondQuery(payload)`
  - `sendRtSet([[type,value],...])`
  - `sendLocationQuery(payload)` / `sendDiagRequest(payload)`
- HTTP `/control` 新增：
  - `{"cond":"base"}` 或 `{"cond":"<hex>"}`
  - `{"rtset":[[type,value],...]}`
  - `{"location":"<hex>"}`
  - `{"diag":"<hex>"}`
- 交互命令新增：`cond`、`rtset <type,value> [...]`。

### 3.2 自测结果

`node tbox/legacy-js/tbox_tsp_selftest.js`：

```
ALL TESTS PASSED (20 unit groups + integration)
```

新增覆盖：

- PKI：`CertReqIdVerifUp → CertReqIdVerifResultDown(error=0) → CertReqUp → CertReqResultDown(error=0)`；
- Cond（base query）、RtSet、Location（`[00 00 00 01 00 01 00]`）、Diag 的 `CmdDown → NotifyUp(enc) → AckDown`；
- HeartBeatUp、TokenDataUp、RtSet/Cond 编解码等单元测试。

## 4. 仍未完成/待实机确认

1. **PKI 触发点与是否强制**：Ghidra 引用检查显示 `certificateReqIdVerificationUp`/`certficateIdVerificationUp` 无内部调用者（可能导出/预留/外部触发）；需要实机抓包确认 T-Box 何时/是否发 PKI，以及 `CertReqResultDown` 的真实 `Data_Response`（证书/PFX 内容）和 `Error` 语义。
2. **`Default-Tbox-D357.pfx` 的证书内容/来源**：包内无文件；真实证书可能由 JIT/SE 生成或在设备持久区；mock 目前不提供真实证书，仅模拟成功/失败。
3. **Cond/Location/RtSet 私有 payload**：
   - Cond：基础查询 `[0,0,0,1,0,0]` 已确认，其它查询组合未映射；
   - RtSet：`[N][type,value]` 与 `N=0 → bookAC` 已确认，type 0x01..0x0b 等具体动作未逐一展开；
- Location：`locationRequest` 已确认有效 7 字节查询 `[00 00 00 01 00 01 00]`，返回结果的具体字段未展开。
4. **Diag / Upgrade / 大部分 VehicleCondUp MID 的业务语义**未展开；目前只做信封/数据透传。
5. **真实 T-Box 校验**：证书/PKI 可能会影响连接稳定性（如成功后关闭连接重连）；mock 的 T-Box 模拟器不模拟该断开行为。
6. `UserCertApplyUp/ResultDown` 未找到 handler/注册点，可能未启用。

## 5. 证据索引

| 主题 | 路径/符号 |
|---|---|
| PKI 消息类 | `re\out\tbox-pki\`（`CertReqIdVerifUp/ResultDown`、`CertReqUp/ResultDown`、`CertIdVerifUp/ResultDown`、`UserCertApplyUp/ResultDown`） |
| PKI handler | `TaskManager::certificateReqIdVerificationUp`（0x4d50c）、`certificateReqIdVerificationResultDown`（0x4d03c）、`certificateReqUp`（0x4cdd0）、`certificateReqResultDown`（0x3a6dc）、`certficateIdVerificationUp`（0x4d1a0）、`certficateIdVerificationResultDown`（0x39b08） |
| 业务消息类 | `re\out\tbox-biz\`（`CondInquiry*`、`RtSet*`、`Location*`、`Diag*`、`HeartBeatUp`、`VehicleCondUp`、`VehicleAlarmUp`、`EmergencyUp` 等） |
| Cond handler | `TaskManager::condRequest`（0x555b8）、`condInquiryCmdDown`（0x55730）、`condInquiryNotifyUp`（0x4d844）、`condAckDown`（0x39e1c） |
| RtSet handler | `rtSetCmdDown`（0x4c950）、`rtSetNotifyUp`（0x4dc08）、`rtSetRequest`（0x4c498）、`rtSetParams`（0x41acc） |
| Location handler | `locationCmdDown`（0x54ac4）、`locationRequest`（0x5488c）、`locationNotifyUp`（0x50f48）、`locationAckDown`（0x3a4ac） |
| 代码/自测 | `tbox/legacy-js/tbox_tsp_proto.js`、`tbox_mock_tsp.js`、`tbox_tsp_selftest.js` |
