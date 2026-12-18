# T-Box ↔ TSP 协议逆向（第一轮）

> **仓库路径说明**：本文中 `re\...`、`D:\桌面\...` 等为原始分析工作区路径，未随本仓库发布；可运行代码见仓库 `sdk/`、`tbox/`，原始反编译/Ghidra 工程不在仓库内。

> 分析日期：2026-12-18；对象：`D:\桌面\TBOX\update.zip`（= `D:\GongJu\.tmp\tbox_fw\` 已解包固件）
> 方法：Ghidra 12.2 headless（`re\tbox_ghidra` 工程）+ 动态符号表 + 静态字符串/常量分析；只读分析。
> 产出：本文档、`tbox/docs/tbox-tsp-mock.md`、`re\out\tbox-decomp\`、`re\out\tbox-msg\`、`re\out\tbox-msg2\`、`re\out\tbox-auth\`、`re\out\tbox-frame\`、`tbox/legacy-js/tbox_telematics_crypt.js`、`tbox/legacy-js/tbox_tsp_proto.js`、`tbox/legacy-js/tbox_mock_tsp.js`、`tbox/legacy-js/tbox_tsp_selftest.js`、`tbox/legacy-js/emulate_nts.py`。

## 0. 摘要（本轮最大的结果）

1. **T-Box 的 TSP 服务器配置已解出来**（`telematics*.ini` 的 server/ip/port 是 AES-128-ECB + Base64，密钥硬编码在 `Telematics` 里）：

   | 环境 | server（主机名） | ip | port |
   |---|---|---|---|
   | prod | `fawtsp-tbox.faw.cn` | `10.7.112.244` | `1088` |
   | sit | `fawtsp-tbox-sit.faw.cn` | `10.112.16.22` | `1088` |
   | uat | `fawtsp-tbox-uat.faw.cn` | `10.124.20.10` | `1088` |

   解密密钥：**`HSAEYZ20H5000000`**（16 字节 ASCII，位于 `Telematics` `.data`，vaddr `0xb3008` / 文件偏移 `0xb2008`）。
   对应的加解密工具：`tbox/legacy-js/tbox_telematics_crypt.js`（Node，内置 crypto）。

2. **T-Box 的 TSP 主通道是裸 TCP 自定义协议，不是 HTTPS/TLS**：`TspClient::connect(host, port)` 直接 `socket/connect`，消息用 `MsgContext` 做 AES 加密和 SHA1 校验；`Default-Tbox-D357.pfx` 只出现在证书申请结果处理（`certificateReqIdVerificationResultDown`）里，不是 TSP 建连的 TLS 证书。
3. **消息表、鉴权握手、远程控制 TLV 映射都已经定位**（见 §4/§5/§6）；证书/PKI 与 Cond/RtSet/Location/Diag/Heartbeat 等其它业务消息见第二轮报告 [tbox-pki-business-reverse.md](./tbox-pki-business.md)。
4. **rootkey→AES key 的派生已解出（Unicorn 实测）**：
   - `rootkey.conf`（64 hex = 32B）用固定 key `8bcef0cb8d9806285bb2a54dfd3d538c` 做 AES-128-ECB 解密、PKCS#7 unpad → 16B rootkey AES key；
   - 反向可生成 rootkey.conf（用于把已知 AES key 写进 T-Box）；
   - 工具 `tbox/legacy-js/emulate_nts.py`（Unicorn 跑 `libnts_crypt.so` 验证）与 `tbox_tsp_proto.js` 的 `deriveRootkeyAesKey`/`makeRootkeyHex`。
5. **mock TSP 服务端 + 模拟 T-Box 客户端已实现并通过离线自测（含 PKI 与业务消息）**：
   - `tbox/legacy-js/tbox_tsp_proto.js`：帧/SHA1/ApplicationHeader/AES、时间戳、Data_Response、AuthToken/Source/Service_Request、Vehicle_Descriptor、鉴权握手、RtCtrl TLV、根 key 报文、PKI 报文、Cond/RtSet/Location/Diag/Heartbeat 业务信封；
   - `tbox/legacy-js/tbox_mock_tsp.js`：TCP 1088 mock 服务端 + 本地 HTTP 控制 API + 交互式命令 + `--pki none|accept|reject`；
- `tbox/legacy-js/tbox_tsp_selftest.js`：模拟 T-Box 完成鉴权全流程、PKI 报名流程、Cond/RtSet/Location/Diag 业务通道、`RtCtrlCmdDown`/`NotifyUp`/`AckDown`；**20 组单元测试 + 集成测试全部通过**。
6. **仍缺 T-Box 的 rootkey 值/写权限**：
   - rootkey 在设备 `/data/app/etc/telematics/rootkey.conf`（64 hex）+ QSEE 安全存储；升级包里没有；
   - 没有 rootkey 值就无法完成与真实 T-Box 的首次握手；
   - 修改 T-Box 的服务器地址需要能写 `/data/app/etc/telematics/telematics.ini`（或等价接口）；目前只有包，没有 T-Box 运行时权限。
7. **证书/PKI 仍有实机未知项**：`Default-Tbox-D357.pfx` 只是默认证书校验日志标签（包内无该文件）；PKI 触发点、是否强制、`CertReqResultDown` 的真实证书数据/断连行为需实机验证（详见第二轮报告）。

结论：**协议、rootkey 派生、mock 服务端都已就绪（离线自测全通过）；真正实机联调还差 T-Box 的 rootkey 和文件写权限（或 DBus/工厂工具等写入通道）。**

---

## 1. 对象与之前分析的关系

- `D:\桌面\TBOX\update.zip` → `update`（MD5 `c1681a267f2f54400dd81af522c17e3e`）与 `D:\GongJu\.tmp\tbox_fw\00_outer\update` 字节一致。
- `Telematics`（734,048 B，ARM32 ELF，已 strip，但 `.dynsym` 保留了 C++ 类/方法名）是核心；`TboxDbusCore`（515,380 B）、`TboxProductHelp`（203,696 B）、`libJITIVI.so`、`libnts_crypt.so`、`libnts-tls.so` 为辅助。
- Ghidra 工程加载基址比 ELF 链接地址高 `0x10000`（Ghidra 的 `0x612d4` = ELF `0x512d4`），报告里的 ELF 地址以链接地址为准。

## 2. 服务器配置解密（`telematics*.ini`）

### 2.1 代码路径

`TaskManager::init_var`（ELF `0x512d4`）打开 `/data/app/etc/telematics/telematics.ini`，读取 `[environment]`、`[remote] server/ip/port` 等字段；对 `server`、`ip`、`port` 执行：

```
base64Decode(value) -> AES-128-ECB decrypt(key=0xb3008) -> C 字符串
```

相关函数：`tms::utility::aes::ecb_pkcs5_decrypt`（ELF `0x6ced4`），内部 `AES_set_decrypt_key(key, 0x80)` → **AES-128**；原值是“16 字节块 + NUL 填充”，不是标准 PKCS#5（函数名如此，但实际按零填充/末字节裁剪处理）。

### 2.2 结果

| 文件 | env | server | ip | port |
|---|---|---|---|---|
| `telematics.ini` / `telematicsPRODUCT.ini` | prod | `fawtsp-tbox.faw.cn` | `10.7.112.244` | `1088` |
| `telematicsSIT.ini` | sit | `fawtsp-tbox-sit.faw.cn` | `10.112.16.22` | `1088` |
| `telematicsUAT.ini` | uat | `fawtsp-tbox-uat.faw.cn` | `10.124.20.10` | `1088` |

> 注：`server` 的原始密文解密后，主机名 NUL 之后还有若干非零字节（疑似当时栈上数据），但读取按 C 字符串在 NUL 截断；自己重新加密时写入“主机名 + NUL + 0 填充”即可，`strlen` 只取主机名。

### 2.3 工具

`tbox/legacy-js/tbox_telematics_crypt.js`：

```bash
node tbox_telematics_crypt.js decrypt telematics.ini
node tbox_telematics_crypt.js encrypt our.tsp.example.com 203.0.113.10 1088
node tbox_telematics_crypt.js set telematics.ini our.tsp.example.com 203.0.113.10 1088 telematics.new.ini
```

`set` 会生成一份可直接替换的 `telematics.ini`（保留其他字段）。实际使用时替换目标 T-Box 的 `/data/app/etc/telematics/telematics.ini` 并重启 `Telematics`/T-Box。

## 3. 传输层与帧格式

### 3.1 连接

- `TspClient::connect(host, port)`（ELF `0xac414`）：`gethostbyname` → `socket(AF_INET, SOCK_STREAM)` → `setsockopt` → `connect`；**没有任何 TLS/SSL 调用**。
- `TaskManager::TSP_Loop`（ELF `0x5383c`）从配置取 host/port，`TspClient::connect` 后发送 `AuthApplyUp`，并循环 `TspClient::send`。
- `TspClient::send` → `::send(sock, ...)`；`event_loop` → `recv(..., 0x1000)` → 回调 `TaskManager::TSP_MsgCallback`。
- `Default-Tbox-D357.pfx` 的引用在 `certificateReqIdVerificationResultDown`（ELF `0x5d03c`），属于 PKI 证书申请流程；TSP 建连不走该文件。`libnts-tls.so`（SE 密钥 TLS1.2）存在，但 TSP 主通道代码未见调用；可能是证书申请/其它通道使用，待进一步确认。

### 3.2 消息帧（`MsgContext::encode/decode`）

`MsgContext::encode`（ELF `0x7d068`）和 `decode`（ELF `0x7c9dc`）显示一帧为：

| 偏移 | 长度 | 内容 |
|---|---|---|
| 0x00 | 4 | 固定前缀（`DataStruct` 构造常量；当前观测值 `0x5f2c6e7d`，小端字节 `7d 6e 2c 5f`） |
| 0x04 | 20 | SHA1（覆盖后面的“5 字节 ApplicationHeader + payload”；注意不覆盖末尾 4 字节） |
| 0x18 | 5 | ApplicationHeader |
| 0x1d | N | payload（可选 AES 加密） |
| 0x1d+N | 4 | 固定尾（`DataStruct` 的 `+0x44` 常量；当前观测值 `0x4f550c0d`） |

> 4 字节前缀/尾和 SHA1 覆盖范围来自 `DataStruct` 构造与 `MsgContext` 编解码；尚未用真实抓包验证，搭服务端时建议先抓一次 T-Box→官方 TSP 流量核对（本机/实验环境）。

### 3.3 ApplicationHeader（5 字节）

从 `ApplicationHeader::encode/decode` 与 `MsgContext::encode` 可还原：

- byte0：`(Aid << 2) | flags_low`；`Aid = byte0 >> 2`（6 bit）。
- byte1：`(Mid << 3) | flags`；`Mid = byte1 >> 3`（5 bit）；**bit2 = 1 表示 payload 已 AES 加密**（`MsgContext` 判断 `byte1 & 4`）。
- byte2：高 4 位为 `0x2` 时表示 16 位长度；否则长度仅取 byte4。
- byte3..4：大端 16 位长度；`setAppHeaderLen(payload_len + 5)`，即长度字段 = 5 + payload 长度。
- 加密：payload 使用当前 `MsgContext` 的 AES key 做 AES-128-ECB（PKCS5 风格，`tms::utility::aes::ecb_pkcs5_encrypt`）；未加密消息直接明文。

### 3.4 解帧后的数据对象（`DataStruct`）

- +0x00：前缀 4B（同帧前缀）
- +0x04..+0x17：SHA1 20B
- +0x18..+0x1c：ApplicationHeader 5B
- +0x20 起：payload（由具体 `IElement` 编解码器处理）
- +0x44..+0x47：尾 4B

`TaskManager::TSP_MsgCallback`（ELF `0x4ae30`）先 `MsgContext::decode`，再按 `Aid = local_48>>2`、`Mid = local_47>>3` 在 `this+0xc68` 两级 map 中找 handler 并调用；`TLS_MsgCallback` 走同一 map。

## 4. 消息 ID 表（AID / MID）

来源：`MsgContext::initMsgCtx`（ELF `0x7d434`）注册的两级 `map<int, map<int, IElement*>>`；顶层 key 与内层 key 对齐如下（AID=顶层 key；MID=内层 key）：

| AID | MID → 消息类 |
|---|---|
| 0 | 1 AuthApplyUp；2 AKeyDown；3 CTUp；4 CSDown；5 RSUp；6 SKeyDown；7 AuthReadyUp；8 AuthReadyACKDown |
| 1 | 1 HeartBeatUp |
| 2 | 1 RtCtrlCmdDown；2 RtCtrlNotifyUp；3 RtCtrlAckDown |
| 3 | 1 CondInquiryCmdDown；2 CondInquiryNotifyUp；3 CondAckDown |
| 4 | 1 RtSetCmdDown；2 RtSetNotifyUp；3 RtSetAckDown |
| 5 | 1 RootKeyRequestUp；2 RootKeyCmdDown；3 RootKeyNotifyUp；4 RootKeyAckDown |
| 6 | 1 UpgradeLocationDown；2 UpgradeNotifyUp；3 UpgradeAckDown；4 UpgradeProNotifyUp；5 UpgradeDemandUp；6 UpgradeRemindDown |
| 7 | 1 EmergencyUp |
| 8 | 1..0x14、0x1a、0x1b：VehicleCondUp（共 22 个 MID） |
| 9 | 1 LocationCmdDown；2 LocationNotifyUp；3 LocationAckDown |
| 10 | 1..8：VehicleAlarmUp |
| 11 | 1 DiagRequestDown；2 DiagResponseUp；3 DiagAckDown |
| 20 (0x14) | 1 CertReqIdVerifUp；2 CertReqIdVerifResultDown；3 CertReqUp；4 CertReqResultDown |
| 21 (0x15) | 1 CertIdVerifUp；2 CertIdVerifResultDown |

`UserCertApplyUp` / `UserCertApplyResultDown` 类存在（构造函数/析构符号可见），但未出现在该 map 中，可能由另一条路径处理，后续补。

上/下行方向：同一 AID/MID 在不同方向复用（例如 AID 0 MID 2 是 AKeyDown 下行；AID 0 MID 5 是 RSUp 上行）；`IElement` 同时实现 encode/decode。

## 5. 鉴权握手（rootkey + AES + 会话密钥）

### 5.1 rootkey 与 rootkey→AES key 派生（已解出）

- 路径：`/data/app/etc/telematics/rootkey.conf`（**恰好 64 个 hex 字符、无换行** = 32 字节）；另有 QSEE 安全存储副本（`qtee_ss_read`）；`readRootKey`（ELF `0x4b6cc`）还会尝试 `/etc/rootkey.conf`。
- `TaskManager::readRootKey`：读文件（64 hex → 32 字节）并与 QSEE 比对；然后 `nts_decrypt_key(rootkey, 0x20, out16)`（`libnts_crypt.so`）得到 16 字节 AES key，存入 `this+0xc28`。
- **派生算法（Unicorn 实测验证）**：
  - `rootkey.conf`（32B）用 **AES-128-ECB**（固定 key = `8bcef0cb8d9806285bb2a54dfd3d538c`）解密；
  - PKCS#7 unpad 后得到 16 字节 AES key；
  - 反向生成 rootkey：把 16 字节 AES key 做 PKCS#7 填充到 32 字节，再用上述固定 key 加密，hex 输出（64 字符）。
  - 工具：`tbox/legacy-js/emulate_nts.py`（Unicorn 加载 `libnts_crypt.so`，调用 `nts_decrypt_key` / `get_realkey` 验证）；`tbox/legacy-js/tbox_tsp_proto.js` 的 `deriveRootkeyAesKey` / `makeRootkeyHex`。
- 加密算法：`tms::utility::aes::ecb_pkcs5_*` 固定 AES-128；`HmacMD5` 用于握手挑战/校验。
- **rootkey 不在升级包里**：升级包只含 `/app` 与 rootfs；`rootkey.conf` 在 `/data`（eMMC），需运行时/持久分区 dump 或写入。
- `readRootKey` 在文件 key 与 QSEE 不一致时会走文件 key 分支（具体是否校验/是否允许覆盖需实机确认）；`TboxDbusCore` 的 `UpdateRootKey`、`TboxProductHelp` 的 `writeRootKey` 是另外两个写入入口。

### 5.2 握手流程（已按 `encode/decode` 与 handler 还原，离线自测通过；实机待验）

所有 `AKeyDown`/`CTUp`/`CSDown`/`RSUp`/`SKeyDown` 的 payload 结构均为：`Time_Stamp(7B) + Data_Response(...)`。`Data_Response` 的“长度头”编码为：`len < 32` → `[len]`；`len >= 32` → `[0x20 | ((len>>7)&0x1f), len & 0x7f]`。`Time_Stamp` 固定 7 字节（格式已还原，见 `encodeTimeStamp`）。

1. **T-Box → TSP**：`AuthApplyUp`（AID 0 MID 1）：`Manufacturer`(2B) + `TU_Identifier`(1B 头 + TUID)。`authApplyUp` 启动 10s 重试定时器。frame 不加密。
2. **TSP → T-Box**：`AKeyDown`（AID 0 MID 2）：`Time_Stamp` + `Data_Response(48B)`：
   - `[32B]` = AES-128-ECB-PKCS5(rootkeyAES, K1_16)（K1 为随机 16B）
   - `[16B]` = challenge（随机 16B）
3. **T-Box → TSP**：`CTUp`（AID 0 MID 3）：`Time_Stamp` + `Data_Response(48B)`：
   - `[32B]` = AES-128-ECB-PKCS5(K1, challenge)
   - `[16B]` = HMAC-MD5(random16, rootkeyAES)（T-Box 侧随机 16B）
4. **TSP → T-Box**：`CSDown`（AID 0 MID 4）：`Time_Stamp` + `Data_Response(33B)`：
   - `[32B]` = AES-128-ECB-PKCS5(K1, CTUp 中的 16B HMAC)
   - `[1B]` = flag（1）
5. **T-Box → TSP**：`RSUp`（AID 0 MID 5）：`Time_Stamp` + `Data_Response(17B)`：
   - `[16B]` = HMAC-MD5(random16, rootkeyAES)
   - `[1B]` = flag（1）
6. **TSP → T-Box**：`SKeyDown`（AID 0 MID 6）：`Time_Stamp` + `Data_Response(64B)`：
   - `[32B]` = AES-128-ECB-PKCS5(K1, sessionKey_16)
   - `[32B]` = AES-128-ECB-PKCS5(sessionKey_16, RSUp 的 16B HMAC)
7. **T-Box → TSP**：`AuthReadyUp`（AID 0 MID 7）：`Time_Stamp`(7B) + `Vehicle_Descriptor`(115B)；**frame 用 sessionKey 加密（ApplicationHeader bit2=1）**。
   - `Vehicle_Descriptor` = 2B 头 + `VIN[17]` + `IMEI[15]` + `ICCID[20]` + `IVI_Serial_Number[30]` + `TBox_Serial_Number[30]` + `extra[1]`（AuthReadyUp 里 extra=`0x30`，共 115B）。
   - `authReadyUp` 解密 `this+0x218` 得 sessionKey，验证 `this+0x254` 的加密副本，`MsgContext::setCryptKey(sessionKey)`，然后发送本消息。
8. **TSP → T-Box**：`AuthReadyACKDown`（AID 0 MID 8）：`Time_Stamp` + `AuthToken`(5B) = 12B；`authReadyACKDown` 存储 token、置认证完成、停止定时器、发送缓存消息。

> 握手状态转移与 payload 已在 `TBoxMockServer` / `TBoxClientSim` 中实现，离线模拟 T-Box 通过全流程（`tbox/legacy-js/tbox_tsp_selftest.js`）。

### 5.3 基础元素格式（已还原）

| 元素 | 线上格式 | 说明 |
|---|---|---|
| `Time_Stamp` | 7B：`06 + 6B packed` | 年/月/日/时/分/秒/毫秒；`encodeTimeStamp`/`decodeTimeStamp` 已实现，字段换算与 `TBoxTspTimeSync` 核对一致 |
| `AuthToken` | 5B：`[len/flags][4B token]` | 当前实现生成 `[0x04, 4B]`；T-Box 解码后保存 4B token 并在后续上行回显 |
| `Source` | 2B：`[header][value]` | T-Box 只取第 2 字节为 source；`RtCtrlNotifyUp` 回显 |
| `Error_Element` | 2B：`[header][error]` | T-Box 取第 2 字节 |
| `Data_Response` | `[1/2B len header][data]` | 见 §5.2；用于 AKeyDown/CTUp/CSDown/RSUp/SKeyDown/RtCtrlNotifyUp 等 |
| `Service_Request` | 小 payload：`[0x20, len+1, type, payload]`；大 payload：`[len+1 & 0x1f, type, payload]` | T-Box 解码：bit5=1 时 type 在 byte2、payload 从 byte3；否则 type 在 byte1、payload 从 byte2 |
| `Vehicle_Descriptor` | 2B 头 + 17+15+20+30+30+B extra | 字段顺序与 `authReadyUp` 日志一致（VIN/IMEI/ICCID/IVI_SN/TBox_SN） |
| `Manufacturer` | 2B：`[header][value]` | `authApplyUp` 用 value=3 |
| `TU_Identifier` | `[1B header][TUID bytes]` | 长度由 T-Box 配置决定；`AuthApplyUp` 中为 TUID 字符串 |

`RtCtrlCmdDown` / `RootKeyCmdDown` 的 `Service_Request` 里的 `type` 在本轮未见 T-Box 校验；`rtCtrlCmdDown` 直接取 `Service_Request` 的 payload 交给 `rtCtrlRequest`。mock 服务端默认 `type=1`。

### 5.4 RootKey 轮换

- 上行 `RootKeyRequestUp`（AID 5 MID 1）：`Time_Stamp` + `AuthToken`；启动 3s 等待。
- 下行 `RootKeyCmdDown`（AID 5 MID 2）：调用 `rootkeyChange`；用当前 rootkey 派生 key 解密新 rootkey，写 `rootkey.conf` + `qtee_ss_write`，更新 `this+0xc28`；上行 `RootKeyNotifyUp`（AID 5 MID 3）；服务端 `RootKeyAckDown`（AID 5 MID 4）。
- 这是官方进行 rootkey 轮换的路径；如果能伪装 TSP 并完成握手，也可通过该机制改 T-Box rootkey（但首次握手仍需已有 rootkey）。
- 报文结构（已核对 `RootKeyCmdDown::decode`）：
  - `RootKeyRequestUp` = `Time_Stamp` + `AuthToken`
  - `RootKeyCmdDown` = `Time_Stamp` + `AuthToken` + `Source` + `Service_Request(new rootkey 32B)`
  - `RootKeyNotifyUp` = `Time_Stamp` + `AuthToken` + `Source` + `Error_Element` + `Data_Response`
  - `RootKeyAckDown` = `Time_Stamp` + `AuthToken` + `Source`（14B）

## 6. 远程控制路径

### 6.1 下行命令

- `RtCtrlCmdDown`（AID 2 MID 1），`RtCtrlCmdDown::decode` 拆出：
  - `Time_Stamp`（7B）
  - `AuthToken`
  - `Source`
  - `Service_Request`（剩余字节）
- `TaskManager::rtCtrlCmdDown`（ELF `0x50590`）检查字段，调用 `rtCtrlRequest` 解析 `Service_Request`，再 `rtCtrlNotifyUp` 返回。
- `rtCtrlRequest`（ELF `0x4f940`）把数据当作 TLV：首字节 = 条目数 N，之后 N 对 `(type, value)`；`type` 映射到 `TmcTBusClient`：

| type | 动作 |
|---|---|
| 0x01 | 车锁（`vehLockControl`） |
| 0x02 / 0x03 | 车灯（`vehLampControl(0/1, value)`） |
| 0x04 | 车辆定位（`carLocation`） |
| 0x05 | 灯光控制（`lightControl(0, value)`） |
| 0x06 | 后备箱（`trunkControl`） |
| 0x14–0x1b | 空调系列（`ACControl(0..7, ...)`；0x16 为温度，`temp = 0x9b + 5*(value&0x7f)`） |
| 0x1e | 发动机启动时间 + 发动机控制（`engineStartTime` / `engineControl`） |
| 0x28 / 0x29 | 主/副驾座椅加热/通风（`seatControl(0/1, value)`） |

其它 type 在当前 `rtCtrlRequest` 中未处理（可能为不支持或另走路径）。`TmcTBusClient` 通过 DBus/IDS 把控制转给 `TboxDbusCore`/MCU/CAN；`TboxDbusCore` 的 `DaService` 中也有一组 `Do Remote Control [light/location/lock/unlock/window/AC/engine/seat]` 日志与对应处理。

### 6.2 上行结果

- `RtCtrlNotifyUp`（AID 2 MID 2）：`Time_Stamp` + `Source` + 结果 + 状态；`rtCtrlNotifyUp` 构造。
- `RtCtrlAckDown`（AID 2 MID 3）：服务端 ACK；`rtCtrlAckDown` 处理。
- 另有 `RtCtrlRequest`/`RtCtrlRsend` 用于请求/重发。

### 6.3 本地（不经过云）控制线索

- `TboxDbusCore` 的 DBus 服务 `com.hsae.tbox.dbuscore.remoteinf`，方法 `TBOXMethod`（`/com/hsae/tbox/dbuscore`），支持的方法名：
  `HandShake`、`HandShakeAt`、`EnterDarkCurrentAt`、`StartUpgrade`、`StopUpgrade`、`EngineeringModeReq`、`UpdateSN`、`UpdateVin`、`RestartTbox`、`ClearLog`、`UpdateEthStatus`、`NmeaLogger`、`WriteSim`、`UpdateSkey`、`SetAC`、`RequestACStatus`、`UpdateSk2`、`UpdateSk3`、`UpdateRootKey`。
- DBus 会话总线：`tcp:host=192.168.225.1,bind=*,port=17888`（无认证）；`telnetd &`；sshd root；这些是 T-Box 侧调试面。
- `TboxProductHelp`（工厂/自动测试工具）有 `writeRootKey` / `operateRootKey` 命令，涉及 `/data/app/etc/telematics/rootkey.conf`，其协议可能经 `/dev/ttyGS0`（USB gadget 串口）或 MCU 通道；是“写入已知 rootkey”的另一条线索。

> 以上 T-Box 本地入口都需要能访问 T-Box（车内网络/串口/USB）或在其上执行；仅从升级包无法利用。

## 7. 对“自建 TSP 云”的可行性判断

### 已经具备

- 目标 TSP 主机/IP/端口（prod/sit/uat）与配置加密 key → **可生成 T-Box 可识别的 `telematics.ini`**。
- 协议帧、AES 加密规则、AID/MID 表、鉴权握手、远程控制 TLV 映射、结果消息。
- rootkey→AES key 派生算法（含 Unicorn 实测验证）与 rootkey.conf 生成。
- **可直接运行的 mock TSP 服务端**（`tbox_mock_tsp.js`）和模拟 T-Box 客户端（`TBoxClientSim`），离线握手/控车自测全通过。
- 基础结构：`Time_Stamp`、`AuthToken`、`Source`、`Error_Element`、`Data_Response`、`Service_Request`、`Vehicle_Descriptor`、RootKey 报文。
- 若干 T-Box 本地入口（DBus `TBOXMethod`、工厂工具 `TboxProductHelp`、telnet/ssh）。

### 还缺（按重要性）

1. **rootkey 值/访问**：`/data/app/etc/telematics/rootkey.conf`（或 QSEE 中的值）。拿到后才能导真实 rootkey AES key 并与真实 T-Box 完成握手。
   - 若能在 T-Box 上写文件：直接把 `rootkey.conf` 改为我们用 `makeRootkeyHex` 生成的 64 hex（并确认 `readRootKey` 的 QSEE 不一致分支确实采用文件 key），即可让 T-Box 只用我们已知的 rootkey。
   - 或通过 `TboxDbusCore` 的 `UpdateRootKey` / `TboxProductHelp` 的 `writeRootKey` 写入已知 rootkey。
2. **T-Box 写权限**：修改 `/data/app/etc/telematics/telematics.ini`（及可能的 `telematicsPRODUCT.ini`）、重启 `Telematics`/T-Box。若无法写文件，需要找 DBus/升级包/工厂工具等替代通道。
3. **T-Box 运行时验证**：确认 `init_var`/`TSP_Loop` 实际读取的是哪个 ini（`telematics.ini` 还是按 `env` 选择 PRODUCT/SIT/UAT）、`getTspConfig` 的 host/ip 选择和回退逻辑、端口/时间戳/重试行为。
4. **证书/其它消息**：`CertReq*`/`CertIdVerif*`/`UserCertApply*`（PKI）与 `Cond`/`RtSet`/`Alarm`/`Diag` 等业务消息尚未逐一实现；如果实机要求证书注册或某些业务通道，需要补。
5. **网络可达性**：T-Box 走自己的 4G/APN 连 TSP；我们的服务器需要在 T-Box 可达的网络（公网或 VPN/内网），并处理重连/心跳。测试可先改 `telematics.ini` 指向实验室服务器，在实车/台架验证。

### 能否“换掉官方云”

- **协议/配置层面：可以开始做**（自建 mock TSP、重定向 T-Box）；
- **实际可用：取决于能否拿到/设置 rootkey 和写 T-Box 文件**；这两步不解决，T-Box 不会接受我们的服务端，也不会连到我们；
- 如果只是要**远程控车**，现有“我们的服务器 → 官方 TSP2”代理方案仍然是最快、最稳的路线；换 T-Box 官方云属于车联网固件级改造，风险和合规成本都高，建议只在自有车辆/实验台架做验证。

## 7.5 mock TSP 服务端（已实现）

文件：`tbox/legacy-js/tbox_tsp_proto.js`（协议库）、`tbox/legacy-js/tbox_mock_tsp.js`（CLI 服务端）、`tbox/legacy-js/tbox_tsp_selftest.js`（离线自测）。

> **Go + Docker 版服务端（推荐）**：`tbox/server\`，说明见 [tbox-tsp-server/README.md](../server/README.md)。
> 本节的 JS mock 仍保留用于协议自测/交叉验证；Go 版实现了同样的握手/远控/PKI/业务通道、HTTP 控制 API、rootkey 文件生命周期与 Docker 部署。

```bash
# 1) 离线自测（模拟 T-Box，全流程握手 + 3 条控车命令）
node tbox/legacy-js/tbox_tsp_selftest.js

# 2) 启动服务端；不传 rootkey 则自动生成并打印 rootkey.conf / AES key
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --http 8080 --our-host test.example.com --our-ip 203.0.113.10

# 3) 或者使用设备上已拿到的 rootkey.conf（64 hex）
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --rootkey <64hex> --on-auth lock --http 8080

# 3b) 开启 PKI 应答（默认 none 只记录）
node tbox/legacy-js/tbox_mock_tsp.js --port 1088 --rootkey <64hex> --pki accept --http 8080

# 4) 本地 HTTP 控制
curl -s http://127.0.0.1:8080/status
curl -s -X POST http://127.0.0.1:8080/control -H 'Content-Type: application/json' -d '{"tlv":[[1,1]]}'
curl -s -X POST http://127.0.0.1:8080/control -H 'Content-Type: application/json' -d '{"command":"ac_on"}'
curl -s -X POST http://127.0.0.1:8080/control -H 'Content-Type: application/json' -d '{"cond":"base"}'
curl -s -X POST http://127.0.0.1:8080/control -H 'Content-Type: application/json' -d '{"rtset":[[12,32]]}'
```

服务端默认 `--encrypt-downlink` 关闭（T-Box 的 `MsgContext::decode` 对未加密帧同样接受，便于调试）；需要时打开。`TBoxClientSim` 会按真实 T-Box 的路径发送：`AuthReadyUp` 和 `RtCtrlNotifyUp` 用 sessionKey 加密。

> 自测输出（节选）：鉴权全流程、PKI 报名（`CertReqIdVerifUp→CertReqIdVerifResultDown→CertReqUp→CertReqResultDown`）、Cond/RtSet/Location/Diag 业务通道、`RtCtrlCmdDown`（锁车/空调/后备箱 TLV）→ `RtCtrlNotifyUp(enc)` → `RtCtrlAckDown` 全部通过；当前为 20 组单元测试 + 集成测试。

## 8. 建议下一步

1. **找 T-Box 入口/rootkey**（当前唯一阻塞实机联调的点）：
   - 实车/台架：T-Box 的 DBus（`192.168.225.1:17888`）、telnet/ssh、USB `/dev/ttyGS0`；
   - 先试 `TBOXMethod` 的 `UpdateRootKey`/`RequestACStatus`（不再握手、无认证）确认可达性与参数；
   - 确认 rootkey 文件/QSEE 行为，以及能否通过 `TboxProductHelp` 写入。
2. **在实验台架跑通**：
   - 改 `telematics.ini` → 指向我们服务器；
   - 用已知 rootkey 完成握手；
   - 下发 `RtCtrlCmdDown` 验证 T-Box 是否执行（先做无风险操作/模拟器）；
   - 验证通过后再考虑实车。
3. **补剩余协议/语义**（第二轮已完成 PKI 与业务消息的报文/信封，见 [tbox-pki-business-reverse.md](./tbox-pki-business.md)）：
   - PKI：实机确认 `certificateReqIdVerificationUp` 触发点、是否强制、`CertReqResultDown` 的真实证书内容/断连行为；`Default-Tbox-D357.pfx` 只是默认证书校验标签；
   - Cond/Location/RtSet 私有 payload：Cond 基础查询已确认，其它查询组合、Location 有效 7 字节组合、RtSet type 0x01..0x0b 语义待补；
   - `Diag`、`Upgrade`（AID6）、`VehicleCondUp` 各 MID 的业务语义；
   - RootKey 轮换（`RootKeyCmdDown` + T-Box 侧验证）、`TboxDbusCore` 本地控制。
4. **量产路线**：如目标只是“自己的服务器/APP 控车”，优先走官方 TSP2 代理（BFF），T-Box 不动；实验台架的 mock TSP 主要用于研究/长期替代可行性验证。

## 9. 证据索引

| 主题 | 路径/符号 |
|---|---|
| 配置解密 | `Telematics` `TaskManager::init_var`（ELF 0x512d4）；AES key 文件偏移 0xb2008；`tms::utility::aes::ecb_pkcs5_decrypt`（0x6ced4） |
| TSP 连接 | `TspClient::connect`（0xac414）、`TspClient::event_loop`（0xac840）、`TaskManager::TSP_Loop`（0x5383c） |
| 帧/头 | `MsgContext::encode`（0x7d068）、`decode`（0x7c9dc）、`ApplicationHeader::encode/decode`（0x84cb0/0x842a4）、`DataStruct::DataStruct`（0x84438） |
| 消息表 | `MsgContext::initMsgCtx`（0x7d434） |
| 鉴权 | `TaskManager::authApplyUp`（0x534a8）、`akeyDown`（0x4de48）、`ctUp`（0x4d8a0）、`csDown`（0x4e3bc）、`rsUp`（0x4e018）、`sKeyDown`（0x4dc88）、`authReadyUp`（0x51620）、`authReadyACKDown`（0x4cc40）；`readRootKey`（0x4b6cc） |
| 基础结构 | `AuthToken`/`Source`/`Error_Element`/`Service_Request`/`Data_Response`/`Vehicle_Descriptor`/`Time_Stamp`（encode/decode 见 `re\out\tbox-msg2\`、`tbox-msg\`、`tbox-frame\`） |
| rootkey 派生 | `libnts_crypt.so` `nts_decrypt_key`/`get_realkey`/`AES_Encrypt_Decrypt_Bytes_SYY`；`tbox/legacy-js/emulate_nts.py`（Unicorn 验证） |
| Rootkey 轮换 | `rootkeyRequestUp`（0x4dfac）、`rootkeyCmdDown`（0x50c50）、`rootkeyChange`（0x50880）、`rootkeyNotifyUp`（0x4e2ac） |
| 远程控制 | `RtCtrlCmdDown` 解码（0x98d44）、`rtCtrlCmdDown`（0x50590）、`rtCtrlRequest`（0x4f940）、`rtCtrlNotifyUp`（0x4f12c）、`rtCtrlAckDown`（0x49be8） |
| 证书/PKI | 第二轮报告 `tbox/docs/tbox-pki-business.md`；`TaskManager::certificate*`/`certficate*`、`re\out\tbox-pki\`、`CertReq*`/`CertIdVerif*`/`UserCertApply*` |
| 业务消息 | 第二轮报告 `tbox/docs/tbox-pki-business.md`；`Cond`/`RtSet`/`Location`/`Diag`/`HeartBeat`/`VehicleCond`/`VehicleAlarm`；`re\out\tbox-biz\`、`tbox-cond-decomp.txt` |
| T-Box DBus/本地 | `TboxDbusCore`（`TBOXMethod`、`DaService`、`UpgradeService`）、`TboxProductHelp`（`writeRootKey`）、`hsae-tbox-app`（DBus/telnetd） |
| Ghidra 工程/输出 | `re\tbox_ghidra\`；`re\out\tbox-decomp\`、`tbox-msg\`、`tbox-msg2\`、`tbox-auth\`、`tbox-frame\`、`tbox-pki\`、`tbox-biz\`、`tbox-cond-decomp.txt`、`tbox-csdown.txt`、`nts-crypt-full.txt` |
| 旧 T-Box 全量分析 | `D:\GongJu\.tmp\tbox_fw\analysis_*.md`、`inventory.json`、`all_files.tsv` |
| 配置/协议/mock 工具 | `tbox/legacy-js/tbox_telematics_crypt.js`、`tbox_tsp_proto.js`、`tbox_mock_tsp.js`、`tbox_tsp_selftest.js`、`emulate_nts.py` |
