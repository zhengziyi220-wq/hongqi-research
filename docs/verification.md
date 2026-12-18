# 验证状态与已知限制

> 最后整理：2026-12-18。状态只代表当时在自有设备/实验环境的结果，不构成对任何车辆/账号/环境的保证。

## 1. App 登录 + 控车（SDK）

| 能力 | 状态 | 备注 |
|---|---|---|
| 密码登录协议/证书/签名（dummy 账号） | ✅ 已验证协议 | 返回 `12025226` 说明 mTLS/签名/字段被服务端接受；真实密码未单测 |
| 短信验证码登录 | ✅ 自有账号验证 | 修复 `signt` 校时后成功；会真实发短信 |
| token 自动刷新 / 过期重登 | ✅ 自有账号验证 | `refreshToken` / `displaceToken` |
| 车辆快照/位置/空调历史/默认车辆/车牌/驾驶统计/停车照片 | ✅ 自有账号验证 | 只读接口 |
| `FIND_VEHICLE / OPEN` 控车 | ✅ 自有车辆验证 | 车辆实际响应；需安全码/车主许可 |
| 其余控车命令（共 59 条目录） | 🟡 目录已整理，未逐条车端验证 | `AC_CONTROL`、`LIGHT_FLASH` 曾被 TSP 受理，但车端返回状态限制/网络错误；需在安全条件下逐条验证 |
| 远程充电/放电 | 🟡 框架已备 | 未真车验证 |
| `vctrl` / 华为数字钥匙 / BLE | ❌ 未包含 | 新能源/其他车型方向 |
| 用户/默认证书 | ⚠️ 用户自备 | 仓库不含证书/私钥/密码；SDK 需要你自己的合法资产 |

> 注意：测试时车辆若处于启动/通电状态，车端可能拒绝远程控制（例如 `VEH.HMI.0099`）；这不等于协议失败。请在安全、熄火、锁车条件下按需测试。

> 2026-12-18 复测：使用本地私有 `sdk/certs/` 中的 App 默认证书/CA/密码/deviceId，`node hq_sdk.js selftest` 返回 HTTP 200 / `12025226`（dummy 账号），说明“证书自动加载 + mTLS + 签名”链路可用。公开仓库本身不包含这些私有资产。

## 2. T-Box 协议 / 替换云服务端

| 能力 | 状态 | 备注 |
|---|---|---|
| 配置加解密（telematics.ini） | ✅ 离线验证 | 已知 prod/sit/uat 向量 |
| rootkey→AES key 派生 | ✅ Unicorn 验证 + JS/Go 向量测试 | `libnts_crypt.so` 在固件包内；仓库不含固件 |
| 帧/时间戳/鉴权握手/会话密钥 | ✅ 离线自测通过 | 基于静态逆向 + 模拟 T-Box；**未在真实 T-Box 上验证** |
| RtCtrl TLV / Cond / RtSet / Location / Diag | ✅ 信封+基础 payload+自测 | Cond 基础查询、Location 固定 7 字节已确认；其余 payload 语义部分未展开 |
| PKI（CertReq*/CertIdVerif*/UserCertApply*） | 🟡 最小应答 | 真实证书/PFX 内容、PKCS#12 安装、T-Box 断连/重连行为未验证；`Default-Tbox-D357.pfx` 只是日志标签，非包内文件 |
| RootKey 轮换 | 🟡 仅报文 helper | 服务端未接入轮换流程 |
| Upgrade / OTA | ❌ 未实现 | AID6 消息表已登记 |
| 真实 T-Box 联调 | ❌ 未完成 | 需要自有 T-Box 的 rootkey/写权限/网络 |
| 生产级安全/高可用 | ❌ 非生产 | mock/台架参考实现 |

## 3. 3048 车机

- 仅做静态分析，**没有刷写/修改车机**；
- 已确认 3048 车机 IVI TSP（`fawivi-*`）与手机/T-Box 侧是不同链路；
- 3048 包里的 GWM 证书不属于红旗 T-Box 密钥；
- 3048 车机与 H5 车型的 T-Box 是否匹配、是否可替换，需要实车确认。

## 4. 已执行的测试

```bash
# Go 服务端 + CLI
cd tbox/server
go test -count=1 ./...
go vet ./...

# 旧 JS 协议库/模拟 T-Box 自测
cd tbox/legacy-js
node tbox_tsp_selftest.js
# 预期：ALL TESTS PASSED (20 unit groups + integration)

# 语法检查
node --check ../sdk/hq_sdk.js
node --check ../sdk/controls.js
node --check ../sdk/examples/quickstart.js
node --check tbox_tsp_proto.js
```

另外做过：

- Go 服务端 ↔ Node `TBoxClientSim` 字节级互通（握手、PKI、`/control`、ACK）；
- Web 控制台真实浏览器渲染（截图见 `tbox/server/docs/ui-screenshot.png`）；
- `tboxctl` CLI 实跑：`health`、`status`、`status --json`、`lock`、`ac-temp`、`tlv`、`cond`；
- Dockerfile/compose 已编写并做 YAML 语法校验；**本机无 Docker 引擎，未实际构建镜像**；
- Go 二进制已交叉编译 Linux amd64；Windows 二进制已编译。

## 5. 合成测试值

仓库测试使用：

- VIN：`TESTVIN0000000001`
- IMEI/ICCID：合成值
- 测试 rootkey：`dc0161...`（由测试用 AES key 生成，**不是真实 T-Box rootkey**）

请勿把测试值用于真实车辆；真实实验请自行生成新的 rootkey 并只写入自己的台架 T-Box。

## 6. 缺口清单

- 真实 T-Box 握手/控车联调；
- T-Box QSEE rootkey 与文件 rootkey 优先级实测；
- PKI 真实证书申请/安装、`CertReqResultDown` 的真实数据语义；
- RootKey 轮换、Upgrade/OTA；
- `Cond` 非 base 查询、`Location` 返回字段、`RtSet` 各 type 语义、`Diag`/`VehicleCondUp` 具体内容；
- 生产级部署/安全/监控/回滚；
- 法务与合规评估。
