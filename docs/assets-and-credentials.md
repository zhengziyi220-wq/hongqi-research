# 资产与凭据说明（Assets & Credentials）

> **本仓库不包含任何证书、私钥、密码、token、rootkey、账号、VIN、手机号、IMEI、deviceId 或设备数据。**

## 1. App 登录/控车 SDK 需要你自己提供的资产

| 资产 | 用途 | 配置方式 |
|---|---|---|
| 客户端证书 P12/PFX | mTLS 登录 | `HQ_PFX_PATH` / `pfxPath` |
| 证书密码 | 解密 P12 | `HQ_PFX_PASS` / `pfxPass` |
| CA 信任链 PEM | 校验服务端证书 | `HQ_CA_PATH` / `caPath` |
| 设备标识 `deviceId` | 登录/控车请求体 | `HQ_DEVICE_ID` / `deviceId`（控车可用 `HQ_CONTROL_DEVICE_ID`） |
| 账号 token / refresh token / aid / VIN | 登录后的接口 | `HQ_TOKEN`、`HQ_REFRESH_TOKEN`、`HQ_AID`、`HQ_VIN` |
| 手机号/验证码/密码/安全码 | 登录/控车 | 由使用者在运行时输入或通过环境变量提供 |

**仓库不提供** App 默认客户端证书、CA 链、用户证书/私钥、证书密码或任何账号数据。  
请仅使用你合法拥有/获授权使用的证书与账号；不要使用他人的证书或账号。

**本地私有副本/资产包**（不随 public 仓库发布）可以把 App 默认证书、CA、`pfx.pass`、`device_id` 放到 `sdk/certs/`（ignored），SDK 会自动加载；详见 [`sdk/certs/README.md`](../sdk/certs/README.md)。不要把私有资产包提交到 public GitHub；如果用于 private 仓库，请自行评估并确认 Git 历史中无泄露。

相关文档：

- [`sdk/README.md`](../sdk/README.md)
- [`sdk/certs/README.md`](../sdk/certs/README.md)
- [`sdk/SDK.md`](../sdk/SDK.md)

## 2. T-Box 云替换需要你自己具备的条件

| 条件 | 说明 |
|---|---|
| T-Box 的 rootkey | 你自有 T-Box 的 `rootkey.conf`（64 hex，无换行）或可写入已知 rootkey 的权限 |
| 文件写权限 | 修改 `/data/app/etc/telematics/telematics*.ini`、写入 `rootkey.conf`、重启 Telematics/T-Box |
| 设备访问 | root shell / telnet / ssh / USB 串口 / DBus / 工厂工具等（按你的设备情况） |
| 网络 | T-Box 的 4G/APN 或实验网络能访问到你的服务器 1088/tcp |
| 备份与恢复 | 原配置/根密钥/证书备份、失联恢复方案 |

**不要使用本仓库里出现的合成测试 rootkey（例如测试代码中的 `dc0161...` 或 `TESTVIN...`）作为实车/真实 rootkey。** 在台架上请让服务端首次运行时重新生成新的 rootkey，并只把该值写入你自己的实验 T-Box。

相关文档：

- [`replace-official-cloud.md`](./replace-official-cloud.md)
- [`tbox/legacy-js/README.md`](../tbox/legacy-js/README.md)
- [`tbox/server/README.md`](../tbox/server/README.md)

## 3. 存储规则

- 证书、根密钥、密码、token 等放入仓库**之外**的目录（或 secret manager）；
- 文件权限收紧（例如 rootkey `0600`）；
- 不把敏感文件放进 git、截图、issue、日志或聊天；
- `.gitignore` 已排除常见敏感文件类型，但**不要依赖它代替人工检查**；
- 推送前运行 secret 扫描并人工 review。

## 4. 合法来源

证书/rootkey 可能来自你自有设备、你自己安装的 App、厂商测试资产或你自己的实验室配置。请确认你有权提取、使用、修改和测试这些资产；因使用他人资产或未授权设备造成的后果由使用者承担。
