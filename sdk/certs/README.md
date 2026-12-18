# 证书与凭据资产说明

**本仓库不包含任何证书、私钥、密码、token、设备标识或用户数据。**

## 需要的资产（由使用者自行提供）

登录接口使用 mTLS，通常需要：

| 资产 | 说明 | 环境变量/参数 |
|---|---|---|
| 客户端证书（PKCS12） | 你自己合法获取/授权的默认客户端证书 | `HQ_PFX_PATH` / `pfxPath` |
| 证书密码 | 该 P12 的密码 | `HQ_PFX_PASS` / `pfxPass` |
| FAW CA 信任链 | PEM 格式 CA 链 | `HQ_CA_PATH` / `caPath` |
| 设备标识 | 你自己的 App `deviceId` | `HQ_DEVICE_ID` / `deviceId` |
| 账号 token 等 | 登录后自己获得 | `HQ_TOKEN`、`HQ_REFRESH_TOKEN`、`HQ_AID`、`HQ_VIN` |

如果使用用户证书登录/mTLS，也可通过 `pfxPath` / `pfxPass` 指向你自己的用户证书 P12。

## 可选：本地自动加载（私有环境）

`hq_sdk.js` 还支持从 `certs/` 目录自动读取以下**被 `.gitignore` 忽略**的本地文件（公开仓库不包含）：

| 本地文件 | 对应配置 |
|---|---|
| `certs/pfx.pass` | `pfxPass`（P12 密码） |
| `certs/device_id` | `deviceId`（登录用，通常 `<40hex>tsp2`） |
| `certs/control_device_id` | 控车专用 deviceId（可选，不带 `tsp2` 的 40 hex） |

优先级：显式参数 > 环境变量 > `certs/` 本地文件。  
这样可以在**不把证书/密码/deviceId 提交到 git** 的前提下，让本地工作副本开箱运行 SDK。
私有环境请把 `sdk/certs/` 整个目录妥善保管；不要 public push（除非你已明确评估并要求提交私有仓库）。

## 不要提交

`.gitignore` 已排除 `certs/*`、`*.pfx`、`*.p12`、`*.bks`、`*.pem`、`*.key`、`*.der`、`rootkey.conf`、`.env` 等。
请把资产放在仓库外，或放在被忽略的目录中；不要通过 issue、截图、日志、聊天发送。

## 合法来源

证书可能来自你自己的车辆/账号、你自己安装的 App、或厂商提供的测试资产。请确认你拥有使用、提取和测试这些资产的授权；不要使用他人的证书、账号或设备数据。

> 本仓库不提供任何证书提取工具或绕过授权的方法。
