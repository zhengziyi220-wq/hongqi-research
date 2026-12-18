# 红旗智联登录 + 控车 SDK（Node.js 参考实现）

> **仅限自有账号/自有车辆/授权研究。** 不要用于非授权车辆或账号。
> **公开仓库不包含任何证书、私钥、token、账号、VIN、手机号或设备标识**；本地私有工作副本可在 `sdk/certs/` 下放置被 `.gitignore` 忽略的私有资产（详见 [`certs/README.md`](./certs/README.md)）。

## 1. 包含内容

| 文件 | 说明 |
|---|---|
| `hq_sdk.js` | Node.js SDK + CLI：mTLS 登录、短信/密码/匿名登录、token 刷新、只读车辆接口、控车 |
| `controls.js` | 控车命令目录（`CONTROL_COMMANDS`、`AC` 扩展参数构造） |
| `CONTROLS.md` | 命令表与调用示例 |
| `SDK.md` | 能力、参数、调用说明（已脱敏；证书/密钥不在仓库内） |
| `login-control-protocol.md` | 登录/控车协议逆向记录（已脱敏） |
| `business-api.md` | App 第一方业务接口/模型的整理范围 |
| `certs/README.md` | 证书资产说明——**仓库不提供证书**，只说明如何提供自己的资产 |
| `examples/quickstart.js` | 不含真实凭据的最小调用示例 |
| `package.json` | Node 包信息（无第三方依赖） |

上游/配套：

- [`docs/verification.md`](../docs/verification.md)：验证状态矩阵（哪些真实验证、哪些仅协议/目录）
- [`docs/assets-and-credentials.md`](../docs/assets-and-credentials.md)：证书/设备标识/账号资产说明
- [`login-control-protocol.md`](./login-control-protocol.md)：登录/控车协议文档
- [`DISCLAIMER.md`](../DISCLAIMER.md)、[`SECURITY.md`](../SECURITY.md)

## 2. 前置资产（仓库不包含）

登录接口走 **mTLS**，需要客户端证书与信任链：

- 默认客户端证书（PKCS12，通常来自你自己设备/APK 的授权资产）；
- FAW CA 信任链（PEM）；
- 你自己的 App `deviceId`；
- 登录后自己的 `token`/`grayRefreshToken`/`aid`/`vin` 等。

仓库**不提供** `appdefault.pfx`、`ca_bundle.pem`、用户证书/私钥、密码或 `deviceId`。把资产放在仓库外，通过环境变量或参数指定：

```bash
export HQ_CERT_DIR=/path/to/your/private/certs
export HQ_PFX_PATH="$HQ_CERT_DIR/appdefault.pfx"
export HQ_PFX_PASS='<your-pfx-password>'
export HQ_CA_PATH="$HQ_CERT_DIR/ca_bundle.pem"
export HQ_DEVICE_ID='<your-App-deviceId>'
```

> 注意：`appdefault.pfx` 的密码、设备 `deviceId` 等不再硬编码在 SDK 中；未提供时登录/控车会明确报错。
> 不要把上述文件、密码、token 提交到 git、issue、截图或聊天记录。

也可以直接用构造参数：

```js
const c = new HqClient({
  pfxPath: '/path/to/appdefault.pfx',
  pfxPass: process.env.HQ_PFX_PASS,
  caPath: '/path/to/ca_bundle.pem',
  deviceId: process.env.HQ_DEVICE_ID,
});
```

### 本地自动加载（适合私有工作副本）

公开仓库不包含证书/密码/deviceId，但本地私有环境可以把它们放在 `sdk/certs/`（已被 `.gitignore` 忽略）：

```text
sdk/certs/appdefault.pfx   # 你的合法客户端证书
sdk/certs/ca_bundle.pem    # 你的 CA 链
sdk/certs/pfx.pass         # 证书密码（对应 HQ_PFX_PASS）
sdk/certs/device_id        # 你的 App deviceId（对应 HQ_DEVICE_ID，通常 <40hex>tsp2）
```

`hq_sdk.js` 会自动读取 `pfx.pass` / `device_id`；如果文件不在，则回落到环境变量/参数。  
本仓库的本地私有工作副本已放入 App 默认证书、CA、`pfx.pass` 与 `device_id`，因此可直接运行 `node hq_sdk.js selftest`（dummy 账号）验证；这些文件不会进入公开 Git 仓库。
**不要把 `sdk/certs/` 下的私有文件提交到 public GitHub 仓库。**

## 3. 快速开始

要求 Node.js 18+，无第三方 npm 依赖。

```bash
cd sdk

# 1) 确认证书/签名/网络（dummy 账号；需要你提供的证书）
node hq_sdk.js selftest

# 2) 短信登录（会真实发送短信；会真实登录你的账号）
node hq_sdk.js sms-code  <手机号>
node hq_sdk.js sms-login <手机号> <验证码> [deviceId]

# 3) 密码登录
node hq_sdk.js login <手机号> <密码> [deviceId]

# 4) 登录后只读查询（需要 token；环境变量 HQ_TOKEN/HQ_AID/HQ_VIN）
HQ_TOKEN=<token> HQ_AID=<aid> HQ_VIN=<VIN> node hq_sdk.js snapshot <VIN>
HQ_TOKEN=<token> node hq_sdk.js location <VIN>
HQ_TOKEN=<token> node hq_sdk.js state <VIN>
HQ_TOKEN=<token> HQ_AID=<aid> node hq_sdk.js vehicle-info
```

控车（**真实操作车辆；必须先获得车主许可并确认车辆安全**）：

```bash
HQ_TOKEN=<token> node hq_sdk.js control <VIN> FIND_VEHICLE OPEN <安全码> <deviceId>
node hq_sdk.js commands
HQ_TOKEN=<token> node hq_sdk.js run <VIN> findVehicle <安全码>
```

> `FIND_VEHICLE` 已在实车验证；其余 59 条命令目录已整理，但并非全部逐条在车端验证。详见 [`../docs/verification.md`](../docs/verification.md)。

## 4. 作为库使用

```js
const { HqClient } = require('./hq_sdk.js');

const c = new HqClient({
  deviceId: process.env.HQ_DEVICE_ID,
  pfxPath: process.env.HQ_PFX_PATH,
  pfxPass: process.env.HQ_PFX_PASS,
  caPath: process.env.HQ_CA_PATH,
});

// 登录（会真实发短信 / 真实登录）
const login = await c.smsLogin('<手机号>', '<验证码>');
console.log(login.json && login.json.statusCode);

// 只读
const snap = await c.getSnapshot('<VIN>');
const loc = await c.getLocation('<VIN>');

// 控车：先确认车辆安全、车主许可；pin 为控车安全码
const r = await c.control('FIND_VEHICLE', 'OPEN', {
  vin: '<VIN>',
  pin: '<安全码>',
  deviceId: process.env.HQ_DEVICE_ID,
});
```

完整参数、签名、校时、token 刷新、`waitForControl()` 等见 [`SDK.md`](./SDK.md)、[`login-control-protocol.md`](./login-control-protocol.md)、[`CONTROLS.md`](./CONTROLS.md)。

## 5. 安全与边界

- 登录/控车会访问真实一汽 TSP2 网关；不要对非授权账号/车辆使用；
- 控车命令（解锁、后备箱、发动机、空调等）有真实车辆风险；先读 [`../DISCLAIMER.md`](../DISCLAIMER.md)；
- 不要把 `HQ_TOKEN`、`grayRefreshToken`、证书、密码、`deviceId`、VIN、手机号写入仓库；
- 协议/常量可能随 App/网关更新而变化；本项目不保证长期兼容；
- 本仓库不是官方 SDK，不提供任何担保。
