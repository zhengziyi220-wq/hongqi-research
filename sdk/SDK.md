# 红旗智联 6.0.01 登录 + 控车 SDK（研究参考实现）

> 参考实现：Node.js（`hq_sdk.js`，零第三方依赖，Node 18+）。
> 状态：**登录（短信/密码/匿名）、mTLS、只读车辆接口、控车（`FIND_VEHICLE` 真车验证）、全量控车命令目录（59 条）均已实现；已加入 token 自动刷新。** 验证边界见 [`../docs/verification.md`](../docs/verification.md)。
> **本仓库不包含证书、私钥、密码、账号、VIN、手机号或 deviceId。** 运行前请自行提供合法资产（见 [`README.md`](./README.md)、[`certs/README.md`](./certs/README.md) 和 [`../docs/assets-and-credentials.md`](../docs/assets-and-credentials.md)）。
> 2026-12-18 05:20 更新：修复登录 `12025228` 根因——本机时钟比网关快约 74 秒；SDK 加入服务器 `Date` 校时，短信登录真实账号一次成功。
> 2026-12-18 05:35 更新：加入 `refreshToken()`/`displaceToken()` 与自动刷新重试（实测：无效 token + 有效 refresh 自动恢复）；轮询改为 query 格式 + `waitForControl()`（1.2s 间隔、45s 超时）；控车对齐已实车验证的第三方 HongqiLINK 写法。

## 1. 现在能做什么

| 能力 | 状态 | 说明 |
|---|---|---|
| 短信验证码登录 `POST /faw-gaia/user/account/vc/login` | ✅ 真实账号验证通过 | `syncClock()` 校时后 `statusCode=0`；返回 `token`/`aid`/`cid`/`grayRefreshToken`；`certInfo=""`（不申请新证书） |
| 获取短信验证码 `GET /faw-gaia/user/verifyCode/getVerifyCode` | ✅ 真实手机号验证 | `useFlag=carOwner_app_verifyLogin`；会真实发短信 |
| 密码登录 `POST /faw-gaia/user/account/mp/login` | ✅ 协议/证书/签名通过 | dummy 账号返回 `12025226 账号或密码错误`；真实密码未测（与短信登录同一套头/加密/校时） |
| 匿名登录 `POST /fawcshop/auth/anonymousLogin` | ✅ 已打通 | HMAC-SHA1 签名；返回 `000000` + accessToken |
| mTLS 客户端证书/CA | ✅ 已恢复 | `appdefault.pfx`（默认证书）或 `user_client.p12`（账号用户证书）+ `ca_bundle.pem` |
| 服务器时间校准 | ✅ 已实现 | `GET /` 取 `Date` 头计算偏移；实测偏差约 -74s；所有 TSP2 请求自动使用校正后的 `signt` |
| **token 自动刷新/过期重登** | ✅ 已实现并实测 | `refreshToken()`：GET `/faw-gaia/user/account/refresh/grayToken?grayRefreshToken=...`；响应 `data.grayToken/grayRefreshToken`；`tsp()`/`yd()` 遇 `user.0032` 等自动刷新并重试一次；`displaceToken()` 旧 token 换新 |
| 登录后请求头 | ✅ 已对齐 App | `token` + `Authorization: Bearer <token>` + `vin`（TSP2）；YD 用裸 token + `aid=cid` |
| 车辆快照 `getSnapshot(vin)` | ✅ 真实账号验证 | `POST /vehicle-status/public/condition/getSnapshotV2` |
| 最后位置 `getLocation(vin)` | ✅ 真实账号验证 | `GET /location/public/location/getLastLocation?uniqueId=VIN` |
| 空调历史 `getAcHistory(vin)` | ✅ 真实账号验证 | **POST** `/ca-ac-control/public/control/history?vin=VIN` + 空 body |
| 默认车辆 `getVehicleInfo()` | ✅ 真实账号验证 | `GET /fusionLayer/ownership/queryDefaultVinByUserId?aid=&token=` |
| 车牌信息 `getVhlInfo(vin)` | ✅ 真实账号验证 | `GET /vehicle-customer/vehCusRelation/getVhlInfo?vin=` |
| 驾驶统计/行程 `getDriveSta/History/Summary/List` | ✅ 真实账号验证 | `/drive-behavior/public/...` |
| 停车照片 `getParkingPhoto(vin)` | ✅ 真实账号验证 | `POST /parkingphoto/queryParkingPhoto` |
| `ca-vehicle-control` 控车 | ✅ `FIND_VEHICLE` 真车验证 | 带 PIN 发 `FIND_VEHICLE/OPEN` → `status=SUCCEED` + `operationId`，车辆实际闪灯/鸣笛 |
| 控车结果轮询 `pollControl()` | ✅ 格式已更正 | `POST .../control/polling?appId=&operationid=<id>` + 空 body；`result.status` 为准 |
| 全部控车命令目录 | ✅ 59 条 | `controls.js` / `CONTROLS.md`；`findVehicle` 真车验证（含 query 轮询 `SUCCEED`）；`acControl`/`lightFlash` 已按 HongqiLINK 样式被 TSP 接受，但车端分别返回 `VEH.HMI.0099 车辆已启动，不能远控` / `VEH.HMI.0019 网络不佳` |
| 重置控车安全码 | 🟡 已实现未测试 | `sendResetPinCode(phone)` + `resetPin(newPin, code)`（Form 提交，谨慎） |
| 远程充电 | ⚠️ 框架已备 | `remoteChargeControl(vin, opType, op)`；未真车验证 |
| `vctrl` 系列 / 数字钥匙 | ❌ 未做 | 新能源/Huawei 方向；H5 传统车不走 vctrl；蓝牙数字钥匙未包含 |

## 2. 文件

| 文件 | 说明 |
|---|---|
| `hq_sdk.js` | Node.js SDK + CLI |
| `controls.js` | 控车命令目录（59 条，含 HongqiLINK 的 `SEAT_CLOSE`）与 AC `extendAttribute` 构造器 |
| `CONTROLS.md` | 完整控车命令表与调用说明 |
| `login-control-protocol.md` | 官方 App 与协议完整逆向记录 |
| `business-api.md` | 第一方业务接口/模型整理范围 |
| `certs/README.md` | 证书资产说明；**证书文件不随仓库提供** |
| `package.json` / `examples/quickstart.js` | 包信息与不含凭据的最小示例 |

## 3. 快速验证

```bash
# 确认协议/证书/签名（dummy 账号；预期 status 200, statusCode 12025226）
node hq_sdk.js selftest

# 匿名登录
node hq_sdk.js anon

# 真实短信登录（会真实发短信）
node hq_sdk.js sms-code <手机号>
node hq_sdk.js sms-login <手机号> <验证码> <deviceId>

# 密码登录
node hq_sdk.js login <手机号> <密码> [deviceId]

# 已登录后：只读车辆接口（需要 HQ_TOKEN / HQ_AID / HQ_VIN）
HQ_TOKEN=<token> HQ_AID=<aid> HQ_VIN=<VIN> node hq_sdk.js snapshot <VIN>
HQ_TOKEN=<token> node hq_sdk.js location <VIN>
HQ_TOKEN=<token> node hq_sdk.js ac-history <VIN>
HQ_TOKEN=<token> node hq_sdk.js state <VIN>           # 解析后的车辆状态
HQ_TOKEN=<token> HQ_AID=<aid> node hq_sdk.js vehicle-info
HQ_TOKEN=<token> node hq_sdk.js drive-sta <VIN>
HQ_TOKEN=<token> node hq_sdk.js park-photo <VIN>
HQ_TOKEN=<token> HQ_REFRESH_TOKEN=<grayRefreshToken> node hq_sdk.js refresh

# 真实控车（会真的操作车辆；需车主许可 + 安全码）
HQ_TOKEN=<token> node hq_sdk.js control <VIN> FIND_VEHICLE OPEN <安全码> <deviceId>
node hq_sdk.js commands
HQ_TOKEN=<token> node hq_sdk.js run <VIN> findVehicle <安全码>
HQ_TOKEN=<token> node hq_sdk.js air <VIN> AC_CONTROL OPEN <安全码> '{"power":true,"temperature":24,"windSpeed":3}'
```

`deviceId` **没有默认值**，必须通过 CLI 参数、`opts.deviceId` 或环境变量 `HQ_DEVICE_ID` 提供（使用你自己 App 中 `m0.c().b()` 的值，通常为 `<40hex>tsp2`）。未提供时登录/控车会明确报错。

> 注意：`sendSmsCode` / `smsLogin` 会自动先 `syncClock()`；无需手动处理时间。若系统时间变化，重新 `new HqClient()` 即可。

## 4. 作为库使用

```js
const { HqClient } = require('./hq_sdk.js');
const c = new HqClient({ deviceId: '<deviceId>' });

// 1) 短信登录（自动校时 + mTLS + d1/AES + atsCode）
const r = await c.smsLogin('<手机号>', '<验证码>');
// r.json.statusCode === '0'；c.token / c.aid / c.kcId 自动保存
// 也可用 passwordLogin(phone, password)

// 2) 只读接口
const snap = await c.getSnapshot('<VIN>');
const loc = await c.getLocation('<VIN>');
const veh = await c.getVehicleInfo();
const vhl = await c.getVhlInfo('<VIN>');
const drive = await c.getDriveSta('<VIN>');

// 3) 真实控车（已用 FIND_VEHICLE 真车验证；会操作车辆，须车主许可）
const cr = await c.control('FIND_VEHICLE', 'OPEN', {
  vin: '<VIN>',
  pin: '<安全码>',
  deviceId: '<deviceId-40hex>', // m0.c().a()，40 hex
});
const opId = cr.json.operationId;
// 轮询（query 格式；result.status === 'SUCCEED' 才是成功）
const poll = await c.pollControl(opId);
const done = await c.waitForControl(opId); // 1.2s 间隔、45s 超时；返回 {state, msg, errCode}

// 4) 全部 58 条命令（详见 CONTROLS.md）
await c.run('findVehicle', { vin: '<VIN>', pin: '<安全码>' });
await c.lock({ vin: '<VIN>', pin: '<安全码>' });
await c.acControl({ vin: '<VIN>', pin: '<安全码>', power: true, temperature: 24, windSpeed: 3 });
await c.run('hostSeatHeat', { vin: '<VIN>', pin: '<安全码>', op: 'OPEN' });
// 或 control(opType, op, opts) / c.run(name, params)；Object.keys(CONTROL_COMMANDS) 查看全部

// 6) token 自动刷新：无需手动调用；过期响应时自动 refresh + 重试一次
// 也可手动：await c.refreshToken();  await c.displaceToken(oldToken);

// 7) 读取解析后的车况
const st = await c.getState('<VIN>'); // {locked, doorOpen, windowsOpen, trunkOpen, acOn, engineOn, ...}
```

兼容第三方 HongqiLINK 的控车写法（推荐；该写法已在真车验证过）：

```js
await c.control('FIND_VEHICLE', 'OPEN', {
  vin, pin, source: 'APP', needVehStateOnResp: true,
  deviceId: '<android-id-16hex>', // Android ID（16 hex，不带 tsp2）
  path: 'vehicle',              // 默认即 vehicle；'air' 可切到官方 ca-ac-control
});
```

> 说明：第三方对所有控车（含 `AC_CONTROL`/座椅）都用 `ca-vehicle-control/public/control/control?source=user`，SDK 默认也已对齐；官方 App 的空调专用端点可通过 `path:'air'` 使用。

### 2.1 token 刷新细节

```js
// 自动：tsp()/yd() 收到 user.0032 / 登录信息已过期 / 11005109 / 999997 时触发
// 手动：
const rr = await c.refreshToken();       // 返回 {status, json:{statusCode,data:{grayToken,grayRefreshToken}}}
await c.displaceToken(oldToken);         // 旧 token 换新
```

`HqClient` 构造时支持 `refreshToken: '<grayRefreshToken>'`（或环境变量 `HQ_REFRESH_TOKEN`），短信/密码登录成功后会自动记录。

```js
await c.control('FIND_VEHICLE', 'OPEN', {
  vin, pin, source: 'APP', needVehStateOnResp: true,
  deviceId: '<android-id-16hex>', // Android ID（16 hex，不带 tsp2）
});
```

## 5. 关键参数（已恢复）

| 参数 | 值 |
|---|---|
| TSP2 base | `https://fawtsp-appgw.faw.cn` |
| YD base | `https://hqapp.faw.cn` |
| `appkey` | `7261076202` |
| `d1`/`ats` key | `12A63EDBA74F77CF51C1A11FFB006C10`（前 16 字节 AES key，后 16 字节 IV，ASCII） |
| `appVer` / `appVerCode` | `6.0.01` / `2026093009`（第三方用 `6.1.01` / `2026120213`，均可） |
| 客户端证书 | 使用你自己的 `appdefault.pfx` 或用户证书；通过 `HQ_PFX_PATH`/`HQ_PFX_PASS` 提供（仓库不包含） |
| 信任 CA | 使用你自己的 `ca_bundle.pem`；通过 `HQ_CA_PATH` 提供（仓库不包含） |
| 时间校准 | `GET /` 响应头 `Date`；`signt = now + offset`；实测 offset ≈ -74s |
| 隐藏设备头 | `devModel`、`manufacturer`、`simAudit=SUCCEED`、`os=android` |
| 匿名登录 | visitorAppKey `qm203566542165`；secret `777a1d158be9aca1931d3eab7146eb7e` |

## 6. 仍需确认/注意

1. **密码登录真实账号**：协议与短信登录一致（校时后），但尚未用真实密码验证；如需要可再测。
2. **其余控车命令的实际执行（2026-12-18 05:38 实测）**：
   - `FIND_VEHICLE/OPEN`：TSP `SUCCEED`，轮询 `result.status=SUCCEED`（车辆实际响应）。
   - `LIGHT_FLASH/OPEN`：TSP 受理并返回 `operationId`，轮询得到 `VEH.HMI.0019 网络不佳`（车端拒绝/可能该车型不支持）。
   - `AC_CONTROL/OPEN`：TSP 受理并返回 `operationId`，轮询得到 `VEH.HMI.0099 车辆已启动，不能远控`。
   - 原因：实测时车辆处于**已启动/通电**状态，车端禁止远程控制（除寻车类）。**需车辆熄火/断电、门窗关闭并锁车后再逐条验证 `LOCK/UNLOCK`、`TRUNK`、`WINDOW`、`AC_CONTROL`**；届时可直接用 `node hq_sdk.js run/control` + `waitForControl`。
3. **轮询**：`pollControl()` 为 query 格式；旧命令返回 `VEH.CTRL.0006 操作超时` 属正常（命令已过期）。实际 App 还可能通过 MQTT 推送结果（H5 配置里有 `ctrlMqttPushEnable=true`、`ctrlPollingInterval=2000`、`ctrlFallbackPollingInterval=15000`）。
4. **远程充电**：`remoteChargeControl` 未真车验证。
5. **新能源车型**：`vctrl` 家族（`/vctrl/v1/controls/*` + `X-Vehicle-Id`/`rcToken`）未验证；当前账号 H5 燃油车不走该路径。
6. **目标语言**：当前 Node.js；需要 Python / Java-Kotlin / C# 可按同协议移植。
7. **第三方 APK 已知限制**：HongqiLINK 不做 token 自动刷新（只提示重新登录）；它按车型能力矩阵隐藏不支持的命令（H5 2021 不支持哨兵/空气净化/香氛），可作车型兼容参考（见 `hongqi-link-findings.md`）。

## 7. 安全与边界

- 证书/私钥/密码属于敏感资产；仅使用你自己合法获取的证书和账号，不要公开/提交。
- 控车涉及真实车辆；发送前确认车主许可与车辆支持。已验证的只有 `FIND_VEHICLE`。
- 本 SDK 覆盖云端账号 + 红旗 TSP2 车辆控制/只读接口；不包含蓝牙/数字钥匙（Ingeek/UAES）与车机互联。
- 第三方 APK 证据与协议对照见 `hongqi-link-findings.md`；官方 App 逆向细节见 `login-control-protocol.md`。
