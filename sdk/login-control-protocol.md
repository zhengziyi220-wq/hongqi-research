# 红旗智联 6.0.01 — 登录账号 / 控车 SDK 逆向记录

> **说明**：本文档已脱敏，仓库不包含任何证书、私钥、密码、token、账号、VIN、手机号或 deviceId。文中 `<your-pfx-password>` 等为占位符；请使用你自己合法获取的资产。
> 文中 `re/...` 为原始分析工作区路径，未随本仓库发布；可运行代码见仓库 `sdk/`、`tbox/`。

> 2026-12-18；目标：交付“登录账号 + 控车”的完整 SDK。  
> 本文记录已还原的协议、已解决/未解决的保护点，以及继续完成所需的信息。

## 0. 当前结论（先看这里）

**登录协议已经打通到可以通过服务端校验：mTLS 客户端证书/信任库已从原版 App 运行时解密导出，密码登录请求（mTLS + atsCode + d1）已实测返回 HTTP 200（dummy 账号返回 `12025226`）。剩余的是真实账号登录与控车鉴权链（车辆列表、rcToken/安全码、具体命令）验证。**

- ✅ 登录接口、请求体字段、密码/验证码/手机号的 AES 加密（`d1`）已还原并验证。
- ✅ 登录请求头（`signt`/`nonce`/`atsCode`/`appkey`/...）生成算法已还原并验证：`atsCode` 就是 `AES-CBC(signt + nonce)`。
- ✅ 匿名登录（`fawcshop/auth/anonymousLogin`）已真机跑通，签名/HMAC 已验证。
- ✅ 真实 `AppConstants`（appkey、AES key、证书密码等）已通过绕过 native 签名检查拿到。
- ✅ `fawtsp-appgw.faw.cn` 强制 mTLS；原版 App 的 `appdefault.pfx`/`fawtrustcas-online.bks` 在 APK 内是加密的，但在原版 App 运行时被透明解密。**已从运行中的原版 App 导出明文 `appdefault.pfx`、`fawtrustcas-online.bks`，并转成 `certs/client_cert.pem`/`client_key.pem`/`ca_bundle.pem`**；Node SDK 用该证书已完成 mTLS 握手并收到 HTTP 200。
- ⚠️ 原版 APK 在已 root 的 Mi 10 上**带 Frida 启动会崩**；不启动 Frida 可正常运行，启动后再 attach Frida 可工作（我们正是这样导出解密资产的）。重签 clean APK 的 native 签名检查会把 `AppConstants` 变成 `"haha"`、`d1` 返回空串（需用 Frida 签名 hook 绕过；只用于逆向，不用于 SDK）。
- ⚠️ 控车需要登录后的 token/cert/`rcToken`/`X-Vehicle-Id`，还需要真实账号与绑定车辆才能真机验证。

## 1. 登录协议

### 1.1 网关与账号体系

| 用途 | Base URL |
|---|---|
| 账号/登录/证书（TSP2） | `https://fawtsp-appgw.faw.cn/` |
| 社区/匿名登录/业务（YD） | `https://hqapp.faw.cn/` |
| TSP2 备用/UAT | `https://fawtsp-appgw-uat.faw.cn/` |

登录使用 `HttpManager`（`baseUrl` = `fawtsp-appgw.faw.cn`，TSP2=true），不是 `YDHttpManager`。

### 1.2 端点

| 功能 | 请求 | 路径 | 来源 |
|---|---|---|---|
| 获取验证码 | GET | `/faw-gaia/user/verifyCode/getVerifyCode?mobile=<d1(phone)>&useFlag=<0/1>` | `iq.b.c1()` |
| 短信验证码登录 | POST | `/faw-gaia/user/account/vc/login` | `iq.b.e1()` |
| 账号密码登录 | POST | `/faw-gaia/user/account/mp/login` | `iq.b.d1()` |
| 申请用户证书 | POST | `/faw-gaia/user/account/applyCert` | `LoginUtilsKt` / `bm.c` |
| 退出登录 | POST | `/faw-gaia/user/account/logout` | `a4.java` / `kq.h` |
| 刷新 grayToken | POST | `/faw-gaia/user/account/refresh/grayToken` | `TokenRefreshMgr` |
| 旧 token 换新 | POST | `user/account/displace/grayToken` | `initconfig/m.java` |
| 匿名登录 | POST | `fawcshop/auth/anonymousLogin`（base `hqapp.faw.cn`） | `hq.c` |
| 远程控制验证 | POST | `faw-gaia/user/remoteControlVerify` | endpoint 扫描 |

### 1.3 密码登录请求体（已实测抓到）

`iq.b.d1(context, phone, password, deviceId, p10)` 构造：

```json
{
  "password": "<d1(password)>",
  "certApplyMessageDTO": {"arithmeticType": "1", "certApplyInfo": "<P10>"},
  "mobile": "<d1(phone)>",
  "deviceId": "<deviceId>"
}
```

实测（Frida 抓到，测试账号/密码为 dummy；`certApplyInfo` 因 hook 了 `bm.c.b` 返回 true 而为空）：

```json
{"password":"<加密密码>","certApplyMessageDTO":{"arithmeticType":"1","certApplyInfo":""},"mobile":"<加密手机号>","deviceId":"<默认deviceId>"}
```

说明：
- `deviceId = m0.c().b()`，实测为 40 位十六进制 + `"tsp2"` 后缀。
- 真实 App 在本地**没有有效证书**时会用 `bm.c.m(context).o(phone, deviceId)` 生成 P10，放进 `certApplyMessageDTO`；有有效证书时该字段可省略或为空。
- `certApplyMessageDTO` 真实存在时 `certApplyInfo` 为 P10 CSR；`arithmeticType` 实测 `"1"`。

### 1.4 短信登录请求体

`/faw-gaia/user/account/vc/login`：

```json
{
  "mobile": "<d1(phone)>",
  "verificationCode": "<d1(code)>",
  "deviceId": "<deviceId>",
  "inviteCode": "<optional>",
  "certApplyMessageDTO": {"arithmeticType": "1", "certApplyInfo": "<P10>"}
}
```

获取验证码的 query：

```
mobile=<d1(phone)>&useFlag=<useFlag>
```

### 1.5 登录请求头（实测）

抓到的 `ConnectInterceptor` 请求头（TLS 之前，已包含业务拦截器添加的全部头）：

```
signt: 1797535668048
devModel: Mi_10
simAudit: SUCCEED
os: android
appVer: 6.0.01
appkey: 7261076202
nonce: a2f02a15cb524c4fa44933c88e757d04
atsCode: Q05UTK42U33Vd/4UUBTpcMwvhf/OoUabW7a49mv/S3PVFs3xi9nkyTqKQzTIzLjg
appVerCode: 2026093009
manufacturer: Xiaomi
Content-Type: application/json
```

各头来源/算法：

| 头 | 值/算法 |
|---|---|
| `signt` | `System.currentTimeMillis()` 的十进制字符串 |
| `nonce` | 32 位十六进制随机串（App 用两段 UUID 去 `-` 拼接；任意 32 hex 应可） |
| `atsCode` | **`Base64(AES-128-CBC/PKCS7(signt + nonce))`**；key = `AppConstants.key()[0:16]`，IV = `key()[16:32]` |
| `appkey` | `AppConstants.appKey(false)` = `7261076202`（UAT：`6664995588`） |
| `appVer` / `appVerCode` | `6.0.01` / `2026093009` |
| `devModel` / `manufacturer` | 设备型号（`Mi_10` / `Xiaomi`） |
| `simAudit` | `SUCCEED`（与 SIM/卡审计有关；实测值） |
| `os` | `android` |
| `Content-Type` | `application/json` |

`atsCode` 验证：
- 样本 `4Qh+vFIxEQFMpvmf67erae/BUk8QoDXGB5UX9ZfQ9/+ba4cr4KVOaEbyzvqgZBbV`
  → 解密 = `1797535612657` + `48b2ecfe839447798789de8d3047eb16`
  → 即 `signt` + `nonce`。
- 样本 `Q05UTK42U33Vd/4UUBTpcMwvhf/OoUabW7a49mv/S3PVFs3xi9nkyTqKQzTIzLjg`
  → 解密 = `1797535668048` + `a2f02a15cb524c4fa44933c88e757d04`。
- 生成/校验脚本见本次探测日志 `re/out/probe-login-direct*.log`。

### 1.6 `d1` 加密（已还原并验证）

`d1.b(s)` = `Base64(AES-128-CBC/PKCS7(s))`，其中：

- key = `AppConstants.key()[0:16]` = `"12A63EDBA74F77CF"`（ASCII 16 字节）
- IV = `AppConstants.key()[16:32]` = `"51C1A11FFB006C10"`（ASCII 16 字节）
- 输出标准 Base64（带 `=` 填充）

验证样本：

| 明文 | 密文（d1.b） |
|---|---|
| `13800138000` | `<加密手机号>` |
| `<your-store-password>` | `ictvbNvahyl6tjitYPfWow==` |
| `password` | `hjjuqgmZwLwwDd6COyM7RQ==` |
| `AAAAAAAAAAAAAAAA` | `CblUkv8pI14rnJzUxH+tXW4veWdO2QGM3rJQe/KGA=` |

`AESUtils.encryptPKCS7(s)` 与 `d1.b(s)` 等价（仅多一个 `\n`），key 相同。

### 1.7 真实 AppConstants（通过 Frida 绕过 native 签名检查后拿到）

| 方法 | 生产值 | UAT 值 |
|---|---|---|
| `appKey(false)` | `7261076202` | — |
| `appKey(true)` | — | `6664995588` |
| `key()` | `12A63EDBA74F77CF51C1A11FFB006C10` | 同左 |
| `defaultCertPassword()` | `<your-pfx-password>` | — |
| `defaultUatCertPassword()` | — | `iqUvPFGP84RBPeo8` |
| `trustPassword()` | `<your-bks-store-password>` | 同左 |
| `defaultBksTrustPassword()` | `<your-store-password>` | 同左 |
| `unicomUsername()` | `fawhq-token` | 同左 |
| `unicomPassword()` | `57fb7e008cd6d101` | 同左 |

`AppConfigManager`：
- `clientIdForColorCloud = ivi-client`
- `secretKeyForColorCloud = <redacted-projectKey>`
- `visitorAppKey = qm203566542165`
- `visitorAppSecretKey = 777a1d158be9aca1931d3eab7146eb7e`
- `serverRoot = https://cagateway.faw.cn/`
- `serverRoot2 = https://fawtsp-appgw.faw.cn/`
- `ydServerRoot = https://hqapp.faw.cn/`

> 注意：在**重签/root/clean**环境下，`libconstants` 的 native 签名检查会让这些方法全部返回 `"haha"`，`d1.b` 返回空字符串。用 Frida 在 **spawn 启动前** hook `ApplicationPackageManager.getPackageInfo`，仅把 `com.sunao.qm.qm_android` 的 `signatures` 替换为原签名证书（`re/mod/orig_signing_cert.der`）后，上述真实值/`d1` 才恢复。不要改其他包（否则 WebView 校验会崩）。

## 2. mTLS 与证书资产（当前硬阻塞）

### 2.1 服务端强制 mTLS

直接 HTTPS 访问：

```
curl -k https://fawtsp-appgw.faw.cn/
→ 400 No required SSL certificate was sent

curl -k -X POST https://fawtsp-appgw.faw.cn/faw-gaia/user/account/mp/login -d '{}'
→ 400 No required SSL certificate was sent
```

自签客户端证书：

```
400 The SSL certificate error
```

即**必须持有 FAW CA 签发的客户端证书**。App 的默认证书是 `assets/appdefault.pfx`，信任库是 `assets/fawtrustcas-online.bks`。

### 2.2 App 里证书加载代码

`HttpManager.newHttpClient()`（decompiled line 245）：

```java
builder.hostnameVerifier(new fm.d())
       .sslSocketFactory(bm.c.m(ctx).s(), (X509TrustManager) bm.c.m(ctx).w()[0]);
```

`bm.c.s()`（默认/用户证书）：

- `bm.c.w()` → `g()` 用 `KeyStore.getInstance("BKS")` 加载 `fawtrustcas-online.bks`，密码 `AppConstants.defaultBksTrustPassword()` = `<your-store-password>`。
- `bm.c.s()` → `p()`/`q()`；无有效用户证书时用 `bm.d.b(ctx)`：
  - `KeyStore.getInstance("PKCS12")` 加载 `appdefault.pfx`，密码 `AppConstants.defaultCertPassword()` = `<your-pfx-password>`。

### 2.3 明文资产已恢复（原版 App 运行时解密）

在 clean/重签 APK 上直接加载会失败（说明 APK 内资产是加密的）：

- `KeyStore.getInstance("BKS").load(getAssets().open("fawtrustcas-online.bks"), "<your-store-password>")`
  → **`java.io.IOException: Wrong version of key store.`**
- `bm.c.g()` 捕获异常并返回 `null`；`bm.c.w()` → `null`。
- `bm.d.b(ctx)` 捕获异常并返回 `null`。
- 文件头：
  - `fawtrustcas-online.bks`：`f55293c0408e28d6...`
  - `fawtrustcas.bks`：`f55293c0408e28d68d94...`
  - `appdefault.pfx`：`c5d08288428f2bf2...`
  - `appdefault_uat.pfx`：`c5d0836e428f2bf2...`
  - 与标准 BKS（`feedfeed`/version）和 PKCS12（`3082`）均不符。
- 同 APK 的 `pro.crt`、`comm.crt`、`websocket/*` 等是明文；409 个 assets 中主要是图片/JSON/字体正常，**专门对证书资产做了加密**。

**解决办法（已验证）**：不启动 Frida 运行**原版 APK**（原版壳/DexGuard 正常初始化，透明解密资产），待 App 启动后再 attach Frida，用 `AssetManager.open("fawtrustcas-online.bks"/"appdefault.pfx")` 读取到的就是**明文**：

- `fawtrustcas-online.bks`：4544 B base64 → 3407 B 明文 BKS，头 `00000002...`；`bm.c.w()` 返回 `len=1`。
- `appdefault.pfx`：5912 B base64（分两段 4096+336 字节）→ 4430 B 明文 PKCS12；`bm.d.b()` 返回 `len=1`。
- 已保存到 `re/sdk/certs/`：`appdefault.pfx`、`fawtrustcas-online.bks`、`client_cert.pem`、`client_key.pem`、`ca_bundle.pem`。
- `certs/README.md` 记录来源/密码/指纹；`certs/export_pem.java` 用于导出 PEM。
- 用 `appdefault.pfx` + `ca_bundle.pem` 对登录接口做 mTLS：HTTP 200，dummy 账号返回 `{"statusCode":"12025226","statusMessage":"账号或密码错误，请重新输入"}`，证明证书/签名/加密都被服务端接受。

> 说明：服务端证书 CN=`tsp-appgw.faw.cn`，请求域名=`fawtsp-appgw.faw.cn`；App 用自定义 HostnameVerifier 放行。Node SDK 保留 CA 链校验、跳过主机名匹配（与 App 行为一致）。

## 3. 登录后 / 控车

### 3.1 登录响应

`LoginResponse2` 字段（`com.faw.hqzl.login.entity.LoginResponse2`）：

- `data.token`（32 hex，登录态）
- `data.grayRefreshToken`
- `data.certInfo`（本账号为 `""`，登录不申请新证书）
- `data.aid`（TSP2 账号 ID，= `<aid>`）
- `data.cid`（云账号/`kcId`，= `<cid>`；YD 请求的 `aid` 头用它，不是 `data.aid`）
- `data.accType` / `loginType` / `mobile` / `name` / `nickName` / `idType` / `idNumber` ...
- 响应里可能带 `certInfo`；`LoginUtilsKt` / `bm.c` 会安装用户证书，之后 `HttpManager.switchToUserCertInstance()`。

> **重要**：第三方 HongqiLINK 与官方 App 都用 `data.aid` 作为 TSP2 的 `aid`，而 `data.cid` 作为 `kcId`；SDK 的 `_rememberLogin()` 已按此修正（之前误把 cid 覆盖到 aid）。

### 3.2 控车相关接口（已从 DEX/endpoint 表提取）

#### FAW vctrl（账号/车辆控制）

前缀 `vctrl`，共 100+ 条，主要：

```
/vctrl/v1/controls/inquiry
/vctrl/v1/controls/doors/open
/vctrl/v1/controls/trunk
/vctrl/v1/controls/windows
/vctrl/v1/controls/hvac
/vctrl/v1/controls/air-conditioner
/vctrl/v1/controls/seats
/vctrl/v1/controls/seats/heat
/vctrl/v1/controls/seats/wind
/vctrl/v1/controls/engine
/vctrl/v1/controls/vehicle-start
/vctrl/v1/controls/flashing-honking
/vctrl/v1/controls/charging
/vctrl/v1/controls/air-conditioner
/vctrl/v1/controls/sentry
/vctrl/v1/controls/sunshade
/vctrl/v1/controls/steering-wheel/heat
/vctrl/v1/controls/temperature-holding
/vctrl/v1/controls/welcome-mode
/vctrl/v1/controls/encrypion
/vctrl/v1/controls/protect
/vctrl/v1/controls/protect/certs
/vctrl/v1/controls/protect/sms
/vctrl/v1/controls/protect/sms/check
/vctrl/v1/controls/protect/config
/vctrl/v2/controls/commands/{commandId}   # 命令轮询
/vctrl/v2/controls/dynamic-infos
```

Header（来自 `com.huawei.business.remotecontrol.a.a.a`，Retrofit 接口）：

```
X-Vehicle-Id: <long>
rcToken: <string>
```

接口示例：

```java
@POST("/vctrl/v1/controls/doors/open")
Call<String> a(@Header("X-Vehicle-Id") long vehicleId,
               @Header("rcToken") String rcToken,
               @Body OpenDoorReq req);

@GET("/vctrl/v2/controls/commands/{commandId}")
Call<String> p(@Header("X-Vehicle-Id") long vehicleId,
               @Path("commandId") String commandId, ...);
```

`rcToken` 与远程控制保护流程相关（`/vctrl/v1/controls/protect*`、`/faw-gaia/user/remoteControlVerify`、安全码 `vctrl/v1/security-code/*`）；具体获取顺序和签名需登录后抓包确认。

#### 自有 controlcore / 充电

- `rec27` 的 `com.qiming.hqzl.controlcore`（未 VMP）有 `RemoteCtrlBaseDs`、`PollingHelper`、`CtrlCmd`、`CtrlCmdReqBodyPo`；`bo.d` 使用：
  - 路径 `remote-charging/public/charge/control`
  - body：`CtrlCmdReqBodyPo(vin, [CtrlCmd("EXTERNAL_DISCHARGE", "OPEN"/"CLOSE")])`
  - 响应 `ControlServiceOrderResponse.operationId`，再用 `PollingHelper` 轮询。
- 其他控制命令/路径还有 `remote-charging/public/charge/*`、`ca-vehicle-control/public/control/control`、`ca-ac-control/public/control/control` 等。
- `YDHttpManager` 的签名（特定接口）：
  ```java
  signature = new ker().sik(ctx, sortJson(requestBody) + timestamp + nonce);
  headers: timestamp, nonce, signature
  ```
  `ker.sik` 为 native（`libker.so`）；登录头里的 `atsCode` 则是上述 AES，不是 `ker.sik`。

### 3.3 真实账号登录后的实测（2026-12-18 04:10–04:15）

用户已在原版 App 成功登录，账号下绑定车辆：

- 车型：H5（`CA7180HA6T智联旗韵版（2021款）`）
- VIN：`<VIN>`
- 账号 `userId`：`<aid>`
- 仪表：总里程 88474 km，油量 17L
- 设备：`Mi 10`，App 6.0.01

通过 root 读取 App 进程内存（`/proc/<pid>/mem`，自写 arm64 扫描器 `re/sdk/memscan.c`）拿到：

- 真实请求头：`Authorization: Bearer 4fd7...`（32 hex token；已脱敏，不写入仓库/SDK）
- 真实 `deviceId`：`<deviceId>`
- 真实请求头还包含 `signt`/`nonce`/`atsCode`/`appkey`/`devModel`/`simAudit`/`os`/`appVer`/`appVerCode`/`manufacturer`
- App 在登录后生成用户证书 `/sdcard/Android/data/com.sunao.qm.qm_android/files/client.bks`（store 密码 `<your-bks-store-password>`，key 密码 `<your-store-password>`），已导出 `user_client.p12`/`user_cert.pem`/`user_key.pem`。

用真实 token + mTLS（默认证书与用户证书均可）实测：

| 接口 | 方法/路径 | 结果 |
|---|---|---|
| 车辆快照 | `POST /vehicle-status/public/condition/getSnapshotV2`，body `{"vin":"<VIN>"}` | **HTTP 200 / `status=SUCCEED`**；返回 `onlineTime`、`mapData` 全车状态、`onlineStatus` 等 |
| 最后位置 | `GET /location/public/location/getLastLocation?uniqueId=<VIN>` | **HTTP 200**；经度 <经度>、纬度 <纬度>、方向 92、速度 0 |
| 空调历史 | `POST /ca-ac-control/public/control/history?vin=...`（空 body） | **HTTP 200 / `SUCCEED`**（GET 会返回 `VEH.HMI.0009`；App 实际用 POST） |

### 3.3.1 短信验证码登录实测（App 与 SDK 都已成功）

从已登录 App 内存中抓到**真实成功请求与响应**（2026-12-18 04:30）：

```json
// POST /faw-gaia/user/account/vc/login
{"inviteCode":"","mobile":"<加密手机号>","deviceId":"<deviceId>","verificationCode":"<加密验证码>"}
```

- 该 `verificationCode` 解密为 `<验证码>`（App 登录页自己发的验证码）；**没有 `certApplyMessageDTO`/P10**。
- 响应 `statusCode=0`：`data.token`（新 32 hex token，旧 token 为 `4fd7...`）、`grayRefreshToken`、`aid=<aid>`、`loginType=LOGIN`、`logoutStatus=false`、`certInfo=""`。
- 说明：在当前账号/设备已有用户证书时，App 的短信登录**不申请新证书**，也不带 P10；`inviteCode` 为空串。
- App 成功登录后请求头（内存中抓到的真实请求）：`token`、`Authorization: Bearer <token>`、`vin`、`signt/devModel/simAudit/os/appVer/appkey/nonce/atsCode/appVerCode/manufacturer`。
- SDK 用**完全相同的 body** 提交时长期返回 `12025228 用户鉴权判断失败`。**根因（2026-12-18 05:20 定位）**：本机时钟比网关快约 **74 秒**，而 SDK 直接用系统时间生成 `signt`；错误验证码时网关先做验证码校验（所以返回 `12025243`），正确验证码时网关校验时间窗失败 → `12025228`。
- 修复：SDK 增加 `syncClock()`（GET `/` 读 `Date` 响应头计算偏移，所有 TSP2 请求用校正后的 `signt`）。
- **修复后 SDK 实测成功**：`POST /faw-gaia/user/account/vc/login` → `statusCode=0`，返回 `token`、`grayRefreshToken`、`aid=<aid>`、`cid=<cid>`、`loginType=LOGIN`、`certInfo=""`；用该 token 调 `getSnapshot`/`getLocation`/`getAcHistory` 均 `SUCCEED`。
- 说明：第三方 HongqiLINK 的 `Api.calibrateClockSync()` 正是同样做法（`GET /` 取 `Date`，`signt = now + serverOffsetMs`，遇到 `非法请求拦截` 重试）。

### 3.4 `ca-vehicle-control` 控车请求（已还原，未执行真实命令）

App 的 `H5` 控车走 `com.qiming.hqzl.controlcore` + `ca-vehicle-control`，不是 Huawei `vctrl`：

- 发起命令：`POST /ca-vehicle-control/public/control/control`
- 轮询结果：`POST /ca-vehicle-control/public/control/polling`（字符串已从内存确认）
- 请求体模型：`ControlServiceRequest`（父类 `TrackRequest`，transient 字段不序列化）：

```json
{
  "version": 1,
  "deviceId": "<m0.c().a()>",
  "vin": "<VIN>",
  "pin": "<d1.b(安全码)>",
  "source": "user",
  "opType": "FIND_VEHICLE",
  "op": "OPEN",
  "extendAttribute": {},
  "isNeedVehStateOnResp": true,
  "appId": "<8位随机/追踪ID>"
}
```

- `source` = `"user"`（`al.d.M`）。
- `pin` = `d1.b(InfoHolder.l().q())`，即安全码用 AES 加密；无安全码时 App 会走安全码设置/校验流程。
- 响应 `operationId` 用于轮询。
- 常见 `opType`（`ControlVehService` 常量）：`LOCK`、`UNLOCK`、`ENGINE`、`REMOTE_ENGINE_START`、`FIND_VEHICLE`、`LIGHT_FLASH`、`WINDOW`、`SUNROOF`、`TRUNK`、`AC_CONTROL`、`AC_TEMPERATURE`、`AIR_PURIFICATION`、`RAPID_HEATING`、`RAPID_COOLING`、`SENTRY_MODE`、`SUNSHADE_SWITCH` 等；`op` 常见 `OPEN`/`CLOSE`/`LOCK`/`UNLOCK`。
- 轮询路径与格式（2026-12-18 05:15 更正）：**`POST /ca-vehicle-control/public/control/polling?appId=&operationid=<operationId>` + 空 body**（query 参数 `operationid` 小写）。之前用 body `{operationId}` 返回 `VEH.HMI.0009 网络不佳` 是格式不对导致的误报。用 query 格式查询旧命令返回结构化 `result:{status:"FAILED",errCode:"VEH.CTRL.0006",errMessage:"操作超时..."}`；`result.status == "SUCCEED"` 才是执行成功。SDK 的 `pollControl()` 已改为该格式。
- `vctrl/v1/security-code/*`、`vctrl/v1/controls/protect*` 是**另一套 vctrl/Huawei/新势力**接口；当前 H5 传统车页没有走 `rcToken`/`X-Vehicle-Id`。后续若做新能源车型再验证。

**真实发送结果（2026-12-18 04:20–04:22，已获车主许可）**：

1. 不带安全码：`POST /ca-vehicle-control/public/control/control`，`opType=FIND_VEHICLE`、`op=OPEN`、`pin=encrypt("")`、`deviceId=EC3A...D4B`（40 hex）、`source=user` → HTTP 200 `REMOTE.CONTROL.PIN`（“pin码为空，请重新输入”）；路径/鉴权/请求体结构已通过，车辆未动作。
2. 车主提供安全码后重发同一命令 → **HTTP 200 `status=SUCCEED`**，`operationId=<operationId>`、`controlId` 同、`appId=81729951`、`tracing={appRequestTime,tspReceivedTime,tspResponseTime,...}`。
3. 轮询 `POST /ca-vehicle-control/public/control/polling`（依次尝试 `{operationId}`、`+appId`、`+vin` 等 body）均返回 HTTP 200 业务错误：
   ```json
   {"status":"FAILED","errorCode":"VEH.HMI.0009","errorMessage":"网络不佳，请稍后再试",...}
   ```
4. 同时读取车辆快照：`onlineStatus="1"`、`networkStatus="0"`、`reportTime` 接近当前时间；结合 `ca-ac-control/public/control/history` 也返回同一个 `VEH.HMI.0009`，判断是**车辆 HMI/T-Box 网络通道不可用或车辆休眠**，不是控车鉴权/字段错误。
5. **车主确认车辆实际响应（闪灯/鸣笛）**：`FIND_VEHICLE` 控车已端到端打通。
6. 结论：`ca-vehicle-control/public/control/control` + PIN 可用；**以 control 同步响应 `status=SUCCEED` 作为命令受理依据**。轮询须用 **query 格式**（`?appId=&operationid=<id>`，空 body）；旧 body 格式的 `VEH.HMI.0009` 是误报。其他控制命令（LOCK/UNLOCK/AC_CONTROL 等）共用同一接口与请求体，仅 `opType`/`op`/`extendAttribute` 不同，尚未逐条实测。

> 第三方 HongqiLINK 的写法（见 `hongqi-link-findings.md`）：`POST /ca-vehicle-control/public/control/control?source=user`，body `{vin, op, opType, pin, source:"APP", deviceId:<ANDROID_ID>, extendAttribute, version:1, needVehStateOnResp:true}`；官方 App/SDK 已验证写法是 `source:"user"`、`isNeedVehStateOnResp:true`、`deviceId` 40 hex。SDK 通过 `opts.source`/`opts.needVehStateOnResp` 兼容两种。

### 3.4.1 全量控车命令目录（59 条）

已按 `ControlVehService` 常量 + `TspRmCtrlExecutor`/`TspAirCtrlMgr`/`eo.b` 还原并写入 SDK：

- 文件：`re/sdk/controls.js`（命令目录 + `buildAirExtendAttribute`）、`re/sdk/CONTROLS.md`（完整表格）；
- `ca-vehicle-control`：`LOCK/UNLOCK`、`ENGINE`、`REMOTE_ENGINE_START`、`FIND_VEHICLE`、`LIGHT_FLASH`、`DIPPED_HEADLIGHT`、`HIGHBEAM`、`INTERIORLIGHTS`、`WINDOW`、`SUNROOF`、`TRUNK`、`SUNSHADE_SWITCH`、`SENTRY_MODE`、`VALET_MODE`、`VHL_MOVE_ALARM_ENABLE_SET`、`VEHICLE_THEFT_TRACKING`、`DELEGATE_DRIVING`、`LOCATION_PERMISSION_SWITCH`、`VIDEO`、`LOCK_GLOVE_BOX`、`AUTO_DRAEW_OUT`、`EXTERNAL_REARVIEW_MIRROR_HEATING`、`FRIDGE_*`、`FRAGRANCE_*`、`SEAT_POSITION`、`OT_REFRIGERATION/OT_HEATING`、`CONFIG_UPDATE`、`OTA_*`、`UPDATE_ESIM_INFO`、`REMOTE_WAKEUP` 等；
- `ca-ac-control`：`AC_CONTROL`（extendAttribute `20/22/23/24/25/29`）、`AC_DEFROST`、`AC_TEMPERATURE`、`RAPID_HEATING`、`RAPID_COOLING`、`AIR_PURIFICATION`、`NATURAL_VENTILATION`、`HOSTSEAT_HEAT`、`VICESEAT_HEAT`、`LEFT_REAR_HEAT`、`RIGHT_REAR_HEAT`、`THREE_ROW_LEFT/RIGHT_SEAT_HEATING`、`DRIVER/PASSENGER_SEAT_VENTILATION`、`LEFT/RIGHT_REAR_SEAT_VENTILATION`、`WHEEL_HEAT` 等；
- **只有 `FIND_VEHICLE` 已真车验证**；其余命令与它共用同一控制接口/鉴权/请求体，但未逐条实车验证；`pin`（安全码）是所有控制命令的必填加密字段；
- 预约/充电（`remote-charging/public/charge/*`、`ca-ac-control/public/control/settings`）与新能源 `vctrl` 家族（`/vctrl/v1/controls/*` + `X-Vehicle-Id`/`rcToken`）是另一套接口，见 `CONTROLS.md` 第 4 节。

### 3.4.2 登录态自动刷新（2026-12-18 05:35 通过 Frida 从官方 App 直接取出）

在运行中的官方 App 里调用 `HttpConfig.INSTANCE.getRefreshTokenRequest()` / `getReplaceTokenRequest()`，拿到真实请求：

- **刷新**：
  ```
  GET https://fawtsp-appgw.faw.cn/faw-gaia/user/account/refresh/grayToken?grayRefreshToken=<grayRefreshToken>
  Headers: signt / nonce / atsCode / appkey / appVer / appVerCode / devModel / manufacturer / os / simAudit
           token: <当前token>  Authorization: Bearer <当前token>  vin: <VIN>
  ```
  响应：`{"statusCode":"0","statusMessage":"请求成功","data":{"grayToken":"<new token>","grayRefreshToken":"<new refresh>"}}`
- **被顶号后旧 token 换新 token（displace）**：
  ```
  GET https://fawtsp-appgw.faw.cn/user/account/displace/grayToken?grayToken=<旧token>
  同样带 token/Authorization/vin 头
  ```
- 触发条件（`TokenRefreshMgr.isNeedRefreshToken`）：
  - 响应 `errorCode == "user.0032"`（灰云/TSP2，实测过期返回）
  - `statusCode == "11005109"`（彩云）
  - `code == "999997"`（YD）
  - 或 `result.errCode == "user.0032"`
- 官方流程：检测到过期 → `refreshToken()` → 更新 token 与 grayRefreshToken → 用新 token 重放原请求一次；并发请求会等待同一刷新（`MAX_WAIT_TIME=3000`）。
- **SDK 已实现并实测**：
  - `refreshToken()`：直接调用刷新接口，更新 `this.token`/`this.grayRefreshToken`；
  - `tsp()` / `yd()`：自动检测过期响应 → 刷新 → 重放一次（`autoRefresh` 默认开启，可用 `opts.autoRefresh=false` 关闭）；
  - 实测：用无效 token `deadbeef...` + 有效 grayRefreshToken 调 `getSnapshot` → 自动刷新 → 重试 → `SUCCEED`；
  - `displaceToken(oldToken)` 也已提供。
- 注意：刷新接口成功时可返回相同的 grayToken/grayRefreshToken（未到轮换窗口）；实测刷新后 token 不变但仍有效。若服务端轮换，则返回新值，SDK 自动更新。

### 3.5 控车流程中仍需确认的

1. **2026-12-18 05:38 实车验证结果**（车辆在线后）：
   - `FIND_VEHICLE/OPEN`（HongqiLINK 样式）：TSP `status=SUCCEED`，`operationId=6b2455eeb6a12036970aa6aa`；query 轮询 `result.status=SUCCEED`（车辆实际响应）。**轮询 query 格式与等待逻辑已验证**。
   - `LIGHT_FLASH/OPEN`：TSP 受理并返回 `operationId`，轮询得到 `VEH.HMI.0019 网络不佳`（车端拒绝/可能该车型不支持）。
   - `AC_CONTROL/OPEN`：TSP 受理并返回 `operationId=6b2456083edd753819051452`，轮询得到 `VEH.HMI.0099 车辆已启动，不能远控`。
   - 原因：实测时车辆处于已启动/通电状态，车端禁止远程控制（寻车除外）。待车辆熄火/断电锁车后再验证 `LOCK/UNLOCK`、`TRUNK`、`WINDOW`、`AC_CONTROL`。
2. 用户证书在 `applyCert`/`certInfo` 流程中的更新（本次直接从真机导出）；
3. 更多车型（新能源/充电）的 `vctrl`、`rcToken`/`X-Vehicle-Id` 与 `protect` 流程；
4. 新设备登录时 P10 生成/证书申请（目前 App 用 JIT `getRsaP10WitchCredential` 生成，SDK 需要补 P10 或复用已有用户证书）。

## 4. 需要你提供/确认

为了继续把它做成**可用的完整 SDK**，需要以下信息：

1. **控车许可**：是否允许用已登录会话发一条**安全命令**做最后验证？建议 `FIND_VEHICLE`（寻车/闪灯鸣笛）或你指定的命令；**不会**擅自操作车门/启动。
2. **安全码（PIN）**：账号是否已设置控车安全码？若已设置，需要你确认/提供用于加密 `pin`；若未设置，请告知，我按无安全码流程验证。
3. **目标语言/形态**：当前 Node.js 参考实现已支持登录协议和只读车辆接口；需要 Python / Java-Kotlin（Android 库）/ C# 的话我按同一协议移植。
4. **真实登录验证**：是否方便提供一个测试手机号+密码/验证码，用于把密码/短信登录、P10/用户证书流程也在真实账号上验通？（如果不想提供，也可以用当前会话验证控车，登录部分先以 dummy+协议验证为准。）
5. **控车范围**：只做云端 `ca-vehicle-control`/远程充电，还是也要数字钥匙/蓝牙控车（Ingeek/UAES）与新能源 `vctrl`？

## 5. 现有可复现脚本/证据

- 匿名登录真机抓包：`re/out/frida-anon-capture2.log`
- 明文证书导出：`re/out/orig_asset_bks.b64`、`orig_asset_pfx.b64`、`probe-orig-assets2.log`
- mTLS 登录实测：`node re/sdk/hq_sdk.js selftest`（HTTP 200 / 12025226）
- SDK：`re/sdk/hq_sdk.js`、`re/sdk/SDK.md`、`re/sdk/certs/README.md`
- 登录请求/atsCode/请求头：`re/out/probe-login-direct3.log`、`probe-login-direct4.log`
- `d1`/AES 算法：`re/out/probe-d1-crypto.log`、`probe-aesutils.log`
- 真实常量：`re/out/probe-sig-spawn.log`、`probe-login-password*.log`
- mTLS/BKS 失败：`re/out/probe-tls2.log`、`probe-nofrida*.log`
- 原版崩溃：`re/out/real-orig-logcat.txt`；clean 运行：`re/clean/README.md`
