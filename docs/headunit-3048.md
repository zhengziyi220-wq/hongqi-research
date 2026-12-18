# 红旗 3048 车机包分析（D:\Work\3048）

> **仓库路径说明**：本文中 `D:\桌面\...`/`re\...` 等为原始分析工作区路径，未随本仓库发布；反编译产物/原始包不在仓库内。

> 分析日期：2026-12-18；只读分析，未修改 `D:\Work\3048` 内任何文件。
> 目的：判断车机包内有哪些云/T-Box/证书/密钥线索，以及能否据此“换掉官方云”。
> 证据路径如无特别说明，均相对 `D:\Work\3048\`。

## 0. 结论（先看这里）

1. **这是红旗 3048 项目的车机（IVI）整包**：Renesas G6SH（R-Car，Android 9），1280×1600，含 boot / system / vendor / product / dtb / vbmeta / `payload.bin`，以及此前多轮改包产物（`build/`、`dist/`、`work/`）。
2. **车机有自己的一套云（IVI TSP），但和手机 App 的控车云不是同一条链路**：
   - 车机 → `fawivi-*`（`fawivi-gw-public.faw.cn:63443` 等），`QisiTspService` 里的 `clientId=ivi-client` + `projectKey`，用 HMAC-SHA256 / Bearer token；
   - 手机 App/控车 → `fawtsp-appgw.faw.cn` 的 `ca-vehicle-control`（TSP2），由 T-Box 执行；**车机包内没有 `ca-vehicle-control`/`vctrl`/`fawtsp-appgw` 任何引用**；
   - 所以：**换掉车机的官方云（IVI 云）在理论上可研究；换掉“控车云”不行，控车必须经过 T-Box。**
3. **车机里没有 T-Box 固件、没有 T-Box 客户端证书/私钥、没有一汽 TSP 服务端私钥**；`asssets/tsp.cer`、`tsp_release.cer` 是 **长城汽车 GWM 的公网服务端证书**，来自 `PlatformAdapter` 里遗留的 GWM UDIS 上传服务，且已过期，**不是红旗 T-Box 密钥**。
4. **T-Box 是独立 ECU**，与车机通过内部以太网/VLAN 相连（T-Box `172.20.4.2`，车机 `172.20.4.3`）。T-Box 的云连接配置在 T-Box 固件里：`telematics*.ini` 的 server/ip/port 是密文（JIT 密钥槽 `aesKeyID=5` 等），`jitconfig.ini` 只给槽位 ID 与 `org=tsp.cer`，实际证书/私钥在 T-Box 安全存储/运行时；**要动控车链路必须拿到 T-Box 固件/设备权限。**
5. 工作区里已有一份旧分析：`D:\GongJu\.tmp\tbox_fw\`（2026-11-15，HSAE HS5 平台 T-Box 固件），包含 `Telematics`/`TboxDbusCore`/`libJITIVI.so`、`telematics*.ini`、`jitconfig.ini`、DBus 等细节。如果这不是 3048 对应的 T-Box，请告诉我；它和 3048 车机包可以互补。

## 1. 包概况

| 项 | 值 |
|---|---|
| 系统 | Android 9（`ro.build.version.sdk=28`） |
| 平台 | Renesas `G6SH-r8a7796`（`ro.product.name=g6sa_c100`） |
| 版本 | `ro.build.display.id=C100_NV3333_02_30.40_260602_D`；`ro.build.date=2026-06-02`；`product/etc/version.txt=01.05.1000.20251228230526emmcC100Active` |
| 屏幕 | 1280×1600，density 160（见 `.workbuddy/memory/MEMORY.md`） |
| 分区 | system/product/vendor ext4；boot/dtbo/vbmeta；`payload.bin` 2 GB；dtb/bootloader/cr7rvc 镜像；`config/parts_info` 只登记 6 个分区（boot/dtbo/vbmeta + 3 个 ext4） |
| 应用 | 84 个 APK（product/app 下 Qisi*、DesaySV*、SV* 系列）；核心：`QisiTspService`、`QisiAccountService`、`QisiAccountApp`、`QisiVehicleSetting_cid`、`SVTBox`、`PlatformAdapter`、`DesaySVCarLan`、`QisiMultiModalService` |
| 签名 | 系统 APK 统一 `CN=IVI-App-SignCA, O=FAW-HQ, C=CN`（SHA-256 `58:88:CC:27…:39`）；**私钥不在包内** |
| 已存在改包 | `build/`（cluster_ignition、music_lazy_v1..v6、sogou_ime、stability、kitsune、magisk…）、`dist/` 多个交付包；这些是后加改动，做逆向基准时请以 2026-11-15 解包出的 `boot/system/vendor/product` 或原始 `payload.bin` 为准 |

## 2. 车机云（IVI TSP）

### 2.1 核心组件

- `product/app/QisiTspService/QisiTspService.apk`：包名 `ltd.qisi.tspservice`，`versionName=20251228-230526`，`versionCode=4852`；提供 AIDL 服务 `ltd.qisi.tspservice.HQTspService`（`com.hq.service.ACCESS_TSP_SERVICE`）；代码在 `oat/arm64/QisiTspService.vdex`，APK 内无 dex。
- `product/app/QisiAccountService/QisiAccountService.apk`：账号登录/token 服务；接口路径含 `auth/userLogin`、`auth/token`、`auth/token/refreshToken`、`auth/user/userInfo`、`auth/vehicle/activationInfo` 等（从 vdex 字符串提取）。
- `PlatformAdapter.apk`（`com.desaysv.ivi.adapterservice`）：平台适配层，含 `SvTboxService`（T-Box 状态/信号/开关）等；**不含控车 API**。
- `system/system/app/PlatformAdapter/PlatformAdapter.apk` 签名：`CN=IVI-App-SignCA, O=FAW-HQ`。

### 2.2 IVI 云环境（`work/tspservice/jadx_out/sources/w/a/f/v/c.java`）

四套 EnvironmentInfo：

| 环境 | Base URL | APN3 | AIGW/ONLINEKEY | MQTT/Push | clientId / projectKey |
|---|---|---|---|---|---|
| dev | `https://ivi-sit-public.faw.cn/` | `https://ivi-sit-public-apn3.faw.cn/` | `https://ivi-sit-public.faw.cn/` | `ssl://fawtsp-mqtt-public-dev.faw.cn:8883`；`https://fawtsp-mqttapi-public-dev.faw.cn/register/dev` | `ivi-dev-client` / `f3d831a35072eab3ae983d231988d863` |
| sit | `https://fawivi-gw-sit.faw.cn:63443/` | `https://fawivi-gw-public-sit-apn3.faw.cn:63443/` | `https://fawivi-aigw-sit.faw.cn:63400/` | `ssl://fawtsp-mqtt-public-sit.faw.cn:8883`；`https://fawtsp-mqttapi-public-sit.faw.cn/register/dev` | `ivi-sit-client` / `f3d831a35072eab3ae983d231988d863` |
| uat | `https://fawivi-gw-public-uat.faw.cn:63443/` | `https://fawivi-gw-public-uat-apn3.faw.cn:63443/` | `https://fawivi-aigw-public-uat.faw.cn:63400/` | `ssl://fawtsp-mqtt-public-uat.faw.cn:8883`；`https://fawtsp-mqttapi-public-uat.faw.cn/register/dev` | `ivi-uat-client` / `e06560ba5f9190253de2e39a094fc8a9` |
| **pro** | **`https://fawivi-gw-public.faw.cn:63443/`** | `https://fawivi-gw-public-apn3.faw.cn:63443/` | `https://fawivi-aigw-public.faw.cn:63025/` | `ssl://fawtsp-mqtt-public.faw.cn:8883`；`https://fawtsp-mqttapi-public.faw.cn/register/dev` | `ivi-client` / **`<redacted-projectKey>`** |

其余 pro 地址：`fawivi-static-public.faw.cn:63025`、`fawivi-datagw-public.faw.cn:63300`、`fawivi-static-public-cdn.faw.cn`、`fawivi-sftp-public.faw.cn:63022`。

> 注：`projectKey=<redacted-projectKey>` 与手机 App `AppConfigManager.secretKeyForColorCloud` 是同一个值；`clientId=ivi-client` 也出现在手机 App 里。说明 IVI 与手机侧共用部分 FAW 应用层密钥，但**网关/接口不同**。

### 2.3 请求签名/认证（`ltd/qisi/tspsdk/interceptor/HeaderInterceptor.java`）

- **未登录请求**：`sign = HMAC-SHA256(base64(clientId + 排序后的 query 参数 + timestamp), projectKey)` 转大写；头：`timeStamp`、`clientId`（`EnvironmentInfo.CLIENTID`）、`sign`、`unique_id`、`vin`、`client-request-app-package`、`client-request-app-version`、`client-request-device-id`、`client-request-client-type: client`、`Accept-Language`。
- **已登录请求**：`Authorization: Bearer <access_token>`、`timeStamp`、`unique_id`、`vin`、`client-request-*`，无 `sign`。
- `unique_id` = Snowflake ID（由 `persist.eol.vin` 初始化）。
- `token/refreshToken` 存于 SharedPreferences `TOKEN_SP`（键 `access_token`/`refresh_token`/`user_Id`/`role`/`loginStatus`，见 `AndroidNetHelper.java`）。
- `TspManager`：`setAccountToken(userId, role, accessToken, refreshToken)`；`refreshToken()` 调账号服务刷新；`onDataInitDone(4)` 下发 baseUrl，`onDataInitDone(3,true)` 表示初始化完成（见 `RemoteClient.java` / `HQTspService.java`）。

### 2.4 车机 TSP 证书

- `BaseHttpsCertificateManager` / `BaseTokenManager` 抽象接口；`HQTspService` 实现 `CertListener`/`TokenListener`；`LocalClient.getCert()` 返回一个文件名（拼接逻辑在 `w.a.f.p.b` 中，未展开出实际路径）。
- 说明 IVI 侧存在**HTTPS 客户端证书**机制（可能由云端下发/校验），但 **APK/固件里没有找到对应的客户端私钥文件**；具体证书在运行时由账号/TSP 流程下发或存放在数据分区，静态包里拿不到。
- 运行环境：`system/system/etc/ssl/certs` 是标准 CA 列表；无 TSP 专用 CA/私钥。

## 3. 车机 ↔ T-Box 内部链路

- 内部以太网 + VLAN（`vendor/bin/vlan_service`）：
  - `eth0` 上建 VLAN 2 / VLAN 4；`iptables` 对 `172.20.{0,2,4}.{2,4,12,13}` 做源 IP+MAC 绑定过滤；同时对 `8.8.8.8:853` 做 DROP；IPv6 全部 REJECT。
- ARP 静态绑定（`vendor/bin/hongqi_arp_service`）：
  - T-Box：`172.20.0.2` / `172.20.2.2` / `172.20.4.2` → `AA:BB:CC:DD:EE:01`
  - Gateway：`.4` → `…:03`
  - IC：`.13` → `…:0C`
  - HUD：`.12` → `…:0B`
- 车机自身 IP：`product/etc/someip_config-IVI.xml` 中 `<ipaddress>172.20.4.3</ipaddress>`；SOME/IP 服务 SID `0x2001~0x2005`、UDP 30502、组播 `224.224.224.245:30490`。
- 车机上的 T-Box 相关代码：
  - `SVTBox`（`com.faw.tbox`，versionName 2023-05-26）：`TBoxManager` 通过 Android Car `SettingsIF`（FAW 平台 Binder）获取 T-Box 连接/信号/SMS/Wi-Fi/开放状态；`CarPortManager` 控制 T-Box ROTA 端口；用于工程/诊断/升级，不负责云协议。
  - `PlatformAdapter`：`SvTboxService`（`ISvTboxDevice`）只做 T-Box 状态查询与开关；`SvTboxService` 常量含 `com.android.tbox.*` 广播；`PlatformTboxPollingService` 轮询状态。
  - `system/system/framework/boot-dsv-platformadapter.vdex` 有 `com.desay_svautomotive.svsomeiplibrary.interfaces.iTbox...`（SOME/IP T-Box 通信）。
- **没有 T-Box 固件**：车机只保存 T-Box 的 IP/MAC 与状态接口，真正的 T-Box 固件、TSP 客户端与密钥不在车机包内。

## 4. 证书与密钥清单（车机包）

| 文件/位置 | 类型 | 说明 |
|---|---|---|
| `system/system/app/PlatformAdapter/PlatformAdapter.apk` → `assets/tsp.cer` | PEM 证书链（3 张，服务端） | **GWM** `CN=*.gwm.com.cn`，GlobalSign 签发，2017-06-06 ~ **2019-06-07**；SAN `*.gwm.com.cn`、`gwm.com.cn`。**公网服务端证书，无私钥** |
| 同上 → `assets/tsp_release.cer` | PEM 证书链（3 张，服务端） | **GWM** `CN=ti.gwm.com.cn, OU=Telematics Department, O=Great Wall Motor Company Limited`，Symantec 签发，2016-06-23 ~ **2019-07-24**；SAN `ti.gwm.com.cn`。**公网服务端证书，无私钥** |
| `PlatformAdapter` 代码 | — | `UploadDeviceInfoService` 使用 `tsp_release.cer` 做 TrustManager，目标 `https://huonline.gwm.com.cn/gwtsp/hu?p=`（另有 `https://yuntest.gwm.com.cn:8443/...`）；这是 GWM UDIS 设备信息上传模块（DesaySV 平台共用代码遗留），与 FAW 车控/T-Box 无关 |
| `system/system/etc/security/key/private.pem` | RSA 私钥（PEM） | 存在一把 RSA 私钥（1675 B），但用途未确认；与 IVI-App-SignCA、AVB、OTA 公钥均不匹配（旧记录已核对），不是 TSP/T-Box 密钥 |
| `system/system/etc/update_engine/update-payload-key.pub.pem` | 公钥 | AOSP OTA payload 验签公钥（标准测试 key） |
| `system/system/etc/ssl/certs/*` | 公钥 CA | 标准 Linux CA 列表（151 个） |
| `vendor/etc` / `system/system/etc` | — | 未见 TSP 客户端 p12/bks/密钥；`vendor/build.prop`/`system/system/build.prop` 无 TSP 凭证 |
| 系统 APK 签名 | `IVI-App-SignCA` 公钥证书 | 私钥不在包内；`plat_mac_permissions.xml` 只有公钥 |
| `system/system/etc/gpg`（T-Box 固件内） | OTA GPG 密钥对 | 仅在 T-Box 固件中；见 `D:\GongJu\.tmp\tbox_fw` |

### 4.1 关于你提供的 `tsp.cer` / `tsp_release.cer`

已定位：这两个文件就是 `PlatformAdapter.apk` 的 `assets/tsp.cer`、`assets/tsp_release.cer`（字节一致）。它们是：

- **长城汽车（GWM）的 TLS 服务端证书**（不是 T-Box 客户端证书，也没有私钥）；
- **已过期**（2019 年）；
- 被 `PlatformAdapter` 的 `UploadDeviceInfoService`（GWM UDIS 上传模块）用作信任锚；
- **与红旗 TSP/T-Box/车控无关**，不能用来替换官方云。

## 5. 对“换掉官方云”的判断

### 5.1 车机的 IVI 云（`fawivi-*`）

- 车机侧协议已经比较清楚：端点、clientId、projectKey、HMAC 签名、Bearer token 流程都在 `QisiTspService`/`HeaderInterceptor` 里。
- 如果只是想让**车机 App 连我们自己的服务器**，理论上可以：
  1. 用我们自己的服务器实现 `fawivi-gw-public.faw.cn:63443` 的接口（至少登录、配置、车辆信息等）；
  2. 在车机上把 DNS/hosts 指向我们服务器，或用可被车机信任的 TLS 证书（车机校验系统 CA，需要能签发受信任证书或改系统 CA/应用网络配置）；
  3. 处理账号登录与 token（`QisiAccountService` → `QisiTspService`）。
- 但这条链路**不是车控**：车机包内没有任何 `ca-vehicle-control` / `vctrl` / `fawtsp-appgw` 控车接口；它用于账号、车辆信息、在线服务、导航/媒体/推送等。

### 5.2 控车云（TSP2 / `fawtsp-appgw.faw.cn`）

- 控车链路是：**手机 App/我们 SDK → `fawtsp-appgw.faw.cn` → T-Box → 车**；车机不在链路上。
- 要“换控车云”，必须让 **T-Box** 连我们服务器或能直接向 T-Box 发指令；车机包提供不了：
  - T-Box 云配置：T-Box 固件里 `app/etc/telematics/telematics*.ini` 的 `[remote] server/ip/port` 是密文；`jitconfig.ini` 用 `aesKeyID=5` 等 JIT 密钥槽；`org=tsp.cer` 指向 T-Box 侧证书（镜像中未见 `tsp.cer` 文件，应在安全存储/运行时）。
  - T-Box 客户端证书/私钥：`libJITIVI.so` 里有 `g_szKeyTSP`、`tsp_cert`、`ApplyCert`、`certreq2.csr`、`b64cert.cer` 等逻辑，证书由 T-Box 与 TSP 的申请/验证流程（`UserCertApplyUp/Down`、`CertIdVerifUp/Down`）签发/存入，**不在车机里**。
  - T-Box 的 DBus 控制面：T-Box 固件 `hsae-tbox-app` 起 `dbus-daemon --session --address=tcp:host=192.168.225.1,bind=*,port=17888` 并 `telnetd &`；`TboxDbusCore` 提供 `com.hsae.tbox.dbuscore.remoteinf` 的 `TboxMethod`。如果车机/局域网能访问 T-Box 的 `192.168.225.1:17888` 或 23 端口，可能可以走本地 DBus/telnet 研究；但这是 T-Box 固件层面的后门/调试面，需实车或 T-Box 固件验证。

### 5.3 你之前问的“有 T-Box 密钥是不是就行”

- 单有一枚密钥不够；至少还需要：T-Box 云配置与协议（`telematics*.ini` 解密、`TspClient` 协议）、T-Box 客户端证书/私钥或 JIT 密钥、把 T-Box 连接目标改到我们服务器（或在我们能接入的网络路径上）、以及服务端证书能被 T-Box 信任。
- 目前车机包只能提供**车机侧**的云接口与 T-Box 的内网位置（`172.20.4.2`），不提供 T-Box 的密钥/证书/云配置。
- 工作区里已有 `D:\GongJu\.tmp\tbox_fw\`（HSAE HS5 平台 T-Box 固件分析，含 `Telematics`、`telematics*.ini`、`jitconfig.ini`、`TboxDbusCore`、GPG 等），如果这是 3048 对应 T-Box，可以直接把两边拼起来继续；如果不是，需要你提供 3048 的 T-Box 固件/设备。

## 6. 建议下一步

1. **确认 T-Box 对应关系**：`D:\GongJu\.tmp\tbox_fw` 的 T-Box 是否就是 3048 这台车用的？它的符号路径是 `TBOX/HS5`，车机是 3048；若不同，请提供 3048 的 T-Box 固件/设备 dump。
2. **如果目标是控车云**：
   - 最现实：继续用现有代理方案（我们的服务器 → `fawtsp-appgw.faw.cn`），不需要动 T-Box；
   - 若坚持“车机/T-Box 直连我们服务器”：需要 T-Box firmware + 设备访问（串口/ADB/SSH/Telnet/DBus），先确认 T-Box 的 `telematics*.ini` 解密与 `tsp.cer` 来源，再评估能否改连接目标与信任链；风险/合规需自行评估。
3. **如果目标是车机云（IVI）改到我们服务器**：
   - 可从 `QisiTspService` + `QisiAccountService` 入手，补齐 `auth/userLogin`、`auth/token` 等接口清单；
   - 需要改车机 DNS/hosts/CA 或直接 patch `QisiTspService` 的 baseUrl（之前 `work/tspservice` 的 `AndroidNetHelper` 就是类似测试改动）；
   - 这条路只覆盖车机侧服务，不涉及手机控车。
4. **包内已有改动提醒**：`build/`、`dist/`、`work/` 是之前多轮修改的工作区（仪表、音乐、输入法、稳定性、Magisk/CorePatch、tspservice emu 等）；继续改包前建议先确认基线（原始 `payload.bin` 解包 vs 当前 `system/`），避免把已有改动当原始固件。

## 7. 关键证据索引

| 主题 | 路径 |
|---|---|
| 车机环境/版本 | `system/system/build.prop`、`product/build.prop`、`vendor/build.prop`、`product/etc/version.txt` |
| IVI 云配置 | `work/tspservice/jadx_out/sources/w/a/f/v/c.java` |
| IVI 请求头/签名 | `work/tspservice/jadx_out/sources/ltd/qisi/tspsdk/interceptor/HeaderInterceptor.java` |
| IVI token/证书管理 | `work/tspservice/jadx_out/sources/ltd/qisi/tspservice/HQTspService.java`、`.../service/manager/BaseTokenManager.java`、`BaseHttpsCertificateManager.java` |
| T-Box 应用 | `product/app/SVTBox/SVTBox.apk`、`product/app/QisiTspService/QisiTspService.apk` |
| 平台适配层（含 GWM 遗留） | `system/system/app/PlatformAdapter/PlatformAdapter.apk`、`D:\桌面\hongqi\re\3048\jadx_PlatformAdapter\` |
| GWM 证书与使用点 | `PlatformAdapter.apk!/assets/tsp.cer`、`assets/tsp_release.cer`；`.../services/udis/UploadDeviceInfoService.java`、`.../udis/https/HTTPSUtils.java` |
| 内网/VLAN/ARP | `vendor/bin/vlan_service`、`vendor/bin/hongqi_arp_service`、`product/etc/someip_config-IVI.xml` |
| 系统安全/证书 | `system/system/etc/security/key/private.pem`、`system/system/etc/ssl/certs/`、`system/system/etc/update_engine/update-payload-key.pub.pem` |
| T-Box 固件旧分析 | `D:\GongJu\.tmp\tbox_fw\analysis_app.md`、`analysis_system.md`、`analysis_fota.md`、`inventory.json`、`all_files.tsv` |
| 车机旧改包记录 | `D:\Work\3048\.workbuddy\memory\*.md` |
