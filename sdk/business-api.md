# 红旗智联 6.0.01 — 第一方业务 API / 协议 / SDK 可整理范围

> **仓库路径说明**：文中的 `re\out\...`、`..\out\...` 等为原始分析工作区路径，未随本仓库发布；本文件仅作研究范围说明。

> 本文件回答“把红旗智联自身业务整理成 SDK”能做到什么程度。  
> 结论：**接口、host、协议、数据模型、类/方法签名、未虚拟化模块可以完整整理**；主业务 DEX/rec31 的 VMP 方法体（约 3 万+方法）不能静态还原，需要反虚拟化或运行时 hook 补齐。

## 1. 已有数据资产

| 数据 | 规模 | 位置 |
|---|---|---|
| API family | **75** | `..\out\endpoints.json` → `api_endpoints` |
| API 路径 | **908** | 同上（family 内 `paths[]`） |
| Host | **67** | `..\out\endpoints.json` → `business_hosts` |
| SDK 域名组 | **23** | `..\out\endpoints.json` → `sdk_domain_inventory` |
| WebSocket/MQTT/OTA | 7 个候选 WS、MQTT/OTA 线索 | `..\out\endpoints.json` → `websocket_mqtt_ota` |
| Proto | **61** | `..\out\proto\*.proto` |
| 业务类 | 14,315 第一方类 | `re\sdk\class-index.csv`（`sdk_id` = app-core/app-faw/app-qm/app-sunao） |
| 反编译入口 | main/rec31、可见 DEX、各隐藏 DEX | 见 `re\sdk\README.md` §6 |

### 1.1 主要 API family（按路径数）

| Family | 路径数 | 说明 |
|---|---:|---|
| `fawcshop` | 158 | 社区/CMS/商城/会员/AI 诊断/救援/充电等（含 `cms/advertising`、`cms/v1/pop/list`、`floatingAd/get`） |
| `vctrl` | 124 | 车控（空调/门窗/座椅/充电/哨兵/FOTA/数字钥匙/地理围栏/安全码/生物识别） |
| `mobile` | 88 | Huawei ADS/UAVP 移动端 API（AVP、代客泊车、VPD、智慧充电、RPA 等） |
| `vcam` | 88 | 车机/摄像头/视频相关 |
| `etc` | 56 | ETC 发行/激活/通行/支付 |
| `viam` | 33 | 车联网/账号/权限 |
| `ads` | 18 | ADS 智驾相关（非营销广告） |
| `vdas` / `vesm` / `remote-charging` / `api` / `SDK` / `fawtsp` / `vmedia` / `vota` / `dkey` / `log` / `vbps` | 10–18 | 诊断/能量/远程充电/网关/OTA/数字钥匙/日志/智驾云等 |
| 其余 | 1–9 | 见 `endpoints.json` 全量列表 |

### 1.2 主要 Host（业务/第三方）

- **一汽红旗业务**：`*.faw.cn`（`hqapp.faw.cn`、`fawtsp-appgw.faw.cn`、`fawtsp-ops.faw.cn`、`fawivi-gw-public.faw.cn`、`cagateway.faw.cn`、`api-app.faw.icvcs.com` 等）
- **华为/引望 ADS**：`*.vbps.auto.huawei.com`、`*.adscloud.huawei.com(.cn)`、`*.hicloud.com`、`*.auto.huawei.com` 等
- **高德**：`*.amap.com`、`*.autonavi.com`
- **腾讯**：`*.qq.com`、`*.youtu.qq.com`、`*.tencentcloudapi.com`、`*.myqcloud.com`
- **支付**：`*.alipay.com`、`*.unionpay.com`、`*.swiftpass.cn`、`gw.tenpay.com`
- **运营商/推送/统计**：`*.umeng.com`、`*.sensorsdata.cn`、`*.jpush.cn`、`*.jiguang.cn`、`*.xiaomi.com`、`*.vivo.com`、`*.heytap.com` 等

完整 host/url 见 `..\out\endpoints.json` 与 `..\out\endpoints.md`；域名组归属见 `..\out\endpoints.json` 的 `sdk_domain_inventory`。

## 2. 业务 HTTP / 签名 / 鉴权

核心包：`com.qiming.hqzl.commonsdk.http`（主 DEX，VMP）：

| 类 | 已可见内容 | 可整理程度 |
|---|---|---|
| `HttpManager` | `baseUrl`、OkHttp/Retrofit 字段、`HttpManagerCreate`/`HttpManagerDefaultSubscriber` 接口 | 类/字段/接口/方法签名可整理；方法体 VMP |
| `SignatureGenerator` | `HmacSHA256`、hex、`signWithHmacSHA256` 等 | `signWithHmacSHA256` 等有明文实现；`hmacSHA256`/`getUrlParams`/`getOrderUrlParamsByMap` 等 VMP |
| `AppConfigManager` | `CTRL_HOST = fawtsp-appgw.faw.cn`、UAT host、Config 子类 | host/配置常量可整理；初始化逻辑 VMP |
| `HttpConfig` / `HttpTsp2DefaultCertManager` / `ErrorCodeInfo` / `BaseResponse*` | 常量、证书策略、错误码、响应结构 | 多为明文/可读 |
| `d1`（commonsdk.util） | 工具类壳 | VMP |
| `interceptor/okhttp/dns/data/error` 子包 | 拦截器/证书/DNS/错误模型 | 包内类可读取；关键方法可能 VMP |

其他相关：

- 业务请求大多通过 `YDHttpManager`/`HttpManager`/Retrofit 接口（`fi.a`、`IExplorationApi` 等）发起；
- 业务路径出现在 `fawcshop/*`、`vctrl/*` 等，见 `endpoints.json`；
- 请求签名/加密与 `SignatureGenerator`、`d1`、`HttpManager` 的 VMP 方法相关；**完整请求签名算法需要反虚拟化/运行时 trace 才能 100% 确定**；
- 登录/OAuth/Token：`fawcshop/auth/*`、`fawcshop/usercenter/*`、`fawcshop/members/*` 等路径 + `vctrl` 安全码/凭证；具体 token 流程在 VMP 主业务中。

## 3. 数据模型

- **业务 Bean/Entity**（大量，包名 `com.qiming.hqzl.*.bean/entity`、`com.faw.charge.entity`、`com.qiming.hqzl.biz.data.entity` 等）：
  - 字段、getter/setter 方法名、注解（`@SerializedName`/`@Metadata` 等）在 DEX 中可读；
  - 部分 getter/setter 方法体 VMP，但字段/签名可用于生成 DTO；
- **Proto**：`re/out/proto/` 61 个 `.proto`，覆盖 ADS/车控/数字钥匙/IVCS 等协议（见 `protocols.md`）；
- **响应包装**：`BaseResponse`/`BaseResponse2`/`BaseResponseEx`/`BaseExResponse`/`FindYundianResponse<T>` 等；
- **枚举/字典**：`typeCode` 字典（`getSysDicDataByType`）、错误码（`ErrorCodeInfo`）、`loginPage`、`buttonType` 等。

## 4. WebSocket / MQTT / OTA

`endpoints.json` 的 `websocket_mqtt_ota` 记录：

- MQTT 库/类（Paho MQTT、`org/eclipse/paho`）；
- `websocket_candidates` 7 个；OTA 2 个；
- 与车控/车联（RTSA、VMOS、Huawei ADS）相关；详见文件内 `findings`（337 条）。

## 5. 门禁 / 环境 / 数字钥匙（第一方 + SDK）

- 数字钥匙：Ingeek（`classes6`，DexGuard）、UAES、Huawei Digital Key/Wallet、vivo digitalkey；`vctrl/v1/digital-key/*` 接口；
- 安全码/生物识别：`vctrl/v1/security-code*`、`vctrl/v2/security-code*`；
- 证书/PKI：JIT（吉大正元）PKI、`HttpTsp2DefaultCertManager`、`libgmsslproxy` 等；
- 这些模块的“接口/协议/数据模型”可整理；实现（尤其 DexGuard/VMP）不能完全还原。

## 6. 能生成什么样的“业务 SDK”

### 方案 A：接口层 SDK（可行，推荐先做）

- 输入：`endpoints.json`（75 family/908 path/67 host）、`proto`（61）、Bean/Entity 类字段；
- 输出：Java/Kotlin 或 Python 客户端骨架：
  - Retrofit/OkHttp（或 Python requests/httpx）服务接口，按 family 分组；
  - DTO/model（从 Bean 字段或 proto 生成）；
  - Host/环境配置（prod/UAT）、公共 header、错误码；
- 局限：VMP 隐藏的签名/加密/登录刷新逻辑无法 100% 静态还原；需要：
  - 反虚拟化 `HttpManager`/`SignatureGenerator`/`d1` 等，或
  - 运行时 hook/trace 抓取真实签名与 header，再补齐；
  - 部分接口需登录态/车控权限，无法仅靠静态代码验证。

### 方案 B：第三方 SDK 提取（可做）

- 按 `class-index.csv` 的 `sdk_id` 抽类；`classes/<sdk>.txt` 给出类名；
- 大多数第三方 SDK 是明文 DEX（EasyConn、AMap、Hikvision、JIT、WeBank、Tencent OCR、Huawei HMS 等），可生成源码目录/JAR；带资源/Manifest 的（如 EasyConn/VMOS/Ingeek）可做 AAR 但需处理资源；
- Ingeek/DexGuard 与 VMP 主业务：只能做类/接口层清单，不能完整还原实现。

### 方案 C：只出清单/报告

- 当前 `re\sdk\` 已满足：SDK 清单 + 类索引 + native/组件/域名映射 + VMP 边界。

## 7. 现有报告索引

- `re\out\endpoints.md` / `endpoints.json`：908 路径、host、SDK 域名组、WS/MQTT/OTA；
- `re\out\protocols.md` / `re\out\proto\`：协议与 61 个 proto；
- `re\out\security-manifest.md`：权限/组件/安全；
- `re\out\native-sdk-inventory.md`：76 个 native 库；
- `re\sdk\sdk-inventory.md`：全量 SDK 分类；
- `re\vmp\README.md`：VMP 边界；
- `re\clean\README.md`：去壳/去广告/签名与运行验证。

---

*如需继续：请指定要“全量第三方 SDK 源码/JAR 抽取”还是“第一方 API 客户端骨架（Java/Kotlin/Python）”；前者可按 SDK 批量生成，后者可先按 family 生成接口 + DTO，再用运行时补齐 VMP 签名逻辑。*
