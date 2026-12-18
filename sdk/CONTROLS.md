# 红旗智联 6.0.01 控车命令目录（完整）

> 来源：`ControlVehService` 常量、`TspRmCtrlExecutor`、`TspAirCtrlMgr`、`eo.b`、`ControlServiceRequest`/`ControlServiceAirRequest`。
> 路径：默认全部走 `POST /ca-vehicle-control/public/control/control?source=user`（第三方 HongqiLINK 已实车验证的写法）；`air` 为官方 App 的空调专用路径 `POST /ca-ac-control/public/control/control`，需要时用 `opts.path` 指定。
> **只有 `findVehicle`（FIND_VEHICLE/OPEN）已在真车验证**；其余命令共用同一协议/鉴权/请求体，但未逐条真车验证；使用前须确认车辆支持并获车主许可。

## 1. 调用方式

```js
const { HqClient, CONTROL_COMMANDS } = require("./hq_sdk.js");
const c = new HqClient({ token, pfxPath: process.env.HQ_PFX_PATH, pfxPass: process.env.HQ_PFX_PASS, vin, deviceId: process.env.HQ_DEVICE_ID });
// 方式 A：命令目录名
await c.run("findVehicle", { vin, pin: "安全码" });
await c.run("acControl", { vin, pin: "安全码", power: true, temperature: 24, windSpeed: 3 });
// 方式 B：便捷方法（每个目录项都会生成）
await c.findVehicle({ vin, pin: "安全码" });
await c.acControl({ vin, pin: "安全码", power: true });
// 方式 C：直接 opType/op
await c.control("FIND_VEHICLE", "OPEN", { vin, pin: "安全码" });
```

> `pin` 是控车安全码（`d1.b(安全码)`）；`deviceId` 用 App 的 `m0.c().a()`（40 hex，不带 `tsp2`）。

## 2. 命令表（共 59 条，其中 air 22 条）

| 命令 key | opType | 默认 op | 可选 op | 路径 | 关键参数 | 已验证 | 说明 |
|---|---|---|---|---|---|---|---|
| `findVehicle` | `FIND_VEHICLE` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `op`, `extendAttribute` | ✅ 真车 | 寻车（闪灯/鸣笛）；2026-12-18 已真车验证：服务端 SUCCEED，车辆实际响应 |
| `lock` | `LOCK` | `LOCK` | `LOCK` | vehicle | `extendAttribute` | — | 车锁-上锁 |
| `unlock` | `UNLOCK` | `UNLOCK` | `UNLOCK` | vehicle | `extendAttribute` | — | 车锁-解锁 |
| `engine` | `ENGINE` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 发动机/动力控制 |
| `remoteEngineStart` | `REMOTE_ENGINE_START` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `op`, `startTime`, `extendAttribute` | — | 远程启动/熄火 |
| `lightFlash` | `LIGHT_FLASH` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 灯光闪烁 |
| `dippedHeadlight` | `DIPPED_HEADLIGHT` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 近光灯 |
| `highBeam` | `HIGHBEAM` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 远光灯 |
| `interiorLights` | `INTERIORLIGHTS` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 车内照明 |
| `window` | `WINDOW` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `op`, `position`, `level`, `extendAttribute` | — | 车窗 |
| `sunroof` | `SUNROOF` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 天窗 |
| `sunshade` | `SUNSHADE_SWITCH` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 遮阳帘 |
| `trunk` | `TRUNK` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 后备箱 |
| `autoDrawOut` | `AUTO_DRAEW_OUT` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 自动展开（App 原拼写 AUTO_DRAEW_OUT） |
| `lockGloveBox` | `LOCK_GLOVE_BOX` | `LOCK` | `LOCK`/`UNLOCK`/`OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 手套箱锁 |
| `rearviewMirrorHeating` | `EXTERNAL_REARVIEW_MIRROR_HEATING` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 外后视镜加热 |
| `sentryMode` | `SENTRY_MODE` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 哨兵模式 |
| `valetMode` | `VALET_MODE` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 代客模式 |
| `moveAlarm` | `VHL_MOVE_ALARM_ENABLE_SET` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 车辆移动报警 |
| `theftTracking` | `VEHICLE_THEFT_TRACKING` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 车辆防盗追踪 |
| `delegateDriving` | `DELEGATE_DRIVING` | `OPEN` | `OPEN`/`CLOSE`/`DRIVING` | vehicle | `op`, `extendAttribute` | — | 代驾/授权驾驶 |
| `locationPermission` | `LOCATION_PERMISSION_SWITCH` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 位置权限开关 |
| `video` | `VIDEO` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 车内视频/影像 |
| `acControl` | `AC_CONTROL` | `OPEN` | `OPEN`/`CLOSE` | air | `power`, `temperature`, `windSpeed`, `mode24`, `key25`, `key29`, `preset`, `extendAttribute`, `multiOperationFlag` | — | 空调总控（电源/温度/风量/模式）；extendAttribute: 20=power,22=temperature,23=windSpeed,24=mode,25=naturalVent,29=auxTemp |
| `acTemperature` | `AC_TEMPERATURE` | `OPEN` | `OPEN`/`CHANGE` | air | `temperature`, `extendAttribute` | — | 空调温度 |
| `acDefrost` | `AC_DEFROST` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 空调除霜 |
| `rapidHeating` | `RAPID_HEATING` | `OPEN` | `OPEN`/`CLOSE` | air | `preset`, `extendAttribute` | — | 快速升温；preset=rapid_heat 时按 App 预设 20=1,22=T14,23=3,29=15 |
| `rapidCooling` | `RAPID_COOLING` | `OPEN` | `OPEN`/`CLOSE` | air | `preset`, `extendAttribute` | — | 快速降温；preset=rapid_cool 时按 App 预设 20=1,22=T14,23=3,29=15 |
| `airPurification` | `AIR_PURIFICATION` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 空气净化 |
| `naturalVentilation` | `NATURAL_VENTILATION` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 自然通风 |
| `hostSeatHeat` | `HOSTSEAT_HEAT` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 主驾座椅加热 |
| `viceSeatHeat` | `VICESEAT_HEAT` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 副驾座椅加热 |
| `leftRearHeat` | `LEFT_REAR_HEAT` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 左后座椅加热 |
| `rightRearHeat` | `RIGHT_REAR_HEAT` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 右后座椅加热 |
| `threeRowLeftSeatHeating` | `THREE_ROW_LEFT_SEAT_HEATING` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 第三排左座椅加热 |
| `threeRowRightSeatHeating` | `THREE_ROW_RIGHT_SEAT_HEATING` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 第三排右座椅加热 |
| `driverSeatVentilation` | `DRIVER_SEAT_VENTILATION` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 主驾座椅通风 |
| `passengerSeatVentilation` | `PASSENGER_SEAT_VENTILATION` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 副驾座椅通风 |
| `leftRearSeatVentilation` | `LEFT_REAR_SEAT_VENTILATION` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 左后座椅通风 |
| `rightRearSeatVentilation` | `RIGHT_REAR_SEAT_VENTILATION` | `OPEN` | `OPEN`/`CLOSE` | air | `level`, `extendAttribute` | — | 右后座椅通风 |
| `wheelHeat` | `WHEEL_HEAT` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 方向盘加热 |
| `seatClose` | `SEAT_CLOSE` | `CLOSE` | `CLOSE` | air |  | — | 关闭全部座椅加热/通风（第三方实测用法）；HongqiLINK 关闭 HOSTSEAT_HEAT/VICESEAT_HEAT/DRIVER_SEAT_VENTILATION/PASSENGER_SEAT_VENTILATION 时改用 opType=SEAT_CLOSE, op=CLOSE |
| `seatPosition` | `SEAT_POSITION` | `CHANGE` | `CHANGE`/`VIEWPOINT`/`LEFT`/`RIGHT`/`REAR`/`INSIDE` | vehicle | `op`, `position`, `extendAttribute` | — | 座椅位置 |
| `fragranceSwitch` | `FRAGRANCE_SWITCH` | `OPEN` | `OPEN`/`CLOSE` | air | `extendAttribute` | — | 香氛开关 |
| `fragranceConcentration` | `FRAGRANCE_CONCENTRATION` | `CHANGE` | `CHANGE`/`OPEN` | air | `op`, `level`, `extendAttribute` | — | 香氛浓度 |
| `fragranceFlavorType` | `FRAGRANCE_FLAVORTYPE` | `CHANGE` | `CHANGE`/`OPEN` | air | `op`, `type`, `extendAttribute` | — | 香氛类型 |
| `fridgeControl` | `FRIDGE_CONTROL` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 冰箱开关 |
| `fridgeMode` | `FRIDGE_MODE` | `CHANGE` | `CHANGE`/`OPEN` | vehicle | `op`, `mode`, `extendAttribute` | — | 冰箱模式 |
| `fridgeTemperature` | `FRIDGE_TEMPERATURE` | `CHANGE` | `CHANGE`/`OPEN` | vehicle | `op`, `temperature`, `extendAttribute` | — | 冰箱温度 |
| `fridgeGear` | `FRIDGE_GEAR` | `CHANGE` | `CHANGE`/`OPEN` | vehicle | `op`, `gear`, `extendAttribute` | — | 冰箱档位 |
| `fridgeProlong` | `FRIDGE_PROLONG_CONTROL` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `op`, `keepTime`, `extendAttribute` | — | 冰箱延时控制 |
| `otRefrigeration` | `OT_REFRIGERATION` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 远程制冷 |
| `otHeating` | `OT_HEATING` | `OPEN` | `OPEN`/`CLOSE` | vehicle | `extendAttribute` | — | 远程制热 |
| `updateEsim` | `UPDATE_ESIM_INFO` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | 更新 eSIM 信息 |
| `configUpdate` | `CONFIG_UPDATE` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | 配置更新 |
| `otaUpdate` | `OTA_UPDATE_COMMAND_ISSUED` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | OTA 升级下发 |
| `otaNow` | `OTA_NOW_UPDATE_COMMAND_ISSUED` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | 立即 OTA 升级 |
| `otaAppointment` | `OTA_APPOINTMENT_UPDATE_COMMAND_ISSUED` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | 预约 OTA 升级 |
| `remoteWakeup` | `REMOTE_WAKEUP` | `OPEN` | `OPEN` | vehicle | `extendAttribute` | — | 远程唤醒；fo.b 使用 ControlServiceAirRequest + multiOperationFlag=false，路径仍是 ca-vehicle-control |

## 3. 空调 AC_CONTROL 参数（extendAttribute 数字键）

来自 `eo.b`：

| 键 | 含义 | 值格式 |
|---|---|---|
| `20` | 空调电源 | `"1"`/`"0"` |
| `22` | 温度 | `["1","24"]` 或 `["1","T14"]` |
| `23` | 风量 | `["1","3"]` |
| `24` | 模式/功能（如空气净化） | 字符串 |
| `25` | 自然通风 | `"1"`/`"0"` |
| `29` | 另一路温度/区域 | `["1","15"]` |

`buildAirExtendAttribute` 支持参数：`power`、`temperature`、`windSpeed`、`mode24`、`key25`、`key29`、`preset`（`rapid_heat`/`rapid_cool`）、`extendAttribute`。

## 4. 未包含在本目录的其它控制/预约

- **远程充电/放电**：`remote-charging/public/charge/control`，body `{vin, controlList:[{opType,op}]}`（如 `EXTERNAL_DISCHARGE/OPEN`），SDK 的 `remoteChargeControl()`；
- **充电预约/充电状态/无线充电**：`remote-charging/public/charge/bookCharge`、`getBookConfig`、`modifyBookConfig`、`immediateCharging`、`getChargingStatus` 等；
- **空调预约/设置**：`ca-ac-control/public/control/settings` 及 `AirBookInfoRequest` 等；
- **vctrl 家族**（新能源/Huawei 数字钥匙方向）：`/vctrl/v1/controls/*`（doors/windows/trunk/hvac/seats/engine/vehicle-start/flashing-honking/charging/sentry 等），需 `X-Vehicle-Id`/`rcToken`/安全码保护流程；H5 传统车页实际走 `ca-vehicle-control`/`ca-ac-control`，未走 vctrl。

## 5. 轮询

- 车辆控制：`POST /ca-vehicle-control/public/control/polling?appId=&operationid=<operationId>` + 空 body（`pollControl(operationId)`，**query 参数 `operationid` 为小写**）；
- 空调控制：`POST /ca-ac-control/public/control/polling`（`pollAirControl(operationId)`）；
- 实测 `FIND_VEHICLE` 时 control 返回 `SUCCEED`、车辆已实际响应；用 body `{operationId}` 轮询会误报 `VEH.HMI.0009`，**query 格式**才是正确用法，返回 `result.status`（`SUCCEED`/`FAILED`）与 `result.errCode`（如 `VEH.CTRL.0006 操作超时`）。SDK 的 `pollControl()` 已改为 query 格式。
- 第三方 HongqiLINK 的控车写法（兼容）：`POST /ca-vehicle-control/public/control/control?source=user`，body `{vin, op, opType, pin, source:"APP", deviceId:<ANDROID_ID>, extendAttribute, version:1, needVehStateOnResp:true}`；SDK 支持 `opts.source`、`opts.needVehStateOnResp`。
- `waitForControl(operationId)` 复刻 HongqiLINK：每 1.2s 轮询一次、最长 45s；`result.status` 为 `SUCCEED`/`FAILED` 即结束，超时返回 `IN_PROGRESS`。
