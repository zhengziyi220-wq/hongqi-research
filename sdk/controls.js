/*
 * 红旗智联 6.0.01 控车命令目录（来自 ControlVehService / TspRmCtrlExecutor /
 * TspAirCtrlMgr / eo.b 的 opType、op 与 extendAttribute 规则）
 *
 * 路径：
 *   vehicle: POST /ca-vehicle-control/public/control/control
 *   air:     POST /ca-ac-control/public/control/control
 *
 * 注意：
 *   - 仅 FIND_VEHICLE 已在真车验证（车辆实际闪灯/鸣笛）。
 *   - 其余命令按 App 常量/请求构造器还原，接口/字段一致，但未逐条真车验证；
 *     发送前请确认车辆支持且已获车主许可。
 *   - AC_CONTROL 的 extendAttribute 键来自 eo.b：
 *       20 = 电源开关("1"/"0")
 *       22 = 温度 ["1", "25"]
 *       23 = 风量 ["1", "3"]
 *       24 = 模式/功能键（如空气净化）
 *       25 = 自然通风
 *       29 = 另一路温度/区域参数 ["1", "15"]
 */
'use strict';

function V(opType, op, desc, extra = {}) {
  return Object.assign({
    opType, op, path: 'vehicle', desc,
    ops: extra.ops || [op, 'OPEN', 'CLOSE'].filter((v, i, a) => a.indexOf(v) === i),
    params: extra.params || ['extendAttribute'],
    verified: !!extra.verified,
    notes: extra.notes || '',
  }, extra);
}

function A(opType, op, desc, extra = {}) {
  return V(opType, op, desc, Object.assign({ path: 'air', params: ['extendAttribute'] }, extra));
}

const CONTROL_COMMANDS = {
  // ---------------- 已真车验证 ----------------
  findVehicle: V('FIND_VEHICLE', 'OPEN', '寻车（闪灯/鸣笛）', {
    verified: true, ops: ['OPEN', 'CLOSE'], params: ['op', 'extendAttribute'],
    notes: '2026-12-18 已真车验证：服务端 SUCCEED，车辆实际响应',
  }),

  // ---------------- 车门/启动/灯光/车身 ----------------
  lock: V('LOCK', 'LOCK', '车锁-上锁', { ops: ['LOCK'], params: ['extendAttribute'] }),
  unlock: V('UNLOCK', 'UNLOCK', '车锁-解锁', { ops: ['UNLOCK'], params: ['extendAttribute'] }),
  engine: V('ENGINE', 'OPEN', '发动机/动力控制', { ops: ['OPEN', 'CLOSE'] }),
  remoteEngineStart: V('REMOTE_ENGINE_START', 'OPEN', '远程启动/熄火', {
    ops: ['OPEN', 'CLOSE'], params: ['op', 'startTime', 'extendAttribute'],
  }),
  lightFlash: V('LIGHT_FLASH', 'OPEN', '灯光闪烁', { ops: ['OPEN', 'CLOSE'] }),
  dippedHeadlight: V('DIPPED_HEADLIGHT', 'OPEN', '近光灯', { ops: ['OPEN', 'CLOSE'] }),
  highBeam: V('HIGHBEAM', 'OPEN', '远光灯', { ops: ['OPEN', 'CLOSE'] }),
  interiorLights: V('INTERIORLIGHTS', 'OPEN', '车内照明', { ops: ['OPEN', 'CLOSE'] }),
  window: V('WINDOW', 'OPEN', '车窗', {
    ops: ['OPEN', 'CLOSE'], params: ['op', 'position', 'level', 'extendAttribute'],
  }),
  sunroof: V('SUNROOF', 'OPEN', '天窗', { ops: ['OPEN', 'CLOSE'] }),
  sunshade: V('SUNSHADE_SWITCH', 'OPEN', '遮阳帘', { ops: ['OPEN', 'CLOSE'] }),
  trunk: V('TRUNK', 'OPEN', '后备箱', { ops: ['OPEN', 'CLOSE'] }),
  autoDrawOut: V('AUTO_DRAEW_OUT', 'OPEN', '自动展开（App 原拼写 AUTO_DRAEW_OUT）', { ops: ['OPEN', 'CLOSE'] }),
  lockGloveBox: V('LOCK_GLOVE_BOX', 'LOCK', '手套箱锁', { ops: ['LOCK', 'UNLOCK', 'OPEN', 'CLOSE'] }),
  rearviewMirrorHeating: V('EXTERNAL_REARVIEW_MIRROR_HEATING', 'OPEN', '外后视镜加热', { ops: ['OPEN', 'CLOSE'] }),

  // ---------------- 远程控制保护/安防 ----------------
  sentryMode: V('SENTRY_MODE', 'OPEN', '哨兵模式', { ops: ['OPEN', 'CLOSE'] }),
  valetMode: V('VALET_MODE', 'OPEN', '代客模式', { ops: ['OPEN', 'CLOSE'] }),
  moveAlarm: V('VHL_MOVE_ALARM_ENABLE_SET', 'OPEN', '车辆移动报警', { ops: ['OPEN', 'CLOSE'] }),
  theftTracking: V('VEHICLE_THEFT_TRACKING', 'OPEN', '车辆防盗追踪', { ops: ['OPEN', 'CLOSE'] }),
  delegateDriving: V('DELEGATE_DRIVING', 'OPEN', '代驾/授权驾驶', {
    ops: ['OPEN', 'CLOSE', 'DRIVING'], params: ['op', 'extendAttribute'],
  }),
  locationPermission: V('LOCATION_PERMISSION_SWITCH', 'OPEN', '位置权限开关', { ops: ['OPEN', 'CLOSE'] }),
  video: V('VIDEO', 'OPEN', '车内视频/影像', { ops: ['OPEN', 'CLOSE'] }),

  // ---------------- 空调/座椅/香氛（ca-ac-control） ----------------
  acControl: A('AC_CONTROL', 'OPEN', '空调总控（电源/温度/风量/模式）', {
    ops: ['OPEN', 'CLOSE'],
    params: ['power', 'temperature', 'windSpeed', 'mode24', 'key25', 'key29', 'preset', 'extendAttribute', 'multiOperationFlag'],
    notes: 'extendAttribute: 20=power,22=temperature,23=windSpeed,24=mode,25=naturalVent,29=auxTemp',
  }),
  acTemperature: A('AC_TEMPERATURE', 'OPEN', '空调温度', {
    ops: ['OPEN', 'CHANGE'], params: ['temperature', 'extendAttribute'],
  }),
  acDefrost: A('AC_DEFROST', 'OPEN', '空调除霜', { ops: ['OPEN', 'CLOSE'] }),
  rapidHeating: A('RAPID_HEATING', 'OPEN', '快速升温', {
    ops: ['OPEN', 'CLOSE'], params: ['preset', 'extendAttribute'],
    notes: 'preset=rapid_heat 时按 App 预设 20=1,22=T14,23=3,29=15',
  }),
  rapidCooling: A('RAPID_COOLING', 'OPEN', '快速降温', {
    ops: ['OPEN', 'CLOSE'], params: ['preset', 'extendAttribute'],
    notes: 'preset=rapid_cool 时按 App 预设 20=1,22=T14,23=3,29=15',
  }),
  airPurification: A('AIR_PURIFICATION', 'OPEN', '空气净化', { ops: ['OPEN', 'CLOSE'] }),
  naturalVentilation: A('NATURAL_VENTILATION', 'OPEN', '自然通风', { ops: ['OPEN', 'CLOSE'] }),

  hostSeatHeat: A('HOSTSEAT_HEAT', 'OPEN', '主驾座椅加热', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  viceSeatHeat: A('VICESEAT_HEAT', 'OPEN', '副驾座椅加热', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  leftRearHeat: A('LEFT_REAR_HEAT', 'OPEN', '左后座椅加热', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  rightRearHeat: A('RIGHT_REAR_HEAT', 'OPEN', '右后座椅加热', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  threeRowLeftSeatHeating: A('THREE_ROW_LEFT_SEAT_HEATING', 'OPEN', '第三排左座椅加热', { ops: ['OPEN', 'CLOSE'] }),
  threeRowRightSeatHeating: A('THREE_ROW_RIGHT_SEAT_HEATING', 'OPEN', '第三排右座椅加热', { ops: ['OPEN', 'CLOSE'] }),
  driverSeatVentilation: A('DRIVER_SEAT_VENTILATION', 'OPEN', '主驾座椅通风', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  passengerSeatVentilation: A('PASSENGER_SEAT_VENTILATION', 'OPEN', '副驾座椅通风', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  leftRearSeatVentilation: A('LEFT_REAR_SEAT_VENTILATION', 'OPEN', '左后座椅通风', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  rightRearSeatVentilation: A('RIGHT_REAR_SEAT_VENTILATION', 'OPEN', '右后座椅通风', { ops: ['OPEN', 'CLOSE'], params: ['level', 'extendAttribute'] }),
  wheelHeat: A('WHEEL_HEAT', 'OPEN', '方向盘加热', { ops: ['OPEN', 'CLOSE'] }),
  // 第三方 HongqiLINK 关闭座椅加热/通风时使用 SEAT_CLOSE + CLOSE
  seatClose: A('SEAT_CLOSE', 'CLOSE', '关闭全部座椅加热/通风（第三方实测用法）', {
    ops: ['CLOSE'], params: [],
    notes: 'HongqiLINK 关闭 HOSTSEAT_HEAT/VICESEAT_HEAT/DRIVER_SEAT_VENTILATION/PASSENGER_SEAT_VENTILATION 时改用 opType=SEAT_CLOSE, op=CLOSE',
  }),
  seatPosition: V('SEAT_POSITION', 'CHANGE', '座椅位置', {
    ops: ['CHANGE', 'VIEWPOINT', 'LEFT', 'RIGHT', 'REAR', 'INSIDE'],
    params: ['op', 'position', 'extendAttribute'],
  }),
  fragranceSwitch: A('FRAGRANCE_SWITCH', 'OPEN', '香氛开关', { ops: ['OPEN', 'CLOSE'] }),
  fragranceConcentration: A('FRAGRANCE_CONCENTRATION', 'CHANGE', '香氛浓度', {
    ops: ['CHANGE', 'OPEN'], params: ['op', 'level', 'extendAttribute'],
  }),
  fragranceFlavorType: A('FRAGRANCE_FLAVORTYPE', 'CHANGE', '香氛类型', {
    ops: ['CHANGE', 'OPEN'], params: ['op', 'type', 'extendAttribute'],
  }),

  // ---------------- 冰箱 ----------------
  fridgeControl: V('FRIDGE_CONTROL', 'OPEN', '冰箱开关', { ops: ['OPEN', 'CLOSE'] }),
  fridgeMode: V('FRIDGE_MODE', 'CHANGE', '冰箱模式', {
    ops: ['CHANGE', 'OPEN'], params: ['op', 'mode', 'extendAttribute'],
  }),
  fridgeTemperature: V('FRIDGE_TEMPERATURE', 'CHANGE', '冰箱温度', {
    ops: ['CHANGE', 'OPEN'], params: ['op', 'temperature', 'extendAttribute'],
  }),
  fridgeGear: V('FRIDGE_GEAR', 'CHANGE', '冰箱档位', {
    ops: ['CHANGE', 'OPEN'], params: ['op', 'gear', 'extendAttribute'],
  }),
  fridgeProlong: V('FRIDGE_PROLONG_CONTROL', 'OPEN', '冰箱延时控制', {
    ops: ['OPEN', 'CLOSE'], params: ['op', 'keepTime', 'extendAttribute'],
  }),

  // ---------------- 远程加热/OTA/配置 ----------------
  otRefrigeration: V('OT_REFRIGERATION', 'OPEN', '远程制冷', { ops: ['OPEN', 'CLOSE'] }),
  otHeating: V('OT_HEATING', 'OPEN', '远程制热', { ops: ['OPEN', 'CLOSE'] }),
  updateEsim: V('UPDATE_ESIM_INFO', 'OPEN', '更新 eSIM 信息', { ops: ['OPEN'] }),
  configUpdate: V('CONFIG_UPDATE', 'OPEN', '配置更新', { ops: ['OPEN'] }),
  otaUpdate: V('OTA_UPDATE_COMMAND_ISSUED', 'OPEN', 'OTA 升级下发', { ops: ['OPEN'] }),
  otaNow: V('OTA_NOW_UPDATE_COMMAND_ISSUED', 'OPEN', '立即 OTA 升级', { ops: ['OPEN'] }),
  otaAppointment: V('OTA_APPOINTMENT_UPDATE_COMMAND_ISSUED', 'OPEN', '预约 OTA 升级', { ops: ['OPEN'] }),

  // ---------------- 远程唤醒（ca-vehicle-control，但请求体为 AirRequest） ----------------
  remoteWakeup: V('REMOTE_WAKEUP', 'OPEN', '远程唤醒', {
    ops: ['OPEN'], multiOperationFlag: 'false', params: ['extendAttribute'],
    notes: 'fo.b 使用 ControlServiceAirRequest + multiOperationFlag=false，路径仍是 ca-vehicle-control',
  }),
};

// 供 control() 自动判断 air 路径
const AIR_OP_TYPES = new Set(Object.values(CONTROL_COMMANDS).filter((c) => c.path === 'air').map((c) => c.opType));

const ALIASES = new Map();
for (const [key, cmd] of Object.entries(CONTROL_COMMANDS)) {
  ALIASES.set(key.toLowerCase(), key);
  ALIASES.set(cmd.opType.toLowerCase(), key);
}

function findControl(name) {
  if (!name) return null;
  const k = ALIASES.get(String(name).toLowerCase());
  return k ? { key: k, ...CONTROL_COMMANDS[k] } : null;
}

/**
 * 把可选参数转为 App eo.b 的 extendAttribute 数字键。
 * 20=power,22=temperature,23=windSpeed,24=mode,25=自然通风,29=另一路温度/区域
 */
function buildAirExtendAttribute(params = {}) {
  const ext = Object.assign({}, params.extendAttribute || {});
  if (params.power !== undefined) ext['20'] = params.power ? '1' : '0';
  if (params.temperature !== undefined) ext['22'] = ['1', String(params.temperature)];
  if (params.windSpeed !== undefined) ext['23'] = ['1', String(params.windSpeed)];
  if (params.mode24 !== undefined) ext['24'] = String(params.mode24);
  if (params.key25 !== undefined) ext['25'] = String(params.key25);
  if (params.key29 !== undefined) {
    ext['29'] = Array.isArray(params.key29) ? params.key29.map(String) : ['1', String(params.key29)];
  }
  if (params.preset === 'rapid_heat' || params.preset === 'rapid_cool') {
    ext['20'] = '1';
    ext['22'] = ['1', params.temperature !== undefined ? String(params.temperature) : 'T14'];
    ext['23'] = ['1', params.windSpeed !== undefined ? String(params.windSpeed) : '3'];
    ext['29'] = ['1', params.key29 !== undefined ? String(params.key29) : '15'];
  }
  return ext;
}

module.exports = {
  CONTROL_COMMANDS,
  AIR_OP_TYPES,
  findControl,
  buildAirExtendAttribute,
};
