#!/usr/bin/env node
/*
 * 红旗智联 6.0.01 — 登录 / 账号 / 控车 SDK（Node.js 参考实现）
 *
 * 已还原并验证：
 *   - 密码登录请求（mTLS + atsCode + d1 加密）→ 服务端返回 200 JSON（dummy 账号为 12025226）
 *   - 匿名登录（fawcshop/auth/anonymousLogin）签名/HMAC
 * 已准备但需真实账号/车辆验证：
 *   - 短信验证码登录、验证码获取、token 刷新
 *   - vctrl 控车接口、远程充电接口、安全码/rcToken 流程
 *
 * 证书资产不包含在本仓库中（见 certs/README.md）。
 * 运行前请通过 --cert-dir / --pfx-path / --pfx-pass / --ca-path 或环境变量
 * HQ_CERT_DIR / HQ_PFX_PATH / HQ_PFX_PASS / HQ_CA_PATH 提供你自己合法获取的
 * 客户端证书与信任链；不要提交/公开任何私钥、用户证书、rootkey 或 token。
 *
 * 本地私有环境可在 certs/ 下放置被 .gitignore 忽略的 pfx.pass / device_id，
 * SDK 会自动读取作为默认值（公开仓库不包含这些文件）。
 */
'use strict';

const https = require('https');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { URL } = require('url');
const {
  CONTROL_COMMANDS,
  AIR_OP_TYPES,
  findControl,
  buildAirExtendAttribute,
} = require('./controls.js');

const DEFAULTS = {
  tspBase: 'https://fawtsp-appgw.faw.cn',
  ydBase: 'https://hqapp.faw.cn',
  appKey: '7261076202',
  aesKey: '12A63EDBA74F77CF51C1A11FFB006C10', // key[0:16] + iv[16:32]
  appVer: '6.0.01',
  appVerCode: '2026093009',
  devModel: 'Mi_10',
  manufacturer: 'Xiaomi',
  visitorAppKey: 'qm203566542165',
  visitorAppSecretKey: '777a1d158be9aca1931d3eab7146eb7e',
  tenantId: '03001001',
};

const AES_KEY = Buffer.from(DEFAULTS.aesKey.slice(0, 16), 'ascii');
const AES_IV = Buffer.from(DEFAULTS.aesKey.slice(16, 32), 'ascii');

/** AES-128-CBC / PKCS7 → Base64（与 App 的 d1.b / atsCode 一致） */
function encrypt(s) {
  const c = crypto.createCipheriv('aes-128-cbc', AES_KEY, AES_IV);
  return Buffer.concat([c.update(Buffer.from(String(s), 'utf8')), c.final()]).toString('base64');
}

function decrypt(b64) {
  const d = crypto.createDecipheriv('aes-128-cbc', AES_KEY, AES_IV);
  return Buffer.concat([d.update(Buffer.from(b64, 'base64')), d.final()]).toString('utf8');
}

function hmacSha1Hex(key, data) {
  return crypto.createHmac('sha1', key).update(data).digest('hex');
}

function readTrimmedFile(p) {
  try { return fs.readFileSync(p, 'utf8').trim(); } catch (_) { return ''; }
}

function randomNonce() {
  return crypto.randomBytes(16).toString('hex'); // 32 hex
}

class HqClient {
  constructor(opts = {}) {
    this.opts = Object.assign({}, DEFAULTS, opts);
    this.certDir = opts.certDir || process.env.HQ_CERT_DIR || path.join(__dirname, 'certs');
    this.pfxPath = opts.pfxPath || process.env.HQ_PFX_PATH || path.join(this.certDir, 'appdefault.pfx');
    this.pfxPass = opts.pfxPass || process.env.HQ_PFX_PASS || readTrimmedFile(path.join(this.certDir, 'pfx.pass'));
    this.caPath = opts.caPath || process.env.HQ_CA_PATH || path.join(this.certDir, 'ca_bundle.pem');
    this.deviceId = opts.deviceId || process.env.HQ_DEVICE_ID || readTrimmedFile(path.join(this.certDir, 'device_id'));
    this.controlDeviceId = opts.controlDeviceId || process.env.HQ_CONTROL_DEVICE_ID || readTrimmedFile(path.join(this.certDir, 'control_device_id'));
    this.token = opts.token || process.env.HQ_TOKEN || '';
    this.grayRefreshToken = opts.refreshToken || process.env.HQ_REFRESH_TOKEN || '';
    this.aid = opts.aid || process.env.HQ_AID || '';
    this.vin = opts.vin || process.env.HQ_VIN || '';
    this.phone = opts.phone || process.env.HQ_PHONE || '';
    this.autoRefresh = opts.autoRefresh !== false;
    this._refreshing = null;
    this.timeout = opts.timeout || 30000;
    this.verifyCa = opts.verifyCa !== false;
    // 服务端证书 CN 为 tsp-appgw.faw.cn，但请求域名是 fawtsp-appgw.faw.cn；
    // App 用自定义 HostnameVerifier 放行。这里保留 CA 校验，仅放宽主机名匹配。
    this.checkServerIdentity = opts.checkServerIdentity || (() => undefined);
    // 与 App 的 OkHttp 连接池一致：同一会话内复用连接（验证码与登录在同一连接）
    this.agent = opts.agent || new https.Agent({ keepAlive: true, maxSockets: 4, keepAliveMsecs: 1000 });
    this._pfx = null;
    this._ca = null;
    this.clockOffsetMs = 0;
    this._clockSynced = false;
  }

  atsHeaders() {
    // 用服务器 Date 校正后的时间；PC 时钟可能比网关快/慢几十秒，导致用户鉴权失败
    const signt = String(Date.now() + this.clockOffsetMs);
    const nonce = randomNonce();
    return {
      signt,
      devModel: this.opts.devModel,
      simAudit: 'SUCCEED',
      os: 'android',
      appVer: this.opts.appVer,
      appkey: this.opts.appKey,
      nonce,
      atsCode: encrypt(signt + nonce),
      appVerCode: this.opts.appVerCode,
      manufacturer: this.opts.manufacturer,
    };
  }

  /**
   * 用 GET / 的 Date 响应头校准服务器时间（与第三方客户端 Api.calibrateClockSync 一致）。
   * 实测本机时间比网关快 ~74 秒；不校准会导致登录 signt 不在网关接受窗口。
   */
  async syncClock(force = false) {
    if (this._clockSynced && !force) return this.clockOffsetMs;
    try {
      const r = await this.request('GET', '/', { base: this.opts.tspBase, mtls: true });
      const d = r.headers && r.headers.date;
      if (d) {
        this.clockOffsetMs = new Date(d).getTime() - Date.now();
        this._clockSynced = true;
      }
    } catch (_) {}
    return this.clockOffsetMs;
  }

  authHeaders() {
    const h = {};
    if (this.token) {
      // 真实 App 登录后的请求头同时带 token 和 Authorization: Bearer
      h.token = this.token;
      h.Authorization = /^Bearer\s/i.test(this.token) ? this.token : 'Bearer ' + this.token;
    }
    if (this.aid) h.aid = this.aid;
    if (this.vin) h.vin = this.vin;
    return h;
  }

  /**
   * 通用 HTTPS 请求。
   * @param {string} method
   * @param {string} urlOrPath
   * @param {{body?:any, headers?:object, query?:object, base?:string, mtls?:boolean, verify?:boolean}} o
   */
  request(method, urlOrPath, o = {}) {
    return new Promise((resolve, reject) => {
      let url;
      if (/^https?:\/\//.test(urlOrPath)) url = new URL(urlOrPath);
      else url = new URL(urlOrPath, o.base || this.opts.tspBase);
      if (o.query) {
        for (const [k, v] of Object.entries(o.query)) url.searchParams.set(k, String(v));
      }
      let payload = null;
      if (o.body !== undefined && o.body !== null) {
        if (Buffer.isBuffer(o.body)) payload = o.body;
        else if (typeof o.body === 'string') payload = Buffer.from(o.body, 'utf8');
        else {
          // 与 App 的 Gson 输出保持一致：= < > & 转成 \u003d 等
          const s = JSON.stringify(o.body)
            .replace(/=/g, '\\u003d')
            .replace(/</g, '\\u003c')
            .replace(/>/g, '\\u003e')
            .replace(/&/g, '\\u0026');
          payload = Buffer.from(s, 'utf8');
        }
      }
      const headers = Object.assign({}, o.headers || {});
      if (payload) {
        if (!headers['Content-Type']) headers['Content-Type'] = 'application/json';
        headers['Content-Length'] = payload.length;
      }
      if (!headers['User-Agent']) headers['User-Agent'] = 'okhttp/4.12.0';
      if (!headers['Accept-Encoding']) headers['Accept-Encoding'] = 'gzip';
      if (!headers['Connection']) headers['Connection'] = 'Keep-Alive';

      const useMtls = o.mtls !== false && url.hostname === new URL(this.opts.tspBase).hostname;
      const reqOpts = {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || 443,
        path: url.pathname + url.search,
        method: method.toUpperCase(),
        headers,
        timeout: this.timeout,
      };
      reqOpts.agent = this.agent;
      if (useMtls) {
        if (!this._pfx) this._pfx = fs.readFileSync(this.pfxPath);
        reqOpts.pfx = this._pfx;
        reqOpts.passphrase = this.pfxPass;
        if (this.verifyCa) {
          if (!this._ca) this._ca = fs.readFileSync(this.caPath);
          reqOpts.ca = this._ca;
          reqOpts.rejectUnauthorized = true;
          reqOpts.checkServerIdentity = this.checkServerIdentity;
        } else {
          reqOpts.rejectUnauthorized = false;
        }
      }
      const req = https.request(reqOpts, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          let buf = Buffer.concat(chunks);
          if (String(res.headers['content-encoding'] || '').toLowerCase().includes('gzip')) {
            try { buf = zlib.gunzipSync(buf); } catch (_) {}
          }
          const text = buf.toString('utf8');
          let json = null;
          try { json = JSON.parse(text); } catch (_) {}
          resolve({ status: res.statusCode, headers: res.headers, text, json });
        });
      });
      req.on('timeout', () => req.destroy(new Error('request timeout')));
      req.on('error', reject);
      if (payload) req.write(payload);
      req.end();
    });
  }

  async buildLoginBody(phone, password, opts = {}) {
    const deviceId = opts.deviceId || this.deviceId;
    if (!deviceId) {
      throw new Error('deviceId is required: pass opts.deviceId / CLI deviceId, or set HQ_DEVICE_ID (use your own App deviceId)');
    }
    const body = {
      mobile: encrypt(phone),
      password: encrypt(password),
      deviceId,
    };
    const certInfo = opts.certApplyInfo;
    if (certInfo) {
      body.certApplyMessageDTO = {
        arithmeticType: opts.arithmeticType || '1',
        certApplyInfo: certInfo,
      };
    }
    return body;
  }

  /** 账号密码登录：POST /faw-gaia/user/account/mp/login */
  async passwordLogin(phone, password, opts = {}) {
    await this.syncClock();
    this.phone = phone;
    const body = await this.buildLoginBody(phone, password, opts);
    const headers = Object.assign(this.atsHeaders(), this.authHeaders(), opts.headers || {});
    const r = await this.request('POST', '/faw-gaia/user/account/mp/login', {
      body, headers, base: this.opts.tspBase, mtls: true,
    });
    this._rememberLogin(r);
    return r;
  }

  /** 获取短信验证码（会真的发送短信！）GET /faw-gaia/user/verifyCode/getVerifyCode */
  async sendSmsCode(phone, useFlag = '0', opts = {}) {
    await this.syncClock();
    const headers = Object.assign(this.atsHeaders(), this.authHeaders(), { 'Content-Type': '*/*' }, opts.headers || {});
    return this.request('GET', '/faw-gaia/user/verifyCode/getVerifyCode', {
      query: { useFlag: String(useFlag), mobile: encrypt(phone) },
      headers, base: this.opts.tspBase, mtls: true,
    });
  }

  /** 短信验证码登录：POST /faw-gaia/user/account/vc/login */
  async smsLogin(phone, code, opts = {}) {
    await this.syncClock();
    this.phone = phone;
    // 与 App Gson 序列化字段顺序保持一致：inviteCode, mobile, deviceId, verificationCode
    const body = {
      inviteCode: opts.inviteCode || '',
      mobile: encrypt(phone),
      deviceId: opts.deviceId || this.deviceId,
      verificationCode: encrypt(code),
    };
    if (opts.certApplyInfo) {
      body.certApplyMessageDTO = {
        arithmeticType: opts.arithmeticType || '1',
        certApplyInfo: opts.certApplyInfo,
      };
    }
    const headers = Object.assign(this.atsHeaders(), this.authHeaders(), opts.headers || {});
    const r = await this.request('POST', '/faw-gaia/user/account/vc/login', {
      body, headers, base: this.opts.tspBase, mtls: true,
    });
    this._rememberLogin(r);
    return r;
  }

  /** 访客/匿名登录：POST https://hqapp.faw.cn/fawcshop/auth/anonymousLogin（已真机验证） */
  async anonymousLogin(deviceId) {
    const dev = deviceId || this.deviceId;
    const ts = String(Date.now());
    const sign = hmacSha1Hex(this.opts.visitorAppSecretKey, this.opts.visitorAppKey + '-' + dev + '-' + ts);
    const headers = {
      version: this.opts.appVer,
      'X-Feature': 'sprint3-demo',
      anonymousId: dev,
      longitude: '0.0',
      latitude: '0.0',
      tenantId: this.opts.tenantId,
      'Content-Type': 'application/json',
    };
    return this.request('POST', '/fawcshop/auth/anonymousLogin', {
      body: { deviceId: dev, timestamp: Number(ts), sign },
      headers, base: this.opts.ydBase, mtls: false,
    });
  }

  _rememberLogin(r) {
    const j = r && r.json;
    if (!j) return;
    const data = j.data || {};
    if (data.token) this.token = data.token;
    if (data.grayRefreshToken) this.grayRefreshToken = data.grayRefreshToken;
    if (data.aid) this.aid = data.aid;
    // App 的行为：aid = data.aid，cid 存为 kcId（不是 aid）
    if (data.cid) this.kcId = data.cid;
  }

  /** 判断响应是否表示登录态过期（与官方 TokenRefreshMgr.isNeedRefreshToken 一致） */
  isSessionExpired(r) {
    if (!r) return false;
    let j = r.json;
    if (!j && r.text) { try { j = JSON.parse(r.text); } catch (_) {} }
    if (!j) return /user\.0032|登录信息已过期|11005109|999997/.test(r.text || '');
    return j.errorCode === 'user.0032'
      || j.statusCode === '11005109'
      || j.code === '999997'
      || (j.result && j.result.errCode === 'user.0032');
  }

  /**
   * 刷新登录态（官方 TokenRefreshMgr 同款接口）。
   * GET /faw-gaia/user/account/refresh/grayToken?grayRefreshToken=<refresh>
   * 响应 data: {grayToken, grayRefreshToken}
   */
  async refreshToken(opts = {}) {
    if (!this.grayRefreshToken && !opts.force) {
      throw new Error('no grayRefreshToken; login again');
    }
    if (this._refreshing) return this._refreshing;
    this._refreshing = (async () => {
      await this.syncClock();
      const headers = Object.assign(this.atsHeaders(), this.authHeaders(), opts.headers || {});
      const r = await this.request('GET', '/faw-gaia/user/account/refresh/grayToken', {
        query: { grayRefreshToken: this.grayRefreshToken },
        headers, base: this.opts.tspBase, mtls: true,
      });
      const d = (r.json && r.json.data) || {};
      if (d.grayToken) this.token = d.grayToken;
      if (d.grayRefreshToken) this.grayRefreshToken = d.grayRefreshToken;
      this.lastRefreshAt = Date.now();
      return r;
    })();
    try {
      return await this._refreshing;
    } finally {
      this._refreshing = null;
    }
  }

  /**
   * 旧 token 换新 token（换机/被顶号后恢复会话）。
   * GET /user/account/displace/grayToken?grayToken=<oldToken>
   */
  async displaceToken(oldToken) {
    const tok = oldToken || this.token;
    await this.syncClock();
    const headers = Object.assign(this.atsHeaders(), this.authHeaders(), {
      token: tok, Authorization: 'Bearer ' + tok,
    });
    const r = await this.request('GET', '/user/account/displace/grayToken', {
      query: { grayToken: tok },
      headers, base: this.opts.tspBase, mtls: true,
    });
    const d = (r.json && r.json.data) || {};
    if (d.grayToken) this.token = d.grayToken;
    if (d.grayRefreshToken) this.grayRefreshToken = d.grayRefreshToken;
    return r;
  }

  /** 通用 TSP2 请求（自动带 ats 头；带 token 时带 Authorization/aid） */
  async tsp(method, p, opts = {}) {
    await this.syncClock();
    const run = () => {
      const headers = Object.assign({}, opts.headers || {}, this.atsHeaders(), this.authHeaders());
      return this.request(method, p, { body: opts.body, query: opts.query, headers, base: this.opts.tspBase, mtls: true });
    };
    let r = await run();
    // 自动刷新：登录态过期时用 grayRefreshToken 换新 token 后重试一次
    if (this.autoRefresh && opts.autoRefresh !== false && this.grayRefreshToken && this.isSessionExpired(r)) {
      try {
        const rr = await this.refreshToken();
        if (rr.json && rr.json.statusCode === '0') {
          r = await run();
        }
      } catch (_) {}
    }
    return r;
  }

  /** 通用 YD（hqapp）请求（已登录后也常走这里） */
  async yd(method, p, opts = {}) {
    const run = () => {
      const headers = Object.assign({}, opts.headers || {});
      if (this.token) headers.Authorization = this.token;
      if (this.aid) headers.aid = this.aid;
      headers.platform = '2';
      headers.version = this.opts.appVer;
      headers['X-Feature'] = 'sprint3-demo';
      headers.tenantId = this.opts.tenantId;
      return this.request(method, p, { body: opts.body, query: opts.query, headers, base: this.opts.ydBase, mtls: false });
    };
    let r = await run();
    if (this.autoRefresh && opts.autoRefresh !== false && this.grayRefreshToken && this.isSessionExpired(r)) {
      try {
        const rr = await this.refreshToken();
        if (rr.json && rr.json.statusCode === '0') r = await run();
      } catch (_) {}
    }
    return r;
  }

  // ---------------- 车辆状态 / 位置（已用真实账号 token 验证） ----------------

  /** 车辆快照（只读）：POST /vehicle-status/public/condition/getSnapshotV2  body {vin} */
  async getSnapshot(vin) {
    return this.tsp('POST', '/vehicle-status/public/condition/getSnapshotV2', { body: { vin } });
  }

  /**
   * 读取并解析车辆状态（信号码映射来自第三方 HongqiLINK app.js）：
   *   V003~V006 四门、V145~V148 四窗、V149 天窗、V002 后备箱、
   *   V143/V173/V172/V174 车锁（0=锁止）、P001/V399/V400/V059 发动机/远程启动、
   *   V046 空调、V317/V316 座椅加热、V573/V574 座椅通风、V504/V505 后视镜加热、
   *   V015 总里程、V176/V054 油量、V537 网络、V536 电瓶。
   */
  async getState(vin) {
    const r = await this.getSnapshot(vin);
    const result = (r.json && r.json.result) || {};
    const map = result.mapData || {};
    const num = (k) => {
      if (!map[k] || map[k].val === undefined || map[k].val === null) return null;
      const v = parseFloat(String(map[k].val).trim());
      return isNaN(v) ? null : v;
    };
    const any = (keys) => {
      let found = false, on = false;
      for (const k of keys) {
        const v = num(k);
        if (v === null) continue;
        found = true;
        if (v !== 0) on = true;
      }
      return found ? on : null;
    };
    const lockSig = any(['V143', 'V173', 'V172', 'V174']);
    const doorOpen = any(['V003', 'V004', 'V005', 'V006']);
    return {
      onlineStatus: result.onlineStatus,
      networkStatus: result.networkStatus,
      reportTime: result.reportTime,
      onlineTime: result.onlineTime,
      locked: lockSig === null ? null : (!lockSig && !doorOpen),
      doorOpen,
      windowsOpen: any(['V145', 'V146', 'V147', 'V148']),
      sunroofOpen: any(['V149']),
      trunkOpen: any(['V002']),
      engineOn: any(['P001', 'V399', 'V400', 'V059']),
      acOn: any(['V046']),
      hostSeatHeat: any(['V317']),
      viceSeatHeat: any(['V316']),
      driverSeatVent: any(['V573']),
      passengerSeatVent: any(['V574']),
      mirrorHeat: any(['V504', 'V505']),
      mileage: num('V015'),
      fuelPct: num('V176'),
      fuelL: num('V054'),
      network: map['V537'] ? String(map['V537'].val).trim() : null,
      batteryPct: num('V536'),
      raw: map,
      http: r,
    };
  }

  /** 最后位置（只读）：GET /location/public/location/getLastLocation?uniqueId=VIN */
  async getLocation(vin) {
    return this.tsp('GET', '/location/public/location/getLastLocation', { query: { uniqueId: vin } });
  }

  /** 空调控制历史（只读）：GET /ca-ac-control/public/control/history?vin=VIN */
  async getAcHistory(vin) {
    // 真实 App 是 POST + 空 body（request 头 Content-Length: 0），不是 GET
    return this.tsp('POST', '/ca-ac-control/public/control/history', { query: { vin }, body: '' });
  }

  /** 按 aid+token 查询账号默认车辆（第三方 HongqiLINK 的同款接口） */
  async getVehicleInfo() {
    return this.tsp('GET', '/fusionLayer/ownership/queryDefaultVinByUserId', {
      query: { aid: this.aid, token: this.token },
      headers: { 'Content-Type': 'application/json' },
    });
  }

  /** 车辆客户信息（车牌等）：GET /vehicle-customer/vehCusRelation/getVhlInfo?vin=VIN */
  async getVhlInfo(vin) {
    return this.tsp('GET', '/vehicle-customer/vehCusRelation/getVhlInfo', { query: { vin: vin || this.vin } });
  }

  /** 驾驶统计：POST /drive-behavior/public/drive/getAppDriveSta body {vin} */
  async getDriveSta(vin) {
    return this.tsp('POST', '/drive-behavior/public/drive/getAppDriveSta', { body: { vin: vin || this.vin } });
  }

  /** 历史行程：POST /drive-behavior/public/ev-drive/getHistoryDriveInfos body {vin} */
  async getDriveHistory(vin) {
    return this.tsp('POST', '/drive-behavior/public/ev-drive/getHistoryDriveInfos', { body: { vin: vin || this.vin } });
  }

  /** 行程汇总：period = week | month | year */
  async getDriveSummary(vin, period = 'week') {
    const p = period === 'month' ? '/drive-behavior/public/ev-drive/getMonthDriveInfos'
      : period === 'year' ? '/drive-behavior/public/ev-drive/getYearDriveInfos'
        : '/drive-behavior/public/ev-drive/getWeekDriveInfos';
    return this.tsp('POST', p, { body: { vin: vin || this.vin } });
  }

  /** 行程列表：POST /drive-behavior/public/ev-drive/getDriveInfoList */
  async getDriveList(vin, pageIndex = 1, pageSize = 10) {
    return this.tsp('POST', '/drive-behavior/public/ev-drive/getDriveInfoList', {
      body: { vin: vin || this.vin, pageIndex: Math.max(1, pageIndex), pageSize: Math.min(50, Math.max(1, pageSize)) },
    });
  }

  /** 停车照片：POST /parkingphoto/queryParkingPhoto body {opId:"", vin} */
  async getParkingPhoto(vin) {
    return this.tsp('POST', '/parkingphoto/queryParkingPhoto', { body: { opId: '', vin: vin || this.vin } });
  }

  /** 发送重置控车安全码短信（会真实发短信；useFlag=carOwner_app_resetPinCode） */
  async sendResetPinCode(phone) {
    await this.syncClock();
    phone = phone || this.phone || '';
    return this.request('GET', '/faw-gaia/user/verifyCode/getVerifyCode', {
      query: { useFlag: 'carOwner_app_resetPinCode', mobile: encrypt(phone) },
      headers: Object.assign(this.atsHeaders(), this.authHeaders(), { 'Content-Type': '*/*' }),
      base: this.opts.tspBase, mtls: true,
    });
  }

  /**
   * 重置控车安全码（真实修改账号 PIN！谨慎调用）
   * POST /vehicle-customer/vehicleAccRel/resetPinCode
   * 注意：第三方客户端使用 FormBody（application/x-www-form-urlencoded）提交。
   */
  async resetPin(newPin, verifyCode, opts = {}) {
    await this.syncClock();
    const form = new URLSearchParams({
      vin: opts.vin || this.vin,
      mobile: encrypt(opts.phone || this.phone || ''),
      verifyCode: encrypt(verifyCode),
      pin: encrypt(newPin),
    }).toString();
    const headers = Object.assign(this.atsHeaders(), this.authHeaders(), {
      'Content-Type': 'application/x-www-form-urlencoded',
    });
    const r = await this.request('POST', '/vehicle-customer/vehicleAccRel/resetPinCode', {
      body: form, headers, base: this.opts.tspBase, mtls: true,
    });
    return r;
  }

  // ---------------- 车辆控制（ca-vehicle-control） ----------------

  /**
   * 构造 ControlServiceRequest 请求体（字段来自 ControlServiceRequest/TrackRequest）。
   * 说明：App 里 pin = d1.b(安全码)，source = "user"；deviceId = m0.c().a()。
   * 注意：真实控车会操作车辆；未获得车主明确许可前不要调用。
   */
  buildControlBody(opType, op, opts = {}) {
    const rawDevice = opts.deviceId || this.controlDeviceId || this.deviceId;
    if (!rawDevice) {
      throw new Error('deviceId is required for control: pass opts.deviceId / controlDeviceId, or set HQ_DEVICE_ID / HQ_CONTROL_DEVICE_ID');
    }
    const body = {
      version: 1,
      deviceId: String(rawDevice).replace(/tsp2$/, ''),
      vin: opts.vin || this.vin,
      pin: encrypt(opts.pin === undefined ? '' : opts.pin),
      source: opts.source || 'user',
      opType,
      op,
      extendAttribute: opts.extendAttribute || {},
      isNeedVehStateOnResp: opts.isNeedVehStateOnResp !== false,
      appId: opts.appId || String(Math.floor(10000000 + Math.random() * 89999999)),
    };
    // 第三方 HongqiLINK 使用的是 needVehStateOnResp（无 is 前缀）；可选开启
    if (opts.needVehStateOnResp === true) {
      delete body.isNeedVehStateOnResp;
      body.needVehStateOnResp = true;
    }
    if (opts.multiOperationFlag !== undefined) body.multiOperationFlag = String(opts.multiOperationFlag);
    return body;
  }

  /**
   * 构造 ControlServiceAirRequest 请求体（空调/座椅/香氛，ca-ac-control）。
   * AC_CONTROL 的 extendAttribute 数字键由 buildAirExtendAttribute 生成：
   *   20=power, 22=temperature ["1", "25"], 23=windSpeed ["1", "3"],
   *   24=mode, 25=自然通风, 29=另一路温度/区域
   */
  buildAirBody(opType, op, opts = {}) {
    const ext = buildAirExtendAttribute(opts);
    const body = this.buildControlBody(opType, op, Object.assign({}, opts, { extendAttribute: ext }));
    if (opts.multiOperationFlag !== undefined) {
      body.multiOperationFlag = String(opts.multiOperationFlag);
    } else if (opType === 'REMOTE_WAKEUP' || opType === 'AC_DEFROST' || !['AC_CONTROL', 'AC_TEMPERATURE', 'RAPID_HEATING', 'RAPID_COOLING', 'AIR_PURIFICATION', 'NATURAL_VENTILATION'].includes(opType)) {
      body.multiOperationFlag = 'false';
    } else {
      body.multiOperationFlag = 'true';
    }
    return body;
  }

  /**
   * 发送控车命令（真实车辆操作！需车主许可）。
   * 支持：
   *   control('FIND_VEHICLE', 'OPEN', {vin, pin, ...})
   *   control('findVehicle', {vin, pin, ...})
   *   control('AC_CONTROL', 'OPEN', {power:true, temperature:24, windSpeed:3, ...})
   * @param {string} opType 目录 key / opType（如 FIND_VEHICLE、LOCK、AC_CONTROL……见 CONTROL_COMMANDS）
   * @param {string|object} op 如 OPEN / CLOSE / LOCK / UNLOCK；也可直接传 opts
   */
  async control(opType, op, opts = {}) {
    if (op && typeof op === 'object') {
      opts = op;
      op = undefined;
    }
    const cmd = findControl(opType) || (opts.command ? findControl(opts.command) : null);
    const type = cmd ? cmd.opType : opType;
    const opVal = op || (cmd && cmd.op) || opts.op || 'OPEN';
    if (cmd && cmd.multiOperationFlag !== undefined && opts.multiOperationFlag === undefined) {
      opts = Object.assign({}, opts, { multiOperationFlag: cmd.multiOperationFlag });
    }
    // 第三方 HongqiLINK（已实车验证）所有控制都用 ca-vehicle-control/public/control/control?source=user；
    // 官方 App 的空调类走 ca-ac-control；需要时可用 opts.path='air' 切换。
    const useAir = opts.path === 'air';
    const body = useAir ? this.buildAirBody(type, opVal, opts) : this.buildControlBody(type, opVal, opts);
    const endpoint = opts.endpoint || (useAir ? '/ca-ac-control/public/control/control' : '/ca-vehicle-control/public/control/control');
    const r = await this.tsp('POST', endpoint, {
      body,
      query: opts.query !== undefined ? opts.query : (useAir ? undefined : { source: 'user' }),
    });
    if (r.json && r.json.operationId) this.lastOperationId = r.json.operationId;
    return r;
  }

  /** 按命令目录名执行：run('findVehicle', {vin, pin}) / run('AC_CONTROL', {power:true,...}) */
  async run(name, params = {}) {
    const cmd = findControl(name);
    if (!cmd) {
      throw new Error('unknown control command: ' + name + '（可用命令见 CONTROL_COMMANDS 或 node hq_sdk.js commands）');
    }
    const opts = Object.assign({}, params);
    if (opts.op === undefined) opts.op = cmd.op;
    return this.control(cmd.opType, opts.op, opts);
  }

  /** 空调/座椅类控车（ca-ac-control） */
  async airControl(opType, op, opts = {}) {
    return this.control(opType, op, Object.assign({}, opts, { path: 'air' }));
  }

  /** 轮询控制结果（路径已从内存字符串确认：ca-vehicle-control/public/control/polling） */
  async pollControl(operationId, opts = {}) {
    // 第三方 HongqiLINK 的轮询格式：POST .../polling?appId=&operationid=<id> + 空 body
    // （之前用 body {operationId} 会返回 VEH.HMI.0009；query 格式才是 App 实际用法）
    if (opts.style === 'body') {
      return this.tsp('POST', '/ca-vehicle-control/public/control/polling', {
        body: { operationId, vin: opts.vin || this.vin },
      });
    }
    return this.tsp('POST', '/ca-vehicle-control/public/control/polling', {
      query: { appId: opts.appId || '', operationid: operationId },
      body: '',
    });
  }

  /** 空调类控制轮询（ca-ac-control/public/control/polling；同样可能返回 VEH.HMI.0009） */
  async pollAirControl(operationId, opts = {}) {
    return this.tsp('POST', '/ca-ac-control/public/control/polling', {
      body: { operationId, vin: opts.vin || this.vin },
    });
  }

  /**
   * 轮询直到命令结束（复刻第三方 HongqiLINK：每 1.2s 查询、最长 45s）。
   * 返回 {state:'SUCCEED'|'FAILED'|'IN_PROGRESS', msg, errCode, result, raw}
   */
  async waitForControl(operationId, opts = {}) {
    const timeout = opts.timeoutMs || 45000;
    const interval = opts.intervalMs || 1200;
    const t0 = Date.now();
    let last = null;
    while (Date.now() - t0 < timeout) {
      await new Promise((r) => setTimeout(r, interval));
      const r = await this.pollControl(operationId, opts);
      last = r;
      const res = (r.json && r.json.result) || {};
      if (res.status === 'SUCCEED') {
        return { state: 'SUCCEED', msg: res.errMessage || '执行成功', result: res, raw: r };
      }
      if (res.status === 'FAILED') {
        const msg = res.errMessage || res.errorMessage || '车辆执行失败';
        return { state: 'FAILED', msg, errCode: res.errCode, result: res, raw: r };
      }
    }
    return {
      state: 'IN_PROGRESS',
      msg: '指令已下发，车辆长时间无响应（可能已离线）',
      result: last && last.json && last.json.result,
      raw: last,
    };
  }

  async getControlHistory(vin) {
    return this.tsp('POST', '/ca-ac-control/public/control/history', { query: { vin: vin || this.vin }, body: '' });
  }

  // ---------------- 控车（需真实账号/车辆/rcToken 验证） ----------------

  /**
   * FAW vctrl 请求。App 的 Huawei Business 远程控制接口使用：
   *   X-Vehicle-Id: long
   *   rcToken: string
   * 具体 rcToken 获取/安全码流程见登录后抓包；未验证。
   */
  async vctrl(method, p, { vehicleId, rcToken, body, headers } = {}) {
    const h = Object.assign({}, headers || {});
    if (vehicleId !== undefined) h['X-Vehicle-Id'] = String(vehicleId);
    if (rcToken) h.rcToken = rcToken;
    return this.tsp(method, p, { body, headers: h });
  }

  /** 查询命令执行结果（轮询）：GET /vctrl/v2/controls/commands/{commandId} */
  async getCommand(commandId, opts = {}) {
    return this.vctrl('GET', '/vctrl/v2/controls/commands/' + encodeURIComponent(commandId), opts);
  }

  /** 远程充电控制（已从 controlcore/bo.d 还原请求体结构） */
  async remoteChargeControl(vin, opType, op, opts = {}) {
    const body = { vin, controlList: [{ opType, op }] };
    // App 里该请求走 RemoteCtrlBaseDs / zn.b，路径为 remote-charging/public/charge/control；
    // 是否走 TSP2 还是 YD 需真实账号验证，默认按 TSP2 发送。
    return this.tsp('POST', '/remote-charging/public/charge/control', { body, headers: opts.headers || {} });
  }

  /** 常用 vctrl 控制命令封装（路径来自 DEX endpoint 表；H5 实际走上面的 ca-vehicle-control.control） */
  async vctrlCommand(command, { vehicleId, rcToken, body } = {}) {
    const paths = {
      inquiry: ['POST', '/vctrl/v1/controls/inquiry'],
      doors: ['POST', '/vctrl/v1/controls/doors'],
      doorsOpen: ['POST', '/vctrl/v1/controls/doors/open'],
      trunk: ['POST', '/vctrl/v1/controls/trunk'],
      windows: ['POST', '/vctrl/v1/controls/windows'],
      hvac: ['POST', '/vctrl/v1/controls/hvac'],
      seats: ['POST', '/vctrl/v1/controls/seats'],
      engine: ['POST', '/vctrl/v1/controls/engine'],
      vehicleStart: ['POST', '/vctrl/v1/controls/vehicle-start'],
      flashingHonking: ['POST', '/vctrl/v1/controls/flashing-honking'],
      charging: ['POST', '/vctrl/v1/controls/charging'],
      sentry: ['POST', '/vctrl/v1/controls/sentry'],
      sunshade: ['POST', '/vctrl/v1/controls/sunshade'],
      protect: ['POST', '/vctrl/v1/controls/protect'],
      protectCerts: ['POST', '/vctrl/v1/controls/protect/certs'],
      protectSms: ['POST', '/vctrl/v1/controls/protect/sms'],
    };
    const item = paths[command];
    if (!item) throw new Error('unknown command: ' + command);
    return this.vctrl(item[0], item[1], { vehicleId, rcToken, body });
  }
}

// 按命令目录自动生成便捷方法：hq.findVehicle({vin,pin})、hq.lock({vin,pin})、hq.acControl({...})...
for (const key of Object.keys(CONTROL_COMMANDS)) {
  if (!HqClient.prototype[key]) {
    HqClient.prototype[key] = function (params = {}) {
      return this.run(key, params);
    };
  }
}

// ------------------------------- CLI -------------------------------

async function main() {
  const [, , cmd, ...args] = process.argv;
  const c = new HqClient({
    pfxPath: process.env.HQ_PFX || undefined,
    pfxPass: process.env.HQ_PFX_PASS || undefined,
  });
  if (!cmd || cmd === 'help' || cmd === '--help') {
    console.log(`Usage:
  node hq_sdk.js selftest
  node hq_sdk.js anon [deviceId]
  node hq_sdk.js login <phone> <password> [deviceId]
  node hq_sdk.js sms-code <phone>
  node hq_sdk.js sms-login <phone> <code> [deviceId]
  node hq_sdk.js raw <METHOD> <path> [jsonBody] [token]
  node hq_sdk.js snapshot <vin> [token]        # 只读车辆快照（已实测）
  node hq_sdk.js location <vin> [token]        # 只读最后位置（已实测）
  node hq_sdk.js ac-history <vin> [token]      # 只读空调历史
  node hq_sdk.js state <vin> [token]           # 解析后的车辆状态（锁/门窗/后备箱/空调/发动机等）
  node hq_sdk.js vehicle-info                  # 按 aid+token 查默认车辆（已实测）
  node hq_sdk.js drive-sta <vin> [token]       # 驾驶统计
  node hq_sdk.js park-photo <vin> [token]      # 停车照片
  node hq_sdk.js refresh [refreshToken]        # 用 grayRefreshToken 换新登录态
  node hq_sdk.js control <vin> <opType> <op> <pin> [deviceId] [token]
                                               # 真实控车！例如: control VIN FIND_VEHICLE OPEN <your-store-password>
  node hq_sdk.js poll <operationId> <vin> [token]
  node hq_sdk.js commands                     # 列出全部控车命令（含 opType/op/路径/参数）
  node hq_sdk.js run <vin> <name> <pin> [jsonParams] [deviceId] [token]
                                               # 按目录执行，如 run VIN findVehicle <安全码>
  node hq_sdk.js air <vin> <opType> <op> <pin> [jsonExt] [deviceId] [token]
                                               # 空调类（官方 ca-ac-control 路径），如 air VIN AC_CONTROL OPEN <安全码> '{"power":true,"temperature":24}'
  node hq_sdk.js vctrl <vehicleId> <rcToken> <path> [jsonBody] [token]
  node hq_sdk.js charge <vin> <opType> <op> [token]

Environment: HQ_TOKEN, HQ_AID, HQ_VIN, HQ_DEVICE_ID, HQ_CERT_DIR, HQ_PFX_PATH, HQ_PFX_PASS, HQ_CA_PATH.
deviceId is required for login/control; certificates are not included in this repository.`);
    return;
  }
  if (cmd === 'selftest') {
    const r = await c.passwordLogin('13800138000', 'Test123456', {
      deviceId: c.deviceId || process.env.HQ_DEVICE_ID || '0000000000000000000000000000000000000000tsp2',
    });
    console.log(JSON.stringify(r, null, 2));
    if (r.status !== 200 || !r.json || r.json.statusCode !== '12025226') process.exitCode = 1;
    return;
  }
  if (cmd === 'anon') {
    const r = await c.anonymousLogin(args[0]);
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'login') {
    const [phone, password, deviceId] = args;
    if (!phone || !password) throw new Error('login <phone> <password> [deviceId]');
    const r = await c.passwordLogin(phone, password, { deviceId });
    console.log(JSON.stringify(r, null, 2));
    if (c.token) console.log('\nTOKEN=' + c.token + '\nAID=' + c.aid);
    return;
  }
  if (cmd === 'sms-code') {
    const [phone] = args;
    if (!phone) throw new Error('sms-code <phone>');
    const r = await c.sendSmsCode(phone);
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'sms-login') {
    const [phone, code, deviceId] = args;
    if (!phone || !code) throw new Error('sms-login <phone> <code> [deviceId]');
    const r = await c.smsLogin(phone, code, { deviceId });
    console.log(JSON.stringify(r, null, 2));
    if (c.token) console.log('\nTOKEN=' + c.token + '\nAID=' + c.aid);
    return;
  }
  if (cmd === 'raw') {
    const [method, p, jsonBody, token] = args;
    if (token) c.token = token;
    const body = jsonBody ? JSON.parse(jsonBody) : undefined;
    const r = await c.tsp(method, p, { body });
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'snapshot' || cmd === 'location' || cmd === 'ac-history') {
    const [vin, token] = args;
    if (!vin) throw new Error(cmd + ' <vin> [token]');
    if (token) c.token = token;
    const r = cmd === 'snapshot' ? await c.getSnapshot(vin) : cmd === 'location' ? await c.getLocation(vin) : await c.getAcHistory(vin);
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'state') {
    const [vin, token] = args;
    if (!vin) throw new Error('state <vin> [token]');
    if (token) c.token = token;
    const st = await c.getState(vin);
    const { raw, http, ...friendly } = st;
    console.log(JSON.stringify(friendly, null, 2));
    return;
  }
  if (cmd === 'refresh') {
    const [refreshToken] = args;
    if (refreshToken) c.grayRefreshToken = refreshToken;
    const r = await c.refreshToken();
    console.log(JSON.stringify(r, null, 2));
    if (c.token) console.log('\nTOKEN=' + c.token + '\nREFRESH_TOKEN=' + c.grayRefreshToken);
    return;
  }
  if (cmd === 'vehicle-info') {
    const [token] = args;
    if (token) c.token = token;
    const r = await c.getVehicleInfo();
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'drive-sta') {
    const [vin, token] = args;
    if (!vin) throw new Error('drive-sta <vin> [token]');
    if (token) c.token = token;
    const r = await c.getDriveSta(vin);
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'park-photo') {
    const [vin, token] = args;
    if (!vin) throw new Error('park-photo <vin> [token]');
    if (token) c.token = token;
    const r = await c.getParkingPhoto(vin);
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'control') {
    const [vin, opType, op, pin, deviceId, token] = args;
    if (!vin || !opType || !op || pin === undefined) throw new Error('control <vin> <opType> <op> <pin> [deviceId] [token]');
    if (token) c.token = token;
    const r = await c.control(opType, op, { vin, pin, deviceId });
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'poll') {
    const [operationId, vin, token] = args;
    if (!operationId || !vin) throw new Error('poll <operationId> <vin> [token]');
    if (token) c.token = token;
    const r = await c.pollControl(operationId, { vin });
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'commands') {
    const rows = Object.entries(CONTROL_COMMANDS).map(([key, v]) => ({
      name: key, opType: v.opType, op: v.op, ops: v.ops, path: v.path,
      params: v.params, verified: v.verified, desc: v.desc,
    }));
    console.log(JSON.stringify(rows, null, 2));
    return;
  }
  if (cmd === 'run') {
    const [vin, name, pin, jsonParams, deviceId, token] = args;
    if (!vin || !name || pin === undefined) throw new Error('run <vin> <name> <pin> [jsonParams] [deviceId] [token]');
    if (token) c.token = token;
    const params = jsonParams ? JSON.parse(jsonParams) : {};
    const r = await c.run(name, Object.assign({}, params, { vin, pin, deviceId: deviceId || undefined }));
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'air') {
    const [vin, opType, op, pin, jsonExt, deviceId, token] = args;
    if (!vin || !opType || !op || pin === undefined) throw new Error('air <vin> <opType> <op> <pin> [jsonExt] [deviceId] [token]');
    if (token) c.token = token;
    const ext = jsonExt ? JSON.parse(jsonExt) : {};
    const r = await c.airControl(opType, op, Object.assign({}, ext, { vin, pin, deviceId: deviceId || undefined, extendAttribute: ext }));
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'vctrl') {
    const [vehicleId, rcToken, p, jsonBody, token] = args;
    if (token) c.token = token;
    const body = jsonBody ? JSON.parse(jsonBody) : undefined;
    const r = await c.vctrl(p.includes('/') && p.startsWith('/') ? 'POST' : 'POST', p, { vehicleId, rcToken, body });
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  if (cmd === 'charge') {
    const [vin, opType, op, token] = args;
    if (token) c.token = token;
    const r = await c.remoteChargeControl(vin, opType || 'EXTERNAL_DISCHARGE', op || 'OPEN');
    console.log(JSON.stringify(r, null, 2));
    return;
  }
  throw new Error('unknown command: ' + cmd);
}

if (require.main === module) {
  main().catch((e) => { console.error('ERROR:', e && e.stack || e); process.exit(1); });
}

module.exports = {
  HqClient, encrypt, decrypt, hmacSha1Hex, DEFAULTS,
  CONTROL_COMMANDS, findControl, buildAirExtendAttribute,
};
