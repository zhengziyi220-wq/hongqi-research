#!/usr/bin/env node
// T-Box <-> TSP protocol library (reverse-engineered from Telematics 7905811-CF614003_T).
// For lab/bench use only. This file is a protocol codec + handshake state helpers;
// the actual T-Box auth still requires the device rootkey (or a rootkey written to it).
'use strict';

const crypto = require('crypto');
const EventEmitter = require('events');
const net = require('net');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const FRAME_PREFIX = Buffer.from('7d6e2c5f', 'hex');   // 0x5f2c6e7d (observed DataStruct prefix)
const FRAME_TRAILER = Buffer.from('0d0c554f', 'hex');  // 0x4f550c0d (observed DataStruct trailer)

// Fixed key inside libnts_crypt.so (get_realkey output, verified under Unicorn).
// rootkey.conf = AES-128-ECB-PKCS7(real_key, session_rootkey_aes_key_16)
const ROOTKEY_REAL_KEY = Buffer.from('8bcef0cb8d9806285bb2a54dfd3d538c', 'hex');

// Config key hardcoded in Telematics (.data, vaddr 0xb3008 / file offset 0xb2008)
const TELEMATICS_CONFIG_KEY = Buffer.from('HSAEYZ20H5000000', 'utf8');

const AID = {
  AUTH: 0,
  HEARTBEAT: 1,
  RTCTRL: 2,
  COND: 3,
  RTSET: 4,
  ROOTKEY: 5,
  UPGRADE: 6,
  EMERGENCY: 7,
  VEHCOND: 8,
  LOCATION: 9,
  ALARM: 10,
  DIAG: 11,
  CERTREQ: 20,
  CERTID: 21,
};

const MID = {
  AUTH_APPLY_UP: 1,
  AKEY_DOWN: 2,
  CT_UP: 3,
  CS_DOWN: 4,
  RS_UP: 5,
  SKEY_DOWN: 6,
  AUTH_READY_UP: 7,
  AUTH_READY_ACK_DOWN: 8,
  HEARTBEAT_UP: 1,
  RTCTRL_CMD_DOWN: 1,
  RTCTRL_NOTIFY_UP: 2,
  RTCTRL_ACK_DOWN: 3,
  COND_INQUIRY_CMD_DOWN: 1,
  COND_INQUIRY_NOTIFY_UP: 2,
  COND_ACK_DOWN: 3,
  RTSET_CMD_DOWN: 1,
  RTSET_NOTIFY_UP: 2,
  RTSET_ACK_DOWN: 3,
  ROOTKEY_REQUEST_UP: 1,
  ROOTKEY_CMD_DOWN: 2,
  ROOTKEY_NOTIFY_UP: 3,
  ROOTKEY_ACK_DOWN: 4,
  LOCATION_CMD_DOWN: 1,
  LOCATION_NOTIFY_UP: 2,
  LOCATION_ACK_DOWN: 3,
  DIAG_REQUEST_DOWN: 1,
  DIAG_RESPONSE_UP: 2,
  DIAG_ACK_DOWN: 3,
  CERT_REQ_ID_VERIF_UP: 1,
  CERT_REQ_ID_VERIF_RESULT_DOWN: 2,
  CERT_REQ_UP: 3,
  CERT_REQ_RESULT_DOWN: 4,
  CERT_ID_VERIF_UP: 1,
  CERT_ID_VERIF_RESULT_DOWN: 2,
};

// Access-control TLV types in RtCtrlCmdDown.Service_Request payload (TaskManager::rtCtrlRequest).
const CTRL_TYPE = {
  LOCK: 0x01,
  LAMP_0: 0x02,
  LAMP_1: 0x03,
  CAR_LOCATION: 0x04,
  LIGHT: 0x05,
  TRUNK: 0x06,
  AC_POWER_ON: 0x14,
  AC_POWER_OFF: 0x15,
  AC_TEMP: 0x16,
  AC_AIRFLOW: 0x17,
  AC_MODE_A: 0x18,
  AC_MODE_B: 0x19,
  AC_DEFROST: 0x1a,
  AC_REAR_DEFROST: 0x1b,
  ENGINE: 0x1e,
  SEAT_DRIVER: 0x28,
  SEAT_PASSENGER: 0x29,
};

// ---------------------------------------------------------------------------
// Low-level crypto helpers
// ---------------------------------------------------------------------------
function aesEcbEncrypt(key, data, pad = true) {
  const c = crypto.createCipheriv('aes-128-ecb', key.subarray(0, 16), null);
  c.setAutoPadding(pad);
  return Buffer.concat([c.update(data), c.final()]);
}

function aesEcbDecrypt(key, data, pad = true) {
  const d = crypto.createDecipheriv('aes-128-ecb', key.subarray(0, 16), null);
  d.setAutoPadding(pad);
  return Buffer.concat([d.update(data), d.final()]);
}

function pkcs7Pad(data) {
  const n = 16 - (data.length % 16);
  return Buffer.concat([data, Buffer.alloc(n, n)]);
}

function pkcs7Unpad(data) {
  if (!data.length) throw new Error('empty PKCS7 data');
  const n = data[data.length - 1];
  if (n < 1 || n > 16 || n > data.length) throw new Error('bad PKCS7 padding');
  for (let i = data.length - n; i < data.length; i++) {
    if (data[i] !== n) throw new Error('bad PKCS7 padding');
  }
  return data.subarray(0, data.length - n);
}

// ---------------------------------------------------------------------------
// Rootkey <-> AES key
//   rootkey.conf(64 hex) --AES-128-ECB-decrypt(real_key)--> 16-byte AES key
// ---------------------------------------------------------------------------
function deriveRootkeyAesKey(rootkeyHex) {
  const hex = String(rootkeyHex).trim();
  if (hex.length !== 64 || !/^[0-9a-fA-F]+$/.test(hex)) throw new Error('rootkey must be 64 hex chars');
  const pt = aesEcbDecrypt(ROOTKEY_REAL_KEY, Buffer.from(hex, 'hex'), false);
  const key = pkcs7Unpad(pt);
  if (key.length !== 16) throw new Error(`rootkey unwrap length ${key.length}, expected 16`);
  return key;
}

function makeRootkeyHex(aesKey16) {
  const key = Buffer.isBuffer(aesKey16) ? aesKey16 : Buffer.from(aesKey16, 'hex');
  if (key.length !== 16) throw new Error('AES key must be 16 bytes');
  return aesEcbEncrypt(ROOTKEY_REAL_KEY, pkcs7Pad(key), false).toString('hex');
}

// ---------------------------------------------------------------------------
// Telematics INI value codec (server/ip/port)
// ---------------------------------------------------------------------------
function encryptTelematicsValue(str) {
  const raw = Buffer.from(String(str), 'utf8');
  const n = Math.ceil((raw.length + 1) / 16) * 16;
  const p = Buffer.alloc(n);
  raw.copy(p);
  return aesEcbEncrypt(TELEMATICS_CONFIG_KEY, p, false).toString('base64');
}

function decryptTelematicsValue(b64) {
  const pt = aesEcbDecrypt(TELEMATICS_CONFIG_KEY, Buffer.from(b64, 'base64'), false);
  const z = pt.indexOf(0);
  return (z >= 0 ? pt.subarray(0, z) : pt).toString('utf8');
}

// ---------------------------------------------------------------------------
// Timestamp (7 bytes, Time_Stamp::encode/decode)
// wire = [6, y/m, m/d/h, h/min, min/sec, ms_hi, ms_lo]
// ---------------------------------------------------------------------------
function encodeTimeStamp(date = new Date()) {
  const y = date.getFullYear() - 1900;
  const m = date.getMonth() + 1;
  const d = date.getDate();
  const h = date.getHours();
  const mi = date.getMinutes();
  const s = date.getSeconds();
  const ms = date.getMilliseconds();
  const obj4 = ((y + 0xa6) & 0x3f) | (((m >> 2) & 3) << 6);
  const obj5 = (m & 3) | ((d & 0x1f) << 2) | (((h >> 4) & 1) << 7);
  const obj6 = (h & 0xf) | (((mi >> 2) & 0xf) << 4);
  const obj7 = (mi & 3) | ((s & 0x3f) << 2);
  const w1 = ((obj4 >> 6) | ((obj4 & 0x3f) << 2)) & 0xff;
  const w2 = (((((obj5 & 0x7f) >> 2) << 1) + ((obj5 & 0x03) << 6) + ((obj5 & 0x80) ? 1 : 0))) & 0xff;
  const w3 = ((obj6 >> 4) | ((obj6 & 0x0f) << 4)) & 0xff;
  const w4 = ((obj7 >> 2) | ((obj7 & 0x03) << 6)) & 0xff;
  return Buffer.from([6, w1, w2, w3, w4, (ms >> 8) & 0xff, ms & 0xff]);
}

function decodeTimeStamp(buf) {
  if (!buf || buf.length < 7) throw new Error('timestamp must be 7 bytes');
  const w1 = buf[1], w2 = buf[2], w3 = buf[3], w4 = buf[4];
  const obj4 = ((w1 >> 2) & 0x3f) | ((w1 & 3) << 6);
  const obj5 = ((w2 >> 6) & 3) | (((w2 >> 1) & 0x1f) << 2) | ((w2 & 1) << 7);
  const obj6 = ((w3 >> 4) & 0x0f) | ((w3 & 0x0f) << 4);
  const obj7 = ((w4 >> 6) & 3) | ((w4 & 0x3f) << 2);
  const year = 1900 + ((obj4 & 0x3f) + 0x5a);
  const month = (obj5 & 3) | ((obj4 >> 6) << 2);
  const day = (obj5 >> 2) & 0x1f;
  const hour = (obj6 & 0x0f) | ((obj5 >> 7) << 4);
  const minute = (obj7 & 3) | ((obj6 >> 4) << 2);
  const second = obj7 >> 2;
  const ms = (buf[5] << 8) | buf[6];
  return new Date(year, month - 1, day, hour, minute, second, ms);
}

// ---------------------------------------------------------------------------
// Frame layer (MsgContext)
//  [4 prefix][20 sha1(header+payload)][5 app header][payload][4 trailer]
// ---------------------------------------------------------------------------
function encodeFrame({ aid, mid, payload = Buffer.alloc(0), encrypted = false, key = null, flags0 = 0, flags1 = 0 }) {
  let body = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (encrypted) {
    if (!key) throw new Error('encrypted frame without key');
    body = aesEcbEncrypt(key, body, true);
  }
  const appLen = body.length + 5;
  const hdr = Buffer.alloc(5);
  hdr[0] = ((aid & 0x3f) << 2) | (flags0 & 0x03);
  hdr[1] = ((mid & 0x1f) << 3) | (encrypted ? 0x04 : 0) | (flags1 & 0x03);
  if (appLen > 0xff) {
    hdr[2] = 0x21;
    hdr[3] = (appLen >> 8) & 0xff;
    hdr[4] = appLen & 0xff;
  } else {
    hdr[2] = 0x01;
    hdr[3] = 0;
    hdr[4] = appLen;
  }
  const digest = crypto.createHash('sha1').update(Buffer.concat([hdr, body])).digest();
  return Buffer.concat([FRAME_PREFIX, digest, hdr, body, FRAME_TRAILER]);
}

function frameTotalLengthFromHeader(buf) {
  // header starts at offset 24; need bytes 24..28
  if (buf.length < 29) return null;
  const appLen = (buf[26] & 0xf0) === 0x20 ? ((buf[27] << 8) | buf[28]) : buf[28];
  return 28 + appLen;
}

function decodeFrame(buf, key = null) {
  if (buf.length < 33) throw new Error(`frame too short: ${buf.length}`);
  const total = frameTotalLengthFromHeader(buf);
  if (buf.length < total) throw new Error(`frame truncated: ${buf.length}/${total}`);
  const pkt = buf.subarray(0, total);
  const appLen = total - 28;
  const digest = pkt.subarray(4, 24);
  const hdr = pkt.subarray(24, 29);
  const body = pkt.subarray(29, 24 + appLen);
  const trailer = pkt.subarray(24 + appLen, total);
  const sha1Ok = crypto.createHash('sha1').update(pkt.subarray(24, 24 + appLen)).digest().equals(digest);
  if (!sha1Ok) throw new Error('sha1 mismatch');
  const aid = hdr[0] >> 2;
  const mid = hdr[1] >> 3;
  const encrypted = (hdr[1] & 0x04) !== 0;
  let payload = body;
  if (encrypted) {
    if (!key) throw new Error('encrypted frame but no session key');
    payload = aesEcbDecrypt(key, body, true);
  }
  return {
    aid, mid, encrypted, payload, rawPayload: body, header: hdr,
    prefix: pkt.subarray(0, 4), trailer, sha1Ok, total,
  };
}

class FrameParser {
  constructor() { this.buf = Buffer.alloc(0); }
  push(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    const frames = [];
    for (;;) {
      if (this.buf.length < 29) break;
      const total = frameTotalLengthFromHeader(this.buf);
      if (total == null || this.buf.length < total) break;
      const pkt = this.buf.subarray(0, total);
      this.buf = this.buf.subarray(total);
      frames.push(pkt);
    }
    return frames;
  }
}

// ---------------------------------------------------------------------------
// Primitive message elements
// ---------------------------------------------------------------------------
function encodeDataResponse(payload) {
  const p = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  const n = p.length;
  if (n < 0x20) return Buffer.concat([Buffer.from([n & 0x1f]), p]);
  return Buffer.concat([Buffer.from([0x20 | ((n >> 7) & 0x1f), n & 0x7f]), p]);
}

function decodeDataResponse(buf) {
  if (!buf || buf.length < 1) throw new Error('Data_Response too short');
  const two = (buf[0] & 0x20) !== 0;
  const off = two ? 2 : 1;
  return { raw: buf, payload: buf.subarray(off), header: buf.subarray(0, off) };
}

function encodeAuthToken(token) {
  const t = Buffer.isBuffer(token) ? token : Buffer.from(token);
  if (t.length > 31) throw new Error('AuthToken too long');
  return Buffer.concat([Buffer.from([t.length & 0x1f]), t]);
}

function decodeAuthToken(buf) {
  if (!buf || buf.length !== 5) throw new Error(`AuthToken must be 5 bytes, got ${buf && buf.length}`);
  return { raw: buf, token: buf.subarray(1), flags: buf[0] };
}

function encodeSource(val) {
  return Buffer.from([0x00, val & 0xff]);
}

function decodeSource(buf) {
  if (!buf || buf.length !== 2) throw new Error('Source must be 2 bytes');
  return { raw: buf, value: buf[1] };
}

function encodeManufacturer(val) {
  return Buffer.from([0x00, val & 0xff]);
}

function encodeTUIdentifier(tuid) {
  const t = Buffer.isBuffer(tuid) ? tuid : Buffer.from(tuid, 'utf8');
  return Buffer.concat([Buffer.from([t.length & 0xff]), t]);
}

function encodeVehicleDescriptor({ vin = '', imei = '', iccid = '', iviSn = '', tboxSn = '', extra = Buffer.from([0x30]) }) {
  const fix = (s, n) => {
    const b = Buffer.from(String(s).replace(/\0/g, ''), 'utf8');
    const o = Buffer.alloc(n);
    b.copy(o, 0, 0, Math.min(b.length, n));
    return o;
  };
  const fields = Buffer.concat([
    fix(vin, 17), fix(imei, 15), fix(iccid, 20), fix(iviSn, 30), fix(tboxSn, 30),
  ]);
  const total = fields.length + extra.length; // 112 + extra len (113)
  // Mirrors Vehicle_Descriptor::encode with flags byte 0: byte0 = total>>7, byte1 = total&0x7f
  const hdr = Buffer.from([(total >> 7) & 0xff, total & 0x7f]);
  return Buffer.concat([hdr, fields, extra]);
}

function parseVehicleDescriptor(buf) {
  if (!buf || buf.length < 0x73) throw new Error(`Vehicle_Descriptor too short: ${buf && buf.length}`);
  const s = (a, b) => buf.subarray(a, b).toString('utf8').replace(/\0+$/g, '');
  return {
    header: buf.subarray(0, 2),
    vin: s(2, 19),
    imei: s(19, 34),
    iccid: s(34, 54),
    iviSn: s(54, 84),
    tboxSn: s(84, 114),
    extra: buf.subarray(114),
  };
}

// ---------------------------------------------------------------------------
// Auth handshake messages
// ---------------------------------------------------------------------------
function encodeAuthApplyUp({ manufacturer = 3, tuid = '' }) {
  return Buffer.concat([encodeManufacturer(manufacturer), encodeTUIdentifier(tuid)]);
}

function parseAuthApplyUp(payload) {
  if (payload.length < 4) throw new Error('AuthApplyUp too short');
  return {
    manufacturer: payload[1],
    tuid: payload.subarray(3).toString('utf8').replace(/\0+$/g, ''),
    raw: payload,
  };
}

function encodeAuthReadyUp({ timestamp = encodeTimeStamp(), vehicle = {} }) {
  return Buffer.concat([timestamp, encodeVehicleDescriptor(vehicle)]);
}

function parseAuthReadyUp(payload) {
  if (payload.length < 0x7a) throw new Error(`AuthReadyUp too short: ${payload.length}`);
  return {
    timestamp: payload.subarray(0, 7),
    vehicle: parseVehicleDescriptor(payload.subarray(7)),
    raw: payload,
  };
}

function encodeAuthReadyACKDown({ timestamp = encodeTimeStamp(), authToken }) {
  return Buffer.concat([timestamp, authToken]);
}

function parseAuthReadyACKDown(payload) {
  if (payload.length < 12) throw new Error('AuthReadyACKDown too short');
  return { timestamp: payload.subarray(0, 7), authToken: payload.subarray(7, 12) };
}

function encodeAKeyDown({ timestamp = encodeTimeStamp(), rootkeyAesKey, k1, challenge }) {
  const encK1 = aesEcbEncrypt(rootkeyAesKey, k1, true); // 32 B
  if (challenge.length !== 16) throw new Error('challenge must be 16 bytes');
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([encK1, challenge]))]);
}

function parseAKeyDown(payload, rootkeyAesKey) {
  if (payload.length < 7) throw new Error('AKeyDown too short');
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length !== 48) throw new Error(`AKeyDown data len ${dr.payload.length}, expected 48`);
  const k1 = pkcs7Unpad(aesEcbDecrypt(rootkeyAesKey, dr.payload.subarray(0, 32), false));
  return { timestamp: payload.subarray(0, 7), k1, challenge: dr.payload.subarray(32, 48), raw: payload };
}

function encodeCTUp({ timestamp = encodeTimeStamp(), k1, challenge, hmac16 }) {
  const encChallenge = aesEcbEncrypt(k1, challenge, true); // 32 B
  if (hmac16.length !== 16) throw new Error('hmac16 must be 16 bytes');
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([encChallenge, hmac16]))]);
}

function parseCTUp(payload, k1) {
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length !== 48) throw new Error(`CTUp data len ${dr.payload.length}, expected 48`);
  const challenge = pkcs7Unpad(aesEcbDecrypt(k1, dr.payload.subarray(0, 32), false));
  return { timestamp: payload.subarray(0, 7), challenge, hmac16: dr.payload.subarray(32, 48), raw: payload };
}

function encodeCSDown({ timestamp = encodeTimeStamp(), k1, ctHmac16, flag = 1 }) {
  const encHmac = aesEcbEncrypt(k1, ctHmac16, true); // 32 B
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([encHmac, Buffer.from([flag])]))]);
}

function parseCSDown(payload, k1) {
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length !== 33) throw new Error(`CSDown data len ${dr.payload.length}, expected 33`);
  const hmac = pkcs7Unpad(aesEcbDecrypt(k1, dr.payload.subarray(0, 32), false));
  return { timestamp: payload.subarray(0, 7), hmac16: hmac, flag: dr.payload[32], raw: payload };
}

function encodeRSUp({ timestamp = encodeTimeStamp(), hmac16, flag = 1 }) {
  if (hmac16.length !== 16) throw new Error('rsUp hmac16 must be 16 bytes');
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([hmac16, Buffer.from([flag])]))]);
}

function parseRSUp(payload) {
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length !== 17) throw new Error(`RSUp data len ${dr.payload.length}, expected 17`);
  return { timestamp: payload.subarray(0, 7), hmac16: dr.payload.subarray(0, 16), flag: dr.payload[16], raw: payload };
}

function encodeSKeyDown({ timestamp = encodeTimeStamp(), k1, sessionKey16, rsHmac16 }) {
  if (sessionKey16.length !== 16) throw new Error('session key must be 16 bytes');
  const encSession = aesEcbEncrypt(k1, sessionKey16, true); // 32 B
  const encCheck = aesEcbEncrypt(sessionKey16, rsHmac16, true); // 32 B
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([encSession, encCheck]))]);
}

function parseSKeyDown(payload, k1) {
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length !== 64) throw new Error(`SKeyDown data len ${dr.payload.length}, expected 64`);
  const sessionKey = pkcs7Unpad(aesEcbDecrypt(k1, dr.payload.subarray(0, 32), false));
  return {
    timestamp: payload.subarray(0, 7),
    sessionKey,
    checkEnc: dr.payload.subarray(32, 64),
    raw: payload,
  };
}

// ---------------------------------------------------------------------------
// Service_Request / RtCtrl messages / TLV
// ---------------------------------------------------------------------------
function encodeServiceRequest(type, payload) {
  const p = Buffer.isBuffer(payload) ? payload : Buffer.from(payload);
  if (p.length < 0x20) {
    // [0x20, len+1, type, payload...]
    return Buffer.concat([Buffer.from([0x20, (p.length + 1) & 0x7f, type & 0xff]), p]);
  }
  // Large form per Service_Request::encode: one-byte header, then type, payload
  return Buffer.concat([Buffer.from([(p.length + 1) & 0x1f, type & 0xff]), p]);
}

function decodeServiceRequest(buf) {
  if (!buf || buf.length < 3) throw new Error('Service_Request too short');
  const largeHeader = (buf[0] & 0x20) === 0;
  if (largeHeader) {
    return { type: buf[1], payload: buf.subarray(2), raw: buf, headerLen: 1 };
  }
  return { type: buf[2], payload: buf.subarray(3), raw: buf, headerLen: 2 };
}

function encodeTlv(pairs) {
  const out = [pairs.length & 0xff];
  for (const [t, v] of pairs) {
    if (!Number.isInteger(t) || !Number.isInteger(v) || t < 0 || t > 255 || v < 0 || v > 255) {
      throw new Error(`bad TLV pair ${t},${v}`);
    }
    out.push(t, v);
  }
  return Buffer.from(out);
}

function decodeTlv(buf) {
  if (!buf.length) throw new Error('empty TLV');
  const n = buf[0];
  if (buf.length < 1 + 2 * n) throw new Error(`TLV truncated: ${buf.length} < ${1 + 2 * n}`);
  const pairs = [];
  for (let i = 0; i < n; i++) pairs.push([buf[1 + 2 * i], buf[2 + 2 * i]]);
  return pairs;
}

function encodeRtCtrlCmdDown({ timestamp = encodeTimeStamp(), authToken, source = 1, serviceType = 1, tlv }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  const tlvBuf = Buffer.isBuffer(tlv) ? tlv : encodeTlv(tlv);
  return Buffer.concat([
    timestamp,
    authToken,
    encodeSource(source),
    encodeServiceRequest(serviceType, tlvBuf),
  ]);
}

function parseRtCtrlCmdDown(payload) {
  if (payload.length < 17) throw new Error('RtCtrlCmdDown too short');
  const timestamp = payload.subarray(0, 7);
  const authToken = payload.subarray(7, 12);
  const source = payload[13];
  const sr = decodeServiceRequest(payload.subarray(14));
  return { timestamp, authToken, source, serviceType: sr.type, tlv: decodeTlv(sr.payload), raw: payload };
}

function encodeRtCtrlAckDown({ timestamp = encodeTimeStamp(), authToken, source = 1 }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([timestamp, authToken, encodeSource(source)]);
}

function parseRtCtrlAckDown(payload) {
  if (payload.length !== 14) throw new Error(`RtCtrlAckDown len ${payload.length}, expected 14`);
  return { timestamp: payload.subarray(0, 7), authToken: payload.subarray(7, 12), source: payload[13] };
}

function parseRtCtrlNotifyUp(payload) {
  if (payload.length < 17) throw new Error('RtCtrlNotifyUp too short');
  const timestamp = payload.subarray(0, 7);
  const authToken = payload.subarray(7, 12);
  const source = payload[13];
  const error = payload[15];
  const dr = decodeDataResponse(payload.subarray(16));
  return { timestamp, authToken, source, error, data: dr.payload, raw: payload };
}

function encodeRtCtrlNotifyUp({ timestamp = encodeTimeStamp(), authToken, source = 1, error = 0, data = Buffer.alloc(0) }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([
    timestamp, authToken, encodeSource(source),
    Buffer.from([0x00, error & 0xff]),
    encodeDataResponse(data),
  ]);
}

// ---------------------------------------------------------------------------
// Generic request/notify/ack envelopes shared by Cond / RtSet / Location / Diag
//   CmdDown:   ts(7) + AuthToken(5) + Source(2) + Service_Request(type,payload)
//   NotifyUp:  ts(7) + AuthToken(5) + Source(2) + Error_Element(2) + Data_Response
//   AckDown:   ts(7) + AuthToken(5) + Source(2)  = 14 B
// ---------------------------------------------------------------------------
function encodeCommandPayload({ timestamp = encodeTimeStamp(), authToken, source = 1, serviceType = 1, payload = Buffer.alloc(0) }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([
    timestamp, authToken, encodeSource(source),
    encodeServiceRequest(serviceType, Buffer.isBuffer(payload) ? payload : Buffer.from(payload)),
  ]);
}

function parseCommandPayload(payload) {
  if (payload.length < 17) throw new Error('command payload too short');
  const authToken = payload.subarray(7, 12);
  const source = payload[13];
  const sr = decodeServiceRequest(payload.subarray(14));
  return {
    timestamp: payload.subarray(0, 7),
    authToken,
    source,
    serviceType: sr.type,
    payload: sr.payload,
    raw: payload,
  };
}

function encodeNotifyPayload({ timestamp = encodeTimeStamp(), authToken, source = 1, error = 0, data = Buffer.alloc(0) }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([
    timestamp, authToken, encodeSource(source),
    Buffer.from([0x00, error & 0xff]),
    encodeDataResponse(Buffer.isBuffer(data) ? data : Buffer.from(data)),
  ]);
}

function parseNotifyPayload(payload) {
  if (payload.length < 17) throw new Error('notify payload too short');
  const dr = decodeDataResponse(payload.subarray(16));
  return {
    timestamp: payload.subarray(0, 7),
    authToken: payload.subarray(7, 12),
    source: payload[13],
    error: payload[15],
    data: dr.payload,
    raw: payload,
  };
}

function encodeAckPayload({ timestamp = encodeTimeStamp(), authToken, source = 1 }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([timestamp, authToken, encodeSource(source)]);
}

function parseAckPayload(payload) {
  if (payload.length !== 14) throw new Error(`ack payload len ${payload.length}, expected 14`);
  return { timestamp: payload.subarray(0, 7), authToken: payload.subarray(7, 12), source: payload[13], raw: payload };
}

// HeartBeatUp: ts(7) + AuthToken(5) = 12 B
function parseHeartBeatUp(payload) {
  if (payload.length !== 12) throw new Error(`HeartBeatUp len ${payload.length}, expected 12`);
  return { timestamp: payload.subarray(0, 7), authToken: payload.subarray(7, 12), raw: payload };
}

// EmergencyUp / VehicleCondUp / VehicleAlarmUp / LocationAndSpeedUp / VehFaultUp:
// ts(7) + AuthToken(5) + Data_Response
function encodeTokenDataUp({ timestamp = encodeTimeStamp(), authToken, data = Buffer.alloc(0) }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([timestamp, authToken, encodeDataResponse(Buffer.isBuffer(data) ? data : Buffer.from(data))]);
}

function parseTokenDataUp(payload) {
  if (payload.length < 13) throw new Error('token+data payload too short');
  const dr = decodeDataResponse(payload.subarray(12));
  return {
    timestamp: payload.subarray(0, 7),
    authToken: payload.subarray(7, 12),
    data: dr.payload,
    raw: payload,
  };
}

// RtSet payload: [N][type,value]... (rtSetRequest); N=0 => bookAC
function encodeRtSetPairs(pairs) {
  const out = [pairs.length & 0xff];
  for (const [t, v] of pairs) {
    if (!Number.isInteger(t) || !Number.isInteger(v) || t < 0 || t > 255 || v < 0 || v > 255) throw new Error('bad RtSet pair');
    out.push(t, v);
  }
  return Buffer.from(out);
}

function decodeRtSetPairs(buf) {
  if (!buf.length) throw new Error('empty RtSet payload');
  const n = buf[0];
  if (buf.length < 1 + 2 * n) throw new Error('RtSet payload truncated');
  const pairs = [];
  for (let i = 0; i < n; i++) pairs.push([buf[1 + 2 * i], buf[2 + 2 * i]]);
  return pairs;
}

// CondRequest payload starts with a 6-byte header:
//   bytes[0..1], bytes[2..3], big-endian 16-bit data length at [4..5], then data.
// Base condition query (getBaseVehCondResults) is [0,0,0,1,0,0].
const COND_BASE_QUERY = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x00, 0x00]);

function encodeCondQuery({ group = 0, kind = 1, data = Buffer.alloc(0) }) {
  const hdr = Buffer.alloc(6);
  hdr.writeUInt16BE(group & 0xffff, 0);
  hdr.writeUInt16BE(kind & 0xffff, 2);
  hdr.writeUInt16BE(data.length & 0xffff, 4);
  return Buffer.concat([hdr, data]);
}

function parseCondQuery(buf) {
  if (buf.length < 6) throw new Error('Cond query too short');
  const group = buf.readUInt16BE(0);
  const kind = buf.readUInt16BE(2);
  const len = buf.readUInt16BE(4);
  if (buf.length !== 6 + len) throw new Error(`Cond query length mismatch: ${buf.length} != ${6 + len}`);
  return { group, kind, data: buf.subarray(6), raw: buf };
}

// ---------------------------------------------------------------------------
// Certificate / PKI messages (AID 20 / 21)
//   CertReqIdVerifUp / CertIdVerifUp:
//     ts(7) + Data_Response( VIN[17] + activeInfo[26] + extra )
//   CertReqIdVerifResultDown / CertIdVerifResultDown:
//     ts(7) + Error_Element(2)  = 9 B
//   CertReqUp: ts(7) + Data_Response(empty) -> encoded as [0] (1-byte Data_Response)
//   CertReqResultDown: ts(7) + Error_Element(2) + Data_Response
//   UserCertApplyUp: ts(7)
//   UserCertApplyResultDown: ts(7) + Error_Element(2) + Data_Response
// ---------------------------------------------------------------------------
function encodeCertReqIdVerifUp({ timestamp = encodeTimeStamp(), vin = '', activeInfo = Buffer.alloc(26), extra = Buffer.alloc(0) } = {}) {
  const v = Buffer.alloc(17);
  Buffer.from(String(vin).replace(/\0/g, ''), 'utf8').copy(v, 0, 0, 17);
  const ai = Buffer.alloc(26);
  (Buffer.isBuffer(activeInfo) ? activeInfo : Buffer.from(activeInfo)).copy(ai, 0, 0, 26);
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.concat([v, ai, Buffer.isBuffer(extra) ? extra : Buffer.from(extra)]))]);
}

function parseCertReqIdVerifUp(payload) {
  if (payload.length < 9) throw new Error('CertReqIdVerifUp too short');
  const dr = decodeDataResponse(payload.subarray(7));
  if (dr.payload.length < 43) throw new Error(`CertReqIdVerifUp data len ${dr.payload.length}, expected >=43`);
  return {
    timestamp: payload.subarray(0, 7),
    vin: dr.payload.subarray(0, 17).toString('utf8').replace(/\0+$/g, ''),
    activeInfo: dr.payload.subarray(17, 43),
    extra: dr.payload.subarray(43),
    raw: payload,
  };
}

const encodeCertIdVerifUp = encodeCertReqIdVerifUp;
const parseCertIdVerifUp = parseCertReqIdVerifUp;

function encodeCertResultDown({ timestamp = encodeTimeStamp(), error = 0, data = null }) {
  const base = Buffer.concat([timestamp, Buffer.from([0x00, error & 0xff])]);
  if (data == null) return base; // 9-byte result (CertReqIdVerifResultDown / CertIdVerifResultDown)
  return Buffer.concat([base, encodeDataResponse(Buffer.isBuffer(data) ? data : Buffer.from(data))]);
}

function parseCertResultDown(payload, withData = false) {
  if (payload.length < (withData ? 11 : 9)) throw new Error('cert result too short');
  const out = { timestamp: payload.subarray(0, 7), error: payload[8], raw: payload };
  if (withData) out.data = decodeDataResponse(payload.subarray(9)).payload;
  return out;
}

const encodeCertReqIdVerifResultDown = ({ timestamp = encodeTimeStamp(), error = 0 } = {}) => encodeCertResultDown({ timestamp, error, data: null });
const encodeCertIdVerifResultDown = encodeCertReqIdVerifResultDown;
const parseCertReqIdVerifResultDown = (payload) => parseCertResultDown(payload, false);
const parseCertIdVerifResultDown = parseCertReqIdVerifResultDown;
const encodeCertReqResultDown = ({ timestamp = encodeTimeStamp(), error = 0, data = Buffer.from([0]) } = {}) => encodeCertResultDown({ timestamp, error, data });
const parseCertReqResultDown = (payload) => parseCertResultDown(payload, true);

function encodeCertReqUp({ timestamp = encodeTimeStamp() } = {}) {
  return Buffer.concat([timestamp, encodeDataResponse(Buffer.alloc(0))]);
}

function parseCertReqUp(payload) {
  if (payload.length < 8) throw new Error('CertReqUp too short');
  const dr = payload.length > 8 ? decodeDataResponse(payload.subarray(7)).payload : Buffer.alloc(0);
  return { timestamp: payload.subarray(0, 7), data: dr, raw: payload };
}

function encodeUserCertApplyUp({ timestamp = encodeTimeStamp() } = {}) {
  return timestamp;
}

function parseUserCertApplyUp(payload) {
  if (payload.length < 7) throw new Error('UserCertApplyUp too short');
  return { timestamp: payload.subarray(0, 7), raw: payload };
}

const encodeUserCertApplyResultDown = ({ timestamp = encodeTimeStamp(), error = 0, data = Buffer.from([0]) } = {}) => encodeCertResultDown({ timestamp, error, data });
const parseUserCertApplyResultDown = (payload) => parseCertResultDown(payload, true);

// ---------------------------------------------------------------------------
// Rootkey rotation messages (AID 5) — same envelope shapes as RtCtrl
//   RootKeyRequestUp: ts + authToken
//   RootKeyCmdDown:   ts + authToken + source + Service_Request(newRootkey)
//   RootKeyNotifyUp:  ts + authToken + source + Error_Element + Data_Response
//   RootKeyAckDown:   ts + authToken + source
// ---------------------------------------------------------------------------
function encodeRootKeyRequestUp({ timestamp = encodeTimeStamp(), authToken }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  return Buffer.concat([timestamp, authToken]);
}

function encodeRootKeyCmdDown({ timestamp = encodeTimeStamp(), authToken, source = 1, serviceType = 1, newRootkey }) {
  if (!authToken || authToken.length !== 5) throw new Error('authToken must be 5 bytes');
  const payload = Buffer.isBuffer(newRootkey) ? newRootkey : Buffer.from(newRootkey);
  return Buffer.concat([
    timestamp, authToken, encodeSource(source),
    encodeServiceRequest(serviceType, payload),
  ]);
}

function parseRootKeyCmdDown(payload) {
  return parseRtCtrlCmdDown(payload);
}

function encodeRootKeyAckDown({ timestamp = encodeTimeStamp(), authToken, source = 1 }) {
  return encodeRtCtrlAckDown({ timestamp, authToken, source });
}

function parseRootKeyAckDown(payload) {
  return parseRtCtrlAckDown(payload);
}

function encodeRootKeyNotifyUp({ timestamp = encodeTimeStamp(), authToken, source = 1, error = 0, data = Buffer.alloc(0) }) {
  return encodeRtCtrlNotifyUp({ timestamp, authToken, source, error, data });
}

function parseRootKeyNotifyUp(payload) {
  return parseRtCtrlNotifyUp(payload);
}

// ---------------------------------------------------------------------------
// Mock TSP server (lab only)
// ---------------------------------------------------------------------------
class TBoxMockServer extends EventEmitter {
  constructor(opts = {}) {
    super();
    this.host = opts.host || '0.0.0.0';
    this.port = opts.port == null ? 1088 : opts.port;
    this.httpPort = opts.httpPort == null ? null : opts.httpPort;
    this.log = opts.log || ((...a) => console.log('[mock-tsp]', ...a));
    if (opts.rootkeyHex) {
      this.rootkeyHex = opts.rootkeyHex;
      this.rootkeyKey = deriveRootkeyAesKey(opts.rootkeyHex);
    } else if (opts.rootkeyAesKey) {
      this.rootkeyKey = Buffer.from(opts.rootkeyAesKey, 'hex');
      this.rootkeyHex = makeRootkeyHex(this.rootkeyKey);
    } else {
      // No rootkey supplied: generate a fresh rootkey/AES key for lab.
      this.rootkeyKey = crypto.randomBytes(16);
      this.rootkeyHex = makeRootkeyHex(this.rootkeyKey);
    }
    this.fixedSessionKey = opts.sessionKeyHex ? Buffer.from(opts.sessionKeyHex, 'hex') : null;
    this.encryptDownlink = !!opts.encryptDownlink;
    this.autoAck = opts.autoAck !== false;
    this.pkiMode = opts.pkiMode || 'none'; // none | accept | reject
    this.server = null;
    this.http = null;
    this.conn = null;
    this.state = 'init';
    this.sessionKey = null;
    this.authToken = null;
    this.vehicle = null;
    this.lastNotify = null;
    this.k1 = null;
    this.challenge = null;
    this.ctHmac = null;
    this.rsHmac = null;
    this.lastCond = null;
    this.lastRtSet = null;
    this.lastLocation = null;
    this.lastDiag = null;
    this.certState = null;
  }

  start() {
    return new Promise((resolve, reject) => {
      this.server = net.createServer((sock) => this._onConn(sock));
      this.server.on('error', reject);
      this.server.listen(this.port, this.host, () => {
        this.log(`listen ${this.host}:${this.server.address().port}`);
        this.log(`rootkey.conf (64 hex) = ${this.rootkeyHex}`);
        this.log(`rootkey->AES key = ${this.rootkeyKey.toString('hex')}`);
        if (this.httpPort != null) this._startHttp();
        resolve(this.server.address());
      });
    });
  }

  async stop() {
    if (this.http) { await new Promise((r) => this.http.close(r)); this.http = null; }
    if (this.conn) this.conn.destroy();
    if (this.server) { await new Promise((r) => this.server.close(r)); this.server = null; }
    this.conn = null;
    this.state = 'init';
  }

  _send(aid, mid, payload, encrypted = false) {
    if (!this.conn) throw new Error('no T-Box connection');
    const frame = encodeFrame({
      aid, mid, payload, encrypted,
      key: encrypted ? this.sessionKey : null,
    });
    this.log(`send aid=${aid} mid=${mid} len=${payload.length}${encrypted ? ' enc' : ''} ${payload.subarray(0, 32).toString('hex')}${payload.length > 32 ? '…' : ''}`);
    this.conn.write(frame);
  }

  _onConn(sock) {
    this.log(`T-Box connected ${sock.remoteAddress}:${sock.remotePort}`);
    if (this.conn) { this.log('replacing old connection'); this.conn.destroy(); }
    this.conn = sock;
    this.state = 'connected';
    this.sessionKey = null;
    this.authToken = null;
    this.vehicle = null;
    this.k1 = null;
    this.challenge = null;
    this.ctHmac = null;
    this.rsHmac = null;
    const parser = new FrameParser();
    sock.on('data', (chunk) => {
      try {
        for (const raw of parser.push(chunk)) this._onRawFrame(raw);
      } catch (e) {
        this.log('frame error:', e.message);
      }
    });
    sock.on('close', () => { this.log('T-Box disconnected'); if (this.conn === sock) this.conn = null; });
    sock.on('error', (e) => this.log('socket error:', e.message));
  }

  _onRawFrame(raw) {
    let key = null;
    if (this.state === 'authready') key = this.sessionKey;
    if (this.state === 'authenticated') key = this.sessionKey;
    let f;
    try {
      // For AuthReadyUp (encrypted) we need sessionKey; parse header first to know.
      const hdrKey = (raw[25] & 0x04) ? this.sessionKey : null;
      f = decodeFrame(raw, hdrKey);
    } catch (e) {
      // retry with session key if we had one
      f = decodeFrame(raw, this.sessionKey);
    }
    this.log(`recv aid=${f.aid} mid=${f.mid} len=${f.payload.length}${f.encrypted ? ' enc' : ''}`);
    try {
      if (f.aid === AID.AUTH) this._onAuth(f.mid, f.payload);
      else if (f.aid === AID.HEARTBEAT && f.mid === MID.HEARTBEAT_UP) {
        const hb = parseHeartBeatUp(f.payload);
        this.emit('heartbeat', hb);
      }
      else if (f.aid === AID.RTCTRL && f.mid === MID.RTCTRL_NOTIFY_UP) this._onRtCtrlNotify(f.payload);
      else if (f.aid === AID.COND && f.mid === MID.COND_INQUIRY_NOTIFY_UP) this._onBusinessNotify(f, 'cond', AID.COND, MID.COND_ACK_DOWN);
      else if (f.aid === AID.RTSET && f.mid === MID.RTSET_NOTIFY_UP) this._onBusinessNotify(f, 'rtset', AID.RTSET, MID.RTSET_ACK_DOWN);
      else if (f.aid === AID.LOCATION && f.mid === MID.LOCATION_NOTIFY_UP) this._onBusinessNotify(f, 'location', AID.LOCATION, MID.LOCATION_ACK_DOWN);
      else if (f.aid === AID.DIAG && f.mid === MID.DIAG_RESPONSE_UP) this._onBusinessNotify(f, 'diag', AID.DIAG, MID.DIAG_ACK_DOWN);
      else if (f.aid === AID.EMERGENCY) {
        this.emit('emergency', parseTokenDataUp(f.payload));
      }
      else if (f.aid === AID.VEHCOND) {
        const up = parseTokenDataUp(f.payload);
        up.mid = f.mid;
        this.emit('vehicle-cond', up);
      }
      else if (f.aid === AID.ALARM) {
        const up = parseTokenDataUp(f.payload);
        up.mid = f.mid;
        this.emit('vehicle-alarm', up);
      }
      else if (f.aid === AID.CERTREQ || f.aid === AID.CERTID) this._onPki(f);
      else this.emit('message', f);
    } catch (e) {
      this.log('handler error:', e.stack || e.message);
      this.emit('error', e);
    }
  }

  _onAuth(mid, payload) {
    if (mid === MID.AUTH_APPLY_UP) {
      const info = parseAuthApplyUp(payload);
      this.log(`AuthApplyUp manufacturer=${info.manufacturer} tuid=${info.tuid}`);
      this.k1 = crypto.randomBytes(16);
      this.challenge = crypto.randomBytes(16);
      const ts = encodeTimeStamp();
      const p = encodeAKeyDown({ timestamp: ts, rootkeyAesKey: this.rootkeyKey, k1: this.k1, challenge: this.challenge });
      this.state = 'akeydown';
      this._send(AID.AUTH, MID.AKEY_DOWN, p);
      this.emit('auth-apply', info);
    } else if (mid === MID.CT_UP) {
      if (!this.k1) throw new Error('CTUp before AKeyDown');
      const ct = parseCTUp(payload, this.k1);
      if (!ct.challenge.equals(this.challenge)) {
        this.log('CTUp challenge mismatch:', ct.challenge.toString('hex'));
        return;
      }
      this.ctHmac = ct.hmac16;
      this.log(`CTUp hmac=${this.ctHmac.toString('hex')}`);
      const p = encodeCSDown({ k1: this.k1, ctHmac16: this.ctHmac, flag: 1 });
      this.state = 'csdown';
      this._send(AID.AUTH, MID.CS_DOWN, p);
    } else if (mid === MID.RS_UP) {
      const rs = parseRSUp(payload);
      this.rsHmac = rs.hmac16;
      this.log(`RSUp hmac=${this.rsHmac.toString('hex')} flag=${rs.flag}`);
      if (rs.flag !== 1) throw new Error('RSUp flag != 1');
      this.sessionKey = this.fixedSessionKey || crypto.randomBytes(16);
      const p = encodeSKeyDown({ k1: this.k1, sessionKey16: this.sessionKey, rsHmac16: this.rsHmac });
      this.state = 'skeydown';
      this._send(AID.AUTH, MID.SKEY_DOWN, p);
    } else if (mid === MID.AUTH_READY_UP) {
      if (!this.sessionKey) throw new Error('AuthReadyUp without session key');
      const ar = parseAuthReadyUp(payload);
      this.vehicle = ar.vehicle;
      this.authToken = encodeAuthToken(crypto.randomBytes(4));
      this.log(`AuthReadyUp vehicle: VIN=${ar.vehicle.vin} IMEI=${ar.vehicle.imei} ICCID=${ar.vehicle.iccid} IVI_SN=${ar.vehicle.iviSn} TBox_SN=${ar.vehicle.tboxSn}`);
      const p = encodeAuthReadyACKDown({ authToken: this.authToken });
      this.state = 'authenticated';
      // After T-Box sets MsgContext key, either plaintext (flag 0) or encrypted works.
      this._send(AID.AUTH, MID.AUTH_READY_ACK_DOWN, p, this.encryptDownlink);
      this.log(`authenticated; session key=${this.sessionKey.toString('hex')} authToken=${this.authToken.toString('hex')}`);
      this.emit('authenticated', { vehicle: ar.vehicle, sessionKey: this.sessionKey, authToken: this.authToken });
    } else {
      this.log(`unhandled auth mid=${mid}`);
    }
  }

  _onRtCtrlNotify(payload) {
    const n = parseRtCtrlNotifyUp(payload);
    this.lastNotify = n;
    this.log(`RtCtrlNotifyUp source=${n.source} error=${n.error} data=${n.data.toString('hex')}`);
    this.emit('notify', n);
    if (this.autoAck && this.authToken) {
      const src = n.source || 1;
      const p = encodeRtCtrlAckDown({ authToken: this.authToken, source: src });
      this._send(AID.RTCTRL, MID.RTCTRL_ACK_DOWN, p, this.encryptDownlink);
    }
  }

  _onBusinessNotify(f, kind, ackAid, ackMid) {
    const n = parseNotifyPayload(f.payload);
    this.log(`${kind} notify source=${n.source} error=${n.error} data=${n.data.toString('hex')}`);
    if (kind === 'cond') this.lastCond = n;
    if (kind === 'rtset') this.lastRtSet = n;
    if (kind === 'location') this.lastLocation = n;
    if (kind === 'diag') this.lastDiag = n;
    this.emit(kind, n);
    if (this.autoAck && this.authToken) {
      const ack = encodeAckPayload({ authToken: this.authToken, source: n.source || 1 });
      this._send(ackAid, ackMid, ack, this.encryptDownlink);
    }
  }

  _onPki(f) {
    try {
      if (f.aid === AID.CERTREQ && f.mid === MID.CERT_REQ_ID_VERIF_UP) {
        const q = parseCertReqIdVerifUp(f.payload);
        this.certState = 'req-id-verify';
        this.log(`CertReqIdVerifUp VIN=${q.vin} activeInfo=${q.activeInfo.toString('hex')}`);
        this.emit('cert-req-id-verify', q);
        if (this.pkiMode === 'accept' || this.pkiMode === 'reject') {
          const error = this.pkiMode === 'accept' ? 0 : 2;
          if (this.pkiMode === 'accept') this.certState = 'waiting-cert-req';
          this._send(AID.CERTREQ, MID.CERT_REQ_ID_VERIF_RESULT_DOWN, encodeCertReqIdVerifResultDown({ error }), this.encryptDownlink);
        }
      } else if (f.aid === AID.CERTREQ && f.mid === MID.CERT_REQ_UP) {
        const q = parseCertReqUp(f.payload);
        this.certState = 'cert-req';
        this.log(`CertReqUp data=${q.data.toString('hex')}`);
        this.emit('cert-req', q);
        if (this.pkiMode === 'accept' || this.pkiMode === 'reject') {
          const error = this.pkiMode === 'accept' ? 0 : 2;
          // NOTE: real T-Box certificateReqResultDown closes TspClient when Data_Response is non-null;
          // we send a minimal 1-byte payload so Data_Response decodes, and document the reconnect behavior.
          const r = encodeCertReqResultDown({ error, data: Buffer.from([0]) });
          this._send(AID.CERTREQ, MID.CERT_REQ_RESULT_DOWN, r, this.encryptDownlink);
        }
      } else if (f.aid === AID.CERTID && f.mid === MID.CERT_ID_VERIF_UP) {
        const q = parseCertIdVerifUp(f.payload);
        this.certState = 'id-verify';
        this.log(`CertIdVerifUp VIN=${q.vin} activeInfo=${q.activeInfo.toString('hex')}`);
        this.emit('cert-id-verify', q);
        if (this.pkiMode === 'accept' || this.pkiMode === 'reject') {
          const error = this.pkiMode === 'accept' ? 0 : 2;
          this._send(AID.CERTID, MID.CERT_ID_VERIF_RESULT_DOWN, encodeCertIdVerifResultDown({ error }), this.encryptDownlink);
        }
      } else {
        this.log(`unhandled PKI aid=${f.aid} mid=${f.mid} len=${f.payload.length}`);
        this.emit('pki-message', { aid: f.aid, mid: f.mid, payload: f.payload });
      }
    } catch (e) {
      this.log('PKI handler error:', e.message);
      this.emit('error', e);
    }
  }

  // Send an RtCtrlCmdDown. `tlv` is [[type,value],...] or a prebuilt Buffer.
  sendRtCtrl(tlv, opts = {}) {
    if (!this.authToken) throw new Error('not authenticated');
    const source = opts.source == null ? 1 : opts.source;
    const serviceType = opts.serviceType == null ? 1 : opts.serviceType;
    const p = encodeRtCtrlCmdDown({ authToken: this.authToken, source, serviceType, tlv });
    this.log(`RtCtrlCmdDown send tlv=${Buffer.isBuffer(tlv) ? tlv.toString('hex') : JSON.stringify(tlv)} payload=${p.toString('hex')}`);
    this._send(AID.RTCTRL, MID.RTCTRL_CMD_DOWN, p, this.encryptDownlink);
    return p;
  }

  // Convenience wrapper with named commands (raw TLV remains the source of truth).
  sendCommand(command, value = 1) {
    const map = {
      lock: [[CTRL_TYPE.LOCK, 1]],
      unlock: [[CTRL_TYPE.LOCK, 0]],
      trunk: [[CTRL_TYPE.TRUNK, value]],
      find: [[CTRL_TYPE.CAR_LOCATION, 1]],
      light: [[CTRL_TYPE.LIGHT, value]],
      ac_on: [[CTRL_TYPE.AC_POWER_ON, 1]],
      ac_off: [[CTRL_TYPE.AC_POWER_OFF, 0]],
      ac_temp: [[CTRL_TYPE.AC_TEMP, value]],
      engine_on: [[CTRL_TYPE.ENGINE, 1]],
      engine_off: [[CTRL_TYPE.ENGINE, 0]],
      seat_driver: [[CTRL_TYPE.SEAT_DRIVER, value]],
      seat_passenger: [[CTRL_TYPE.SEAT_PASSENGER, value]],
    };
    if (!map[command]) throw new Error(`unknown command ${command}`);
    return this.sendRtCtrl(map[command]);
  }

  sendCondQuery(payload = COND_BASE_QUERY) {
    if (!this.authToken) throw new Error('not authenticated');
    const p = encodeCommandPayload({ authToken: this.authToken, source: 1, serviceType: 1, payload });
    this.log(`CondInquiryCmdDown payload=${payload.toString('hex')}`);
    this._send(AID.COND, MID.COND_INQUIRY_CMD_DOWN, p, this.encryptDownlink);
    return p;
  }

  sendCondBaseQuery() {
    return this.sendCondQuery(COND_BASE_QUERY);
  }

  sendRtSet(pairs) {
    if (!this.authToken) throw new Error('not authenticated');
    const payload = Array.isArray(pairs) ? encodeRtSetPairs(pairs) : pairs;
    const p = encodeCommandPayload({ authToken: this.authToken, source: 1, serviceType: 1, payload });
    this.log(`RtSetCmdDown payload=${payload.toString('hex')}`);
    this._send(AID.RTSET, MID.RTSET_CMD_DOWN, p, this.encryptDownlink);
    return p;
  }

  // locationRequest accepts exactly [00 00 00 01 00 01 00] and calls getVehCondResults([0]).
  sendLocationQuery(payload = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00])) {
    if (!this.authToken) throw new Error('not authenticated');
    const p = encodeCommandPayload({ authToken: this.authToken, source: 1, serviceType: 1, payload });
    this.log(`LocationCmdDown payload=${payload.toString('hex')}`);
    this._send(AID.LOCATION, MID.LOCATION_CMD_DOWN, p, this.encryptDownlink);
    return p;
  }

  sendDiagRequest(payload) {
    if (!this.authToken) throw new Error('not authenticated');
    const p = encodeCommandPayload({ authToken: this.authToken, source: 1, serviceType: 1, payload });
    this.log(`DiagRequestDown payload=${payload.toString('hex')}`);
    this._send(AID.DIAG, MID.DIAG_REQUEST_DOWN, p, this.encryptDownlink);
    return p;
  }

  _startHttp() {
    const http = require('http');
    this.http = http.createServer((req, res) => {
      const send = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj, null, 2));
      };
      if (req.method === 'GET' && req.url === '/status') {
        return send(200, {
          state: this.state,
          authenticated: this.state === 'authenticated',
          vehicle: this.vehicle,
          lastNotify: this.lastNotify,
          lastCond: this.lastCond,
          lastRtSet: this.lastRtSet,
          lastLocation: this.lastLocation,
          lastDiag: this.lastDiag,
          certState: this.certState,
          pkiMode: this.pkiMode,
        });
      }
      if (req.method === 'POST' && req.url === '/control') {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => {
          try {
            const j = JSON.parse(body || '{}');
            if (Array.isArray(j.tlv)) this.sendRtCtrl(j.tlv, j);
            else if (j.command) this.sendCommand(j.command, j.value == null ? 1 : j.value);
            else if (j.cond === 'base') this.sendCondBaseQuery();
            else if (typeof j.cond === 'string') this.sendCondQuery(Buffer.from(j.cond, 'hex'));
            else if (Array.isArray(j.rtset)) this.sendRtSet(j.rtset);
            else if (typeof j.location === 'string') this.sendLocationQuery(Buffer.from(j.location, 'hex'));
            else if (typeof j.diag === 'string') this.sendDiagRequest(Buffer.from(j.diag, 'hex'));
            else throw new Error('need {"tlv":...} or {"command":...} or {"cond":"base"} or {"rtset":[[type,value]]}');
            send(200, { ok: true });
          } catch (e) {
            send(400, { ok: false, error: e.message });
          }
        });
        return;
      }
      send(404, { error: 'not found' });
    });
    this.http.listen(this.httpPort, '127.0.0.1', () => this.log(`http http://127.0.0.1:${this.httpPort}`));
  }
}

// ---------------------------------------------------------------------------
// Simulated T-Box client (for offline tests; not for connecting to FAW servers)
// ---------------------------------------------------------------------------
class TBoxClientSim extends EventEmitter {
  constructor(opts = {}) {
    super();
    this.host = opts.host || '127.0.0.1';
    this.port = opts.port || 1088;
    this.log = opts.log || ((...a) => console.log('[sim-tbox]', ...a));
    if (opts.rootkeyHex) {
      this.rootkeyHex = opts.rootkeyHex;
      this.rootkeyKey = deriveRootkeyAesKey(opts.rootkeyHex);
    } else if (opts.rootkeyAesKey) {
      this.rootkeyKey = Buffer.from(opts.rootkeyAesKey, 'hex');
      this.rootkeyHex = makeRootkeyHex(this.rootkeyKey);
    } else {
      this.rootkeyKey = crypto.randomBytes(16);
      this.rootkeyHex = makeRootkeyHex(this.rootkeyKey);
    }
    this.tuid = opts.tuid || 'TBOX-SIM-TUID';
    this.vehicle = Object.assign({
      vin: 'TESTVIN0000000001',
      imei: '860000000000001',
      iccid: '89860000000000000001',
      iviSn: 'IVI-SIM-000000000000000000000000',
      tboxSn: 'TBOX-SIM-00000000000000000000000',
    }, opts.vehicle || {});
    this.sock = null;
    this.state = 'init';
    this.k1 = null;
    this.sessionKey = null;
    this.authToken = null;
    this.challenge = null;
    this.ctHmac = null;
    this.rsHmac = null;
    this.frameParser = new FrameParser();
  }

  connect() {
    return new Promise((resolve, reject) => {
      this.sock = net.createConnection({ host: this.host, port: this.port }, () => {
        this.log(`connected to ${this.host}:${this.port}`);
        this.state = 'authapply';
        const p = encodeAuthApplyUp({ manufacturer: 3, tuid: this.tuid });
        this._send(AID.AUTH, MID.AUTH_APPLY_UP, p);
        resolve();
      });
      this.sock.on('data', (chunk) => {
        try {
          for (const raw of this.frameParser.push(chunk)) this._onRawFrame(raw);
        } catch (e) {
          this.log('frame error', e.message);
        }
      });
      this.sock.on('error', (e) => { this.log('socket error', e.message); reject(e); });
      this.sock.on('close', () => { this.log('disconnected'); this.state = 'closed'; });
    });
  }

  _send(aid, mid, payload, encrypted = false) {
    const frame = encodeFrame({ aid, mid, payload, encrypted, key: encrypted ? this.sessionKey : null });
    this.sock.write(frame);
  }

  _onRawFrame(raw) {
    let f;
    try {
      const key = (raw[25] & 0x04) ? this.sessionKey : null;
      f = decodeFrame(raw, key);
    } catch (e) {
      f = decodeFrame(raw, this.sessionKey);
    }
    this.log(`recv aid=${f.aid} mid=${f.mid} len=${f.payload.length}${f.encrypted ? ' enc' : ''}`);
    if (f.aid === AID.AUTH) this._onAuth(f.mid, f.payload);
    else if (f.aid === AID.RTCTRL && f.mid === MID.RTCTRL_CMD_DOWN) this._onRtCtrl(f.payload);
    else if (f.aid === AID.RTCTRL && f.mid === MID.RTCTRL_ACK_DOWN) {
      this.log('RtCtrlAckDown received');
      this.emit('ack');
    } else if (f.aid === AID.COND && f.mid === MID.COND_INQUIRY_CMD_DOWN) this._onCondCmd(f.payload);
    else if (f.aid === AID.RTSET && f.mid === MID.RTSET_CMD_DOWN) this._onRtSetCmd(f.payload);
    else if (f.aid === AID.LOCATION && f.mid === MID.LOCATION_CMD_DOWN) this._onLocationCmd(f.payload);
    else if (f.aid === AID.DIAG && f.mid === MID.DIAG_REQUEST_DOWN) this._onDiagCmd(f.payload);
    else if ((f.aid === AID.CERTREQ) || (f.aid === AID.CERTID)) this._onCertResult(f);
    else this.emit('message', f);
  }

  _onAuth(mid, payload) {
    if (mid === MID.AKEY_DOWN) {
      const ak = parseAKeyDown(payload, this.rootkeyKey);
      this.k1 = ak.k1;
      this.challenge = ak.challenge;
      this.log(`AKeyDown K1=${this.k1.toString('hex')} challenge=${this.challenge.toString('hex')}`);
      const rnd = crypto.randomBytes(16);
      this.ctHmac = crypto.createHmac('md5', this.rootkeyKey).update(rnd).digest();
      const p = encodeCTUp({ k1: this.k1, challenge: this.challenge, hmac16: this.ctHmac });
      this.state = 'ctup';
      this._send(AID.AUTH, MID.CT_UP, p);
    } else if (mid === MID.CS_DOWN) {
      const cs = parseCSDown(payload, this.k1);
      this.log(`CSDown hmac=${cs.hmac16.toString('hex')} flag=${cs.flag}`);
      if (!cs.hmac16.equals(this.ctHmac)) throw new Error('CSDown hmac mismatch');
      const rnd = crypto.randomBytes(16);
      this.rsHmac = crypto.createHmac('md5', this.rootkeyKey).update(rnd).digest();
      const p = encodeRSUp({ hmac16: this.rsHmac, flag: 1 });
      this.state = 'rsup';
      this._send(AID.AUTH, MID.RS_UP, p);
    } else if (mid === MID.SKEY_DOWN) {
      const sk = parseSKeyDown(payload, this.k1);
      this.sessionKey = sk.sessionKey;
      const check = aesEcbEncrypt(this.sessionKey, this.rsHmac, true);
      if (!check.equals(sk.checkEnc)) throw new Error('SKeyDown check mismatch');
      this.log(`SKeyDown sessionKey=${this.sessionKey.toString('hex')} verified`);
      // MsgContext::setCryptKey happens before AuthReadyUp encode => encrypted.
      const p = encodeAuthReadyUp({ vehicle: this.vehicle });
      this.state = 'authready';
      this._send(AID.AUTH, MID.AUTH_READY_UP, p, true);
    } else if (mid === MID.AUTH_READY_ACK_DOWN) {
      const ack = parseAuthReadyACKDown(payload);
      this.authToken = ack.authToken;
      this.state = 'authenticated';
      this.log(`authenticated authToken=${this.authToken.toString('hex')}`);
      this.emit('authenticated', { authToken: this.authToken, sessionKey: this.sessionKey });
    } else {
      this.log(`unhandled auth mid=${mid}`);
    }
  }

  _onRtCtrl(payload) {
    const cmd = parseRtCtrlCmdDown(payload);
    this.log(`RtCtrlCmdDown source=${cmd.source} serviceType=${cmd.serviceType} tlv=${JSON.stringify(cmd.tlv)}`);
    this.emit('control', cmd);
    // Simulated execution result (e.g. 0x00 = ok).
    const result = Buffer.from([0x00]);
    const notify = encodeRtCtrlNotifyUp({
      authToken: this.authToken,
      source: cmd.source,
      error: 0,
      data: result,
    });
    // T-Box uplinks after auth are encrypted with the session key.
    this._send(AID.RTCTRL, MID.RTCTRL_NOTIFY_UP, notify, true);
    this.emit('notify-sent', cmd);
  }

  _sendAck(kind, aid, mid, source, data = Buffer.from([0x00])) {
    const notify = encodeNotifyPayload({ authToken: this.authToken, source, error: 0, data });
    this._send(aid, mid, notify, true);
    this.emit(`${kind}-ack`);
  }

  _onCondCmd(payload) {
    const cmd = parseCommandPayload(payload);
    let query = null;
    try { query = parseCondQuery(cmd.payload); } catch (e) {}
    this.log(`CondInquiryCmdDown source=${cmd.source} query=${query ? JSON.stringify({ group: query.group, kind: query.kind, data: query.data.toString('hex') }) : cmd.payload.toString('hex')}`);
    this.emit('cond', { cmd, query });
    // Simulated condition data (TLV-ish bytes); real T-Box would return getVehCondResults().
    const resp = Buffer.from([0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
    this._sendAck('cond', AID.COND, MID.COND_INQUIRY_NOTIFY_UP, cmd.source, resp);
  }

  _onRtSetCmd(payload) {
    const cmd = parseCommandPayload(payload);
    let pairs = null;
    try { pairs = decodeRtSetPairs(cmd.payload); } catch (e) {}
    this.log(`RtSetCmdDown source=${cmd.source} pairs=${JSON.stringify(pairs)} raw=${cmd.payload.toString('hex')}`);
    this.emit('rtset', { cmd, pairs });
    this._sendAck('rtset', AID.RTSET, MID.RTSET_NOTIFY_UP, cmd.source, Buffer.from([0x00]));
  }

  _onLocationCmd(payload) {
    const cmd = parseCommandPayload(payload);
    this.log(`LocationCmdDown source=${cmd.source} payload=${cmd.payload.toString('hex')}`);
    this.emit('location', { cmd });
    this._sendAck('location', AID.LOCATION, MID.LOCATION_NOTIFY_UP, cmd.source, Buffer.from([0x00]));
  }

  _onDiagCmd(payload) {
    const cmd = parseCommandPayload(payload);
    this.log(`DiagRequestDown source=${cmd.source} payload=${cmd.payload.toString('hex')}`);
    this.emit('diag', { cmd });
    this._sendAck('diag', AID.DIAG, MID.DIAG_RESPONSE_UP, cmd.source, Buffer.from([0x00]));
  }

  _onCertResult(f) {
    try {
      if (f.aid === AID.CERTREQ && f.mid === MID.CERT_REQ_ID_VERIF_RESULT_DOWN) {
        const r = parseCertReqIdVerifResultDown(f.payload);
        this.log(`CertReqIdVerifResultDown error=${r.error}`);
        this.emit('cert-req-id-verify-result', r);
        if (r.error === 0 && this.autoCertFlow) {
          const p = encodeCertReqUp();
          this.log('sending CertReqUp');
          this._send(AID.CERTREQ, MID.CERT_REQ_UP, p, true);
        }
      } else if (f.aid === AID.CERTREQ && f.mid === MID.CERT_REQ_RESULT_DOWN) {
        const r = parseCertReqResultDown(f.payload);
        this.log(`CertReqResultDown error=${r.error} data=${r.data.toString('hex')}`);
        this.emit('cert-req-result', r);
        this.certEnrolled = r.error === 0;
        this.emit('cert-enrolled', r);
      } else if (f.aid === AID.CERTID && f.mid === MID.CERT_ID_VERIF_RESULT_DOWN) {
        const r = parseCertIdVerifResultDown(f.payload);
        this.log(`CertIdVerifResultDown error=${r.error}`);
        this.emit('cert-id-verify-result', r);
      } else {
        this.log(`cert message aid=${f.aid} mid=${f.mid} len=${f.payload.length}`);
        this.emit('pki-message', f);
      }
    } catch (e) {
      this.log('cert result parse error:', e.message);
      this.emit('error', e);
    }
  }

  // Simulate T-Box certificate enrollment start (CertReqIdVerifUp).
  sendCertReqIdVerifUp({ vin, activeInfo } = {}) {
    const v = vin || this.vehicle.vin;
    const ai = activeInfo || Buffer.from('ACTIVEINFO-SIM-0000000000', 'utf8');
    const p = encodeCertReqIdVerifUp({ vin: v, activeInfo: ai });
    this.autoCertFlow = true;
    this.log(`sending CertReqIdVerifUp VIN=${v}`);
    this._send(AID.CERTREQ, MID.CERT_REQ_ID_VERIF_UP, p, true);
  }

  sendCertIdVerifUp({ vin, activeInfo } = {}) {
    const v = vin || this.vehicle.vin;
    const ai = activeInfo || Buffer.from('ACTIVEINFO-SIM-0000000000', 'utf8');
    const p = encodeCertIdVerifUp({ vin: v, activeInfo: ai });
    this.log(`sending CertIdVerifUp VIN=${v}`);
    this._send(AID.CERTID, MID.CERT_ID_VERIF_UP, p, true);
  }

  close() {
    if (this.sock) this.sock.destroy();
  }
}

module.exports = {
  // constants
  FRAME_PREFIX, FRAME_TRAILER, ROOTKEY_REAL_KEY, TELEMATICS_CONFIG_KEY, AID, MID, CTRL_TYPE,
  // crypto
  aesEcbEncrypt, aesEcbDecrypt, pkcs7Pad, pkcs7Unpad,
  deriveRootkeyAesKey, makeRootkeyHex,
  encryptTelematicsValue, decryptTelematicsValue,
  // timestamp
  encodeTimeStamp, decodeTimeStamp,
  // frame
  encodeFrame, decodeFrame, FrameParser,
  // primitives / messages
  encodeDataResponse, decodeDataResponse,
  encodeAuthToken, decodeAuthToken,
  encodeSource, decodeSource, encodeManufacturer,
  encodeTUIdentifier, encodeVehicleDescriptor, parseVehicleDescriptor,
  encodeAuthApplyUp, parseAuthApplyUp,
  encodeAuthReadyUp, parseAuthReadyUp,
  encodeAuthReadyACKDown, parseAuthReadyACKDown,
  encodeAKeyDown, parseAKeyDown,
  encodeCTUp, parseCTUp,
  encodeCSDown, parseCSDown,
  encodeRSUp, parseRSUp,
  encodeSKeyDown, parseSKeyDown,
  encodeServiceRequest, decodeServiceRequest,
  encodeTlv, decodeTlv,
  encodeRtCtrlCmdDown, parseRtCtrlCmdDown,
  encodeRtCtrlAckDown, parseRtCtrlAckDown,
  encodeRtCtrlNotifyUp, parseRtCtrlNotifyUp,
  encodeCommandPayload, parseCommandPayload,
  encodeNotifyPayload, parseNotifyPayload,
  encodeAckPayload, parseAckPayload,
  parseHeartBeatUp, encodeTokenDataUp, parseTokenDataUp,
  encodeRtSetPairs, decodeRtSetPairs,
  COND_BASE_QUERY, encodeCondQuery, parseCondQuery,
  encodeCertReqIdVerifUp, parseCertReqIdVerifUp,
  encodeCertIdVerifUp, parseCertIdVerifUp,
  encodeCertReqIdVerifResultDown, parseCertReqIdVerifResultDown,
  encodeCertIdVerifResultDown, parseCertIdVerifResultDown,
  encodeCertReqUp, parseCertReqUp,
  encodeCertReqResultDown, parseCertReqResultDown,
  encodeUserCertApplyUp, parseUserCertApplyUp,
  encodeUserCertApplyResultDown, parseUserCertApplyResultDown,
  encodeRootKeyRequestUp, encodeRootKeyCmdDown, parseRootKeyCmdDown,
  encodeRootKeyAckDown, parseRootKeyAckDown,
  encodeRootKeyNotifyUp, parseRootKeyNotifyUp,
  // classes
  TBoxMockServer, TBoxClientSim,
};
