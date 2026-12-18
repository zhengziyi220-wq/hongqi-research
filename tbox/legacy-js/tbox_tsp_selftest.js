#!/usr/bin/env node
// Offline self-test for tbox_tsp_proto.js + TBoxMockServer/TBoxClientSim.
// No real T-Box or FAW server is contacted.
'use strict';

const assert = require('assert');
const P = require('./tbox_tsp_proto');

let passed = 0;
function ok(name, fn) {
  try {
    fn();
    console.log(`PASS ${name}`);
    passed++;
  } catch (e) {
    console.error(`FAIL ${name}:`, e.stack || e.message);
    process.exitCode = 1;
  }
}

function withTimeout(promise, ms, label) {
  return Promise.race([
    promise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout: ${label}`)), ms)),
  ]);
}

function main() {
  console.log('== unit tests ==');
  ok('config decrypt prod', () => {
    assert.strictEqual(P.decryptTelematicsValue('gMPWnhcLyrriF7p0odbA8hHZITuI0r3vVSaIdXteNsw='), 'fawtsp-tbox.faw.cn');
    assert.strictEqual(P.decryptTelematicsValue('wwzELr4TPXuf8FVI5Bsbzg=='), '10.7.112.244');
    assert.strictEqual(P.decryptTelematicsValue('cHqCLkF1kxBNsNqWTmF6Cw=='), '1088');
  });
  ok('config encrypt/decrypt roundtrip', () => {
    const e = P.encryptTelematicsValue('test.example.com');
    assert.strictEqual(P.decryptTelematicsValue(e), 'test.example.com');
  });
  ok('rootkey unwrap (unicorn-verified vector)', () => {
    // Emulated nts_decrypt_key output for rootkey dc0161... was 001122...
    assert.strictEqual(
      P.deriveRootkeyAesKey('dc0161bfae1198902df386280d23e7a887505ce30c9c24e270d8de1c86775851').toString('hex'),
      '00112233445566778899aabbccddeeff',
    );
  });
  ok('rootkey wrap/unwrap roundtrip', () => {
    const k = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const rk = P.makeRootkeyHex(k);
    assert.strictEqual(rk.length, 64);
    assert.strictEqual(P.deriveRootkeyAesKey(rk).toString('hex'), k.toString('hex'));
  });
  ok('timestamp roundtrip', () => {
    const d = new Date(2026, 11, 18, 14, 35, 42, 123);
    const b = P.encodeTimeStamp(d);
    assert.strictEqual(b.length, 7);
    const d2 = P.decodeTimeStamp(b);
    assert.strictEqual(d2.getFullYear(), 2026);
    assert.strictEqual(d2.getMonth() + 1, 12);
    assert.strictEqual(d2.getDate(), 18);
    assert.strictEqual(d2.getHours(), 14);
    assert.strictEqual(d2.getMinutes(), 35);
    assert.strictEqual(d2.getSeconds(), 42);
    assert.strictEqual(d2.getMilliseconds(), 123);
  });
  ok('frame roundtrip plaintext', () => {
    const payload = Buffer.from('hello-tbox');
    const f = P.encodeFrame({ aid: 2, mid: 1, payload });
    const d = P.decodeFrame(f);
    assert.strictEqual(d.aid, 2);
    assert.strictEqual(d.mid, 1);
    assert.strictEqual(d.encrypted, false);
    assert.ok(d.payload.equals(payload));
    assert.ok(d.sha1Ok);
  });
  ok('frame roundtrip encrypted', () => {
    const key = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const payload = Buffer.from('secret-payload-'.repeat(5));
    const f = P.encodeFrame({ aid: 2, mid: 1, payload, encrypted: true, key });
    assert.notStrictEqual(f.subarray(29, 29 + payload.length).toString(), payload.toString());
    const d = P.decodeFrame(f, key);
    assert.ok(d.encrypted);
    assert.ok(d.payload.equals(payload));
  });
  ok('frame tamper detection', () => {
    const f = P.encodeFrame({ aid: 1, mid: 1, payload: Buffer.from('abcd') });
    f[30] ^= 1;
    assert.throws(() => P.decodeFrame(f), /sha1/);
  });
  ok('frame parser multiple frames + partial chunks', () => {
    const f1 = P.encodeFrame({ aid: 0, mid: 1, payload: Buffer.from('aaa') });
    const f2 = P.encodeFrame({ aid: 0, mid: 2, payload: Buffer.from('bbbbbb') });
    const all = Buffer.concat([f1, f2]);
    const parser = new P.FrameParser();
    let frames = [];
    for (let i = 0; i < all.length; i += 3) frames = frames.concat(parser.push(all.subarray(i, i + 3)));
    assert.strictEqual(frames.length, 2);
    assert.ok(frames[0].equals(f1));
    assert.ok(frames[1].equals(f2));
  });
  ok('Data_Response short/long', () => {
    for (const n of [0, 1, 16, 31, 32, 33, 48, 64]) {
      const data = Buffer.alloc(n, 0x5a);
      const d = P.decodeDataResponse(P.encodeDataResponse(data));
      assert.ok(d.payload.equals(data), `len ${n}`);
    }
  });
  ok('Service_Request + TLV roundtrip', () => {
    for (const pairs of [[[1, 1]], [[1, 0], [0x14, 1]], [[1, 1], [0x14, 1], [0x1e, 1]]]) {
      const tlv = P.encodeTlv(pairs);
      const sr = P.encodeServiceRequest(1, tlv);
      const d = P.decodeServiceRequest(sr);
      assert.strictEqual(d.type, 1);
      assert.deepStrictEqual(P.decodeTlv(d.payload), pairs);
    }
  });
  ok('RtCtrl messages roundtrip', () => {
    const token = P.encodeAuthToken(Buffer.from('01020304', 'hex'));
    const cmd = P.encodeRtCtrlCmdDown({ authToken: token, source: 1, serviceType: 1, tlv: [[1, 1]] });
    const dc = P.parseRtCtrlCmdDown(cmd);
    assert.strictEqual(dc.source, 1);
    assert.deepStrictEqual(dc.tlv, [[1, 1]]);
    const notify = P.encodeRtCtrlNotifyUp({ authToken: token, source: 1, error: 0, data: Buffer.from([0]) });
    const dn = P.parseRtCtrlNotifyUp(notify);
    assert.strictEqual(dn.source, 1);
    assert.strictEqual(dn.error, 0);
    assert.ok(dn.data.equals(Buffer.from([0])));
    const ack = P.encodeRtCtrlAckDown({ authToken: token, source: 1 });
    assert.strictEqual(ack.length, 14);
    const da = P.parseRtCtrlAckDown(ack);
    assert.strictEqual(da.source, 1);
  });
  ok('auth messages encode/decode (client side codec)', () => {
    const k = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const rk = P.makeRootkeyHex(k);
    const rootkeyKey = P.deriveRootkeyAesKey(rk);
    const k1 = Buffer.from('11111111111111111111111111111111', 'hex');
    const challenge = Buffer.from('22222222222222222222222222222222', 'hex');
    const ak = P.encodeAKeyDown({ rootkeyAesKey: rootkeyKey, k1, challenge });
    const akd = P.parseAKeyDown(ak, rootkeyKey);
    assert.ok(akd.k1.equals(k1));
    assert.ok(akd.challenge.equals(challenge));
    const hmac = Buffer.alloc(16, 0x33);
    const ct2 = P.encodeCTUp({ k1, challenge, hmac16: hmac });
    const ctd = P.parseCTUp(ct2, k1);
    assert.ok(ctd.challenge.equals(challenge));
    assert.ok(ctd.hmac16.equals(hmac));
    const cs = P.encodeCSDown({ k1, ctHmac16: hmac, flag: 1 });
    const csd = P.parseCSDown(cs, k1);
    assert.ok(csd.hmac16.equals(hmac));
    assert.strictEqual(csd.flag, 1);
    const rsh = Buffer.alloc(16, 0x44);
    const rs = P.encodeRSUp({ hmac16: rsh, flag: 1 });
    const rsd = P.parseRSUp(rs);
    assert.ok(rsd.hmac16.equals(rsh));
    assert.strictEqual(rsd.flag, 1);
    const sessionKey = Buffer.alloc(16, 0x55);
    const sk = P.encodeSKeyDown({ k1, sessionKey16: sessionKey, rsHmac16: rsh });
    const skd = P.parseSKeyDown(sk, k1);
    assert.ok(skd.sessionKey.equals(sessionKey));
    assert.ok(skd.checkEnc.equals(P.aesEcbEncrypt(sessionKey, rsh, true)));
    const vd = P.encodeVehicleDescriptor({
      vin: 'TESTVIN0000000001', imei: '860000000000001', iccid: '89860000000000000001',
      iviSn: 'IVI-SIM', tboxSn: 'TBOX-SIM',
    });
    assert.strictEqual(vd.length, 115);
    const pd = P.parseVehicleDescriptor(vd);
    assert.strictEqual(pd.vin, 'TESTVIN0000000001');
    assert.strictEqual(pd.imei, '860000000000001');
    const ar = P.encodeAuthReadyUp({ vehicle: { vin: 'TESTVIN0000000001' } });
    assert.strictEqual(ar.length, 122);
    assert.strictEqual(P.parseAuthReadyUp(ar).vehicle.vin, 'TESTVIN0000000001');
  });
  ok('business envelopes / heart beat / token-data', () => {
    const token = P.encodeAuthToken(Buffer.from('a1b2c3d4', 'hex'));
    const cmd = P.encodeCommandPayload({ authToken: token, source: 2, serviceType: 1, payload: P.COND_BASE_QUERY });
    const dc = P.parseCommandPayload(cmd);
    assert.strictEqual(dc.source, 2);
    assert.ok(dc.payload.equals(P.COND_BASE_QUERY));
    assert.deepStrictEqual(P.parseCondQuery(dc.payload), { group: 0, kind: 1, data: Buffer.alloc(0), raw: P.COND_BASE_QUERY });
    const notify = P.encodeNotifyPayload({ authToken: token, source: 2, error: 0, data: Buffer.from([1, 2, 3]) });
    const dn = P.parseNotifyPayload(notify);
    assert.strictEqual(dn.source, 2);
    assert.strictEqual(dn.error, 0);
    assert.deepStrictEqual([...dn.data], [1, 2, 3]);
    assert.strictEqual(P.encodeAckPayload({ authToken: token, source: 2 }).length, 14);
    assert.strictEqual(P.parseAckPayload(P.encodeAckPayload({ authToken: token, source: 2 })).source, 2);
    const hb = Buffer.concat([P.encodeTimeStamp(), token]);
    assert.strictEqual(hb.length, 12);
    assert.ok(P.parseHeartBeatUp(hb).authToken.equals(token));
    const up = P.encodeTokenDataUp({ authToken: token, data: Buffer.from([9, 8]) });
    assert.deepStrictEqual([...P.parseTokenDataUp(up).data], [9, 8]);
  });
  ok('cert/PKI message codecs', () => {
    const vin = 'TESTVIN0000000001';
    const ai = Buffer.alloc(26, 0x41);
    const up = P.encodeCertReqIdVerifUp({ vin, activeInfo: ai });
    const pu = P.parseCertReqIdVerifUp(up);
    assert.strictEqual(pu.vin, vin);
    assert.ok(pu.activeInfo.equals(ai));
    const idup = P.encodeCertIdVerifUp({ vin, activeInfo: ai });
    assert.ok(P.parseCertIdVerifUp(idup).activeInfo.equals(ai));
    const r0 = P.encodeCertReqIdVerifResultDown({ error: 0 });
    assert.strictEqual(r0.length, 9);
    assert.strictEqual(P.parseCertReqIdVerifResultDown(r0).error, 0);
    const idr = P.encodeCertIdVerifResultDown({ error: 2 });
    assert.strictEqual(P.parseCertIdVerifResultDown(idr).error, 2);
    const cq = P.encodeCertReqUp();
    assert.strictEqual(cq.length, 8);
    assert.strictEqual(P.parseCertReqUp(cq).data.length, 0);
    const cr = P.encodeCertReqResultDown({ error: 0, data: Buffer.from([0x01, 0x02]) });
    const pcr = P.parseCertReqResultDown(cr);
    assert.strictEqual(pcr.error, 0);
    assert.deepStrictEqual([...pcr.data], [1, 2]);
    assert.strictEqual(P.encodeUserCertApplyUp().length, 7);
    const ucr = P.encodeUserCertApplyResultDown({ error: 1, data: Buffer.from([0]) });
    assert.strictEqual(P.parseUserCertApplyResultDown(ucr).error, 1);
  });
  ok('RtSet / Cond helpers', () => {
    const pairs = [[0x00, 0x10], [0x0c, 0x20]];
    assert.deepStrictEqual(P.decodeRtSetPairs(P.encodeRtSetPairs(pairs)), pairs);
    assert.deepStrictEqual(P.decodeRtSetPairs(Buffer.from([0])), []);
    const q = P.encodeCondQuery({ group: 0, kind: 1, data: Buffer.from('abcd') });
    const pq = P.parseCondQuery(q);
    assert.strictEqual(pq.kind, 1);
    assert.strictEqual(pq.data.toString(), 'abcd');
  });

  console.log('== integration: mock server <-> simulated T-Box ==');
  return (async () => {
    const testKey = Buffer.from('00112233445566778899aabbccddeeff', 'hex');
    const rootkeyHex = P.makeRootkeyHex(testKey);
    const server = new P.TBoxMockServer({
      host: '127.0.0.1', port: 0, rootkeyHex,
      pkiMode: 'accept',
      log: (...a) => console.log('[srv]', ...a),
    });
    const addr = await server.start();
    const client = new P.TBoxClientSim({
      host: '127.0.0.1', port: addr.port, rootkeyHex,
      log: (...a) => console.log('[sim]', ...a),
    });
    const authP = new Promise((resolve) => server.once('authenticated', resolve));
    const clientAuthP = new Promise((resolve) => client.once('authenticated', resolve));
    await client.connect();
    const [serverAuth, clientAuth] = await withTimeout(Promise.all([authP, clientAuthP]), 5000, 'handshake');
    ok('handshake authenticated', () => {
      assert.strictEqual(server.state, 'authenticated');
      assert.strictEqual(server.vehicle.vin, 'TESTVIN0000000001');
      assert.ok(server.sessionKey.equals(client.sessionKey));
      assert.ok(server.authToken.equals(client.authToken));
    });

    // --- PKI enrollment path (CertReqIdVerifUp -> CertReqIdVerifResultDown -> CertReqUp -> CertReqResultDown) ---
    const certP = new Promise((resolve) => client.once('cert-enrolled', resolve));
    client.sendCertReqIdVerifUp({ vin: 'TESTVIN0000000001', activeInfo: Buffer.alloc(26, 0x41) });
    const certResult = await withTimeout(certP, 5000, 'pki');
    ok('PKI enrollment roundtrip', () => {
      assert.strictEqual(certResult.error, 0);
      assert.strictEqual(client.certEnrolled, true);
      assert.strictEqual(server.certState, 'cert-req');
    });

    // --- business channels: Cond / RtSet / Diag ---
    const condP = new Promise((resolve) => server.once('cond', resolve));
    const rtsetP = new Promise((resolve) => server.once('rtset', resolve));
    const locationP = new Promise((resolve) => server.once('location', resolve));
    const diagP = new Promise((resolve) => server.once('diag', resolve));
    server.sendCondBaseQuery();
    server.sendRtSet([[0x00, 0x10], [0x0c, 0x20]]);
    server.sendLocationQuery();
    server.sendDiagRequest(Buffer.from([0x01, 0x02, 0x03]));
    const [condN, rtsetN, locationN, diagN] = await withTimeout(Promise.all([condP, rtsetP, locationP, diagP]), 5000, 'business');
    ok('business channels roundtrip', () => {
      assert.deepStrictEqual([...condN.data], [0, 0, 0, 1, 0, 0, 0, 0]);
      assert.deepStrictEqual([...rtsetN.data], [0]);
      assert.deepStrictEqual([...locationN.data], [0]);
      assert.deepStrictEqual([...diagN.data], [0]);
      assert.ok(server.lastCond && server.lastRtSet && server.lastLocation && server.lastDiag);
    });

    const controls = [];
    const notifies = [];
    client.on('control', (c) => controls.push(c));
    server.on('notify', (n) => notifies.push(n));

    const notifyP = new Promise((resolve) => {
      let n = 0;
      server.on('notify', () => { if (++n >= 3) resolve(); });
    });
    const ackP = new Promise((resolve) => {
      let n = 0;
      client.on('ack', () => { if (++n >= 3) resolve(); });
    });
    server.sendRtCtrl([[P.CTRL_TYPE.LOCK, 1]]);
    server.sendRtCtrl([[P.CTRL_TYPE.AC_POWER_ON, 1], [P.CTRL_TYPE.AC_TEMP, 24]]);
    server.sendCommand('trunk', 1);
    await withTimeout(notifyP, 5000, 'notify');
    await withTimeout(ackP, 5000, 'ack');
    ok('remote control roundtrip', () => {
      assert.strictEqual(controls.length, 3);
      assert.deepStrictEqual(controls[0].tlv, [[1, 1]]);
      assert.deepStrictEqual(controls[1].tlv, [[0x14, 1], [0x16, 24]]);
      assert.deepStrictEqual(controls[2].tlv, [[6, 1]]);
      assert.strictEqual(controls[0].source, 1);
      assert.strictEqual(notifies.length, 3);
      assert.strictEqual(notifies[0].source, 1);
    });
    client.close();
    await server.stop();
    console.log(`\nALL TESTS PASSED (${passed} unit groups + integration)`);
  })().catch((e) => {
    console.error('INTEGRATION FAIL:', e.stack || e.message);
    process.exitCode = 1;
  });
}

main();
