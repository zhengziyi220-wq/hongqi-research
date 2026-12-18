// Minimal example. No credentials are embedded.
// Set HQ_CERT_DIR/HQ_PFX_PATH/HQ_PFX_PASS/HQ_CA_PATH and HQ_DEVICE_ID in your shell,
// or pass pfxPath/pfxPass/caPath/deviceId explicitly.
//
// Only use with your own account/vehicle and with the owner's permission.
// This example does NOT execute a vehicle control command.

'use strict';

const { HqClient } = require('../hq_sdk.js');

async function main() {
  const c = new HqClient({
    deviceId: process.env.HQ_DEVICE_ID,
    pfxPath: process.env.HQ_PFX_PATH,
    pfxPass: process.env.HQ_PFX_PASS,
    caPath: process.env.HQ_CA_PATH,
  });

  // 1) Uncomment to login (sends a real SMS / logs into your real account):
  // const login = await c.smsLogin(process.env.HQ_PHONE, process.env.HQ_SMS_CODE);
  // console.log('login:', login.json);

  // Or reuse a token you already obtained:
  if (!process.env.HQ_TOKEN || !process.env.HQ_VIN) {
    console.error('Set HQ_TOKEN and HQ_VIN (and optionally HQ_AID) first.');
    process.exit(1);
  }
  c.token = process.env.HQ_TOKEN;
  c.aid = process.env.HQ_AID || '';
  c.vin = process.env.HQ_VIN;

  // 2) Read-only queries:
  const snap = await c.getSnapshot(c.vin);
  console.log(JSON.stringify({ status: snap.status, statusCode: snap.json && snap.json.statusCode }, null, 2));

  const loc = await c.getLocation(c.vin);
  console.log(JSON.stringify({ status: loc.status, statusCode: loc.json && loc.json.statusCode }, null, 2));

  // 3) Control: uncomment only after reading DISCLAIMER.md and confirming the vehicle is safe.
  // const r = await c.control('FIND_VEHICLE', 'OPEN', {
  //   vin: c.vin,
  //   pin: process.env.HQ_PIN,
  // });
  // console.log(r.json);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
