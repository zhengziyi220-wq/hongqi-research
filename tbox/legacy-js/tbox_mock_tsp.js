#!/usr/bin/env node
// Mock T-Box TSP server (lab / bench only).
//
// It implements the reverse-engineered T-Box <-> TSP handshake and RtCtrlCmdDown
// channel so a T-Box pointed at this server can authenticate and receive
// remote-control TLV commands.
//
// IMPORTANT: this is for an owned vehicle / isolated lab T-Box. It does not
// connect to FAW production services.
//
// Examples:
//   node tbox_mock_tsp.js --rootkey <64hex> --port 1088 --http 8080
//   node tbox_mock_tsp.js --aes-key <32hex> --port 1088
//   node tbox_mock_tsp.js --port 1088 --our-host test.example.com --our-ip 203.0.113.10
//
// Without --rootkey/--aes-key it generates a fresh rootkey and prints the
// rootkey.conf content + telematics.ini fields to put on the T-Box.
'use strict';

const P = require('./tbox_tsp_proto');

function usage() {
  console.log(`Usage: node tbox_mock_tsp.js [options]
  --port <n>              listen port (default 1088)
  --host <addr>           listen address (default 0.0.0.0)
  --http <port>           local HTTP control API (bind 127.0.0.1)
  --rootkey <64hex>       T-Box rootkey.conf content (derive AES key)
  --aes-key <32hex>       rootkey-derived 16-byte AES key directly
  --session-key <32hex>   force session key (default random)
  --encrypt-downlink      encrypt server->T-Box frames after auth (default off;
                          T-Box accepts both, off is easier to debug)
  --no-auto-ack           do not automatically answer RtCtrlNotifyUp with RtCtrlAckDown
  --pki <none|accept|reject>  certificate/PKI handling (default none = log only;
                          accept = reply error=0 to CertReqIdVerif/CertReq/CertIdVerif)
  --on-auth <cmd,cmd>     send commands automatically after auth, e.g. lock,ac_on
  --our-host <hostname>   print telematics.ini server= value encrypted for this host
  --our-ip <ip>           print telematics.ini ip= value encrypted for this ip
  --our-port <port>       print telematics.ini port= value (default 1088)
  --quiet                 less logging

Interactive commands (when stdin is a TTY):
  lock | unlock | trunk | find | light | ac_on | ac_off | ac_temp <n> | engine_on |
  engine_off | seat_driver <n> | seat_passenger <n> | tlv <type,value> [...] |
  cond | rtset <type,value> [...] | status | quit
`);
}

function parseArgs(argv) {
  const o = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const k = a.slice(2);
    if (['quiet', 'encrypt-downlink', 'no-auto-ack'].includes(k)) { o[k] = true; continue; }
    if (['help'].includes(k)) { o.help = true; continue; }
    o[k] = argv[++i];
  }
  return o;
}

const args = parseArgs(process.argv);
if (args.help) { usage(); process.exit(0); }

const log = args.quiet ? () => {} : (...a) => console.log('[mock-tsp]', ...a);

const opts = {
  host: args.host || '0.0.0.0',
  port: args.port == null ? 1088 : Number(args.port),
  httpPort: args.http == null ? null : Number(args.http),
  sessionKeyHex: args['session-key'] || null,
  encryptDownlink: !!args['encrypt-downlink'],
  autoAck: !args['no-auto-ack'],
  pkiMode: args.pki || 'none',
  log,
};
if (args.rootkey) opts.rootkeyHex = args.rootkey.trim();
else if (args['aes-key']) opts.rootkeyAesKey = args['aes-key'].trim();

const server = new P.TBoxMockServer(opts);
server.on('authenticated', (info) => {
  console.log('\n*** T-Box AUTHENTICATED ***');
  console.log(JSON.stringify({ vin: info.vehicle.vin, imei: info.vehicle.imei, iccid: info.vehicle.iccid, iviSn: info.vehicle.iviSn, tboxSn: info.vehicle.tboxSn }, null, 2));
  if (args['on-auth']) {
    setTimeout(() => {
      for (const c of args['on-auth'].split(',').map((s) => s.trim()).filter(Boolean)) {
        try {
          const [name, val] = c.split(/\s+/);
          server.sendCommand(name, val == null ? 1 : Number(val));
        } catch (e) { console.error('on-auth command failed:', c, e.message); }
      }
    }, 300);
  }
});
server.on('notify', (n) => {
  console.log(`[notify] source=${n.source} error=${n.error} data=${n.data.toString('hex')}`);
});
server.on('heartbeat', () => log('heartbeat'));
server.on('error', (e) => console.error('[server error]', e.message));

(async () => {
  try {
    const addr = await server.start();
    console.log('\n=== T-Box configuration hints ===');
    console.log(`rootkey.conf (write exactly 64 hex chars, no newline): ${server.rootkeyHex}`);
    console.log(`rootkey -> AES key: ${server.rootkeyKey.toString('hex')}`);
    if (args['our-host'] || args['our-ip']) {
      const host = args['our-host'] || '';
      const ip = args['our-ip'] || '';
      const port = String(args['our-port'] || 1088);
      console.log('\n[remote]  (telematics.ini values, encrypted with HSAEYZ20H5000000)');
      if (host) console.log(`server = ${P.encryptTelematicsValue(host)}`);
      if (ip) console.log(`ip = ${P.encryptTelematicsValue(ip)}`);
      console.log(`port = ${P.encryptTelematicsValue(port)}`);
    console.log('Use tbox/legacy-js/tbox_telematics_crypt.js set to patch a copy of telematics.ini.');
    }
    if (process.stdin.isTTY) {
      console.log('\nType commands (lock, unlock, trunk, find, ac_on, ac_temp 24, tlv 1,1, status, quit):');
      process.stdin.setEncoding('utf8');
      process.stdin.on('data', (line) => {
        const s = line.trim();
        if (!s) return;
        if (s === 'quit' || s === 'exit') { server.stop().then(() => process.exit(0)); return; }
        if (s === 'status') { console.log(JSON.stringify({ state: server.state, vehicle: server.vehicle, lastNotify: server.lastNotify }, null, 2)); return; }
        try {
          if (s.startsWith('tlv ')) {
            const pairs = s.slice(4).trim().split(/\s+/).map((x) => x.split(',').map(Number));
            server.sendRtCtrl(pairs);
          } else if (s === 'cond') {
            server.sendCondBaseQuery();
          } else if (s.startsWith('rtset ')) {
            const pairs = s.slice(6).trim().split(/\s+/).map((x) => x.split(',').map(Number));
            server.sendRtSet(pairs);
          } else {
            const [name, val] = s.split(/\s+/);
            server.sendCommand(name, val == null ? 1 : Number(val));
          }
        } catch (e) { console.error('command error:', e.message); }
      });
    } else {
      // Keep running as a daemon.
      process.stdin.resume();
    }
  } catch (e) {
    console.error('start failed:', e.stack || e.message);
    process.exit(1);
  }
})();

process.on('SIGINT', async () => { console.log('\nstopping...'); await server.stop(); process.exit(0); });
process.on('SIGTERM', async () => { await server.stop(); process.exit(0); });
