#!/usr/bin/env node
// T-Box telematics*.ini server/ip/port codec.
// AES-128-ECB, zero padding (NUL terminated), Base64; key is hardcoded in Telematics
// at .data: "HSAEYZ20H5000000" (vaddr 0xb3008 / file offset 0xb2008 in the 2024-01-05 package).
//
// Usage:
//   node tbox_telematics_crypt.js decrypt <file.ini>
//   node tbox_telematics_crypt.js encrypt <server> <ip> <port>
//   node tbox_telematics_crypt.js set <file.ini> <server> <ip> <port> [out.ini]
//
// For a non-prod environment, pass the matching files (telematicsSIT.ini / telematicsUAT.ini)
// with the same key.
const fs = require('fs');
const crypto = require('crypto');

const KEY = Buffer.from('HSAEYZ20H5000000', 'utf8'); // 16 bytes
const FIELDS = ['server', 'ip', 'port'];

function enc(str) {
  const raw = Buffer.from(str, 'utf8');
  const n = Math.ceil((raw.length + 1) / 16) * 16;
  const p = Buffer.alloc(n);
  raw.copy(p);
  const c = crypto.createCipheriv('aes-128-ecb', KEY, null);
  c.setAutoPadding(false);
  return Buffer.concat([c.update(p), c.final()]).toString('base64');
}

function dec(b64) {
  const c = Buffer.from(b64, 'base64');
  const d = crypto.createDecipheriv('aes-128-ecb', KEY, null);
  d.setAutoPadding(false);
  let o = Buffer.concat([d.update(c), d.final()]);
  const z = o.indexOf(0);
  if (z >= 0) o = o.subarray(0, z);
  return o.toString('utf8');
}

function readIni(file) {
  const out = {};
  const text = fs.readFileSync(file, 'utf8');
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(server|ip|port)\s*=\s*(.+?)\s*$/);
    if (m) out[m[1]] = m[2];
  }
  return { text, values: out };
}

const cmd = process.argv[2];
if (cmd === 'decrypt') {
  const { values } = readIni(process.argv[3]);
  for (const k of FIELDS) {
    if (values[k]) console.log(`${k} = ${dec(values[k])}`);
  }
} else if (cmd === 'encrypt') {
  const [server, ip, port] = process.argv.slice(3);
  if (!server || !ip || !port) {
    console.error('usage: encrypt <server> <ip> <port>');
    process.exit(2);
  }
  console.log(`server = ${enc(server)}`);
  console.log(`ip = ${enc(ip)}`);
  console.log(`port = ${enc(port)}`);
} else if (cmd === 'set') {
  const [file, server, ip, port, out] = process.argv.slice(3);
  if (!file || !server || !ip || !port) {
    console.error('usage: set <file.ini> <server> <ip> <port> [out.ini]');
    process.exit(2);
  }
  const { text } = readIni(file);
  const repl = { server: enc(server), ip: enc(ip), port: enc(port) };
  const next = text.replace(/^(\s*)(server|ip|port)(\s*=\s*).+$/gm, (line, a, k, b) => {
    return a + k + b + repl[k];
  });
  const target = out || file;
  fs.writeFileSync(target, next, 'utf8');
  console.log(`wrote ${target}`);
} else {
  console.error('usage: decrypt <ini> | encrypt <server> <ip> <port> | set <ini> <server> <ip> <port> [out]');
  process.exit(2);
}
