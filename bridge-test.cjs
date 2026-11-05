#!/usr/bin/env node
'use strict';
const fs = require('fs'), path = require('path'), net = require('net'), os = require('os');
const { execSync } = require('child_process');
const EV = path.join(os.homedir(), 'msrc-hunter', 'evidence');
fs.mkdirSync(EV, { recursive: true });
const log = (...a) => console.log(`[${new Date().toISOString()}]`, ...a);
const psB64 = (c) => execSync(`powershell -NoProfile -EncodedCommand ${Buffer.from(c,'utf16le').toString('base64')}`, { encoding: 'utf8', timeout: 15000 }).trim();

// 1. Get the REAL SID (never actually tested before)
function getSid() {
  try { return execSync('whoami /user /fo csv /nh', { encoding: 'utf8' }).trim().split(',').pop().replace(/"/g, '').trim(); }
  catch { return null; }
}

// 2. Get Copilot app's own storage / install id
function copilotStorage() {
  const base = 'C:\\Users\\beebe\\AppData\\Local\\Microsoft\\Copilot\\User Data';
  const out = {};
  try { out.localState = fs.readFileSync(path.join(base, 'Local State'), 'utf8').slice(0, 1000); } catch {}
  try { out.preferences = fs.readFileSync(path.join(base, 'Default', 'Preferences'), 'utf8').slice(0, 500); } catch {}
  return out;
}

// 3. Re-test hash candidates INCLUDING sid and copilot-specific values
function testHash() {
  const pipes = fs.readdirSync('\\\\.\\pipe\\').filter(n => /copilot\.undocked/i.test(n));
  if (!pipes.length) return { error: 'no pipe' };
  const m = /copilot\.undocked\.(\d+)\.([0-9a-f]+)/.exec(pipes[0]);
  if (!m) return { error: 'parse' };
  const hash = m[2];
  log(`[HASH] target ${hash} (${hash.length*4} bits)`);

  const sid = getSid();
  log(`[HASH] real SID: ${sid || 'NOT READ'}`);

  const cands = {
    sid: sid || '',
    sidUpper: (sid || '').toUpperCase(),
    sidLower: (sid || '').toLowerCase(),
    copilotLocalState: JSON.stringify(copilotStorage()),
    whoami: execSync('whoami', { encoding: 'utf8' }).trim(),
    userProfile: process.env.USERPROFILE || '',
    appdata: process.env.APPDATA || '',
    localappdata: process.env.LOCALAPPDATA || '',
    temp: process.env.TEMP || '',
    path: process.env.PATH || '',
  };
  // also try common concatenations
  const host = os.hostname();
  const user = os.userInfo().username;
  cands.hostUser = host + user;
  cands.userHost = user + host;
  cands.hostVer = host + '1';
  cands.verHost = '1' + host;
  cands.sidVer = (sid || '') + '1';
  cands.verSid = '1' + (sid || '');
  cands.exePath = 'C:\\Program Files (x86)\\Microsoft\\Copilot\\Application\\undocked_copilot\\copilotapphost.exe';

  const crypto = require('crypto');
  for (const [k, v] of Object.entries(cands)) {
    if (!v) continue;
    for (const algo of ['md5', 'sha1', 'sha256', 'sha512']) {
      const h = crypto.createHash(algo).update(String(v)).digest('hex');
      if (h === hash) { log(`[HASH] !!! MATCH: ${k} (${algo}) = ${v}`); return { match: true, k, algo, v }; }
      if (h.slice(0, hash.length) === hash) { log(`[HASH] !!! TRUNC MATCH: ${k} (${algo})`); return { match: true, k, algo: algo+'-trunc' }; }
    }
  }
  log(`[HASH] no match in ${Object.keys(cands).length} candidates`);
  return { match: false };
}

// 4. Connect to Copilot.UndockedHost.BrowserOwned as a client, capture every byte
function probeBridge(pipeName, payload, waitMs = 3000) {
  return new Promise(resolve => {
    const rawFile = path.join(EV, `bridge-${Date.now()}.txt`);
    const rec = { pipe: pipeName, payload, connected: false, bytes: [], file: rawFile, error: null };
    const sock = net.connect(`\\\\.\\pipe\\${pipeName}`);
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => { try { sock.destroy(); } catch {}; resolve(rec); }, waitMs);
    sock.on('connect', () => {
      rec.connected = true;
      log(`[BRIDGE] connected to ${pipeName}`);
      if (payload) { sock.write(payload); log(`[BRIDGE] sent ${payload.length}b`); }
    });
    sock.on('data', d => {
      buf = Buffer.concat([buf, d]);
      rec.bytes.push(d.toString('hex').slice(0, 200));
      fs.writeFileSync(rawFile, buf);
      log(`[BRIDGE] <- ${d.length}b: ${d.toString('utf8').slice(0, 300).replace(/\n/g,'\\n')}`);
    });
    sock.on('error', e => { rec.error = e.code; log(`[BRIDGE] err ${e.code}`); clearTimeout(timer); resolve(rec); });
    sock.on('close', () => { clearTimeout(timer); log(`[BRIDGE] closed, ${buf.length}b total`); resolve(rec); });
  });
}

(async () => {
  log('=== bridge-test ===');
  const hashRes = testHash();
  log('[HASH-RESULT]', JSON.stringify(hashRes));

  const browserOwned = 'Copilot.UndockedHost.BrowserOwned';
  const undockedPipe = fs.readdirSync('\\\\.\\pipe\\').find(n => /copilot\.undocked/i.test(n));
  const undockedShort = undockedPipe ? undockedPipe.replace(/^LOCAL\\/,'') : null;

  // Test 1: connect and send nothing, see if server initiates
  log('\n[TEST 1] connect-only (no payload)');
  const t1 = await probeBridge(browserOwned, null, 2000);
  log('[T1]', JSON.stringify({ connected: t1.connected, bytes: t1.bytes.length, error: t1.error }));

  // Test 2: connect and send JSON-RPC initialize
  log('\n[TEST 2] connect + JSON-RPC initialize');
  const t2 = await probeBridge(browserOwned, JSON.stringify({ jsonrpc:'2.0', id:1, method:'initialize', params:{ protocolVersion:'1.0.0', capabilities:{}, clientInfo:{ name:'probe', version:'0' } } }) + '\n');
  log('[T2]', JSON.stringify({ connected: t2.connected, bytes: t2.bytes.length, error: t2.error }));

  // Test 3: 4-byte BE length prefix + JSON (common IPC framing)
  log('\n[TEST 3] 4-byte BE length prefix + JSON');
  const json = JSON.stringify({ jsonrpc:'2.0', id:1, method:'initialize', params:{ protocolVersion:'1.0.0', capabilities:{}, clientInfo:{ name:'probe', version:'0' } } });
  const lenBuf = Buffer.alloc(4); lenBuf.writeUInt32BE(Buffer.byteLength(json));
  const framed = Buffer.concat([lenBuf, Buffer.from(json)]);
  const t3 = await probeBridge(browserOwned, framed);
  log('[T3]', JSON.stringify({ connected: t3.connected, bytes: t3.bytes.length, error: t3.error }));

  // Test 4: 4-byte LE length prefix (Windows native)
  log('\n[TEST 4] 4-byte LE length prefix');
  const lenLE = Buffer.alloc(4); lenLE.writeUInt32LE(Buffer.byteLength(json));
  const framedLE = Buffer.concat([lenLE, Buffer.from(json)]);
  const t4 = await probeBridge(browserOwned, framedLE);
  log('[T4]', JSON.stringify({ connected: t4.connected, bytes: t4.bytes.length, error: t4.error }));

  // Test 5: same against the undocked pipe
  if (undockedShort) {
    log('\n[TEST 5] undocked pipe, JSON-RPC + newline');
    const t5 = await probeBridge(undockedShort, JSON.stringify({ jsonrpc:'2.0', id:1, method:'initialize', params:{ protocolVersion:'1.0.0' } }) + '\n');
    log('[T5]', JSON.stringify({ connected: t5.connected, bytes: t5.bytes.length, error: t5.error }));
  }

  log('\n[DONE] — evidence files in', EV);
})();
