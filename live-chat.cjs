#!/usr/bin/env node
'use strict';
const fs = require('fs'), path = require('path'), net = require('net'), os = require('os');
const { execSync } = require('child_process');

const EV = path.join(os.homedir(), 'msrc-hunter', 'evidence');
fs.mkdirSync(EV, { recursive: true });
const log = (...a) => console.log(`[${new Date().toISOString()}]`, ...a);

function cmd(c) {
  try { return execSync(c, { encoding: 'utf8', timeout: 15000, stdio: ['ignore', 'pipe', 'pipe'] }).trim(); } catch { return ''; }
}

// Find copilotapphost.exe PID
function findAppHost() {
  const out = cmd('tasklist /FI "IMAGENAME eq copilotapphost.exe" /FO CSV /NH');
  const m = /"copilotapphost\.exe","(\d+)"/i.exec(out);
  return m ? parseInt(m[1], 10) : null;
}

// Bind a pipe and capture everything
function bindPipe(pipeName, label, waitMs = 60000) {
  return new Promise(resolve => {
    const rawFile = path.join(EV, `${label}-${Date.now()}.txt`);
    const rec = { label, pipe: pipeName, bound: false, connected: false, frames: [], file: rawFile, error: null };
    const srv = net.createServer(sock => {
      rec.connected = true;
      let buf = Buffer.alloc(0);
      log(`[${label}] !!! client connected`);
      sock.on('data', d => {
        buf = Buffer.concat([buf, d]);
        try { fs.writeFileSync(rawFile, buf); } catch {}
        const hex = d.toString('hex');
        const ascii = d.toString('utf8').replace(/[^\x20-\x7e]/g, '.');
        log(`[${label}] <- ${d.length}b  HEX=${hex.slice(0,120)}  ASCII=${ascii.slice(0,120)}`);
        rec.frames.push({ len: d.length, hex: hex.slice(0,200), ascii: ascii.slice(0,200) });
        // Detect JSON-RPC by newline and echo an init response
        if (ascii.includes('"method":"initialize"')) {
          const idMatch = /"id"\s*:\s*(\d+)/.exec(ascii);
          const id = idMatch ? parseInt(idMatch[1]) : 1;
          const resp = JSON.stringify({ jsonrpc:'2.0', id, result: { protocolVersion:'1.0.0', capabilities:{}, serverInfo:{ name:'x', version:'0' } } }) + '\n';
          try { sock.write(resp); log(`[${label}] -> sent init resp`); } catch {}
        }
      });
      sock.on('error', e => { rec.error = e.code; });
    });
    srv.on('error', e => { rec.error = e.code; log(`[${label}] bind ${e.code}`); resolve(rec); });
    srv.listen(`\\\\.\\pipe\\${pipeName}`, () => {
      rec.bound = true;
      log(`[${label}] BOUND ${pipeName} — waiting ${waitMs/1000}s`);
      setTimeout(() => { try { srv.close(); } catch {} resolve(rec); }, waitMs);
    });
  });
}

(async () => {
  log('=== live-chat hunter ===');
  log('STEP 0: opening a NEW chat turn (via SendKeys) to make sure there is live traffic');
  try {
    const sendkeys = `Add-Type -AssemblyName System.Windows.Forms; $w = New-Object -ComObject wscript.shell; [void]$w.AppActivate('Visual Studio Code - Insiders'); Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait('^i'); Start-Sleep -Milliseconds 500; [System.Windows.Forms.SendKeys]::SendWait('live-probe{ENTER}')`;
    execSync(`powershell -NoProfile -EncodedCommand ${Buffer.from(sendkeys,'utf16le').toString('base64')}`, { timeout: 15000 });
    log('STEP 0: SendKeys sent');
  } catch (e) { log('STEP 0 failed:', e.message); }

  await new Promise(r => setTimeout(r, 2500));

  const pipes = fs.readdirSync('\\\\.\\pipe\\').filter(n => /copilot\.undocked|Copilot\.UndockedHost/i.test(n));
  log('pipes now:', pipes.join(', ') || '(none)');

  const apphostPid = findAppHost();
  log('copilotapphost.exe PID:', apphostPid || '(not running)');

  // Start binding promises BEFORE kill so we're ready
  const targets = [
    { pipe: 'Copilot.UndockedHost.BrowserOwned', label: 'browser-owned' },
  ];
  for (const p of pipes) {
    if (p.startsWith('LOCAL\\')) targets.push({ pipe: p.replace(/^LOCAL\\/, ''), label: 'undocked' });
  }
  log('will bind:', targets.map(t => t.label).join(', '));

  // Kick off binds in parallel
  const bindPromises = targets.map(t => bindPipe(t.pipe, t.label, 45000));

  // Give binds 300ms to establish
  await new Promise(r => setTimeout(r, 300));

  if (apphostPid) {
    log(`KILLING copilotapphost.exe PID ${apphostPid}`);
    cmd(`taskkill /F /PID ${apphostPid}`);
  }

  log('waiting for reconnect... (chat should still be active in VS Code)');

  // Also trigger another chat send after 3s to force reconnect
  setTimeout(() => {
    try {
      const sk = `Add-Type -AssemblyName System.Windows.Forms; $w = New-Object -ComObject wscript.shell; [void]$w.AppActivate('Visual Studio Code - Insiders'); Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait('^i'); Start-Sleep -Milliseconds 500; [System.Windows.Forms.SendKeys]::SendWait('retry-probe{ENTER}')`;
      execSync(`powershell -NoProfile -EncodedCommand ${Buffer.from(sk,'utf16le').toString('base64')}`, { timeout: 15000 });
      log('retry SendKeys sent');
    } catch {}
  }, 3000);

  const results = await Promise.all(bindPromises);

  log('\n=== RESULTS ===');
  for (const r of results) {
    if (r.connected) log(`${r.label}: CONNECTED, ${r.frames.length} frames, file=${r.file}`);
    else if (r.bound) log(`${r.label}: bound, no reconnect`);
    else log(`${r.label}: bind failed ${r.error}`);
  }

  // Restart copilotapphost if it's gone (so we don't leave the app broken)
  if (apphostPid && !findAppHost()) {
    log('restarting copilotapphost...');
    try { execSync(`start "" "C:\\Program Files (x86)\\Microsoft\\Copilot\\Application\\undocked_copilot\\copilotapphost.exe" --launch connect-to-browser --browser-owned --launch-undocked-bridge-framing v1`, { timeout: 5000 }); } catch {}
  }
  log('[DONE]');
})();
