# VS Code Insiders Copilot Agent Host — local attack surface analysis

**Captured:** 2026-10-19T06:48:39.901Z
**Machine:** SnackysLaptop
**VS Code Insiders:** 1.143.0-insider
**Windows:** 10.0.26200.0

## 1. Named pipe squatting (`copilot.undocked`)
- Target pipe: `LOCAL\copilot.undocked.1.e4807b60f6574aefb31a3f8c5c15db06`
- Connected: false
- JSON-RPC messages captured: 0
- Evidence: `C:\Users\beebe\msrc-hunter\evidence\squat-1792392520278.bin`

## 2. copilot-runtime.exe pipes
- `LOCAL\copilot.undocked.1.e4807b60f6574aefb31a3f8c5c15db06`
- `Copilot.UndockedHost.BrowserOwned`

## 3. BYOK port races
- :49671 (pid 5628) — bound=false auth=absent path=—
- :42050 (pid 25484) — bound=false auth=absent path=—
- :60280 (pid 33844) — bound=false auth=absent path=—
- :58352 (pid 30036) — bound=false auth=absent path=—
- :52523 (pid 14408) — bound=false auth=absent path=—
- :52522 (pid 31980) — bound=false auth=absent path=—

## 4. SSH forwards
- PID 22612: "C:\Program Files\OpenSSH\ssh.exe" pc
- PID 26912: "C:\Program Files\OpenSSH\ssh.exe" pc
- PID 14408: "C:\Program Files\OpenSSH\ssh.exe"  -T -D 52523 "awrawr-pc" sh
- PID 30036: "C:\Program Files\OpenSSH\ssh.exe"  -T -L 127.0.0.1:58352:/tmp/code-insiders-a0d1edd9-b0d6-490d-91c4-4e249993a7ea "awrawr-pc" sh

## Evidence files

