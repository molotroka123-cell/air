# Bossman Air v4.0 — Installation, Autostart & Uninstall Guide

## 1. Per-Device Enrollment (No Shared Tokens!)
On your Secure Broker host (or Master provisioning console):
```bash
python -m bossman_air enroll --state-dir <broker_state_dir> --device-id my-laptop-01 --role worker --label "Owner Laptop"
```
Copy the returned one-time `device_secret` (`ba4_...`) into a private `worker_config.json` (based on `installers/config.worker.template.json`). Never commit or publicly host `worker_config.json`.

## 2. Install & Autostart (Explicit Owner Consent)
- **Default mode on startup:** `STANDBY` (`0` compute processes, `<0.5%` CPU, `<100 MB` RAM, `0%` GPU).
- **Connection splash:** On successful connection to Broker, displays `bossman_air/assets/connect_splash.png` centered for **2.0 seconds** and closes automatically (disable via `--no-splash` or `"show_splash_on_connect": false`).

### Windows (PowerShell — Least Privilege Task Scheduler, No Admin Needed)
```powershell
# Install only (manual launch)
.\installers\install_windows.ps1 -Install -ConfigPath .\worker_config.json

# Install + Enable verified autostart after reboot (explicit consent)
.\installers\install_windows.ps1 -Install -ConfigPath .\worker_config.json -EnableAutostart

# Disable autostart permanently (will NEVER self-resurrect!)
.\installers\install_windows.ps1 -DisableAutostart

# Complete clean uninstall
.\installers\install_windows.ps1 -Uninstall
```

### macOS (`launchd` User Agent)
```bash
# Install (+ set BOSSMAN_ENABLE_AUTOSTART=1 for explicit autostart consent)
BOSSMAN_ENABLE_AUTOSTART=1 ./installers/install_macos.sh install ./worker_config.json

# Disable autostart / Uninstall
./installers/install_macos.sh disable-autostart
./installers/install_macos.sh uninstall
```

### Linux (`systemd --user` with `NoNewPrivileges=true` & `CPUQuota=75%`)
```bash
BOSSMAN_ENABLE_AUTOSTART=1 ./installers/install_linux.sh install ./worker_config.json
./installers/install_linux.sh disable-autostart
./installers/install_linux.sh uninstall
```

## 3. Local Owner Controls (Always Override Master)
Open `http://127.0.0.1:8791` on the Worker device:
- **Pause / Resume / Stop / Change Mode (`STANDBY`, `ECO`, `BALANCED`, `TURBO`, `AUTONOMOUS`)** — CSRF-protected, zero secrets in `/state`.
- Local Pause or Stop **always overrides** any remote command from Master.
