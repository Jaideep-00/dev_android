# Installation, Upgrades & Troubleshooting (`DevChat 1.0.0`)

## 1. System Requirements

- **Operating System:** Windows 10 or Windows 11 (x64)
- **Runtime:** Microsoft Edge WebView2 Runtime (embedded bootstrapper configured in `src-tauri/tauri.conf.json`)
- **Network:** Local area network (Wi-Fi or Ethernet) permitting UDP traffic on port `41739` (`DEVCHAT_LAN_UDP_PORT`) between peers

## 2. Building & Installing from Source

1. Install dependencies and verify frontend/Rust suites:

```powershell
npm install
npm run lint
npm test
cargo test --workspace
```

2. Build Windows installer bundles (NSIS `.exe` and WiX `.msi`) or standalone release executable:

```powershell
# Full Windows installer bundles (requires cached/online NSIS & WiX tools)
npm run tauri:build

# Standalone release desktop executable without installer packaging
npm run tauri:build -- --no-bundle
```

3. Build the companion terminal CLI (`devchat-cli`):

```powershell
cargo build --release --bin devchat-cli
```

Usage (requires the desktop application running for the active user account):

```powershell
devchat-cli send --room "<room-id-or-name>" --file ".\path\to\artifact.patch"
```

The CLI authenticates over loopback (`127.0.0.1`) using the token stored in `%LOCALAPPDATA%\DevChat\cli-bridge.json` and stages the file in the desktop UI for explicit user review and confirmation.

## 3. Safe Upgrade Process

1. **Before upgrading:** Open **Settings -> Identity Backup** inside DevChat and export a passphrase-protected `.json` identity backup (`devchat-identity-backup-v2`).
2. **Close running instances:** Quit DevChat so SQLite WAL/SHM journals flush cleanly to `%LOCALAPPDATA%\DevChat\devchat.sqlite3`.
3. **Install the new version:** Install the new `1.0.0+` installer or replace `devchat-desktop.exe` and `devchat-cli.exe` together so IPC and bridge contracts remain aligned.
4. **Post-upgrade check:** Launch DevChat and confirm your display name, rooms, and key epochs load cleanly. Local DPAPI encryption binds `devchat.sqlite3` to the current Windows user profile on the same machine.

## 4. Troubleshooting

| Symptom | Cause & Resolution |
|---|---|
| Peers on the same LAN do not appear | Confirm both machines are on the same subnet with Windows Firewall set to Private network or allowing inbound/outbound UDP `41739`. Disable conflicting VPN/virtual adapters or inspect network diagnostics inside DevChat (`Ctrl+K` -> Diagnostics). |
| `devchat-cli` says desktop bridge unavailable | Launch `devchat-desktop.exe` first so it writes `%LOCALAPPDATA%\DevChat\cli-bridge.json` and listens on `127.0.0.1`. Verify `--room` matches a room where you are an active member. |
| Workspace save fails near size limit | Native workspace JSON storage enforces a strict `16 MiB` limit (`MAX_WORKSPACE_JSON_BYTES`) and preserves the prior database commit if exceeded. Archive/leave inactive rooms or move large artifacts to encrypted file transfers rather than text blobs. |
| NSIS / MSI bundling fails offline | Installers require NSIS/WiX toolchains cached locally or internet access. Use `npm run tauri:build -- --no-bundle` when distributing or testing `target\release\devchat-desktop.exe` directly offline. |
