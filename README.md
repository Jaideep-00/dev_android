# DevChat

Local-first, end-to-end encrypted LAN developer collaboration desktop app for Windows.

## Overview

DevChat enables engineering teams and classroom labs to message, share files, and exchange code over a local network without cloud accounts or central servers. Built with React, TypeScript, Tauri 2, and Rust, it keeps identities, keys, and message history encrypted on your device.

## Key Features

- **End-to-end encrypted messaging:** Encrypts rooms with AES-256-GCM bound to per-room epochs, signs every message with ECDSA P-256 device keys, and distributes room keys via ECDH P-256 + HKDF-SHA256.
- **LAN discovery and invites:** Connects peers over UDP port `41739` using mDNS, UDP broadcast, or manual IP/port entry, backed by expiring invite codes, QR codes, and host fingerprints.
- **Encrypted file and preview sharing:** Transfers files up to `100 MiB` in `24 KiB` encrypted chunks, supports code snippets and pinned messages, and shares scoped `127.0.0.1` localhost previews only with peer approval.
- **Room controls and Lab Mode:** Supports up to 50 room members, key rotation on member removal or emergency re-key, signed TXT/JSON transcript exports, and Lab Mode announcements and assignment submissions.
- **Local storage and backups:** Seals the SQLite FTS5 vault with Windows DPAPI (`%LOCALAPPDATA%\DevChat\devchat.sqlite3`), warns locally before sending secrets or sensitive filenames, and exports PBKDF2-SHA256 + AES-256-GCM backups.

## Screenshots

### Main Interface and Chat Room
![DevChat main chat room](docs/screenshots/chat-room.png)

### Room Management
![DevChat room management](docs/screenshots/room-management.png)

### Security and Identity
![DevChat security and identity](docs/screenshots/security-identity.png)

### Settings
![DevChat settings](docs/screenshots/settings.png)

## Installation

Download the latest Windows installer (`DevChat_*_x64-setup.exe` or `DevChat_*_x64_en-US.msi`) from [GitHub Releases](https://github.com/Jaideep-00/dev/releases).

1. Run the installer on Windows 10 or Windows 11 (x64); the Edge WebView2 bootstrapper installs WebView2 automatically if missing.
2. Launch **DevChat** and allow **UDP port `41739`** on **Private** networks when prompted by Windows Defender Firewall.
3. For upgrade steps and firewall troubleshooting, see the [Installation & Upgrade Guide](docs/INSTALLATION_AND_UPGRADE.md).

## Build from Source

```powershell
git clone https://github.com/Jaideep-00/dev.git
cd dev
npm ci
npm run tauri:build
```

For local desktop development or running tests, run `npm run tauri:dev`, `npm test`, and `cargo test --workspace`.

## Requirements

- **OS:** Windows 10 or Windows 11 (64-bit) with Microsoft Edge WebView2 Runtime
- **Node.js:** Node.js 18+ and npm
- **Rust:** Stable toolchain (`x86_64-pc-windows-msvc`) via `rustup`
- **Build Tools:** Visual Studio Build Tools 2022 with **Desktop development with C++**


## Cross-Network Messaging

DevChat also connects peers on different networks without any DevChat-operated backend:

1. **LAN direct** (preferred): UDP/TCP on the local network.
2. **Direct P2P over the internet**: QUIC (via Quinn) to STUN-reflexive addresses, when NAT and firewall conditions permit hole punching.
3. **TURN relay** (optional, user-configured): RFC 5766 TURN over UDP. Configure one or more `turn:host:port?username=...&password=...` URLs in **Security & Diagnostics -> Relay**. Servers are tried in order with bounded timeouts; the allocation is refreshed automatically and re-established after network changes.
4. **Peer relay** (optional): a one-hop forward through an eligible desktop room member. Relays only ever forward opaque encrypted packets; a signed receipt reports whether the relay forwarded, queued, or failed - it is never treated as delivery. Only the recipient's authenticated acknowledgement marks a message delivered.

### NAT limitations (honest)

- Direct P2P requires NAT/firewall conditions that permit UDP hole punching. Symmetric NATs, carrier-grade NAT, and networks that block UDP between peers will prevent direct connections.
- When direct paths fail, DevChat falls back to a configured TURN server; without one, cross-network delivery depends on peer relay or stays offline. Messages remain queued locally and retry automatically.
- LAN discovery needs multicast/broadcast allowed on the Wi-Fi network (many corporate and guest networks block it).
- The optional rendezvous server is a stateless, content-blind directory: it stores only signed, expiring connection hints and never sees plaintext, keys, or message bodies.

### TURN configuration notes

- URLs use the form `turn:host:port?username=USER&password=PASS` (`turn:` = UDP; `turns:` TLS is not dialed by the current transport).
- Hostnames are resolved via DNS; IPv4 is preferred, IPv6 literals are accepted.
- Configure coturn or any RFC 5766-compatible server with the long-term-credential mechanism enabled.
- Credentials are never logged; relayed candidates are advertised only while an allocation is live.

## Android

The Android app lives in [Jaideep-00/dev_android](https://github.com/Jaideep-00/dev_android) and shares the same TypeScript engine and protocol. Install the signed APK:

1. Build or download `DevChat-Android-Signed.apk`.
2. Enable *Install unknown apps* for your file manager, install the APK, and grant camera permission for QR invitations.
3. See `docs/CROSS_NETWORK_P2P_ARCHITECTURE.md` for the Android transport status and known platform limitations (Quinn/NDK).

## Build & test commands

| Command | Purpose |
| --- | --- |
| `npm ci` | Install frontend dependencies |
| `npm run tauri:dev` | Run the desktop app in dev mode |
| `npm run tauri:build` | Build the Windows installer |
| `npm test` | Run the frontend/engine test suite (Vitest) |
| `npm run lint` | TypeScript type check |
| `cargo test --workspace` | Run all Rust crate tests |
| `cargo run -p devchat-net --bin devchat-rendezvous -- --bind 0.0.0.0:8443 --tls-cert <pem> --tls-key <pem>` | Run the optional stateless rendezvous directory |

## Known limitations

- Cross-network P2P depends on NAT behavior; some network pairs cannot connect directly even with TURN unavailable.
- TURN is UDP-only today (`turn:`); `turns:` (TLS) and TCP relay allocations are not implemented.
- Quinn/QUIC is not yet compiled for Android (requires the Android NDK C toolchain for `ring`); Android currently uses the LAN transport with the shared engine.
- Physical multi-device verification (two-router WAN, dual-NAT, coturn) has not been performed by the developers in this environment; the automated test suite covers the protocol logic.

## Documentation

- [Installation, Upgrades & Troubleshooting](docs/INSTALLATION_AND_UPGRADE.md)
- [Backup & Disaster Recovery](docs/BACKUP_AND_RECOVERY.md)
- [Security & Privacy Architecture](docs/SECURITY_AND_PRIVACY.md)
