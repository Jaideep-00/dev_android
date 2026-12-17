# DevChat

Local-first, end-to-end encrypted peer-to-peer developer collaboration app for Android (Tauri 2 + Rust).

## Overview

DevChat enables engineering teams and classroom labs to message, share files, and exchange code over a local network without cloud accounts or central servers. Built with React, TypeScript, Tauri 2, and Rust, it keeps identities, keys, and message history encrypted on your device.

## Key Features

- **End-to-end encrypted messaging:** Encrypts rooms with AES-256-GCM bound to per-room epochs, signs every message with ECDSA P-256 device keys, and distributes room keys via ECDH P-256 + HKDF-SHA256.
- **LAN discovery and invites:** Connects peers over UDP port `41739` using mDNS, UDP broadcast, or permanent **Host DevChat ID** lookup via content-blind rendezvous (with optional developer-only socket override), backed by expiring invite codes, QR codes, and host fingerprints.
- **Encrypted file and preview sharing:** Transfers files up to `100 MiB` in `24 KiB` encrypted chunks, supports code snippets and pinned messages, and shares scoped `127.0.0.1` localhost previews only with peer approval.
- **Room controls and Lab Mode:** Supports up to 50 room members, key rotation on member removal or emergency re-key, signed TXT/JSON transcript exports, and Lab Mode announcements and assignment submissions.
- **Local storage and backups:** Seals the SQLite (`devchat.db`) vault (`workspace_state`) with Android Keystore AES-256-GCM (`DevChatVaultKey_v1`), indexes searchable history with SQLite FTS5, warns locally before sending secrets or sensitive filenames, and exports PBKDF2-SHA256 + AES-256-GCM encrypted backups.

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

Install a signed release APK (`app-arm64-release.apk` or `app-universal-release.apk`, built out of source control via `scripts/build-android-apk.ps1 -Profile release`):

1. Copy the APK to the device and enable *Install unknown apps* for your file manager.
2. Install the APK (minimum Android 7.0 / API 24), then grant camera permission for QR invitations.
3. Allow LAN discovery when prompted; DevChat uses UDP port `41739` on the local network.

### Building the APK from source

Prerequisites: Java 21, Android SDK (platform 36, build-tools), Android NDK r27+, and the
`aarch64-linux-android` Rust target (`rustup target add aarch64-linux-android`).

```powershell
npm ci
npx tauri android build --target aarch64 --apk
```

Release signing reads `keystore.properties` at the repository root (gitignored; contains
`storeFile`, `storePassword`, `keyAlias`, `keyPassword`). Create the keystore once with
`keytool -genkeypair -keystore devchat-release-2026.jks -alias devchat -keyalg RSA -keysize 4096
-validity 10000` and keep both files private - the same identity must sign every future update.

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

1. Build a signed release APK locally using `.\scripts\build-android-apk.ps1 -Profile release` (with your private `keystore.properties` or `DEVCHAT_ANDROID_*` environment variables outside git; see `docs/RELEASE_SIGNING_MIGRATION.md` if migrating from an older build).
2. Enable *Install unknown apps* for your file manager, install the APK, and grant camera permission for QR invitations.
3. See `docs/RELEASE_SIGNING_MIGRATION.md` and `src-tauri/android-overlay/app/build.gradle.kts` for Android release signing and verification details.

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
- `QuinnTransport` (QUIC via Quinn/rustls, STUN reflexive discovery, coordinated UDP hole punching, optional UDP TURN fallback, LAN UDP/TCP, and the Rust incoming verifier) is compiled directly into the Android native libraries (`aarch64-linux-android`, `x86_64-linux-android`); Windows and Android interoperate on the same wire protocol.
- Physical multi-device verification (two-router WAN, dual-NAT, carrier CGNAT, and real Android hardware QR/Wi-Fi switching) must be verified on real devices in those environments and is not claimed from automated localhost tests alone.

## Documentation

- [Installation, Upgrades & Troubleshooting](docs/INSTALLATION_AND_UPGRADE.md)
- [Backup & Disaster Recovery](docs/BACKUP_AND_RECOVERY.md)
- [Security & Privacy Architecture](docs/SECURITY_AND_PRIVACY.md)
