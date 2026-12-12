# DevChat — Cross-Network P2P Architecture & Android Readiness Blueprint

This document records the implemented cross-network P2P architecture across `crates/devchat-core`, `crates/devchat-crypto`, `crates/devchat-store`, `crates/devchat-net`, `src-tauri`, and `src/engine/`, together with the Android readiness verification and test matrix.

---

## 1. Hybrid Transport Stack & Connection Priority

DevChat preserves existing local LAN communication independently while adding **`devchat-quinn`** (pure-Rust `quinn` QUIC) for cross-network encrypted connectivity. Iroh is retained **only** inside `devchat-identity` for seed/EndpointId derivation and announcement signing — it no longer carries traffic, NAT traversal, discovery, or relay.

1. **`LanDirect` (`UDP 41739` + `TCP 41740`)**: Default route on the same LAN/Wi-Fi subnet (`LanMeshHandle` supporting both broadcast & unicast IPv4/IPv6 + `BulkTcpHandle` for chunked file transfer).
2. **`DirectIpv6`**: Reported when a QUIC peer is reached over a global IPv6 address (the transport socket is IPv4-only today, so this requires an IPv6 peer address that is already reachable).
3. **`DirectIpv4`**: Quinn QUIC link over a LAN, STUN-reflexive, or hole-punched peer address.
4. **`PeerRelay`** *(Desktop opt-in only)*: Optional 1-hop forwarding of opaque E2E ciphertext via an authorized active desktop room member (`PeerRelayService`). This is the only relay fallback implemented; it ships disabled and is not yet wired to the send path.
5. **`ExternalRelay`** *(TURN, desktop opt-in)*: A user-configured TURN server (`turn:`/`turns:` URL with credentials in `RelayConfig::custom_relay_urls`) is dialed by a built-in RFC 5389/5766 client (`crates/devchat-quinn/src/turn.rs`). The QUIC endpoint socket is wrapped in a TURN-aware `AsyncUdpSocket` (`TurnUdpSocket`): direct datagrams stay on the endpoint socket while traffic to relayed peers is framed as ChannelData through the allocation, with real ChannelBind/permission requests, refresh maintenance, and MESSAGE-INTEGRITY verification of server responses. The allocation's relayed address is advertised as the last candidate so direct paths are always preferred, and a symmetric-NAT fallback re-dials public candidates through the allocation when reflexive paths fail.

`QuinnTransport` discovers its public candidate with an in-process RFC 5389 STUN Binding Request on the exact UDP port Quinn owns. Peer certificates are self-signed with the device Ed25519 identity key, and the client pins the peer key to the rendezvous EndpointId, so an intercepted rendezvous entry cannot impersonate a peer (mutual TLS also gives the server the client EndpointId). On a network change the transport binds a fresh socket, re-runs STUN on it, and rebinds the Quinn endpoint, so a stale pre-change NAT mapping is not advertised indefinitely.

### Connection Coordination & Control Delivery
- **Announce only dialable endpoints.** A rendezvous announcement is published only once the transport reports at least one direct address (LAN interface or STUN-reflexive candidate). An announcement with an empty address list is skipped and retried when the address watcher reports a change, so peers never learn an unusable hint.
- **Hint refresh.** When a peer's cached hint has an EndpointId but no dialable address, `refreshPeerP2pHint` performs one rendezvous lookup per peer per 30 s and merges the returned announcement (EndpointId-pinned) into the directory. Network-change events clear the refresh throttle so discovery runs immediately.
- **Bounded control outbox.** `PendingControlQueue` holds control packets (`have`/`want`/`sync_request`/acks/join accept/reject) that could not be sent yet. Entries are deduplicated per (packet, recipient), capped at 48 entries and 120 s TTL, retried with the shared exponential backoff (max 5 attempts), and replayed when a hello, a rendezvous result, or a `p2p-status` event fills in the hint. Control packets are never dropped just because a hint has not arrived.
- **Bounded connect.** `connect_and_send` tries candidates with a 4 s per-candidate budget and a 12 s total budget, so a stale LAN address cannot block the reachable reflexive candidate.
- **Network-change address refresh.** `reset_paths_on_network_change` drops pooled connections, binds a new UDP socket, re-runs STUN against it (3 s budget), and rebinds the Quinn endpoint before recomputing the candidate list. If STUN or the rebind fails, the previous socket and candidates are kept and only live interface addresses are advertised.
- **Honest path reporting.** A send is reported as P2P only when the transport returned a real `TransportPathKind`; queued or unverified sends are never labelled as relayed.

Path transitions use anti-flapping hysteresis (`PATH_HYSTERESIS_DWELL_MS = 15_000 ms` in `crates/devchat-core/src/transport.rs`): relay connections upgrade immediately once a direct path succeeds, while healthy direct links never thrash unnecessarily.

### Cryptographic & Trust Boundaries
- All chat messages, collaboration ops (`collab_event`), key rotations, and file chunks keep **application-layer ECDSA P-256 signatures + AES-256-GCM encryption** regardless of whether they traverse LAN UDP/TCP, QUIC direct P2P, peer relay, or external relay.
- Neither signaling/rendezvous nodes nor `iroh-relay` / `PeerRelayService` ever receive plaintext message bodies, room keys, join codes, or identity private keys.
- Persistent peer routing is keyed by `AuthorId` / Ed25519 `EndpointId`, never trusting an IP address alone. Member removal calls `disconnectNativeP2pPeer` and removes the peer from `PeerRelayService`.

---

## 2. Stateless TLS Rendezvous Signaling & Invites

- **`crates/devchat-net/src/signaling.rs`**: Implements `SignedPeerAnnouncement` (Ed25519 signed over canonical `(authorId, endpointId, relayUrl, directAddrs, roomTags, issuedAtMs, expiresAtMs, nonce)`), bounded TTL-only `RendezvousDirectory` (in-memory, max `2,048` peers, TTL `<= 10 min`, expiry-aware nonce replay & stale-sequence protection), TLS 1.2/1.3 server serving (`RendezvousServerHandle::start_tls`), and strict certificate/hostname-verified `RendezvousClient` (`rustls` + `webpki-roots` + `rustls-native-certs`).
- **Deployable Service (`crates/devchat-net/src/bin/devchat-rendezvous.rs`)**: Standalone ephemeral signaling binary. Run with native TLS (`cargo run -p devchat-net --bin devchat-rendezvous -- --bind 0.0.0.0:8443 --tls-cert /path/to/fullchain.pem --tls-key /path/to/privkey.pem`) or behind a TLS-terminating reverse proxy (`--bind 127.0.0.1:8787 --allow-reverse-proxy-http`).
- **Desktop Configuration**: Configure the production hostname and port (for example `https://rendezvous.your-domain.example` or `rendezvous.your-domain.example:8443`) in **Security & Diagnostics -> Rendezvous directory**, optionally attach a PEM-encoded private Root CA (still enforcing full X.509 signature, expiry, and SAN hostname checks — verification is never disabled), or supply a deployment default at build/launch time via `DEVCHAT_RENDEZVOUS_SERVER` / `VITE_DEVCHAT_RENDEZVOUS_SERVER`. No rendezvous address is hardcoded in source.
- **QR Invite URIs (`src/engine/qrInvite.ts`)**: Version 1 & Ed25519/ECDSA-signed Version 2 `devchat://join?...` URIs carrying `eid` and optional `relay` hints, rejecting `http://` relay URLs or plaintext key fields.
- **Typed-code discovery (`src/engine/joinCode.ts`, `src/engine/rendezvous.ts`)**: While an invite is open, the owner also announces a blinded `SHA-256("devchat-join-tag:v1:" + canonicalCode)` tag. A joiner who types the 12-character code derives the same tag, resolves the host endpoint through the rendezvous directory, and sends the join request over Quinn. The code itself is never transmitted; only its blinded tag appears on the wire. Join requests optionally carry the requester's `endpointId`/`relayUrl`/`directAddrs` so a host that received the request over LAN can still reply over P2P.
- **Join protocol v2 (SPAKE2, `src/engine/spake2.ts`)**: The legacy v1 HMAC join-code proof (an offline brute-force oracle for sniffers) is replaced by a 4-message SPAKE2 handshake over P-256 (RFC 9382 blinding generators): `join_request` (no password material, `protocolVersions: [2]`) → signed `join_challenge` (fresh host nonce + responder share) → signed `join_auth` (joiner share + confirmation MAC) → `join_accept` (room key wrapped via ECDH + host confirmation MAC). The transcript binds `(roomId, epoch, hostId, joinerId)` and both fresh shares, eliminating offline brute force and cross-room/session replay. v1 peers that still send HMAC proofs remain supported for interoperability.

---

## 3. Adaptive Resource Profiles

Defined identically in `crates/devchat-core/src/transport.rs` and `src/engine/transport.ts`:

| Profile | Max Concurrent Transfers | Chunk Window | Heartbeat Interval | Offline Timeout | Peer Relay Eligible |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `good_network` (Desktop) | `4` | `32` | `12,000 ms` | `40,000 ms` | Yes (opt-in) |
| `weak_or_metered` | `1` | `8` | `20,000 ms` | `65,000 ms` | Never |
| `mobile_battery` | `1` | `12` | `35,000 ms` | `90,000 ms` | Never |

Separate ALPN lanes (`devchat/ctrl/1` for chat/acks/sync/join vs. `devchat/bulk/1` for file chunks) ensure bulk transfers never starve interactive control or chat packets.

---

## 4. Android Readiness Verification & Implementation Plan

### Verified Crate Compilation Results (`aarch64-linux-android`)
- `rustup target add aarch64-linux-android`: Installed cleanly.
- `cargo check -p devchat-core -p devchat-crypto --target aarch64-linux-android`: **Passed** (`devchat-core` and `devchat-crypto` including `SecretVault` compile with zero errors and no Android NDK required).
- `cargo check -p devchat-net --target aarch64-linux-android`: Resolved all Android dependencies (`jni`, `ndk-context`, `rustls-platform-verifier-android`, `netlink-sys`) and stopped strictly on `ring v0.17.14` missing Android NDK C compiler (`ToolNotFound: aarch64-linux-android-clang`), confirming no Windows-only API leakage in `devchat-net`.

### Remaining Platform-Specific Work for Android Phase
1. **Android Keystore `SecretVault` (`crates/devchat-crypto`)**: Implement an Android `SecretVault` adapter calling Android Keystore AES-256-GCM key wrapping via Tauri 2 Kotlin plugin / JNI (replacing `UnsupportedPlatformVault` cleanly for `LocalStore` and `devchat_p2p.key`).
2. **Network Permissions & Multicast Lock (`AndroidManifest.xml` + Kotlin bridge)**:
   - Manifest permissions: `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, conditional `CHANGE_WIFI_MULTICAST_STATE`, conditional `FOREGROUND_SERVICE` + `FOREGROUND_SERVICE_DATA_SYNC`.
   - Acquire `WifiManager.MulticastLock` only while active LAN discovery/invite UI is open; release immediately once connected or backgrounded.
3. **Lifecycle & Wi-Fi <-> Cellular Handoff**: Register `ConnectivityManager.NetworkCallback` to notify `QuinnTransport` on network switches for QUIC path migration without continuous background polling, and pause background LAN sockets during Doze unless an active foreground transfer is running.
4. **QR Camera Scanner**: Add `tauri-plugin-barcode-scanner` (or CameraX Kotlin helper) feeding `parseRoomInviteInput()` in `JoinRoomModal.tsx`.

---

## 5. Cross-Network P2P Test Matrix

> **Historical note:** rows that mention `IrohMeshHandle`, `iroh-relay`, or `iroh::test_utils` describe the pre-Phase-2 transport and are no longer reproducible; the Iroh transport was removed (Iroh is identity-only). The current matrix status is: LAN UDP/TCP and Quinn loopback pass automated tests, STUN discovery and identity pinning have unit tests, **peer relay (`PeerRelayService`) has automated unit tests**, and no physical cross-network/WAN run has been performed.

| # | Scenario | Method / Scope | Expected Result | Status & Evidence |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Two devices on same Wi-Fi | Automated Vitest + Rust UDP/TCP + physical target | `LanDirect` (`41739`/`41740`) stays fastest path | Automated LAN UDP/TCP pass (`vitest` `239/239`, `devchat-net` `13/13`); 2-device physical pending |
| 2 | Two devices on different Wi-Fi networks | Physical multi-router test | Discover via rendezvous/QR & connect P2P | **Not run physically** in single-host environment; covered locally via QUIC loopback |
| 3 | Different routers & public IPs | Physical WAN test | NAT hole-punching or relay fallback | **Not run physically**; QUIC & relay verified locally via loopback |
| 4 | IPv4-only networks | Automated Rust interface/unicast checks + WAN | IPv4 selected cleanly | `is_usable_lan_ipv4` + `send_unicast_json` pass |
| 5 | IPv6-capable networks | Automated Rust safety/unicast unit tests | Global IPv6 prioritized (`DirectIpv6`), fe80/::1 excluded | `is_usable_global_ipv6` + `[2001:db8::1]:41739` tests pass |
| 6 | Restrictive / symmetric NAT | Physical dual-NAT test + automated relay-only test | Falls back cleanly to `ExternalRelay` or `PeerRelay` | Loopback relay-only test (`external_relay_fallback_forwards_opaque_packets_without_direct_ips`) passes; physical WAN pending |
| 6b | Peer relay (one-hop) | Automated `PeerRelayService` test + physical 3-device test | Desktop `GoodNetwork` peer relays opaque E2E ciphertext for room members | Unit test `permits_single_hop_authorized_desktop_relay_and_blocks_loops_unauthorized_and_mobile` passes; physical pending |
| 7 | UDP blocked network | Automated relay-only QUIC test | Traffic routes over WebSocket/HTTPS relay (`:443`) | Loopback custom `iroh-relay` HTTPS relay test passes |
| 8 | Direct connection unavailable | Automated connect timeout / error state check | Explicit `Offline` state & error returned | Verified in `IrohMeshHandle::connect_and_send_json` & `transport.test.ts` |
| 9 | External relay fallback | In-process `iroh::test_utils::run_relay_server` | E2E ciphertext relayed without plaintext exposure | `external_relay_fallback_forwards_opaque_packets_without_direct_ips` passes |
| 10 | Relay disconnection / failure | Automated `disconnect_peer` / `configure_p2p_relay` check | Connection clears cleanly & reports state | `disconnect_peer` + `P2P` connection state tracking tested |
| 11 | Peer changing Wi-Fi networks | Physical handover + desktop adapter poll | Address re-announced / QUIC migration recovers | Physical mobile roaming pending |
| 12 | Weak or unstable internet | Automated adaptive budget + retry/loss tests | Window drops (`32`->`8`), concurrency `1`, exponential backoff | `fileTransfer.test.ts` loss recovery + `transport.test.ts` pass |
| 13 | Multiple peers in room | Automated sync/collaboration/relay membership checks | Messages, pins, tasks & epoch keys stay consistent | `collaborationSync.test.ts` (`8`), `phase4Rotation.test.ts` (`13`), `phase9Reliability.test.ts` (`4`) pass |
| 14 | Creator temporarily offline | Automated `have`/`want`/`data` & room catch-up tests | Existing members continue syncing and catch up | `phase9Reliability.test.ts` + `phase11Collaboration.test.ts` pass |
| 15 | Android-compatible Rust compilation | `cargo check --target aarch64-linux-android` | Shared crates compile for Android ARM64 | `devchat-core` + `devchat-crypto` pass cleanly; `devchat-net` awaits Android NDK C toolchain (`ring`) |
| 16 | Malformed & oversized packets | Automated Rust & Vitest guard/signaling/relay fuzz checks | Rejected before decrypt/forwarding, bounded RAM | `packetSecurity.test.ts` (`18`), `signaling::tests`, `devchat-net` bounds tests pass |
| 17 | Reconnection & message sync | Automated restart reconciliation & gap-heal checks | Out-of-order gaps & unacked retries recover cleanly | `phase9Reliability.test.ts` + `collaborationSync.test.ts` pass |
| 18 | Large file transfer & interrupted resume | Automated 100 MiB chunking / 10 MiB QUIC benchmark / partial resume tests | SHA-256 verified, interrupted resume recovers | `fileTransfer.test.ts` (`6`), `--release` 10 MiB QUIC bench (`20.54 MB/s`) pass |
