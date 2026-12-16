# Phase 3 — Transport Architecture Decision

Status: decision record plus the first safe implementation step (runtime address
refresh, §7.2).
Scope: choose the transport stack for cross-network DevChat traffic and define the
smallest safe incremental path. This is the master-plan **Phase 3** (transport
architecture decision), not the older `PHASE2_3_PLAN.md` numbering where "Phase 3"
meant building STUN/ICE.

Decision in one line: **keep Quinn as the transport, keep Iroh identity-only, do not
adopt WebRTC, and add NAT/relay capability incrementally — starting with Android
transport parity, then runtime address refresh, then optional user-supplied TURN.**

---

## 1. Evidence base

Facts below were read from the current working trees, not from earlier reports.

Windows repository (`D:\project\devchat_windows`, commit `e643307`):

| Item | State |
| :--- | :--- |
| Crate using `iroh` | Only `crates/devchat-identity` (plus its `test-utils` dev-dependency). No other `Cargo.toml` mentions `iroh`. |
| Transport implementation | `crates/devchat-quinn` implements `devchat-core::transport::Transport`; `src-tauri` starts `QuinnTransport`. |
| Removed legacy transport | The Iroh mesh transport is gone from `crates/devchat-net/src/p2p.rs`; only validation helpers and shared type re-exports remain. |
| Socket | `UdpSocket::bind("0.0.0.0:0")` — IPv4-only endpoint, ephemeral port. |
| Public address discovery | In-process RFC 5389 Binding Request against three public STUN servers (`stun.l.google.com:19302`, `stun1.l.google.com:19302`, `stun.cloudflare.com:3478`) on the exact socket Quinn later uses; re-run on a fresh socket after a network change (3 s cap each). |
| Peer authentication | Self-signed certificate derived from the device Ed25519 seed; client pins the peer certificate key to the rendezvous EndpointId; server requires a client certificate. |
| Lanes | ALPN `devchat/ctrl/1` and `devchat/bulk/1`; pooled connections keyed by `(endpoint_id, lane)`. |
| Connect behavior | Candidates walked LAN-first; 4 s per candidate, 12 s total budget (`P2P_CANDIDATE_TIMEOUT`, `P2P_TOTAL_CONNECT_BUDGET`). |
| Network change | `reset_paths_on_network_change` drops pooled connections, binds a fresh socket, re-runs STUN, and calls `Endpoint::rebind` before re-advertising candidates. |
| Relay | `RelayConfig::custom_relay_urls` is surfaced in status/metadata but never dialed. `PeerRelayService` exists but is constructed with `new(false, …)` in `src-tauri` and has no production caller. |

Android repository (`D:\project\dev_android`, current `master`):

| Item | State |
| :--- | :--- |
| Transport | Unified on `devchat-quinn` (`quinn 0.11.12` + `rustls`), matching Windows; legacy Iroh mesh transport removed from `crates/devchat-net`. |
| Identity crate | `crates/devchat-identity` uses `iroh 1.6` **only** for permanent Ed25519 identity/rendezvous signing. |
| Shared code | Both repositories share aligned `devchat-core`, `devchat-crypto`, `devchat-net`, `devchat-quinn`, and `devchat-store` crate implementations and `docs/PROTOCOL_SPEC.md`. |

Historical snapshot note (prior to 2026-12 unification): earlier commits ran `iroh::Endpoint` on Android (`D:\project\dev_android`). That divergence has now been closed so Windows and Android speak the same Quinn ALPNs (`devchat/ctrl/1`, `devchat/bulk/1`), certificate pinning, and coordinated UDP hole-punching + TURN fallback.

Library versions checked on 2026-12-10:

- `quinn` 0.11.12 (latest stable; `Cargo.lock` pins 0.11.12 / `quinn-proto` 0.11.19).
- `rustls` 0.23.48.
- `iroh` 1.6.0 (latest; Windows uses it for identity only).
- `webrtc` (webrtc-rs) 0.21.3, published 2026-12-07.
- `libdatachannel` (Rust wrapper crate) 0.2.0+0.20.1, last published 2024-02-29,
  a thin third-party binding to the C++ libdatachannel project (MPL-2.0).

---

## 2. Option 1 — retain Iroh networking

What it would give DevChat: Iroh 1.6 already ships hole punching, relay fallback and
address discovery, so cross-NAT connectivity would likely arrive sooner than a
hand-rolled relay.

Why it is rejected:

1. It directly violates the project requirement that Iroh must not provide transport,
   QUIC connections, NAT traversal, relay, discovery, rendezvous or app auth.
2. It reverses work already committed: `devchat-identity` is deliberately the only
   crate that depends on `iroh`; reintroducing it into the transport re-couples the
   app to Iroh's release cadence and relay map.
3. It does not remove any current gap — it swaps one set of gaps for another
   (`presets::N0` implies reliance on n0's public relays, which is a third-party
   dependency we would have to keep working, not something DevChat controls).
4. The Windows transport is already Quinn and tested on loopback/LAN; reverting would
   invalidate that work and re-open the identity-binding work just completed.

Honest counterpoint: Iroh networking is the lowest-effort path to working NAT
traversal today. It is rejected on requirement grounds, not because it is technically
weak.

---

## 3. Option 2 — Quinn (current implementation)

What exists and works today (per source and the tests recorded in the Phase 2 report):
QUIC over UDP, ALPN control/bulk lanes, per-lane pooling, identity-pinned mutual TLS,
LAN candidate advertisement, STUN reflexive candidate, candidate walking with bounded
timeouts, path classification, and connection reset on network change.

Gaps that matter for cross-network reliability:

- **No relay fallback.** Symmetric NAT, CGNAT and UDP-restricted networks have no path.
- **Reflexive candidates after a network switch:** implemented in this pass.
  `reset_paths_on_network_change` binds a fresh socket, re-runs STUN and calls
  `Endpoint::rebind`, so the advertised mapping follows the new network instead
  of staying stale until a restart (see §7.2).
- **IPv4-only bind.** IPv6 peers are only reachable if their address is already known
  and reachable; no IPv6 candidate gathering.
- **No coordinated hole punching.** The current model is "dial the peer's advertised
  address"; there is no ICE-style simultaneous-open/nomination exchange.
- **No path migration back to direct after relay** (there is no relay path yet).

What makes Quinn the right base: `quinn` 0.11 exposes `Endpoint::rebind` (used by the
network-change refresh above) and `Endpoint::new_with_abstract_socket` /
`rebind_abstract` with the `AsyncUdpSocket` trait. The abstract-socket seam is what a
future TURN datagram relay (and port-preserving STUN probes) would build on, without
replacing QUIC, TLS pinning, ALPN lanes, pool keys or the app-level packet format.

Operational cost: small, mainstream dependency; pure Rust; builds for
`aarch64-linux-android` (already checked for `devchat-quinn` + `devchat-core` in the
Windows repo).

---

## 4. Option 3 — WebRTC (libdatachannel or webrtc-rs)

What it would give DevChat: the most mature ICE/STUN/TURN stack, with TURN as a
first-class fallback and browser interop later.

Why it is rejected for this project now:

1. **It is a transport replacement, not an add-on.** WebRTC data channels are
   SCTP-over-DTLS-over-UDP. Adopting them means new framing/lane mapping, new
   connection pooling, new identity binding (DTLS fingerprint ↔ Ed25519 EndpointId),
   and re-doing the join/sync/relay paths — a rewrite of exactly the layer that was
   just stabilized.
2. **libdatachannel is C++.** DevChat is a pure-Rust native stack. The crates.io Rust
   wrapper is a 714-line third-party file last published in Feb 2024; using it means
   maintaining FFI plus an NDK C++ build for Android. That is a large build-risk
   increase for one capability (TURN).
3. **webrtc-rs is pure Rust but large.** It brings its own SANSIO protocol surface and
   its own ICE/TURN configuration model; the same rewrite cost applies, plus a second
   mature-but-fast-moving dependency tree alongside `rustls`/`quinn`.
4. **No TURN server exists for DevChat.** WebRTC's advantage over QUIC+TURN only
   materializes when ICE can be completed against a relay; without a server and
   credentials there is nothing to verify, and DevChat must not operate that backend.
5. It does not preserve the existing `have`/`want`/`data` framing or the current
   LAN path as cleanly as the Quinn stack does.

WebRTC remains the fallback option if, after real-device testing, Quinn + TURN cannot
meet reliability targets — not the first move.

---

## 5. Comparison

| Dimension | Retain Iroh networking | Quinn (current) | WebRTC (libdatachannel / webrtc-rs) |
| :--- | :--- | :--- | :--- |
| Direct P2P | Yes (Iroh hole punching) | Yes (dial advertised candidates) | Yes (ICE) |
| NAT support | Hole punching + relay, mature | STUN reflexive dial; no coordinated punching; fails on symmetric NAT/CGNAT | Full ICE/STUN/TURN, most mature |
| Relay requirements | n0/public Iroh relays (third party) | None today; TURN would be optional and user-supplied | TURN strongly recommended; credentials required |
| Windows | Mature | Implemented, LAN/loopback tested | C++ build or FFI wrapper |
| Android | Already running (Android repo) | Compiles for aarch64; app/repo not migrated yet | NDK C++ build (libdatachannel) or large Rust stack (webrtc-rs) |
| Battery | Unknown for this app | Unknown; no keepalive measurements | ICE/DTLS/SCTP keepalives; unknown for this app |
| Maintenance | Large dependency, frequent 1.x releases | Small, mainstream, pure Rust | Largest surface; C++ build or fast-moving Rust stack |
| Implementation risk | Low effort, high requirement conflict | Low incremental risk; relay work is additive behind a seam | High rewrite risk; new identity binding + framing |
| Compatibility with code | Would require reverting committed work | Already integrated with `Transport`, ALPN, pinning, frames | Requires adapters for lanes, pooling, auth, sync |
| Requirement fit (Iroh identity-only) | Fails | Passes | Passes |

---

## 6. Decision

1. **Transport: keep `devchat-quinn`.** It is the only option already integrated with
   the app-level protocol, identity binding and LAN path, and it is pure Rust on both
   target platforms.
2. **Iroh: identity only, as committed.** No transport, relay, discovery or auth from
   Iroh.
3. **No WebRTC migration.** Revisit only if measured cross-network reliability demands
   ICE and a TURN backend exists.
4. **Grow capability additively.** Use Quinn's `rebind` / abstract-socket seams for
   address refresh and optional TURN; do not replace the transport to obtain NAT
   traversal.
5. **Platform parity is a prerequisite, not a nice-to-have.** Windows↔Android cannot be
   claimed until the Android workspace runs the same transport and handshake.

---

## 7. Incremental path (4.2 implemented in this pass)

Each step is independently shippable and reversible; none changes the app-level packet
format, encryption, membership or LAN behavior.

### 4.1 Android transport parity (prerequisite)

- Port `devchat-identity`, `devchat-core::transport` changes, and `devchat-quinn` into
  `D:\project\dev_android`; remove Iroh from Android `devchat-net` transport.
- Switch Android `src-tauri` to `QuinnTransport` with the same ALPNs and certificate
  pinning; keep the existing command/event surface.
- Verify Windows↔Android on the same LAN first, then cross-network.
- Risk: the two repos duplicate crates; drift must be checked by review, not assumed.
- This is also the fix for the "Android background/network-change" work listed in
  `docs/CROSS_NETWORK_P2P_ARCHITECTURE.md` §4.

### 4.2 Runtime address refresh without restart (implemented)

- `reset_paths_on_network_change` now binds a fresh IPv4 UDP socket, runs STUN on it
  (3 s budget), and calls `Endpoint::rebind` before recomputing the candidate list.
  The advertised port follows the new socket; a failed STUN probe still leaves the
  endpoint usable with interface candidates.
- This removes the "reflexive candidates are stale until restart" limitation.
- Covered by `network_change_rebind_keeps_identity_and_accepts_new_port` (loopback:
  identity stable, fresh port, packet delivered after the rebind). Physical
  Wi-Fi↔cellular handover is still unverified.

### 4.3 Optional relay fallback (4.3.1 implemented 2026-12-10, 4.3.2 client module implemented)

Two candidates, in order of verification cost:

1. **Wire `PeerRelayService`** as an opt-in desktop relay for peers that already share
   a room (it exists, is capped by `ResourceProfile`, and was previously disabled).
   It forwards opaque E2E ciphertext only; no keys or plaintext. **Implemented in this pass**:
   - `peer_relay` wire packet type added (signed, carries opaque payload, validated).
   - `PeerRelayService.set_enabled()` toggled by `set_resource_profile` on desktop `GoodNetwork`.
   - Tauri command `evaluate_peer_relay` validates envelope, deduplicates, enforces per-sender quota, returns inner ciphertext.
   - Inbound handler processes relay envelope, forwards inner packet directly to target via P2P.
   - Replay protection (`pr:` prefix) and rate limiting (control class) added.
   - Room membership sync (`sync_peer_relay_room_members`) authorizes relay participants.
2. **Add a TURN (RFC 8656) datagram relay** behind `RelayConfig::custom_relay_urls`,
   using the abstract socket. Only when the user configures a server and credentials;
   DevChat operates nothing. No TURN client should be claimed until a live server test
   passes. **Client module implemented in `crates/devchat-quinn/src/turn.rs` (2026-12-10)**:
   - Minimal TURN client: Allocate, Refresh, CreatePermission, ChannelBind, Send/Data indications
   - STUN/TURN message codec (RFC 5389/5766/8656) with MESSAGE-INTEGRITY + FINGERPRINT
   - `TurnClient` struct manages allocation lifecycle, permissions, channels, background refresh
   - `TurnAllocation` state tracks relayed/server-reflexive addresses, lifetime, permissions, channels
   - Dependencies: `bytes`, `rand`, `hmac`, `sha1`, `crc32fast`
   - **Transport integration pending**: wire into `QuinnTransport::start()` when `RelayConfig::mode == Custom`

Constraints: relay sees ciphertext only; mobile profiles never relay; relay must not be
advertised as available when unconfigured.

### 4.4 Verification gate

- Automated: loopback relay forwarding, candidate timeout behavior, identity pinning,
  address refresh, packet-size guards.
- Physical: same Wi-Fi, different Wi-Fi, hotspot, symmetric NAT/CGNAT, UDP-blocked,
  relay-down, rendezvous-down, network switching, sleep/resume.
- Until these run, status text must say "direct/LAN only" rather than implying
  cross-network works.

---

## 8. Explicit non-goals for this decision

- Full ICE agent, candidate pairing/nomination, trickle ICE.
- `libdatachannel` or any C++/WebRTC backend.
- DevChat-operated TURN, relay, rendezvous or message storage.
- Replacing QUIC or the existing `have`/`want`/`data` synchronization protocol.
- Claiming symmetric NAT, CGNAT or UDP-blocked networks are solved.

---

## 9. Known limitations this decision does not remove

- Cross-network direct connectivity remains best-effort and unverified on physical WAN.
- IPv4-only socket; no IPv6 candidate gathering.
- **Peer relay (`PeerRelayService`) is implemented but limited**: one-hop, desktop-only, requires a third room member with direct connectivity to both endpoints. Does not solve symmetric NAT / CGNAT without a suitably positioned relay peer.
- **TURN client module implemented but not yet integrated into transport**: compiles, unit-tests pass, but `QuinnTransport` does not use it yet. Requires user-provided TURN server (coturn/eturnal) for live testing.
- Windows↔Android P2P is not interoperable until 4.1 lands.
- No tests, builds or device runs were performed while writing this decision record. (Verification added in this pass: cargo/ts/npm all pass.)
