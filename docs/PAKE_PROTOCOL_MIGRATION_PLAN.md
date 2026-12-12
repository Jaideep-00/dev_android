# DevChat — Vetted PAKE Protocol Migration Plan

> **Status:** Architectural Design & Migration Plan Only. **Do not implement in Phase 1 follow-up** — requires a separately approved protocol-upgrade phase so wire compatibility and multi-device rollout are coordinated cleanly.

---

## 1. Current Protocol Weaknesses

As detailed in [`docs/JOIN_AUTHENTICATION_SECURITY_REVIEW.md`](file:///d:/work/project/devchat/docs/JOIN_AUTHENTICATION_SECURITY_REVIEW.md):

1. **Static Unsalted Key Derivation (`SHA-256`):** `deriveJoinCodeKey()` (`src/engine/crypto.ts`) derives an HMAC-SHA256 key directly from `SHA-256("devchat:join-code:v1:" + code)`. Any passive LAN observer capturing `join_request`, `join_accept`, or `join_reject` gains an offline dictionary verification oracle (`~3 SHA-256 calls/guess`).
2. **No Mutual Session Key Agreement Prior to `join_accept`:** The join code never participates in a balanced/augmented Diffie-Hellman blinding step; forward-unlinkable ECDH only begins when the host sends `join_accept`.
3. **Lack of Fresh Host Challenge in `join_request`:** `join_request` binds `(senderId, displayName, requestId, timestampMs)` without an ephemeral host nonce, relying on a `±2 minute` clock window and stateful replay caches.
4. **Terminology Mismatch:** UI labels previously described the 12-character code as a `"PAKE join code"`, even though v1 uses shared-secret HMAC proofs + one-way ECDH wrapping.

---

## 2. Recommended Vetted PAKE Option(s)

### Primary Recommendation: **SPAKE2 (RFC 9382) over P-256 (or Ristretto255)**
- **Why SPAKE2:**
  - Standardized by IETF CFRG (**RFC 9382**), balanced two-party symmetric PAKE well matched to DevChat's peer-to-peer shared 12-character join code model.
  - Strictly eliminates offline brute-force / dictionary attacks against captured LAN handshakes: each passive capture leaks only a masked EC point (`pA = X + w*M`, `pB = Y + w*N`), allowing at most **one online guess per interactive host verification attempt**.
  - Yields a fresh shared session key `K_session` + explicit key-confirmation MACs (`cA`, `cB`) bound to host and joiner identities, room ID, and handshake transcript before `WrappedSecret` or room metadata is transmitted.
  - Fits cleanly on DevChat's existing 65,000-byte UDP packet limit (P-256 compressed/uncompressed public shares + 32-byte confirmation MAC fit well under 512 bytes).

### Alternative Evaluated: **CPace (draft-irtf-cfrg-cpace) / OPAQUE (RFC 9807)**
- **CPace** (balanced PAKE on Curve25519/Ristretto255) is equally strong cryptographically with slightly smaller points (`32` bytes vs `65` bytes P-256), though ecosystem support in audited Rust crates favors `spake2` (RustCrypto) on desktop and elliptic-curve primitives over P-256/Ristretto255.
- **OPAQUE** (augmented PAKE) protects server password storage files against server-side database dumps; less necessary for DevChat because the room host already holds the active AES-256 room key in encrypted memory/DPAPI store and resets codes per invite/epoch.

---

## 3. Required Dependencies and Maintenance Considerations

- **Desktop / Rust Implementation (Recommended Primary Path):**
  - Use audited RustCrypto **`spake2`** crate (maintained under `RustCrypto/PAKEs`, pure Rust, `#![no_std]` compatible, zero unsafe C bindings) exposed to the frontend via Tauri IPC commands (`pake_start`, `pake_finish`) alongside existing `devchat-crypto` (`ed25519-dalek`, `chacha20poly1305`, `argon2`, `rand`).
  - Keeping SPAKE2 scalar math and `M`/`N` generator blinding in compiled Rust (`crates/devchat-crypto`) avoids JavaScript BigInt timing side channels and leverages `zeroize` on secret scalars/shared keys.
- **Browser Preview / Non-Tauri Fallback Consideration:**
  - Browser Web Crypto API (`SubtleCrypto`) does **not** expose raw EC point addition (`X + w*M`) needed for P-256 SPAKE2 natively.
  - Options for browser mode: (a) ship audited pure-TS `@noble/curves` / WebAssembly compiled from the exact same `devchat-crypto` Rust crate (`wasm-pack`) for bit-exact parity, OR (b) restrict cross-device PAKE to the Tauri native runtime while browser tab-to-tab mode negotiates or keeps an explicit preview gate. Compiling `devchat-crypto` PAKE module or auditing a single small library avoids maintaining two divergent crypto implementations.

---

## 4. Wire-Protocol Compatibility Implications

- **Breaking Change to Join Handshake:**
  - Current `join_request` (`1` round-trip) -> `join_accept` (`v1`) cannot carry an interactive 2-round Diffie-Hellman PAKE share without new packet types/fields:
    1. **`join_hello_v2`** (joiner -> broadcast): `{ protocolVersion: 2, senderId, displayName, publicKeyJwk, requestId, roomHint? }` (no password oracle!).
    2. **`join_challenge_v2`** (host -> target): `{ protocolVersion: 2, senderId, roomId, epoch, requestId, hostChallengeNonce, pakeShareB, senderPublicKeyJwk }`.
    3. **`join_auth_v2`** (joiner -> target): `{ protocolVersion: 2, senderId, targetId, requestId, pakeShareA, keyConfirmA }`.
    4. **`join_accept_v2`** (host -> target, only after UI approval): `{ protocolVersion: 2, ..., keyConfirmB, encryptedRoomBundle }`.
- Note also: `join_hello_v2` must still **not** allow unauthenticated hosts to learn which rooms an unrelated peer tries to join (`code` is never sent; joiner picks candidate challenge only from matching room or user-selected invite).

---

## 5. Version Negotiation Strategy

1. Add `protocolVersions?: number[]` (default `[1]`, upgraded `[1, 2]` or `[2]`) to existing `hello` discovery packets (backwards-compatible optional field) and `devchat://join?...&v=2` QR URI metadata.
2. During transition:
   - Peer advertising `v2` + Host advertising `v2` automatically select **`join_*_v2` (SPAKE2)** — zero offline oracle.
   - Version negotiation checks minimum acceptable version configured by the room/workspace (`allowLegacyJoinV1` toggle for transition, defaulting `false` once rolled out) to prevent silent downgrade attacks!
3. Cross-bind `v` (`protocolVersion`) into the SPAKE2 associated data (`AD = "devchat:pake:v2:" + roomId + ":" + hostId + ":" + joinerId`) so downgrade tampering fails key confirmation.

---

## 6. Migration and Backward-Compatibility Strategy

- **Phase M1 (Prep / Landed in Phase 1 Follow-up):** Canonicalize 32-char Crockford alphabet across Rust & TypeScript (`joinCode.ts` / `join_code.rs`), fix `join_accept` pre-auth handling, enforce post-auth replay cache & host/Rust rate limiting.
- **Phase M2 (Dual-Stack Rollout):** Ship SPAKE2 (`v2`) in `devchat-crypto` + `LanWirePacket` `*_v2` handlers alongside a user-visible compatibility toggle during upgrades (`LAN Upgrade Notice` when a peer only supports `v1`).
- **Phase M3 (Strict Cutover):** Deprecate and disable `v1` HMAC join-code proofs (`allowLegacyJoinV1 = false` enforced), rejecting `v1` downgrade attempts and cleaning up legacy `deriveJoinCodeKey` paths.

---

## 7. Threat Model

- **Passive LAN Sniffer:** Sees `join_hello_v2`, masked SPAKE2 shares `pA` / `pB`, and `keyConfirm` tags; cannot test candidate join codes offline (`< 1` guess per live handshake).
- **Active Man-in-the-Middle / Impersonator:** Cannot compute `K_session` or valid `keyConfirmA`/`keyConfirmB` without knowing both the join code and passing `senderPublicKeyJwk` / QR fingerprint pinning (`?fp=...`) + ECDSA owner signatures.
- **Relay / Replay Attacker:** Ephemeral scalars (`x`, `y`) and fresh `hostChallengeNonce` change on every session; captured transcript cannot be replayed across sessions, rooms, hosts, or epochs.
- **Flood / Online Brute-Force Attacker:** Bound by both Rust UDP per-source-IP `JoinRequestRateLimiter` and host `JoinAttemptRateLimiter` (maximum `5` failed attempts per `60s` window per peer before cooldown, meaning exhaustive online guessing over `60`-bit codes is infeasible across lifetimes).

---

## 8. Required Security Tests Before Shipping PAKE

1. **RFC 9382 Known-Answer Vectors (KAT):** Bit-exact SPAKE2 transcript, `M`/`N` points, and key derivation checks across Rust and frontend/WASM.
2. **Offline-Oracle Negative Property:** Verify distinct join codes with different inputs produce indistinguishable masked `pA`/`pB` shares indistinguishable from uniform curve points.
3. **Downgrade & Transcript-Tampering Rejection:** Mutating `protocolVersion`, `roomId`, `hostId`, `joinerId`, `pakeShareA/B`, or `keyConfirm` must abort key agreement and leave workspace state untouched.
4. **Cross-Session Nonce Freshness & Replay:** Replaying identical `v2` messages across sessions or after `hostChallengeNonce` expiry must fail cleanly.
5. **Dual-Stack & Upgrade Compatibility:** Verify `v2 <-> v2` uses SPAKE2 cleanly, `v1` peer rejected when `allowLegacyJoinV1 === false`, and `v1` fallback cannot downgrade a `v2+v2` pair.
6. **Integration with Host Approval & Rate Limiter:** Ensure bad `keyConfirmA` triggers host rate-limit penalties without allocating pending approval banners.

---

## 9. Rollback Considerations

- During **Phase M2**, rollback to `v1` is clean if a platform compatibility regression occurs because `v1` packet discriminators remain untouched and `room.joinCode` retains the canonical 12-character 60-bit alphabet.
- Once **Phase M3** removes `v1`, downgrading individual devices on a LAN requires rotating/re-opening invites or re-enabling `allowLegacyJoinV1` temporarily in a patch release; workspace message history (`AES-256-GCM` epoch keys + `ECDSA P-256` message logs) is completely decoupled from the join handshake and **never requires database migration or key loss on rollback**.
