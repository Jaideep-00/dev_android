# DevChat Join-Code Authentication Security Review

> **Scope:** Security audit of DevChat's room invitation and join-code authentication implementation (`src/engine/crypto.ts`, `src/engine/joinCode.ts`, `src/engine/keyExchange.ts`, `src/engine/keyExchangePackets.ts`, `src/engine/qrInvite.ts`, `src/engine/lanChannel.ts`, `src/App.tsx`, and `crates/devchat-core/src/join_code.rs`). No wire formats or cryptographic protocols were modified during this review.

---

## 1. Current Protocol Description

### 1.1 Join Code Format and Generation

- **Frontend (`src/engine/joinCode.ts`):**
  - Uses a 32-character Crockford-style unambiguous alphabet (`JOIN_CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'`, excluding `0, 1, I, O`) — **5 bits per character**.
  - Generates 12 random bytes via `crypto.getRandomValues(new Uint8Array(12))` and masks `random[i] & 0x1f`, formatting as `XXXX-XXXX-XXXX` (**60 bits of entropy**).
- **Rust core (`crates/devchat-core/src/join_code.rs`):**
  - Uses a **31-character alphabet** (`JOIN_ALPHABET = b"23456789ABCDEFGHJKMNPQRSTUVWXYZ"`, which also excludes `L`).
  - Uses `OsRng` with `(*byte as usize) % 31` (~`59.45` bits of entropy, with slight modulo bias `256 % 31 = 8`), creating an alphabet divergence with the TypeScript generator whenever a TS-generated code contains `L`.

### 1.2 Shared-Secret Key Derivation & Wire Flow

DevChat does **not** run a balanced or augmented PAKE (e.g., SPAKE2, CPace, OPAQUE). Instead, it runs a shared-secret HMAC-SHA256 proof + ephemeral-static ECDH key-wrapping handshake:

1. **Secret-to-HMAC Key Derivation (`src/engine/crypto.ts:deriveJoinCodeKey`):**
   - `normalized = canonicalCode.replace(/[-\s]/g, '').toUpperCase()`
   - `digest = SHA-256("devchat:join-code:v1:" + normalized)` (single pass, unsalted, non-memory-hard)
   - Imported directly as a Web Crypto `HMAC-SHA256` key.
2. **Invite Delivery (`src/engine/qrInvite.ts`):**
   - Either out-of-band text (`XXXX-XXXX-XXXX`), or a `devchat://join?code=...&fp=<hostSha256Hex>&name=...&addr=...` QR URI. Neither room keys nor private identity keys are placed in the URI (`FORBIDDEN_SECRET_FIELDS` filter enforced).
3. **Step 1 — `join_request` (`createJoinRequest`, `src/engine/keyExchangePackets.ts`):**
   - Joiner sends `{ type: 'join_request', senderId, displayName, publicKeyJwk, requestId, timestampMs, proofHex }` over LAN UDP broadcast / `BroadcastChannel`.
   - `proofHex = HMAC-SHA256(key, "devchat:join-request:v1:" + JSON.stringify([senderId, displayName, requestId, timestampMs]))`.
   - `publicKeyJwk` is EC P-256; `senderId` must equal `deriveAuthorId(publicKeyJwk)` (first 128 bits / 32 hex chars of SHA-256 over `(x, y)`).
4. **Step 2 — Host Verification & Approval (`matchJoinRequest`, `src/App.tsx`, `createHostJoinApproval`):**
   - Host checks `|now - timestampMs| <= JOIN_REQUEST_MAX_SKEW_MS` (`2` minutes), deduplicates `(senderId, requestId)` against an in-memory `Map` (`seenJoinRequestsRef`, 5-minute TTL, cap `2000`), and loops over every owned room checking `verifyJoinRequestProof`.
   - Matching room must have open invite (`room.inviteActive && (inviteExpiresAtMs === null || inviteExpiresAtMs > now)`), capacity `< MAX_MEMBERS_PER_ROOM`, and sender not `'removed'`.
   - Host owner must explicitly confirm via UI (`CreateHostJoinApproval` signed with owner's ECDSA P-256 key, `ttlMs = 2 minutes`), consumed single-use via `consumedRequestIds`.
5. **Step 3 — `join_accept` or `join_reject` (`buildJoinAcceptPacket`, `verifyAndUnwrapJoinAccept`, `buildJoinRejectPacket`):**
   - Host wraps the 256-bit AES-GCM room key for `joiner.publicKeyJwk` using ephemeral-static ECDH (P-256) + HKDF-SHA256 (`info` = `devchat:key-exchange:v1:join_accept:${roomId}:${epoch}:${joinerId}:${hostId}`) + AES-256-GCM (context as AAD).
   - Host signs `canonicalJoinAcceptPayload` with owner's ECDSA P-256 key (`signatureHex`) AND computes `codeProofHex = HMAC-SHA256(joinCodeKey, acceptPayload)`.
   - On receipt, joiner checks `targetId`, `requestId`, `senderId === roomMeta.ownerId`, validates `senderPublicKeyJwk` on P-256 curve, verifies `codeProofHex`, ECDSA `signatureHex`, and `expectedHostFingerprint` (if QR pinned; otherwise prompts manual host fingerprint comparison modal before unwrapping).
   - Rejections (`join_reject`) authenticate `(requestId, targetId, senderId, reason, attemptsRemaining)` with `codeProofHex`.
   - Note: While key-exchange wrapping itself provides forward unlinkability via ephemeral ECDH and strict context binding, `room.joinCode` is stored encrypted at rest in the workspace and rotated together with the room key on member removal (`buildKeyRotationPacket`).

---

## 2. Threat Model

- **Passive LAN Eavesdropper (On-path / Same Wi-Fi / Subnet Observer):** Captures all unencrypted `join_request`, `join_accept`, `join_reject`, and `hello` UDP `41739` broadcast datagrams.
- **Active LAN Attacker (Malicious Peer / Evil Twin):** Can inject, spoof, flood, replay, reorder, or race arbitrary JSON frames on UDP `41739` or `BroadcastChannel` (`devchat-lan-v1`). Does **not** know the 60-bit join code unless compromised/cracked, and does **not** hold the room owner's private ECDSA P-256 key.
- **Removed Member:** Previously knew the epoch-$N$ room key and join code prior to removal/rotation; excluded from `key_rotate` (which rotates both `roomKeyBase64` and `joinCode`).
- **Compromised Device at Rest (Out of Protocol Scope):** Mitigated separately by Windows DPAPI + SQLite (`devchat-store`) and AES-GCM + IndexedDB wrapping (`localStorageCrypto.ts`).

---

## 3. Confirmed Vulnerabilities & Attack Scenarios

| ID | Finding | Severity | Description & Attack Scenario |
| :--- | :--- | :--- | :--- |
| **V1** | **Unverified `join_accept` Cancels Timeout & Pre-empts Manual Code Join UI (`src/App.tsx:1180-1215`)** | **High** | When joining via manual 12-char code (where `expectedHostFingerprint` is `null`), `App.tsx` checks `pkt.targetId` and `pendingJoinMetaRef.get(pkt.requestId)`, extracts `senderPublicKeyJwk`, **immediately calls `pending.cancelTimeout?.()` (line 1191)**, and pops `setPendingHostVerification(...)` (line 1203) **before** verifying `codeProofHex` or `signatureHex`. A LAN attacker sniffing the `join_request` sees `senderId` and `requestId` in plaintext and can immediately forge a `join_accept` without knowing the join code — cancelling the joiner's timer, replacing/racing the real host's verification dialog, and causing persistent Denial of Service against manual room joins. |
| **V2** | **Offline Brute-Force Oracle / Not a True PAKE (`src/engine/crypto.ts:60-144`)** | **High (Design) / Medium (with 60-bit codes)** | Despite UI strings claiming `"PAKE join code"` / `"PAKE secret"` (`CreateRoomModal.tsx`, `qrInvite.ts`), `deriveJoinCodeKey` hashes the join code with a single unsalted `SHA-256("devchat:join-code:v1:" + code)` and transmits `HMAC-SHA256(key, knownPlaintext)` in `join_request.proofHex`, `join_accept.codeProofHex`, and `join_reject.codeProofHex`. Any passive LAN sniffer obtains an offline brute-force verification oracle (~3 SHA-256 ops/guess, zero memory-hardness). Full random 60-bit (`2^60`) codes remain expensive for GPUs (~years at `10^11 H/s`), **but** any custom/shortened code, weak RNG, or ASIC attack cracks the join code completely offline — after which the attacker can impersonate hosts/joiners across any room reusing the code. A true PAKE (SPAKE2 / CPace) eliminates offline verification from captured handshakes entirely. |
| **V3** | **Client-Only Unenforced Rate Limit & Missing Host-Side Throttling (`src/App.tsx:1079-1178, 1234-1243, 2414-2495`)** | **Medium-High** | (1) Client-side `failedJoinAttemptsRef` counts up to `5` and prints `"Rate limited"`, **yet `handleJoinRoom()` never checks `failedJoinAttemptsRef.current >= 5`** to block retries. (2) Host-side `join_request` handler has **zero rate limiting or cooldown** — a rogue LAN peer can flood `join_request` bursts (up to 400 UDP pkt/s) to force repeated `verifyJoinRequestProof` loops across all owned rooms or flood `pendingJoinApprovals` UI entries using generated keypairs. |
| **V4** | **Pre-Auth Replay Cache Eviction & Volatility (`src/App.tsx:1093-1116`)** | **Medium** | Host records `${pkt.senderId}:${pkt.requestId}` in `seenJoinRequestsRef` (max 2,000 entries, in-memory only) **before** `matchJoinRequest` verifies `proofHex` (line 1105 precedes line 1107). An unauthenticated LAN peer sending 2,001 junk packets evicts all legitimate replay-protection entries, enabling replay of a valid captured `join_request` within `JOIN_REQUEST_MAX_SKEW_MS` (`±2` min). Restarting the host app also clears `seenJoinRequestsRef`. |
| **V5** | **Missing Room/Host Binding in `join_request` Proof (`src/engine/crypto.ts:72-80`)** | **Medium (Low probability with random 60-bit codes)** | `joinProofMessage` covers `[senderId, displayName, requestId, timestampMs]`, omitting target `hostId`, `roomId`, `publicKeyJwk` directly (relies on 128-bit `deriveAuthorId`), and protocol host-challenge nonces. If a peer owns multiple rooms or a join code is guessed/shared across rooms or restarts, the same `join_request` packet is accepted by any matching room whose owner sees it within `±2` minutes. |
| **V6** | **TypeScript vs. Rust Join Code Alphabet Mismatch (`src/engine/joinCode.ts:5` vs `crates/devchat-core/src/join_code.rs:5`)** | **Low-Medium (Compatibility / Entropy Bug)** | TS uses a 32-char alphabet (`2..9A-HJ-KM-NP-Z`, **including `L`**, 60.0 bits), whereas Rust uses a 31-char alphabet (excluding `L`, ~59.45 bits with `% 31` modulo bias). Any TS-generated join code containing `L` fails Rust `is_valid_join_code()`. |
| **V7** | **Static Code Proof Verification in `join_request` Without Ephemeral Host Challenge** | **Medium** | Host does not issue an ephemeral server challenge before verifying a join proof; combined with a `±2 minute` clock-skew window, clock drift or packet capture allows cross-restart replay within the window unless mitigated by persisted nonces or an interactive 2-round PAKE. |

---

## 4. Detailed Answers to Audit Questions

1. **Join-code generation & actual entropy:** TS generates uniform 60-bit (`32^12`) codes via `crypto.getRandomValues` + `& 0x1f`; Rust generates ~59.45-bit (`31^12`) codes with `OsRng % 31` bias and omits `'L'`.
2. **Offline guessing from captured traffic:** **Yes.** Single-pass unsalted SHA-256 `deriveJoinCodeKey` + public inputs in `join_request`/`join_accept`/`join_reject` give any passive LAN sniffer an offline verification oracle (`~3 SHA-256 calls/guess`). Only the 60-bit code length currently resists practical GPU brute-force.
3. **Proof replay:** Partially mitigated by `JOIN_REQUEST_MAX_SKEW_MS` (`±2 min`), host `seenJoinRequestsRef` (volatile in-memory, `2000` cap, pre-auth insertable — see **V4**), `expectedRequestId` on `join_accept`, and `consumedRequestIds` inside `buildJoinAcceptPacket`.
4. **Room & protocol context binding:** `join_accept` and `key_rotate` wrapping (`WrappedSecret` HKDF + GCM AAD + ECDSA) are strictly bound to `(purpose, roomId, epoch, recipientId, senderId)`. However, `join_request` binds only `(senderId, displayName, requestId, timestampMs)` — NOT `roomId` or `hostId`.
5. **Participant / Host impersonation:**
   - A rogue joiner **cannot** forge a `join_request` without knowing the join code or breaking HMAC-SHA256, and `senderId` is cryptographically bound to `publicKeyJwk` via `deriveAuthorId`.
   - A rogue host **cannot** produce a valid `join_accept` (`codeProofHex` + `signatureHex` + `expectedHostFingerprint`) without knowing both the join code and host private key, **except** for **V1** UI pre-emption before verification on manual code joins.
6. **Public-key authentication enforcement:** Enforced cleanly in `verifyHostJoinApproval`, `buildJoinAcceptPacket`, `verifyAndUnwrapJoinAccept` (including P-256 curve validation in `isValidEcP256PublicJwk` + `deriveAuthorId` + 256-bit `expectedHostFingerprint` pinning when provided or user-verified).
7. **Room key exposure during joining:** **Never exposed.** `join_request`, `join_reject`, `RoomJoinMetadata`, and QR URIs (`devchat://join`) never contain `roomKeyBase64`, `keys`, or `joinCode` plaintext. Room keys travel solely inside ephemeral-static ECDH `WrappedSecret` ciphertexts encrypted for the approved joiner's P-256 public key.
8. **Logging / persistence of auth material:** `joinCode` is stored encrypted at rest inside `PersistedWorkspace` (DPAPI+SQLite or AES-GCM+IndexedDB), excluded from wire packets (`RoomJoinMetadata`, `LanWirePacket`), excluded from `handleExportDiagnostics`, and excluded from room exports.
9. **Rate limits & expiry enforcement:** Invite windows (`5 min`), approval grants (`2 min`), and `join_request` clock skew (`±2 min`) are enforced cleanly. Host-side & actual blocking rate limits are **not** enforced (**V3**).

---

## 5. Existing Protections Already Working Well

- Ephemeral-static ECDH (P-256) + HKDF-SHA256 + AES-256-GCM wrapping (`keyExchange.ts`) with full P-256 point-on-curve validation and strict HKDF `info` / GCM AAD context binding.
- `authorId` cryptographically bound to first 128 bits of SHA-256 of ECDSA public key (`deriveAuthorId`), plus full 256-bit fingerprint pinning via QR (`?fp=...`) or interactive verification prompt.
- Explicit host UI approval (`createHostJoinApproval` / `verifyHostJoinApproval`) required even when a peer knows the join code; removed members rejected and evicted with new epoch key + new join code (`memberRemoval.ts`).
- Constant-time HMAC verification via Web Crypto `crypto.subtle.verify`.
- Strict plaintext isolation: `joinCode` and `roomKeyBase64` never appear in `LanWirePacket`, `RoomJoinMetadata`, diagnostics exports, or QR URIs.

---

## 6. Recommended Improvements & Remediation Roadmap

### 6.1 Immediate Hardening (No Wire Format Break)

1. **Fix V1 (`src/App.tsx:1180-1215`):** Verify `verifyJoinCodeMac(pending.canonicalCode, acceptPayload, pkt.codeProofHex)` and `verifyPayload(pkt.senderPublicKeyJwk, acceptPayload, pkt.signatureHex)` **before** cancelling timeouts (`cancelTimeout`) or opening `setPendingHostVerification(...)`. Ignore unauthenticated `join_accept` packets silently.
2. **Fix V4 (`src/App.tsx:1093-1116`):** Only insert `(senderId, requestId)` into `seenJoinRequestsRef` **after** `matchJoinRequest` succeeds (or maintain a separate bounded pre-auth rate limiter per `senderId`), and cap pending queue churning.
3. **Fix V3 (`src/App.tsx:1079-1178, 2414-2495`):**
   - Enforce cooldown lockout on `failedJoinAttemptsRef.current >= 5` in `handleJoinRoom` (e.g., exponential/timed backoff).
   - Add host-side per-sender and global `join_request` rate limiting (e.g., max 5 failed requests per minute per `senderId` / LAN flood budget) and track real remaining attempts in `buildJoinRejectPacket`.
4. **Fix V6 & Terminology:** Align `crates/devchat-core/src/join_code.rs` alphabet with `src/engine/joinCode.ts` (use uniform 32-char power-of-2 indexing `& 0x1f`) and update inaccurate UI copy (`"PAKE join code"`) until a real PAKE protocol is deployed.

### 6.2 Protocol Upgrade (Breaking Wire Change — Separate Dedicated Phase Required)

- **Is a vetted PAKE protocol necessary?**
  **Recommended: Yes.** Replace the static-hash shared-secret HMAC proof (`v1`) with a standard balanced or augmented PAKE over P-256 — specifically **SPAKE2 (RFC 9382)** or **CPace** (RFC/IRTF CFRG), executed interactively inside a 2-message/3-message LAN join handshake (`join_hello` -> host ephemeral challenge + SPAKE2 share -> joiner SPAKE2 share + key confirmation MAC -> encrypted `join_accept`).
  - **Security benefits:**
    - Completely eliminates **V2** offline dictionary/brute-force attacks from captured LAN packets (even against short/human codes).
    - Adds fresh per-handshake challenge-response entropy, defeating **V5** and **V7** replay attacks without relying on volatile `seen` caches or tight LAN clock sync.
    - Binds ephemeral session key to `(roomId, hostId, joinerId, senderPublicKeyJwk, hostPublicKeyJwk)`, mutually authenticating both parties before ECDH key delivery.
  - **Compatibility impact:** Requires a versioned protocol bump (e.g. `join_request_v2` / `join_challenge_v2` / `join_accept_v2` or capability negotiation in `hello`), as older v1 clients cannot speak SPAKE2 with v2 peers without dual-stack transition or a clean versioned cutover. Should be implemented only in a dedicated, explicitly approved remediation phase.

### 6.3 Implemented Remediation Status (as of 2026-12)

> **STATUS: The SPAKE2 v2 join protocol (6.2) is now implemented and tested**
> (src/engine/spake2.ts, src/engine/spake2.test.ts, src/engine/joinV2Flow.test.ts).

| Finding | Status | Evidence |
| :--- | :--- | :--- |
| **V1** unverified `join_accept` pre-empts UI | **Fixed** | `authenticateIncomingJoinAccept` (joinSecurity.ts) runs full cryptographic verification before any timeout cancel, replay commit, or dialog; the App join_accept handler returns early on `!auth.ok`. |
| **V2** offline brute-force oracle | **Fixed (v2 cutover)** | v2 joiners send no `proofHex` (`createJoinRequest` defaults to `protocolVersions: [2]`); the SPAKE2 challenge round (`spake2.ts`, RFC 9382 P-256 M/N generators) gives CDH hardness so captured traffic yields at most one online guess per handshake, further bounded by the host rate limiter. The v1 HMAC path remains only for legacy peers that explicitly send proofs. |
| **V3** missing host-side rate limiting | **Fixed** | Rust `JoinRequestRateLimiter` (per-IP + global), TS `JoinAttemptRateLimiter` (per source IP + verified peer identity, cooldowns), enforced synchronously before async work for `join_request`, `join_challenge`, and `join_auth`. |
| **V4** pre-auth replay cache eviction | **Fixed** | `seenJoinRequestsRef` removed; `AuthenticatedReplayCache` commits only **after** proof/SPAKE2 verification, keyed by (type, room, epoch, peer, requestId) with TTL. |
| **V5** missing room/host binding | **Fixed (v2)** | SPAKE2 transcript covers `roomId`, `epoch`, `hostId`, `joinerId`; challenge/auth packets are signed over the same binding. |
| **V6** TS/Rust alphabet mismatch | **Fixed** | Both use the 32-char Crockford-style alphabet with `& 0x1f` indexing; `JOIN_ALPHABET.len() == 32` asserted in Rust tests. |
| **V7** no ephemeral host challenge | **Fixed (v2)** | Fresh 32-byte host nonce + ephemeral SPAKE2 shares per session; both confirmation MACs (joiner `keyConfirmA`, host `keyConfirmB`) cover the full transcript, so replayed authentications fail against any new session. |
