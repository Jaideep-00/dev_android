# DevChat Canonical Cross-Platform Protocol Specification

Applies identically to **Windows** (`Jaideep-00/dev`) and **Android** (`Jaideep-00/dev_android`).

---

## 1. Identity & Fingerprints

- **Device Account Keypair**: ECDSA P-256 (`kty: "EC"`, `crv: "P-256"`, SHA-256).
- **Stable Author ID (`authorId`)**: First 16 bytes (32 lowercase hex chars) of `SHA-256(JSON.stringify({ x, y }))` over P-256 coordinates, matching Rust `devchat_crypto::author_id_from_ec_p256_coords`.
- **Short Member Fingerprint**: First 30 bits of the 64-hex-char `SHA-256(JSON.stringify({ x, y }))` digest (or 32-hex `authorId` fallback) encoded as 6 Crockford Base32 uppercase characters (`0-9A-HJKMNP-TV-Z` without `I, L, O, U`), e.g. `Ravi · 7KQ2M9`. Note that when `authorId` equals `digest.slice(0, 32)`, its top 30 bits are identical.
- **Transport Peer ID (`endpointId`)**: Hex Ed25519 public key derived from a sealed 32-byte seed generated via `devchat_identity::generate_identity()` (used for Iroh/Quinn transport authentication only, stored via Windows DPAPI / Android Keystore).

---

## 2. Room, Roles & Permanent Member Slots

- **Roles**: `owner` (Host), `admin` (Host-delegated Admin), `teacher` (Lab-only), `member`.
- **Member Slots**:
  - Host: `"host"`
  - Accepted members: monotonic `"1"`, `"2"`, `"3"`, ...
  - Slots are allocated solely upon authenticated join acceptance and **never reused** after removal.
  - Slots are display and target labels only — all authorization enforces cryptographic `authorId`.

---

## 3. Signed Hash-Linked Room Member Log

Each `MemberLogEntry` is signed over `devchat:member_log:v1:` + sorted canonical JSON (`roomId`, `version`, `previousHash`, `op`, `targetId`, `actorId`, `epoch`, optional `slot`/`role`/`permissions`) and hash-chained via `entryHash = sha256(canonicalPayload)`:

- `GENESIS_MEMBER_LOG_HASH = "0".repeat(64)`
- Supported ops: `add_member`, `remove_member`, `add_admin`, `remove_admin`, `rotate_key` / `promote_member`.
- Conflict rule: Deterministic **Host-authoritative** (`actorId === ownerId` wins over non-owner at equal version), tie-broken by lowest lexicographical `entryHash`.
- Any room member may relay `member_log_sync` packets; recipients validate every signature and `previousHash` independently.

---

## 4. Join & Key Exchange

1. Invitation URI / QR (`roomId`, `ownerId`, Host P-256 fingerprint, optional LAN/rendezvous hints, nonce, expiry; **never** plaintext room keys or private keys).
2. Joiner verifies Host identity against invitation, executes SPAKE2 mutual authentication (`join_request` -> `join_challenge` -> `join_auth`).
3. Host / delegated Admin signs `join_accept`, allocates the next permanent `MemberSlot`, appends an `add_member` `MemberLogEntry`, and wraps the current room epoch AES-256-GCM key to joiner's verified P-256 public key (ECDH P-256 + HKDF-SHA256 + AES-256-GCM).
4. **Daily Codes**: `YYYY-MM-DD` UTC HMAC/HKDF derived from `adminSecretBase64`; revealed only to Host and delegated Admins holding wrapped `adminSecret`.
5. **History Share**: Optional Host toggle (`allowHistoryOnJoin`). Re-encrypts recent verified messages under a one-time ephemeral AES-256-GCM key wrapped to joiner's public key, preserving original `id`, `authorId`, `sequence`, `hlc`, `replyTo`, and `signatureHex` without leaking old epoch room keys.

---

## 5. Wire Message Format, Replies & Rust Verification Pipeline

- **Wire Message (`LanWireMessage`)**: `id` (`${authorId}:${sequence}`), `roomId`, `epoch`, `authorId`, `authorName`, `sequence`, `hlc: { physicalMs, logical }`, `kind`, optional `replyTo: { messageId, preview, authorName?, timestampMs? }`, `ciphertextHex`, `signatureHex`. **Plaintext `body` never leaves the device.**
- **Signature Domain**: `devchat:message:v1:` + `stableStringify({ authorId, authorName, ciphertextHex, epoch, hlc, kind, (replyTo if present), roomId, sequence })`.
- **AEAD Encryption**: AES-256-GCM with 12-byte random IV prepended to ciphertext, AAD = `${roomId}:${epoch}:${authorId}:${sequence}`.
- **Authenticated ACK (`message_ack`)**: Signed packet bound to `roomId`, `targetId`, `messageId`, `epoch`, `sequence`, emitted **strictly after** verified ingestion + durable local persistence (`saveProtectedWorkspace` + SQLite spool ACK).
- **12-Step Rust `IncomingVerifier` Order**:
  1. Packet size bounds (`64 KiB` UDP/Control, `256 KiB` Bulk).
  2. UTF-8 & JSON object structure.
  3. Supported protocol type.
  4. Known `roomId`.
  5. Active membership check (`UnknownAuthor` -> 32-item/256 KiB holding area + `UnknownSenderNeedsLogSync`; `RemovedAuthor` dropped).
  6. Per-peer rate limit.
  7. ECDSA P-256 canonical signature verification.
  8. AES-256-GCM decryption & tag authentication.
  9. Timestamp freshness (±5 minutes for live traffic; `sync_windows` allows authenticated catch-up).
  10. Per-sender sequence bound check.
  11. Persistent SQLite replay/duplicate dedup (`seen_message_ids`).
  12. Payload schema & length bounds -> Bounded Fair Queue (Android `256 items / 4 MiB`; Desktop `1024 items / 16 MiB`) + SQLite `verified_message_spool`.

---

## 6. Quarantine File Transfer Pipeline

- Chunked AES-256-GCM transfer with AAD bound to `fileId`, `fileHashHex`, `fileSize`, `totalChunks`, `senderId`, `recipientId`, `chunkIndex`.
- Full SHA-256 verified before admission; executable filenames and magic bytes (`MZ`, `\x7FELF`, `#!`, Mach-O/Java `0xCAFEBABE`, Android APK ZIP markers) blocked on both send and receive.
- Verified files stage into OS-sealed `<db_dir>/quarantine/<app_file_id>.qbin` (canonical path check inside `quarantine/`, sender filenames ignored). Export occurs solely on explicit user Save/SAF action; never auto-opened.
